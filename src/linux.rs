//! Linux backend: Landlock for the filesystem (and TCP/UDP where the kernel ABI has them), plus a
//! seccomp filter for what Landlock cannot see on older kernels (REQ-ZW-004..006).
//!
//! The planning half (`plan`, `enforcement`, `seccomp_program`) is plain Rust and compiles on
//! every platform, so its refusals are unit- and mutation-tested anywhere. Only `confine`, which
//! calls the kernel, is Linux-only.
//!
//! What fails closed, and why:
//! - Landlock below ABI 3 (Linux 6.2) cannot stop `truncate(2)` outside the write trees: refuse.
//! - Landlock is an allow list. It cannot take a subtree back out of a granted tree, so a
//!   `deny_read` or `deny_write` inside a granted tree is refused, never silently dropped.
//! - Landlock filters ports, not hosts. A non-empty `network.allow` runs the session in its own
//!   user and network namespace, which has only loopback, and lets it connect to one loopback
//!   port: the proxy, which a supervisor outside the session serves (zwinger#14, option A).
//!   `allow_local_binding` is refused.
//! - No egress is enforced by seccomp: `socket(2)` for every family except `AF_UNIX` fails with
//!   EACCES, and io_uring (whose socket opcodes bypass a `socket(2)` filter) fails with EPERM.
//! - `AF_UNIX` is allowed only when Landlock can confine it (ABI 9: pathname sockets via
//!   `ResolveUnix`, ABI 6: abstract sockets via scoping). On older kernels `socket(AF_UNIX)` is
//!   refused too; `socketpair(2)` stays available for stream and seqpacket pairs.
//! - Inherited file descriptors above 2 are marked close-on-exec, so an fd opened outside the
//!   profile does not leak into the session. Fds 0-2 stay, and may be the caller's terminal, so
//!   `ioctl` with TIOCSTI or TIOCLINUX (injecting input an unconfined shell would read) fails.
//! - Paths are resolved and checked, then opened for Landlock in a second step. A process that
//!   could swap a symlink between the two already runs unconfined as the same user; the session
//!   it would target does not exist until the exec.

use crate::profile::{Network, NetworkMode, Profile, UnixSockets, normalize, within};
use std::path::{Path, PathBuf};

/// Lowest Landlock ABI the backend accepts: ABI 3 adds `Truncate`.
pub const MIN_ABI: i32 = 3;
/// Landlock ABI that confines `AF_UNIX`: `ResolveUnix` (ABI 9) on top of scoping (ABI 6).
pub const UNIX_SOCKET_ABI: i32 = 9;
/// Highest ABI the landlock crate in use knows; newer kernels are driven at this level.
pub const MAX_KNOWN_ABI: i32 = 10;
/// The loopback port in the session's network namespace where the proxy listens
/// (`network.allow`). The namespace is the session's own, so no other process holds it.
pub const SESSION_PROXY_PORT: u16 = 3128;

/// One granted path: as the profile stated it, and as Landlock will see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub field: &'static str,
    pub stated: PathBuf,
    pub resolved: PathBuf,
}

/// The resolved paths Landlock is given, and the optional ones that were absent.
#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub read: Vec<Grant>,
    pub write: Vec<Grant>,
    /// The resolved `list` directories: listing only (REQ-ZW-046).
    pub list: Vec<Grant>,
    pub skipped: Vec<PathBuf>,
    /// The resolved `noexec` trees: no grant at or beneath one keeps the right to execute.
    pub noexec: Vec<PathBuf>,
    /// The resolved `unix_socket_dirs`: the only places, with the per-session socket directory,
    /// whose UNIX sockets the session may connect to (REQ-ZW-027).
    pub socket_dirs: Vec<Grant>,
    /// `protect:` entries with the directories pinned above each (REQ-ZW-039): read-only bind
    /// mounts, and pinned mount points, in a private mount namespace.
    pub protect: Vec<crate::protect::Protected>,
    /// `network.allow`: the exact host names the proxy allows. Non-empty means the session runs
    /// in a network namespace with only loopback and reaches the network through the proxy.
    pub egress: Vec<String>,
}

impl Plan {
    /// Whether the session needs namespaces: a mount namespace for `protect:`, a network one for
    /// `network.allow`. `check` then tries them in a child, so it refuses what `run` would.
    pub fn needs_namespaces(&self) -> bool {
        !self.protect.is_empty() || !self.egress.is_empty()
    }
}

fn bytes<'a>(paths: &[&'a Path]) -> Vec<&'a [u8]> {
    use std::os::unix::ffi::OsStrExt;
    paths.iter().map(|p| p.as_os_str().as_bytes()).collect()
}

/// Whether a grant keeps Landlock's execute right: not when it lies at or beneath a `noexec`
/// tree. `pathrules::may_exec_bytes` on the paths' bytes.
pub fn may_exec(grant: &Path, noexec: &[&Path]) -> bool {
    use std::os::unix::ffi::OsStrExt;
    crate::pathrules::may_exec_bytes(grant.as_os_str().as_bytes(), &bytes(noexec))
}

/// A `noexec` tree that lies strictly inside a grant, by index into each list. That grant's
/// execute right covers the tree, and Landlock, which adds rights along a path, cannot take it
/// away beneath the grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoexecViolation {
    pub noexec: usize,
    pub grant: usize,
}

/// The `noexec` rule on resolved paths: `pathrules::first_noexec_violation_bytes`, whose
/// soundness Verus proves for paths of any length, on the paths' bytes. A profile is
/// enforceable as written exactly when no grant strictly contains a `noexec` tree: then every
/// grant covering a path beneath the tree lies at or beneath it, and `may_exec` drops its
/// execute right.
pub fn first_noexec_violation(grants: &[&Path], noexec: &[&Path]) -> Option<NoexecViolation> {
    crate::pathrules::first_noexec_violation_bytes(&bytes(grants), &bytes(noexec))
        .map(|(noexec, grant)| NoexecViolation { noexec, grant })
}

/// What the backend enforces for one profile on one kernel.
#[derive(Debug, PartialEq, Eq)]
pub struct Enforcement {
    /// The ABI the ruleset is built for (the kernel's, capped at `MAX_KNOWN_ABI`).
    pub abi: i32,
    /// The profile's network mode.
    pub network: NetworkMode,
    /// `socket(2)` for families other than `AF_UNIX` is allowed (mode `unfiltered`).
    pub inet_sockets: bool,
    /// Landlock denies TCP bind/connect too (mode `none`, ABI 4), behind the socket filter.
    pub tcp: bool,
    /// Landlock denies UDP bind/send too (mode `none`, ABI 10).
    pub udp: bool,
    /// `socket(AF_UNIX)` is allowed.
    pub unix_sockets: bool,
    /// Landlock confines pathname `connect(2)` to the socket directories (ABI 9, sockets not
    /// unfiltered): the per-session one and `unix_socket_dirs`.
    pub resolve_unix: bool,
    /// Landlock scopes abstract UNIX sockets to the session (ABI 6, sockets not unfiltered).
    pub scope_abstract_unix: bool,
    /// Landlock scopes signals to the session (ABI 6).
    pub scope_signals: bool,
    /// Landlock restricts ioctls on device files opened in the session (ABI 5).
    pub ioctl_dev: bool,
    /// Landlock logs denials in the session to the audit log (ABI 7).
    pub audit_log: bool,
    /// seccomp allows signals only to the process itself (`signals: self`, REQ-ZW-049), on any
    /// ABI. Set from the profile by `preflight`; `enforcement` leaves it false.
    pub self_signals: bool,
    /// Yama's ptrace_scope on this host (REQ-ZW-052). Read by `preflight`; `enforcement`
    /// leaves it `NotRead`.
    pub yama: Yama,
    /// `network.allow`: the loopback port of the proxy, the one TCP connect Landlock allows.
    /// The session's network namespace has only loopback, so the address is closed by
    /// construction. Set from the plan by `preflight`; `enforcement` leaves it `None`.
    pub egress_port: Option<u16>,
}

/// Whether this user's processes outside the session can read the command's memory
/// (`/proc/<pid>/mem`, ptrace). Landlock already stops the session's own processes from
/// reaching any process outside its domain. A prctl(PR_SET_DUMPABLE, 0) before exec would not
/// help: execve resets the flag for an ordinary binary. So it is Yama's ptrace_scope that
/// decides: from 1 up, only a process that started the command (or a privileged one) can
/// attach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Yama {
    /// Not read: a plan computed without the host (`enforcement` alone).
    NotRead,
    /// The kernel has no Yama.
    Absent,
    /// /proc/sys/kernel/yama/ptrace_scope.
    Scope(u8),
}

impl Yama {
    /// Parse the file's contents; anything but a small number reads as absent.
    pub fn parse(s: &str) -> Yama {
        s.trim().parse::<u8>().map_or(Yama::Absent, Yama::Scope)
    }
}

impl Enforcement {
    /// The socket families other than AF_UNIX the seccomp program allows: AF_INET and AF_INET6
    /// under `network.allow`, every family under mode `unfiltered`, none otherwise.
    pub fn inet(&self) -> Inet {
        if self.egress_port.is_some() {
            Inet::Ip
        } else {
            Inet::from(self.inet_sockets)
        }
    }

    /// What this profile leaves unconfined on this kernel, for the startup line.
    pub fn not_enforced(&self) -> Vec<&'static str> {
        let mut gaps = Vec::new();
        if self.network == NetworkMode::Unfiltered {
            gaps.push("network (mode = unfiltered)");
        }
        if self.unix_sockets && !self.resolve_unix {
            gaps.push("unix socket connections (unix_sockets = unfiltered)");
        }
        if !self.ioctl_dev {
            gaps.push("device ioctls (abi 5)");
        }
        if !self.scope_signals && !self.self_signals {
            gaps.push("signal scoping (abi 6)");
        }
        match self.yama {
            Yama::Absent => gaps.push("memory reads by this user's other processes (no yama)"),
            Yama::Scope(0) => {
                gaps.push("memory reads by this user's other processes (yama ptrace_scope 0)")
            }
            Yama::NotRead | Yama::Scope(_) => {}
        }
        gaps
    }

    /// The single startup line written to stderr (the journal, under systemd).
    pub fn summary(&self, name: &str, plan: &Plan) -> String {
        // Name the kernel limit, so a log shows why UNIX sockets are refused or unrestricted.
        let unix = match (self.unix_sockets, self.resolve_unix) {
            (false, _) => format!(
                "refused (path rules need Landlock ABI {UNIX_SOCKET_ABI}; this kernel: {})",
                self.abi
            ),
            (true, true) => "confined to socket directories".to_string(),
            (true, false) if self.abi < UNIX_SOCKET_ABI => format!(
                "unrestricted (unix_sockets = unfiltered; Landlock ABI {})",
                self.abi
            ),
            (true, false) => "unrestricted (unix_sockets = unfiltered)".to_string(),
        };
        let network = match (self.network, self.egress_port) {
            (NetworkMode::None, Some(port)) => format!(
                "{} host(s) through the proxy on 127.0.0.1:{port}, in a network namespace with \
                 loopback only",
                plan.egress.len()
            ),
            (NetworkMode::None, None) => "none".into(),
            (NetworkMode::Unfiltered, _) => "unfiltered".into(),
        };
        let mut s = format!(
            "zwinger: {name} confined: landlock abi {}; {} read, {} write grants",
            self.abi,
            plan.read.len(),
            plan.write.len()
        );
        if !plan.list.is_empty() {
            s += &format!(", {} list-only", plan.list.len());
        }
        if !plan.skipped.is_empty() {
            let names: Vec<String> = plan
                .skipped
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            s += &format!(" (absent, skipped: {})", names.join(", "));
        }
        if !plan.noexec.is_empty() {
            let names: Vec<String> = plan
                .noexec
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            s += &format!(" (no execution under: {})", names.join(", "));
        }
        if !plan.protect.is_empty() {
            s += &format!(
                " ({} protected read-only in a private mount namespace)",
                plan.protect.len()
            );
        }
        s += &format!("; network: {network}; unix sockets: {unix}");
        if self.self_signals {
            s += "; signals: own process only";
        }
        s += &format!(
            "; denial audit log: {}",
            if self.audit_log { "on" } else { "off (abi 7)" }
        );
        let gaps = self.not_enforced();
        if !gaps.is_empty() {
            s += &format!("; not enforced: {}", gaps.join(", "));
        }
        s
    }
}

/// Why a kernel's Landlock cannot carry a profile. A plain enum, so the decision stays cheap to
/// reason about (the Kani proof covers every ABI); the text is rendered by `Display`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiRefusal {
    /// Landlock is not built in or not enabled.
    Unavailable,
    /// Landlock is there, below `MIN_ABI`.
    TooOld(i32),
}

impl std::fmt::Display for AbiRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AbiRefusal::Unavailable => write!(
                f,
                "Landlock is not available on this kernel (not built in or not enabled in the \
                 lsm= list); refusing to run unconfined"
            ),
            AbiRefusal::TooOld(abi) => write!(
                f,
                "Landlock ABI {abi} cannot restrict truncate(2); ABI {MIN_ABI} (Linux 6.2) is the \
                 minimum; refusing to run partially confined"
            ),
        }
    }
}

/// Decide what to enforce for `network` on a kernel reporting Landlock ABI `abi` (<= 0:
/// unavailable).
pub fn enforcement(abi: i32, network: &Network) -> Result<Enforcement, AbiRefusal> {
    if abi <= 0 {
        return Err(AbiRefusal::Unavailable);
    }
    if abi < MIN_ABI {
        return Err(AbiRefusal::TooOld(abi));
    }
    let abi = abi.min(MAX_KNOWN_ABI);
    let none = network.mode == NetworkMode::None;
    let unix_unfiltered = network.unix_sockets == UnixSockets::Unfiltered;
    Ok(Enforcement {
        abi,
        network: network.mode,
        inet_sockets: !none,
        tcp: none && abi >= 4,
        udp: none && abi >= 10,
        unix_sockets: unix_unfiltered || abi >= UNIX_SOCKET_ABI,
        resolve_unix: !unix_unfiltered && abi >= UNIX_SOCKET_ABI,
        scope_abstract_unix: !unix_unfiltered && abi >= 6,
        scope_signals: abi >= 6,
        ioctl_dev: abi >= 5,
        audit_log: abi >= 7,
        self_signals: false,
        yama: Yama::NotRead,
        egress_port: None,
    })
}

/// Canonicalize the longest existing prefix of `p` and append the rest, so a symlink anywhere
/// above a not-yet-existing path is still seen.
fn resolve(p: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut cur = p;
    loop {
        if let Ok(c) = cur.canonicalize() {
            return normalize(&rest.iter().rev().fold(c, |acc: PathBuf, n| acc.join(n)));
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_owned());
                cur = parent;
            }
            _ => return normalize(p),
        }
    }
}

/// Resolve the granted paths: a missing `read`/`write` path refuses, a missing `*_if_present`
/// path is recorded in `skipped`.
fn grants<'a>(
    paths: impl Iterator<Item = (&'static str, &'a PathBuf)>,
    skipped: &mut Vec<PathBuf>,
) -> Result<Vec<Grant>, String> {
    let mut out = Vec::new();
    for (field, stated) in paths {
        match stated.canonicalize() {
            Ok(resolved) => out.push(Grant {
                field,
                stated: stated.clone(),
                resolved,
            }),
            Err(e)
                if field.ends_with("_if_present") && e.kind() == std::io::ErrorKind::NotFound =>
            {
                skipped.push(stated.clone())
            }
            Err(e) => return Err(format!("{field}: {}: {e}; refusing", stated.display())),
        }
    }
    Ok(out)
}

/// A denied path: as the profile stated it, and as Landlock would reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denied {
    pub stated: PathBuf,
    pub resolved: PathBuf,
}

/// Why Landlock cannot enforce a profile's denied paths as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CarveRefusal {
    /// A denied path lies inside a granted tree; Landlock grants cannot be subtracted from.
    DenyInsideGrant {
        deny_field: &'static str,
        deny: Denied,
        grant: Grant,
    },
    /// A grant resolves into a denied tree and is not a read exception the profile stated.
    GrantInsideDeny {
        deny_field: &'static str,
        deny: Denied,
        grant: Grant,
    },
}

impl std::fmt::Display for CarveRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CarveRefusal::DenyInsideGrant {
                deny_field: "deny_read",
                deny,
                grant,
            } => write!(
                f,
                "deny_read: {} lies inside {} {} (resolved: {} in {}); Landlock cannot carve a \
                 denied path out of a granted tree; refusing",
                deny.stated.display(),
                grant.field,
                grant.stated.display(),
                deny.resolved.display(),
                grant.resolved.display()
            ),
            CarveRefusal::DenyInsideGrant {
                deny_field,
                deny,
                grant,
            } => write!(
                f,
                "{deny_field}: {} lies inside {} {}; Landlock cannot carve a read-only path out \
                 of a writable tree; refusing",
                deny.stated.display(),
                grant.field,
                grant.stated.display()
            ),
            CarveRefusal::GrantInsideDeny {
                deny_field,
                deny,
                grant,
            } => write!(
                f,
                "{}: {} resolves to {}, inside {deny_field} {}; refusing",
                grant.field,
                grant.stated.display(),
                grant.resolved.display(),
                deny.stated.display()
            ),
        }
    }
}

/// One path entry as the carve-out rules see it: its field, as stated, as resolved.
#[derive(Debug, Clone, Copy)]
pub struct PathView<'a> {
    pub field: &'static str,
    pub stated: &'a Path,
    pub resolved: &'a Path,
}

pub use crate::pathrules::Violation;

/// The carve-out rules on resolved paths: `pathrules::first_carve_violation_bytes`, whose
/// soundness Verus proves for paths of any length, on the paths' bytes. Landlock only grants,
/// so a profile is enforceable as written exactly when no granted tree covers a denied path,
/// and no grant reaches into a denied tree except a read the profile stated inside a deny_read
/// (one public key in a secrets directory).
pub fn first_carve_violation(
    read: &[PathView],
    write: &[PathView],
    deny_read: &[PathView],
    deny_write: &[PathView],
) -> Option<Violation> {
    use crate::pathrules::{Entry, first_carve_violation_bytes};
    use std::os::unix::ffi::OsStrExt;
    fn entries<'a>(views: &[PathView<'a>]) -> Vec<Entry<'a>> {
        views
            .iter()
            .map(|v| Entry {
                is_read: v.field.starts_with("read"),
                stated: v.stated.as_os_str().as_bytes(),
                resolved: v.resolved.as_os_str().as_bytes(),
            })
            .collect()
    }
    first_carve_violation_bytes(
        &entries(read),
        &entries(write),
        &entries(deny_read),
        &entries(deny_write),
    )
}

/// `first_carve_violation` over owned grants and denied paths, as a refusal naming the paths.
pub fn check_carve_outs(
    read: &[Grant],
    write: &[Grant],
    deny_read: &[Denied],
    deny_write: &[Denied],
) -> Result<(), Box<CarveRefusal>> {
    fn g(gs: &[Grant]) -> Vec<PathView<'_>> {
        gs.iter()
            .map(|g| PathView {
                field: g.field,
                stated: &g.stated,
                resolved: &g.resolved,
            })
            .collect()
    }
    fn d<'a>(field: &'static str, ds: &'a [Denied]) -> Vec<PathView<'a>> {
        ds.iter()
            .map(|d| PathView {
                field,
                stated: &d.stated,
                resolved: &d.resolved,
            })
            .collect()
    }
    let Some(v) = first_carve_violation(
        &g(read),
        &g(write),
        &d("deny_read", deny_read),
        &d("deny_write", deny_write),
    ) else {
        return Ok(());
    };
    let (deny_field, deny) = if v.deny_write {
        ("deny_write", deny_write[v.deny].clone())
    } else {
        ("deny_read", deny_read[v.deny].clone())
    };
    let grant = if v.write_grant {
        write[v.grant].clone()
    } else {
        read[v.grant].clone()
    };
    Err(Box::new(if v.deny_inside_grant {
        CarveRefusal::DenyInsideGrant {
            deny_field,
            deny,
            grant,
        }
    } else {
        CarveRefusal::GrantInsideDeny {
            deny_field,
            deny,
            grant,
        }
    }))
}

/// `/run/user/<uid>` of the user running zwinger, the uid read from `/proc/self` (no environment).
pub fn user_runtime_dir() -> PathBuf {
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(u32::MAX);
    PathBuf::from(format!("/run/user/{uid}"))
}

/// `unix_sockets: unfiltered` lets the session connect to any UNIX socket its user can reach.
/// A user with a runtime directory has, or can have, a systemd manager whose sockets would let
/// the session start a process outside the sandbox (`systemd-run --user`), so the profile is
/// refused while that directory exists (SC-ZW-23). This is checked once, before confining: a
/// manager that starts later (a login, or lingering enabled by an administrator) is not seen,
/// and closing that needs a mount namespace that hides the directory (#61).
pub fn user_manager_unreachable(runtime_dir: &Path) -> Result<(), String> {
    if std::fs::symlink_metadata(runtime_dir).is_ok() {
        return Err(format!(
            "network.unix_sockets: unfiltered would let the session reach the user's systemd \
             manager under {}, which starts processes outside the sandbox (systemd-run --user); \
             refusing. Keep unix_sockets confined, or run as a user without lingering or a \
             login session",
            runtime_dir.display()
        ));
    }
    Ok(())
}

/// Resolve the profile's paths and refuse anything Landlock cannot enforce as written.
pub fn plan(p: &Profile) -> Result<Plan, String> {
    plan_in(p, &user_runtime_dir())
}

/// [`plan`] with the user's runtime directory given, so the guard can be tested anywhere.
fn plan_in(p: &Profile, runtime_dir: &Path) -> Result<Plan, String> {
    // processes and memory_mib need a delegated cgroup v2 subtree (DD-ZW-038).
    check_session_limits(p)?;
    if !p.network.allow.is_empty() && p.network.unix_sockets == UnixSockets::Unfiltered {
        return Err(
            "network.allow with network.unix_sockets = \"unfiltered\": the session could reach \
             a resolver or another proxy over a UNIX socket outside its network namespace \
             (systemd-resolved, nscd), which carries names and data around the proxy; remove one \
             of them"
                .into(),
        );
    }
    // The proxy's own checks on the names: exact, no wildcards, no IP literals.
    crate::proxy::Policy::new(&p.network.allow)
        .map_err(|e| format!("network.allow: {}", e.trim_start_matches("proxy: ")))?;
    if p.network.allow_local_binding {
        return Err(
            "network.allow_local_binding: Landlock cannot tell loopback from other \
                    addresses; refusing rather than allowing all binds"
                .into(),
        );
    }
    if !p.network.allow_loopback_ports.is_empty() {
        return Err(
            "network.allow_loopback_ports: Landlock filters ports, not addresses, so allowing \
             a loopback port would allow it on every host; the Linux backend cannot confine this \
             yet (zwinger#14); remove it, or use mode = \"unfiltered\" and say so"
                .into(),
        );
    }
    if p.network.unix_sockets == UnixSockets::Unfiltered {
        user_manager_unreachable(runtime_dir)?;
    }
    let mut skipped = Vec::new();
    let read = grants(p.reads(), &mut skipped)?;
    let write = grants(p.writes(), &mut skipped)?;
    // DD-ZW-037: nothing the next run grants may go through a link the session could make.
    let trees: Vec<PathBuf> = write.iter().map(|g| g.resolved.clone()).collect();
    crate::profile::refuse_session_links(p, &trees)?;
    for g in &write {
        crate::profile::refuse_linked_file_root(g.field, &g.stated, &g.resolved)?;
    }
    let all = read.iter().chain(write.iter());
    crate::profile::refuse_moved(all.map(|g| (g.field, g.stated.as_path(), g.resolved.as_path())))?;
    let denied = |stated: &[PathBuf]| -> Vec<Denied> {
        stated
            .iter()
            .map(|d| Denied {
                stated: d.clone(),
                resolved: resolve(d),
            })
            .collect()
    };
    let (deny_read, deny_write) = (denied(&p.deny_read), denied(&p.deny_write));
    check_carve_outs(&read, &write, &deny_read, &deny_write).map_err(|e| e.to_string())?;
    let noexec: Vec<PathBuf> = p.noexec.iter().map(|n| resolve(n)).collect();
    let all: Vec<&Grant> = read.iter().chain(write.iter()).collect();
    let paths: Vec<&Path> = all.iter().map(|g| g.resolved.as_path()).collect();
    let trees: Vec<&Path> = noexec.iter().map(PathBuf::as_path).collect();
    if let Some(v) = first_noexec_violation(&paths, &trees) {
        let g = all[v.grant];
        return Err(format!(
            "noexec: {} lies inside {} {}, which allows execution; Landlock cannot take that \
             right away beneath a grant; refusing",
            p.noexec[v.noexec].display(),
            g.field,
            g.stated.display()
        ));
    }
    // `list`: directory listings only (REQ-ZW-046). Each entry must be a directory, and no
    // deny_read may lie inside one: a listing there would show what deny_read keeps unreadable.
    let mut no_skips_list = Vec::new();
    let list = grants(p.list.iter().map(|d| ("list", d)), &mut no_skips_list)?;
    for l in &list {
        if !l.resolved.is_dir() {
            return Err(format!(
                "list: {} is not a directory; list grants directory listings only, so use read \
                 for a file",
                l.stated.display()
            ));
        }
        if let Some(d) = deny_read.iter().find(|d| {
            crate::profile::within(&d.resolved, &l.resolved)
                || crate::profile::within(&l.resolved, &d.resolved)
        }) {
            return Err(format!(
                "list: {} overlaps deny_read {}, whose names a listing would show; list outside \
                 every deny_read tree",
                l.stated.display(),
                d.stated.display()
            ));
        }
    }
    let mut no_skips = Vec::new();
    let socket_dirs = grants(
        p.unix_socket_dirs.iter().map(|d| ("unix_socket_dirs", d)),
        &mut no_skips,
    )?;
    let protect = crate::protect::plan(
        &p.protect,
        &write
            .iter()
            .map(|g| (g.stated.clone(), g.resolved.clone()))
            .collect::<Vec<_>>(),
    )?;
    let grants = [&read, &write, &list, &socket_dirs].into_iter().flatten();
    let grants = grants.map(|g| (g.field, g.stated.as_path(), g.resolved.as_path()));
    let noexecs = p.noexec.iter().zip(&noexec);
    let noexecs = noexecs.map(|(s, r)| ("noexec", s.as_path(), r.as_path()));
    let denials = [("deny_read", &deny_read), ("deny_write", &deny_write)];
    let denials = denials
        .into_iter()
        .flat_map(|(f, ds)| ds.iter().map(move |d| (f, d)));
    let denials = denials.map(|(f, d)| (f, d.stated.as_path(), d.resolved.as_path()));
    let protects = protect.iter();
    let protects = protects.map(|r| ("protect", r.stated.as_path(), r.resolved.as_path()));
    let used = grants.chain(noexecs).chain(denials).chain(protects);
    crate::profile::confirm_links(p, used)?;
    Ok(Plan {
        read,
        write,
        list,
        skipped,
        noexec,
        socket_dirs,
        protect,
        egress: p.network.allow.clone(),
    })
}

/// Answer what the Linux backend would decide for one access, and which rule decides it.
/// `what` is a path or `tcp:PORT` / `udp:PORT`.
pub fn explain(p: &Profile, plan: &Plan, what: &str) -> Vec<String> {
    if let Some((proto, port)) = what
        .split_once(':')
        .filter(|(k, _)| *k == "tcp" || *k == "udp")
    {
        let to_proxy = !plan.egress.is_empty()
            && proto == "tcp"
            && port.parse::<u16>() == Ok(SESSION_PROXY_PORT);
        let verdict = match p.network.mode {
            NetworkMode::None if to_proxy => format!(
                "tcp port {port}: connect allowed, to the proxy only (network.allow: the \
                 session's network namespace has only loopback, where the proxy listens)"
            ),
            NetworkMode::None if !plan.egress.is_empty() => format!(
                "{proto} port {port}: denied (network.allow: Landlock allows TCP connect to port \
                 {SESSION_PROXY_PORT} only, and the session's network namespace has only loopback)"
            ),
            NetworkMode::None => format!(
                "{proto} port {port}: denied (network.mode = none: socket(2) fails with EACCES)"
            ),
            NetworkMode::Unfiltered => {
                format!("{proto} port {port}: allowed (network.mode = unfiltered)")
            }
        };
        return vec![verdict];
    }
    let path = resolve(Path::new(what));
    let best = |gs: &[Grant]| {
        gs.iter()
            .filter(|g| within(&path, &g.resolved))
            .max_by_key(|g| g.resolved.components().count())
            .map(|g| format!("{} {}", g.field, g.stated.display()))
    };
    let mut out = vec![format!("path {what} (resolved: {})", path.display())];
    let protected = plan.protect.iter().find(|pr| within(&path, &pr.resolved));
    match best(&plan.write) {
        Some(rule) if protected.is_some() => {
            let pr = protected.map(|pr| pr.stated.display().to_string());
            out.push(format!("read: allowed ({rule})"));
            out.push(format!(
                "write: denied (protect {}: a read-only bind mount; writes fail with EROFS, \
                 renaming it with EBUSY, a link out of it with EXDEV)",
                pr.unwrap_or_default()
            ));
        }
        Some(rule) => {
            out.push(format!("read: allowed ({rule})"));
            out.push(format!("write: allowed ({rule})"));
        }
        None => {
            match best(&plan.read) {
                Some(rule) => out.push(format!("read: allowed ({rule})")),
                None => out.push(
                    "read: denied (no read or write grant covers it; open fails with EACCES)"
                        .into(),
                ),
            }
            out.push(
                "write: denied (no write grant covers it; open/create/unlink fail with EACCES, \
                 cross-directory rename or link with EXDEV)"
                    .into(),
            );
        }
    }
    let covering = best(&plan.write).or_else(|| best(&plan.read));
    out.push(
        match (covering, plan.noexec.iter().find(|n| within(&path, n))) {
            (None, _) => "execute: denied (no read or write grant covers it)".into(),
            (Some(_), Some(n)) => format!(
                "execute: denied (noexec {}: execve fails with EACCES)",
                n.display()
            ),
            (Some(rule), None) => format!("execute: allowed ({rule})"),
        },
    );
    out
}

/// `check --require` on the Linux plan: Landlock only grants, so no denial is a rule, and
/// `protect` takes writing back.
pub fn require(
    plan: &Plan,
    access: crate::profile::Access,
    path: &Path,
) -> crate::profile::Verdict {
    use crate::profile::Rule;
    fn rules(gs: &[Grant]) -> Vec<Rule<'_>> {
        gs.iter()
            .map(|g| Rule {
                field: g.field,
                stated: &g.stated,
                resolved: &g.resolved,
            })
            .collect()
    }
    let protect: Vec<Rule> = plan
        .protect
        .iter()
        .map(|p| Rule {
            field: "protect",
            stated: &p.stated,
            resolved: &p.resolved,
        })
        .collect();
    crate::profile::decide(
        access,
        path,
        &resolve(path),
        &rules(&plan.read),
        &rules(&plan.write),
        &[],
        &protect,
    )
}

/// One classic-BPF instruction, laid out as `struct sock_filter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

pub const BPF_LD_W_ABS: u16 = 0x20;
pub const BPF_JEQ_K: u16 = 0x15;
pub const BPF_JGE_K: u16 = 0x35;
pub const BPF_RET_K: u16 = 0x06;
pub const BPF_AND_K: u16 = 0x54;
pub const RET_ALLOW: u32 = 0x7fff_0000;
pub const RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const RET_ERRNO: u32 = 0x0005_0000;
pub const EPERM: u32 = 1;
pub const EACCES: u32 = 13;
pub const AF_UNIX: u32 = 1;
pub const AF_INET: u32 = 2;
pub const AF_INET6: u32 = 10;
pub const SOCK_STREAM: u32 = 1;
pub const SOCK_SEQPACKET: u32 = 5;
/// SOCK_NONBLOCK and SOCK_CLOEXEC, which the caller may or into the type.
pub const SOCK_FLAGS: u32 = 0x8_0800;

/// Which socket families other than `AF_UNIX` the seccomp program lets `socket(2)` create.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inet {
    /// None: every family but `AF_UNIX` fails with EACCES (`network.mode = none`).
    Refused,
    /// `AF_INET` and `AF_INET6` only: a session under `network.allow`, whose namespace has only
    /// loopback, and the proxy that serves it. `AF_VSOCK`, `AF_PACKET`, `AF_NETLINK` and every
    /// other family still fail, since some (vsock) are not confined by a network namespace.
    Ip,
    /// Every family (`network.mode = unfiltered`).
    Any,
}

impl From<bool> for Inet {
    fn from(any: bool) -> Inet {
        if any { Inet::Any } else { Inet::Refused }
    }
}
/// Terminal ioctls that act on a terminal on another process's behalf: TIOCSTI pushes bytes
/// into the input queue (which an unconfined parent shell then reads), TIOCLINUX can paste the
/// console selection. Refused because the session inherits the caller's terminal on fds 0-2,
/// opened before confinement and so outside Landlock's IoctlDev right.
pub const TIOCSTI: u32 = 0x5412;
pub const TIOCLINUX: u32 = 0x541C;
/// Ways to have the kernel send a signal to another process, refused under `signals: self`
/// (REQ-ZW-049): fcntl F_SETOWN, F_SETOWN_EX (the owner that receives SIGIO and SIGURG) and
/// F_SETSIG (which signal that is, any number); ioctl FIOSETOWN and SIOCSPGRP (a socket's owner)
/// and TIOCSIG (a signal to a pty slave's foreground process group, from its master).
pub const F_SETOWN: u32 = 8;
pub const F_SETSIG: u32 = 10;
pub const F_SETOWN_EX: u32 = 15;
pub const FIOSETOWN: u32 = 0x8901;
pub const SIOCSPGRP: u32 = 0x8902;
pub const TIOCSIG: u32 = 0x4004_5436;
/// `struct seccomp_data` offsets: nr, arch, args[0] and args[1] (low halves on little-endian).
pub const OFF_NR: u32 = 0;
pub const OFF_ARCH: u32 = 4;
pub const OFF_ARG0: u32 = 16;
pub const OFF_ARG1: u32 = 24;

/// The syscall table for one architecture.
#[derive(Debug, Clone, Copy)]
pub struct Arch {
    pub audit_arch: u32,
    pub socket: u32,
    pub socketpair: u32,
    pub ioctl: u32,
    pub io_uring: [u32; 3],
    /// add_key, request_key and keyctl: the kernel keyrings, which hold secrets no path rule
    /// covers (REQ-ZW-025).
    pub keyrings: [u32; 3],
    /// kill, tkill, tgkill, rt_sigqueueinfo and rt_tgsigqueueinfo: the signal syscalls whose
    /// first argument names the target process (REQ-ZW-049).
    pub signals: [u32; 5],
    /// pidfd_send_signal: its target is a descriptor the filter cannot compare to a PID.
    pub pidfd_send_signal: u32,
    /// fcntl, whose owner commands make the kernel signal another process.
    pub fcntl: u32,
    /// Syscall numbers at or above this belong to a second ABI on the same audit arch (x32).
    pub foreign_from: Option<u32>,
}

pub const X86_64: Arch = Arch {
    audit_arch: 0xC000_003E,
    socket: 41,
    socketpair: 53,
    ioctl: 16,
    io_uring: [425, 426, 427],
    keyrings: [248, 249, 250],
    signals: [62, 200, 234, 129, 297],
    pidfd_send_signal: 424,
    fcntl: 72,
    foreign_from: Some(0x4000_0000),
};

pub const AARCH64: Arch = Arch {
    audit_arch: 0xC000_00B7,
    socket: 198,
    socketpair: 199,
    ioctl: 29,
    io_uring: [425, 426, 427],
    keyrings: [217, 218, 219],
    signals: [129, 130, 131, 138, 240],
    pidfd_send_signal: 424,
    fcntl: 25,
    foreign_from: None,
};

/// riscv64 uses the kernel's generic syscall table (asm-generic/unistd.h), as aarch64 does;
/// only the audit arch differs (EM_RISCV 0xF3, 64-bit, little-endian).
pub const RISCV64: Arch = Arch {
    audit_arch: 0xC000_00F3,
    socket: 198,
    socketpair: 199,
    ioctl: 29,
    io_uring: [425, 426, 427],
    keyrings: [217, 218, 219],
    signals: [129, 130, 131, 138, 240],
    pidfd_send_signal: 424,
    fcntl: 25,
    foreign_from: None,
};

/// The table for the architecture zwinger was built for, if it has one.
pub fn native_arch() -> Option<Arch> {
    if cfg!(target_arch = "x86_64") {
        Some(X86_64)
    } else if cfg!(target_arch = "aarch64") {
        Some(AARCH64)
    } else if cfg!(target_arch = "riscv64") {
        Some(RISCV64)
    } else {
        None
    }
}

/// Upper bound on the program length (x86_64 with AF_UNIX refused, AF_INET and AF_INET6 allowed
/// and signals limited to the process itself).
pub const MAX_PROGRAM: usize = 55;

/// A seccomp program in a fixed array, so building it allocates nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Program {
    insns: [Insn; MAX_PROGRAM],
    len: usize,
}

impl Program {
    pub fn as_slice(&self) -> &[Insn] {
        &self.insns[..self.len]
    }

    /// For the planted-bug controls in the Kani proofs only.
    #[cfg(kani)]
    pub fn as_mut_slice(&mut self) -> &mut [Insn] {
        &mut self.insns[..self.len]
    }

    fn push(&mut self, insn: Insn) {
        self.insns[self.len] = insn;
        self.len += 1;
    }
}

const fn ld(k: u32) -> Insn {
    Insn {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn ret(k: u32) -> Insn {
    Insn {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k,
    }
}

/// The seccomp program: kill a foreign architecture, refuse x32, io_uring, the kernel keyring
/// syscalls and the terminal ioctls TIOCSTI and TIOCLINUX with EPERM. `socket(2)` with family `AF_UNIX` is allowed when
/// `unix_sockets` holds; other families as `inet` says (none, `AF_INET` and `AF_INET6`, or
/// all); the rest fail with EACCES.
///
/// Layout, block by block (jumps only go forward, so every target is computed from it):
///
/// ```text
/// head    ld arch; jeq ARCH +1; ret KILL; ld nr
/// checks  [jge X32 -> deny]; jeq socket -> sock; [jeq socketpair -> pair]; jeq ioctl -> ioctl; jeq io_uring x3 -> deny;
///         jeq keyrings x3 -> deny; [jeq signals x5 -> sig; jeq pidfd_send_signal -> deny;
///         jeq fcntl -> fcntl]
/// allow   ret ALLOW
/// sock    one ret (every family, or none), or ld arg0; then jeq FAMILY +0/+1; ret, for
///         AF_UNIX alone, or for AF_UNIX, AF_INET and AF_INET6 (`Inet::Ip`); ret default
/// [pair   ld arg0; jeq AF_UNIX +0 / -> other; with `unix_sockets` ret ALLOW, else ld arg1;
///         and !SOCK_FLAGS; jeq SOCK_STREAM -> yes; jeq SOCK_SEQPACKET -> yes; ret EACCES;
///         yes: ret ALLOW; other: ret default]
/// ioctl   ld arg1; jeq TIOCSTI -> deny; jeq TIOCLINUX -> deny;
///         [jeq FIOSETOWN -> deny; jeq SIOCSPGRP -> deny; jeq TIOCSIG -> deny]; ret ALLOW
/// [sig    ld arg0; jeq SELF +0 / -> deny; ret ALLOW]
/// [fcntl  ld arg1; jeq F_SETOWN -> deny; jeq F_SETSIG -> deny; jeq F_SETOWN_EX -> deny;
///         ret ALLOW]
/// deny    ret EPERM
/// ```
///
/// The pair block is there unless every family is allowed: families other than AF_UNIX pair only
/// under `Inet::Any`. Without `unix_sockets` it also checks the type, and refuses datagram pairs.
/// The other bracketed parts are there with `self_pid` (`signals: self`, REQ-ZW-049): the five signal
/// syscalls that name their target process are allowed only when that target is `self_pid`, and
/// pidfd_send_signal and every way to make the kernel signal another process (the fcntl and
/// ioctl owner commands, TIOCSIG) are refused, all with EPERM.
pub fn seccomp_program(
    arch: Arch,
    unix_sockets: bool,
    inet: Inet,
    self_pid: Option<u32>,
) -> Program {
    let own = self_pid.is_some();
    let sig_checks = if own { arch.signals.len() + 2 } else { 0 };
    let pair_len = match (unix_sockets, inet) {
        (true, Inet::Any) => 0,
        (true, _) => 4,
        (false, _) => 9,
    };
    let n_checks = usize::from(arch.foreign_from.is_some())
        + 2
        + usize::from(pair_len > 0)
        + arch.io_uring.len()
        + arch.keyrings.len()
        + sig_checks;
    let first_check = 4;
    let allow_at = first_check + n_checks;
    let sock_at = allow_at + 1;
    // The verdict for a family no check names, and the checks that differ from it.
    let eacces = RET_ERRNO | EACCES;
    let default = if inet == Inet::Any { RET_ALLOW } else { eacces };
    let unix_ret = if unix_sockets { RET_ALLOW } else { eacces };
    let sock_checks = [
        (AF_UNIX, unix_ret),
        (AF_INET, RET_ALLOW),
        (AF_INET6, RET_ALLOW),
    ];
    let n_sock = if inet == Inet::Ip {
        3
    } else {
        usize::from(unix_ret != default)
    };
    let sock_len = if n_sock == 0 { 1 } else { 2 + 2 * n_sock };
    let pair_at = sock_at + sock_len;
    let ioctl_at = pair_at + pair_len;
    let ioctl_len = if own { 7 } else { 4 };
    let sig_at = ioctl_at + ioctl_len;
    let fcntl_at = sig_at + if own { 3 } else { 0 };
    let deny_at = fcntl_at + if own { 5 } else { 0 };

    let mut p = Program {
        insns: [ret(0); MAX_PROGRAM],
        len: 0,
    };
    let jump = |code, k, from: usize, to: usize| Insn {
        code,
        jt: u8::try_from(to - from - 1).expect("short program"),
        jf: 0,
        k,
    };
    p.push(ld(OFF_ARCH));
    p.push(Insn {
        code: BPF_JEQ_K,
        jt: 1,
        jf: 0,
        k: arch.audit_arch,
    });
    p.push(ret(RET_KILL_PROCESS));
    p.push(ld(OFF_NR));
    if let Some(from) = arch.foreign_from {
        p.push(jump(BPF_JGE_K, from, p.len, deny_at));
    }
    p.push(jump(BPF_JEQ_K, arch.socket, p.len, sock_at));
    if pair_len > 0 {
        p.push(jump(BPF_JEQ_K, arch.socketpair, p.len, pair_at));
    }
    p.push(jump(BPF_JEQ_K, arch.ioctl, p.len, ioctl_at));
    for nr in arch.io_uring {
        p.push(jump(BPF_JEQ_K, nr, p.len, deny_at));
    }
    for nr in arch.keyrings {
        p.push(jump(BPF_JEQ_K, nr, p.len, deny_at));
    }
    if own {
        for nr in arch.signals {
            p.push(jump(BPF_JEQ_K, nr, p.len, sig_at));
        }
        p.push(jump(BPF_JEQ_K, arch.pidfd_send_signal, p.len, deny_at));
        p.push(jump(BPF_JEQ_K, arch.fcntl, p.len, fcntl_at));
    }
    p.push(ret(RET_ALLOW));
    if n_sock == 0 {
        p.push(ret(default));
    } else {
        p.push(ld(OFF_ARG0));
        for (family, verdict) in sock_checks.iter().take(n_sock) {
            p.push(Insn {
                code: BPF_JEQ_K,
                jt: 0,
                jf: 1,
                k: *family,
            });
            p.push(ret(*verdict));
        }
        p.push(ret(default));
    }
    if pair_len > 0 {
        let (yes, other) = (pair_at + 7, ioctl_at - 1);
        p.push(ld(OFF_ARG0));
        p.push(Insn {
            code: BPF_JEQ_K,
            jt: 0,
            jf: u8::try_from(other - p.len - 1).expect("short program"),
            k: AF_UNIX,
        });
        if !unix_sockets {
            p.push(ld(OFF_ARG1));
            p.push(Insn {
                code: BPF_AND_K,
                jt: 0,
                jf: 0,
                k: !SOCK_FLAGS,
            });
            p.push(jump(BPF_JEQ_K, SOCK_STREAM, p.len, yes));
            p.push(jump(BPF_JEQ_K, SOCK_SEQPACKET, p.len, yes));
            p.push(ret(eacces));
        }
        p.push(ret(RET_ALLOW));
        p.push(ret(default));
    }
    p.push(ld(OFF_ARG1));
    p.push(jump(BPF_JEQ_K, TIOCSTI, p.len, deny_at));
    p.push(jump(BPF_JEQ_K, TIOCLINUX, p.len, deny_at));
    if own {
        for req in [FIOSETOWN, SIOCSPGRP, TIOCSIG] {
            p.push(jump(BPF_JEQ_K, req, p.len, deny_at));
        }
    }
    p.push(ret(RET_ALLOW));
    if let Some(pid) = self_pid {
        // The target is the low 32 bits of arg0, which is all the kernel reads of a pid_t.
        p.push(ld(OFF_ARG0));
        p.push(Insn {
            code: BPF_JEQ_K,
            jt: 0,
            jf: u8::try_from(deny_at - p.len - 1).expect("short program"),
            k: pid,
        });
        p.push(ret(RET_ALLOW));
        p.push(ld(OFF_ARG1));
        for cmd in [F_SETOWN, F_SETSIG, F_SETOWN_EX] {
            p.push(jump(BPF_JEQ_K, cmd, p.len, deny_at));
        }
        p.push(ret(RET_ALLOW));
    }
    p.push(ret(RET_ERRNO | EPERM));
    debug_assert_eq!(p.len, deny_at + 1);
    p
}

/// A classic-BPF interpreter for the subset `seccomp_program` emits, over one `seccomp_data`.
/// It is the semantics the unit tests and the Kani proofs judge the program by; the kernel's own
/// interpreter is the external check (tests/linux.rs runs the program in real kernels). Panics on
/// an instruction outside the subset or a jump past the end, both of which the proofs rule out.
#[cfg(any(test, kani))]
pub(crate) fn bpf_run(prog: &[Insn], arch: u32, nr: u32, arg0: u32, arg1: u32) -> u32 {
    // Classic BPF only jumps forward (jt and jf are unsigned offsets), so walking the program in
    // order and executing only the instruction at `next` is the same semantics, with a concrete
    // loop index (which keeps the Kani proof tractable).
    let (mut next, mut acc) = (0usize, 0u32);
    for (pc, i) in prog.iter().enumerate() {
        if pc != next {
            continue;
        }
        next = pc + 1;
        match i.code {
            BPF_LD_W_ABS => {
                acc = match i.k {
                    OFF_NR => nr,
                    OFF_ARCH => arch,
                    OFF_ARG0 => arg0,
                    OFF_ARG1 => arg1,
                    k => panic!("load from {k}"),
                }
            }
            BPF_JEQ_K => next += usize::from(if acc == i.k { i.jt } else { i.jf }),
            BPF_JGE_K => next += usize::from(if acc >= i.k { i.jt } else { i.jf }),
            BPF_AND_K => acc &= i.k,
            BPF_RET_K => return i.k,
            c => panic!("opcode {c:#x}"),
        }
    }
    panic!("ran past the end of the program")
}

/// The filter's required verdict for one syscall, stated from REQ-ZW-005 and REQ-ZW-006 without
/// reference to how `seccomp_program` lays out its instructions:
/// - a foreign audit architecture is killed;
/// - a second syscall ABI on the same architecture (x32) fails with EPERM;
/// - io_uring_setup, io_uring_enter and io_uring_register fail with EPERM;
/// - add_key, request_key and keyctl fail with EPERM;
/// - ioctl with request TIOCSTI or TIOCLINUX (low 32 bits) fails with EPERM, any fd;
/// - socket(AF_UNIX, ..) is allowed iff `unix_sockets`; AF_INET and AF_INET6 iff `inet` is
///   not `Refused`; any other family iff `inet` is `Any`; otherwise it fails with EACCES;
/// - socketpair(AF_UNIX, ..) is allowed if `unix_sockets`; otherwise only with type SOCK_STREAM
///   or SOCK_SEQPACKET, with or without SOCK_NONBLOCK and SOCK_CLOEXEC; any other family iff `inet` is `Any`; else it fails with EACCES;
/// - with `self_pid`: kill, tkill, tgkill, rt_sigqueueinfo and rt_tgsigqueueinfo are allowed
///   iff their first argument (low 32 bits) is `self_pid`, else EPERM; pidfd_send_signal fails
///   with EPERM; fcntl with F_SETOWN, F_SETSIG or F_SETOWN_EX and ioctl with FIOSETOWN,
///   SIOCSPGRP or TIOCSIG (low 32 bits of arg1) fail with EPERM;
/// - every other syscall is allowed (Landlock, not seccomp, governs it).
#[cfg(any(test, kani))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn seccomp_spec(
    arch: Arch,
    unix_sockets: bool,
    inet: Inet,
    self_pid: Option<u32>,
    audit_arch: u32,
    nr: u32,
    arg0: u32,
    arg1: u32,
) -> u32 {
    if audit_arch != arch.audit_arch {
        return RET_KILL_PROCESS;
    }
    if arch.foreign_from.is_some_and(|from| nr >= from) {
        return RET_ERRNO | EPERM;
    }
    if let Some(pid) = self_pid {
        if arch.signals.contains(&nr) {
            return if arg0 == pid {
                RET_ALLOW
            } else {
                RET_ERRNO | EPERM
            };
        }
        if nr == arch.pidfd_send_signal {
            return RET_ERRNO | EPERM;
        }
        if nr == arch.fcntl && [F_SETOWN, F_SETSIG, F_SETOWN_EX].contains(&arg1) {
            return RET_ERRNO | EPERM;
        }
        if nr == arch.ioctl && [FIOSETOWN, SIOCSPGRP, TIOCSIG].contains(&arg1) {
            return RET_ERRNO | EPERM;
        }
    }
    if arch.keyrings.contains(&nr) {
        return RET_ERRNO | EPERM;
    }
    if arch.io_uring.contains(&nr) {
        return RET_ERRNO | EPERM;
    }
    if nr == arch.ioctl && (arg1 == TIOCSTI || arg1 == TIOCLINUX) {
        return RET_ERRNO | EPERM;
    }
    if nr == arch.socketpair {
        let types = [SOCK_STREAM, SOCK_SEQPACKET];
        let flags = [0, 0x800, 0x8_0000, 0x8_0800];
        let connected = types.iter().any(|t| flags.iter().any(|f| arg1 == t | f));
        let allowed = match arg0 {
            AF_UNIX => unix_sockets || connected,
            _ => inet == Inet::Any,
        };
        return if allowed {
            RET_ALLOW
        } else {
            RET_ERRNO | EACCES
        };
    }
    if nr == arch.socket {
        let allowed = match arg0 {
            AF_UNIX => unix_sockets,
            AF_INET | AF_INET6 => inet != Inet::Refused,
            _ => inet == Inet::Any,
        };
        return if allowed {
            RET_ALLOW
        } else {
            RET_ERRNO | EACCES
        };
    }
    RET_ALLOW
}

/// The plan as `ZWINGER_GRANTS` carries it. Linux refuses a denial inside a grant, so the
/// profile's denials lie outside every grant; they are passed resolved for the command's
/// information.
pub fn session_grants(profile: &Profile, plan: &Plan) -> crate::grants::Grants {
    use crate::grants::resolve_or_stated;
    crate::grants::Grants {
        read: plan.read.iter().map(|g| g.resolved.clone()).collect(),
        write: plan.write.iter().map(|g| g.resolved.clone()).collect(),
        deny_read: profile
            .deny_read
            .iter()
            .map(|p| resolve_or_stated(p))
            .collect(),
        deny_write: profile
            .deny_write
            .iter()
            .map(|p| resolve_or_stated(p))
            .chain(plan.protect.iter().map(|pr| pr.resolved.clone()))
            .collect(),
        noexec: plan.noexec.clone(),
        exec: Vec::new(),
    }
}

/// Everything `confine` decides before it changes the process: the path plan, the syscall table
/// and what this kernel can enforce. `zwinger check` runs it, so `check` refuses whatever `run`
/// would refuse, including a granted path that does not exist yet.
#[cfg(target_os = "linux")]
pub fn preflight(profile: &Profile) -> Result<(Enforcement, Plan), String> {
    let plan = plan(profile)?;
    native_arch().ok_or("no seccomp syscall table for this architecture; refusing")?;
    let mut enf = enforcement(kernel_abi(), &profile.network).map_err(|e| e.to_string())?;
    enf.self_signals = profile.signals == crate::profile::Signals::OwnProcess;
    if !plan.egress.is_empty() {
        if !enf.tcp {
            return Err(format!(
                "network.allow needs Landlock ABI 4 to allow TCP connect to the proxy's port \
                 only; this kernel: {}; refusing",
                enf.abi
            ));
        }
        // AF_INET and AF_INET6 only (Inet::Ip), for the proxy's loopback port; the namespace has
        // no other route.
        enf.egress_port = Some(SESSION_PROXY_PORT);
    }
    if plan.needs_namespaces() {
        // check refuses what run would: try the namespaces in a child, changing nothing here.
        sys::namespace_probe(&plan.egress).map_err(|e| namespace_refusal(&plan, &e))?;
    }
    enf.yama = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .map_or(Yama::Absent, |s| Yama::parse(&s));
    Ok((enf, plan))
}

/// The refusal when the mount namespace for `protect:` cannot be set up, naming the host
/// settings that usually decide it.
#[cfg(target_os = "linux")]
fn namespace_refusal(plan: &Plan, why: &str) -> String {
    let (what, needs, instead) = if plan.egress.is_empty() {
        (
            "protect:",
            "a user and mount namespace",
            "leaving the protected paths writable",
        )
    } else {
        (
            "network.allow:",
            "a user and network namespace",
            "letting the session reach the network around the proxy",
        )
    };
    format!(
        "{what} needs an unprivileged {needs}, and {why}. On this host check \
         user.max_user_namespaces, kernel.unprivileged_userns_clone and \
         kernel.apparmor_restrict_unprivileged_userns; refusing rather than {instead}"
    )
}

/// Confine the calling process to `profile`. On success every later `exec` runs confined.
///
/// With `network.allow`, `bridge` is the supervisor's end of `fork_supervisor`: the process
/// moves into a network namespace with only loopback, listens on the proxy's port there and
/// hands the listening socket to the supervisor, which serves the proxy on it from outside.
#[cfg(target_os = "linux")]
pub fn confine(
    profile: &Profile,
    session_sockets: &Path,
    bridge: Option<&std::os::unix::net::UnixStream>,
) -> Result<(Enforcement, Plan), String> {
    use landlock::BitFlags;
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, PathBeneath, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
    };

    let (enf, plan) = preflight(profile)?;
    // protect: (REQ-ZW-039) and network.allow (REQ-ZW-054) before Landlock: once confined,
    // the session may change no mount and no network setting.
    if let (Some(port), None) = (enf.egress_port, bridge) {
        return Err(format!(
            "network.allow: no supervisor to serve the proxy on port {port}; refusing"
        ));
    }
    if !plan.protect.is_empty() || enf.egress_port.is_some() {
        sys::namespaces(enf.egress_port.is_some(), &plan.protect)
            .map_err(|e| namespace_refusal(&plan, &e))?;
    }
    if let (Some(port), Some(bridge)) = (enf.egress_port, bridge) {
        // Bound inside the namespace, served from outside it: connections the session makes
        // to 127.0.0.1:port reach the proxy, and the proxy connects out from the host.
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
            .map_err(|e| format!("network.allow: listening on 127.0.0.1:{port}: {e}; refusing"))?;
        sys::send_fd(bridge, &listener)
            .map_err(|e| format!("network.allow: handing the proxy its socket: {e}; refusing"))?;
    }
    let arch = native_arch().ok_or("no seccomp syscall table for this architecture; refusing")?;
    let abi = ABI::from(enf.abi);
    let err = |e: landlock::RulesetError| format!("Landlock: {e}; refusing");

    let mut fs_all = AccessFs::from_all(abi);
    if !enf.resolve_unix {
        fs_all.remove(AccessFs::ResolveUnix);
    }
    let mut scopes: BitFlags<Scope> = BitFlags::EMPTY;
    if enf.scope_signals {
        scopes |= Scope::Signal;
    }
    if enf.scope_abstract_unix {
        scopes |= Scope::AbstractUnixSocket;
    }
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(fs_all)
        .map_err(err)?;
    if enf.tcp {
        ruleset = ruleset
            .handle_access(AccessNet::from_all(abi))
            .map_err(err)?;
    }
    if !scopes.is_empty() {
        ruleset = ruleset.scope(scopes).map_err(err)?;
    }
    let mut created = ruleset.create().map_err(err)?;
    if let Some(port) = enf.egress_port {
        // The one TCP connect allowed: the proxy, on the namespace's loopback.
        created = created
            .add_rule(landlock::NetPort::new(port, AccessNet::ConnectTcp))
            .map_err(err)?;
    }
    if enf.audit_log {
        // Log denials after the exec too: the session is a new program.
        created = created.log_new_exec(true).map_err(err)?;
    }
    let noexec: Vec<&Path> = plan.noexec.iter().map(PathBuf::as_path).collect();
    // UNIX-socket connect only in the socket directories (REQ-ZW-027): write trees may still
    // create sockets, but not connect to sockets they contain.
    let mut write_access = fs_all;
    write_access.remove(AccessFs::ResolveUnix);
    for (paths, access) in [
        (&plan.read, AccessFs::from_read(abi)),
        (&plan.write, write_access),
    ] {
        for path in paths.iter().map(|g| &g.resolved) {
            // The rule must hold the object the plan checked (REQ-ZW-026).
            let fd = open_planned(path)?;
            let is_dir = fd
                .metadata()
                .map_err(|e| format!("{}: {e}; refusing", path.display()))?
                .is_dir();
            let mut access = if is_dir {
                access
            } else {
                access & AccessFs::from_file(abi)
            };
            if !may_exec(path, &noexec) {
                access.remove(AccessFs::Execute);
            }
            created = created
                .add_rule(PathBeneath::new(fd, access))
                .map_err(err)?;
        }
    }
    // Listing only: Landlock's ReadDir, which covers the directory and every directory beneath
    // it; no file becomes readable (REQ-ZW-046).
    for g in &plan.list {
        created = created
            .add_rule(PathBeneath::new(
                open_planned(&g.resolved)?,
                BitFlags::from(AccessFs::ReadDir),
            ))
            .map_err(err)?;
    }
    if enf.resolve_unix {
        // The per-session socket directory: the session creates and connects to its own sockets
        // here. Listed directories: connect only, on top of whatever grant covers them.
        let session = open_planned(session_sockets)?;
        // No Refer: nothing can be renamed or hard-linked into the directory from a write tree,
        // so the only sockets in it are ones bound there (it lies outside every write grant, so
        // no ancestor grant adds Refer back).
        let mut session_access = fs_all;
        session_access.remove(AccessFs::Execute);
        session_access.remove(AccessFs::Refer);
        created = created
            .add_rule(PathBeneath::new(session, session_access))
            .map_err(err)?;
        for d in &plan.socket_dirs {
            created = created
                .add_rule(PathBeneath::new(
                    open_planned(&d.resolved)?,
                    BitFlags::from(AccessFs::ResolveUnix),
                ))
                .map_err(err)?;
        }
    }
    let status = created.restrict_self().map_err(err)?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(format!(
            "Landlock not fully enforced ({status:?}); refusing"
        ));
    }

    sys::close_range_cloexec()
        .map_err(|e| format!("close_range: {e}; refusing to leak inherited descriptors"))?;
    // No core file (REQ-ZW-052): soft and hard limit 0, so the command cannot raise it again.
    // Resource limits survive execve, unlike the dumpable flag.
    sys::core_limit_zero().map_err(|e| format!("setrlimit(RLIMIT_CORE): {e}; refusing"))?;
    for (r, v) in profile.limits.rlimits() {
        sys::set_limit(r, v)?;
    }
    // signals: self (REQ-ZW-049): this PID is the command's after exec.
    let self_pid = (profile.signals == crate::profile::Signals::OwnProcess).then(std::process::id);
    let mut filter: Vec<libc::sock_filter> =
        seccomp_program(arch, enf.unix_sockets, enf.inet(), self_pid)
            .as_slice()
            .iter()
            .map(|i| libc::sock_filter {
                code: i.code,
                jt: i.jt,
                jf: i.jf,
                k: i.k,
            })
            .collect();
    sys::set_seccomp_filter(&mut filter).map_err(|e| format!("seccomp: {e}; refusing"))?;
    Ok((enf, plan))
}

/// The two processes of a run with `network.allow` (zwinger#14, option A).
#[cfg(target_os = "linux")]
pub enum Forked {
    /// This process becomes the session. Its end of the bridge goes to `confine`, which hands
    /// the proxy's listening socket over it, and then to `await_proxy`.
    Session(std::os::unix::net::UnixStream),
    /// This process stays outside the session and serves the proxy.
    Supervisor {
        child: i32,
        bridge: std::os::unix::net::UnixStream,
    },
}

/// Fork the supervisor and the session, joined by a socket pair. The session is killed when
/// the supervisor dies, so it never outlives its proxy. Refused unless this process is
/// single-threaded, because the child goes on running ordinary code after fork(2).
#[cfg(target_os = "linux")]
pub fn fork_supervisor() -> Result<Forked, String> {
    let threads = std::fs::read_dir("/proc/self/task")
        .map(|d| d.count())
        .map_err(|e| format!("network.allow: reading /proc/self/task: {e}; refusing"))?;
    if threads != 1 {
        return Err(format!(
            "network.allow: zwinger runs {threads} threads before fork; refusing"
        ));
    }
    let (outside, inside) = std::os::unix::net::UnixStream::pair()
        .map_err(|e| format!("network.allow: socketpair: {e}; refusing"))?;
    match sys::fork_with_parent_death() {
        Err(e) => Err(format!("network.allow: fork: {e}; refusing")),
        Ok(0) => {
            drop(outside);
            Ok(Forked::Session(inside))
        }
        Ok(child) => {
            drop(inside);
            Ok(Forked::Supervisor {
                child,
                bridge: outside,
            })
        }
    }
}

/// Supervisor: the socket the session listens on inside its namespace, or `None` when the
/// session ended without sending one (it refused, and said why).
#[cfg(target_os = "linux")]
pub fn receive_listener(
    bridge: &std::os::unix::net::UnixStream,
) -> Result<Option<std::net::TcpListener>, String> {
    sys::recv_fd(bridge)
        .map(|fd| fd.map(std::net::TcpListener::from))
        .map_err(|e| format!("network.allow: receiving the proxy's socket: {e}; refusing"))
}

/// Supervisor: tell the session that the proxy is confined and serving.
#[cfg(target_os = "linux")]
pub fn proxy_ready(mut bridge: &std::os::unix::net::UnixStream) -> Result<(), String> {
    use std::io::Write;
    bridge
        .write_all(&[1])
        .map_err(|e| format!("network.allow: telling the session the proxy is up: {e}"))
}

/// Session: wait until the supervisor's proxy is confined and serving. The supervisor closes
/// the bridge instead when it cannot confine itself, and the session is refused.
#[cfg(target_os = "linux")]
pub fn await_proxy(mut bridge: &std::os::unix::net::UnixStream) -> Result<(), String> {
    use std::io::Read;
    let mut b = [0u8];
    match bridge.read(&mut b) {
        Ok(1) => Ok(()),
        Ok(_) => Err("network.allow: the proxy did not start; refusing".into()),
        Err(e) => Err(format!(
            "network.allow: waiting for the proxy: {e}; refusing"
        )),
    }
}

// ---- cgroup v2 per session (REQ-ZW-058, DD-ZW-038) ----

/// Where cgroup v2 is mounted.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// How to start zwinger so its cgroup is delegated to it, for refusal messages.
pub const DELEGATE_HINT: &str =
    "start zwinger with `systemd-run --user --scope -p Delegate=yes zwinger run ...`";

/// The cgroup v2 path in the text of `/proc/self/cgroup`: the `0::` line.
pub fn cgroup_path(proc_self_cgroup: &str) -> Option<&str> {
    proc_self_cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .filter(|p| p.starts_with('/'))
}

/// Why the cgroup this process is in cannot hold a session cgroup, or `None` when it can. It
/// must be writable by this user (`write_error` is why opening it for writing failed), hold no
/// process but `me` (cgroup v2 enables controllers only below a cgroup without processes), and
/// have the memory and pids controllers delegated.
pub fn delegation_problem(
    procs: &str,
    me: u32,
    controllers: &str,
    write_error: Option<std::io::ErrorKind>,
) -> Option<String> {
    match write_error {
        None => {}
        Some(std::io::ErrorKind::ReadOnlyFilesystem) => {
            return Some(
                "the cgroup file system is mounted read-only here (a systemd service with \
                 ProtectControlGroups=, or a container), so it was not delegated"
                    .into(),
            );
        }
        Some(_) => {
            return Some("it is not writable by this user, so it was not delegated".into());
        }
    }
    let me = me.to_string();
    let others = procs.split_whitespace().filter(|p| *p != me).count();
    if others > 0 {
        return Some(format!(
            "{others} other process(es) share it, and cgroup v2 enables controllers only below \
             a cgroup that holds none"
        ));
    }
    for c in ["memory", "pids"] {
        if !controllers.split_whitespace().any(|x| x == c) {
            return Some(format!("the {c} controller is not delegated to it"));
        }
    }
    None
}

/// The value of `key` in a flat keyed file such as memory.events (`key value` per line).
pub fn keyed(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(' ')?;
        if k == key {
            v.trim().parse().ok()
        } else {
            None
        }
    })
}

/// What the kernel measured for a session. A counter the kernel does not offer is `None`, not
/// 0 (memory.peak needs Linux 5.19, pids.peak 6.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub memory_peak_bytes: Option<u64>,
    pub oom_kills: Option<u64>,
    pub pids_peak: Option<u64>,
    /// The cgroup still held a process after cgroup.kill and the wait for it to empty (a
    /// process in uninterruptible sleep dies only when it wakes), or its state could not be
    /// read. The cgroup is then kept.
    pub left_running: bool,
    /// The PIDs left running, as far as they could be listed (zwinger#120).
    pub left_pids: Vec<i32>,
}

/// Read `populated` with `read` until it is 0, at most `tries` times with `pause` between
/// reads; whether the cgroup was still populated (or unreadable) after the last read.
pub fn still_populated(
    mut read: impl FnMut() -> Option<u64>,
    tries: u32,
    pause: std::time::Duration,
) -> bool {
    for _ in 0..tries {
        if read() == Some(0) {
            return false;
        }
        std::thread::sleep(pause);
    }
    true
}

/// The files the session cgroup gets and their values: memory.max (bytes) and
/// memory.swap.max 0 for `memory_mib`, pids.max for `processes`.
pub fn cgroup_settings(p: &Profile) -> Vec<(&'static str, String)> {
    let mut v = Vec::new();
    if let Some(m) = p.limits.memory_mib {
        v.push(("memory.max", (m << 20).to_string()));
        v.push(("memory.swap.max", "0".to_string()));
    }
    if let Some(n) = p.limits.processes {
        v.push(("pids.max", n.to_string()));
    }
    v
}

/// The delegated cgroup directory this process is in, or why there is none.
#[cfg(target_os = "linux")]
pub fn delegated_cgroup() -> Result<PathBuf, String> {
    let text = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("/proc/self/cgroup: {e}"))?;
    let rel = cgroup_path(&text).ok_or("this process is in no cgroup v2 hierarchy")?;
    let dir = Path::new(CGROUP_ROOT).join(rel.trim_start_matches('/'));
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default();
    // Opening for writing writes nothing; it only asks whether this user may.
    let write_error = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join("cgroup.subtree_control"))
        .err()
        .map(|e| e.kind());
    match delegation_problem(
        &read("cgroup.procs"),
        std::process::id(),
        &read("cgroup.controllers"),
        write_error,
    ) {
        None => Ok(dir),
        Some(why) => Err(format!(
            "the cgroup {} cannot hold the session: {why}",
            dir.display()
        )),
    }
}

/// Refuse `processes` and `memory_mib` where no delegated cgroup can bound them.
pub fn check_session_limits(p: &Profile) -> Result<(), String> {
    let field = match (p.limits.processes, p.limits.memory_mib) {
        (_, Some(_)) => "memory_mib",
        (Some(_), None) => "processes",
        (None, None) => return Ok(()),
    };
    if !p.network.allow.is_empty() {
        return Err(format!(
            "limits.{field} with network.allow: the proxy's supervisor does not create the \
             session cgroup yet; remove one of them"
        ));
    }
    #[cfg(target_os = "linux")]
    let delegated = delegated_cgroup().map(|_| ());
    #[cfg(not(target_os = "linux"))]
    let delegated: Result<(), String> = Err("no cgroup v2 on this platform".into());
    delegated.map_err(|why| {
        format!("limits.{field}: needs a cgroup for the session, and {why}; {DELEGATE_HINT}")
    })
}

/// Create the session cgroup when this process's cgroup is delegated, or when the profile's
/// limits need one (then a missing delegation is an error). This process moves into a
/// `supervisor` leaf, the memory and pids controllers are enabled, and `session` gets the
/// limits: memory.max, memory.swap.max 0 (a session over its memory is ended, not swapped),
/// pids.max. `None`: no delegation and no limit that needs it; the session is not measured.
#[cfg(target_os = "linux")]
pub fn session_cgroup(p: &Profile) -> Result<Option<PathBuf>, String> {
    check_session_limits(p)?;
    if !p.network.allow.is_empty() {
        return Ok(None);
    }
    let Ok(dir) = delegated_cgroup() else {
        return Ok(None);
    };
    // The session runs as the user who owns these files: only Landlock keeps it from raising
    // its own memory.max, so no write grant may reach them.
    // Compared resolved, as Landlock will see them: a grant through a link to the mount counts.
    let cg = Path::new(CGROUP_ROOT)
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(CGROUP_ROOT));
    if let Some(e) = cgroup_reaching_grant(p, &cg) {
        return Err(e);
    }
    let write = |path: PathBuf, v: &str| {
        std::fs::write(&path, v).map_err(|e| format!("{}: {e}; refusing", path.display()))
    };
    let mkdir = |path: PathBuf| {
        std::fs::create_dir(&path).map_err(|e| format!("{}: {e}; refusing", path.display()))?;
        Ok::<PathBuf, String>(path)
    };
    let sup = mkdir(dir.join("supervisor"))?;
    write(sup.join("cgroup.procs"), "0")?;
    write(dir.join("cgroup.subtree_control"), "+memory +pids")?;
    let session = mkdir(dir.join("session"))?;
    for (file, value) in cgroup_settings(p) {
        let path = session.join(file);
        // memory.swap.max exists only where swap accounting is on; without it there is no swap
        // to bound.
        if file == "memory.swap.max" && !path.exists() {
            continue;
        }
        write(path, &value)?;
    }
    Ok(Some(session))
}

/// A write grant that, resolved, lies in the cgroup mount `cg` or contains it. A grant that does
/// not exist is resolved as far as it does, so a later mkdir cannot reach the mount either.
pub fn cgroup_reaching_grant(p: &Profile, cg: &Path) -> Option<String> {
    p.writes().find_map(|(field, w)| {
        let resolved = resolve(w);
        (within(&resolved, cg) || within(cg, &resolved)).then(|| {
            format!(
                "{field}: {} reaches {}, where the session could lift its own limits; refusing",
                w.display(),
                cg.display()
            )
        })
    })
}

/// Session: move this process into its cgroup, before it is confined.
#[cfg(target_os = "linux")]
pub fn join_cgroup(session: &Path) -> Result<(), String> {
    let procs = session.join("cgroup.procs");
    std::fs::write(&procs, "0").map_err(|e| format!("{}: {e}; refusing", procs.display()))
}

/// Supervisor: after the session exited, read what the kernel measured, end every process the
/// session left behind (cgroup.kill), and remove the cgroup.
#[cfg(target_os = "linux")]
pub fn end_cgroup(session: &Path) -> SessionStats {
    let read = |f: &str| std::fs::read_to_string(session.join(f)).ok();
    let num = |f: &str| read(f).and_then(|t| t.trim().parse().ok());
    let mut stats = SessionStats {
        memory_peak_bytes: num("memory.peak"),
        oom_kills: read("memory.events").and_then(|t| keyed(&t, "oom_kill")),
        pids_peak: num("pids.peak"),
        left_running: false,
        left_pids: Vec::new(),
    };
    let _ = std::fs::write(session.join("cgroup.kill"), "1");
    stats.left_running = still_populated(
        || read("cgroup.events").and_then(|t| keyed(&t, "populated")),
        50,
        std::time::Duration::from_millis(20),
    );
    if stats.left_running {
        stats.left_pids = read("cgroup.procs")
            .map(|t| {
                t.split_ascii_whitespace()
                    .filter_map(|p| p.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
    } else {
        let _ = std::fs::remove_dir(session);
    }
    stats
}

/// The steps of a measured session (DD-ZW-038), each named as `run` and `watch` in main.rs call
/// it, in the order they take them. tests/session_model.rs models each step as one action and
/// fails when this list, the model's actions and the calls in main.rs disagree, so a step added
/// to main.rs is not silently missing from the model.
pub const SESSION_STEPS: &[&str] = &[
    "events::begin",                  // supervisor: create the start record's file, empty
    "zwinger::linux::session_cgroup", // supervisor: make the session's cgroup, if any
    "zwinger::linux::become_subreaper", // supervisor: adopt what the session orphans
    "zwinger::linux::fork_session",   // supervisor: fork; the child becomes the session
    "zwinger::linux::join_cgroup",    // session: move into its cgroup
    "zwinger::linux::confine",        // session: Landlock and seccomp
    "events::end",                    // session: write the start record
    ".exec",                          // session: run the command
    "zwinger::linux::wait_outcome",   // supervisor: wait for the session
    "zwinger::linux::end_cgroup",     // supervisor: read the counters, kill, remove
    "zwinger::linux::reap_orphans",   // supervisor: kill and reap every process left
    "events::write_end",              // supervisor: write the end record
];

/// What became of the session: its exit code, or the signal that ended it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    Exited(i32),
    Signalled(i32),
}

impl Outcome {
    /// The status zwinger exits with: the code, or 128 plus the signal, as a shell reports it.
    pub fn code(self) -> i32 {
        match self {
            Outcome::Exited(c) => c,
            Outcome::Signalled(s) => 128 + s,
        }
    }
}

/// Fork for a measured session: `Ok(None)` in the child, which becomes the session; the
/// child's PID in the parent, which stays outside as its supervisor. Refused unless this
/// process is single-threaded.
#[cfg(target_os = "linux")]
pub fn fork_session() -> Result<Option<i32>, String> {
    let threads = std::fs::read_dir("/proc/self/task")
        .map(|d| d.count())
        .map_err(|e| format!("limits: reading /proc/self/task: {e}; refusing"))?;
    if threads != 1 {
        return Err(format!(
            "limits: zwinger runs {threads} threads before fork; refusing"
        ));
    }
    match sys::fork_with_parent_death() {
        Err(e) => Err(format!("limits: fork: {e}; refusing")),
        Ok(0) => Ok(None),
        Ok(child) => Ok(Some(child)),
    }
}

/// The parent PID in the text of `/proc/<pid>/stat`. The command name, the second field, is in
/// parentheses and may hold spaces and `)`, so the fields are read after its last `)`.
pub fn stat_ppid(stat: &str) -> Option<i32> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut fields = rest.split_ascii_whitespace();
    fields.next()?; // the state
    fields.next()?.parse().ok()
}

/// Supervisor, before the fork (zwinger#120): adopt every process of the session whose parent
/// exits (PR_SET_CHILD_SUBREAPER). A process that leaves the session's process group or
/// session with setpgid(2) or setsid(2) still has this process as an ancestor, so when its
/// parent exits it becomes a child of this process, where `reap_orphans` finds it.
#[cfg(target_os = "linux")]
pub fn become_subreaper() -> Result<(), String> {
    sys::set_child_subreaper().map_err(|e| format!("PR_SET_CHILD_SUBREAPER: {e}; refusing"))
}

/// The longest `reap_orphans` takes before it reports that processes are left running.
pub const REAP_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Supervisor, after the session exited (zwinger#120): SIGKILL every child of this process and
/// reap it, round after round, until none is left. A child killed this way passes its own
/// children to this process, their nearest subreaper, and the next round finds them. Returns
/// whether a process is still there after `REAP_WAIT`: one in uninterruptible sleep dies only
/// when it wakes. `None` when every child is gone; otherwise the PIDs still there, empty when
/// the children could not be listed.
#[cfg(target_os = "linux")]
pub fn reap_orphans() -> Option<Vec<i32>> {
    let deadline = std::time::Instant::now() + REAP_WAIT;
    reap_with(
        &mut sys::children_of_self,
        &mut sys::kill_child,
        &mut |pid| sys::reap_until(pid, deadline),
        &mut || std::time::Instant::now() >= deadline,
    )
}

/// The loop of `reap_orphans`, over what it is given: `children` lists this process's children,
/// or `None` when it cannot, `kill` sends SIGKILL, `reap` waits for one and says whether it was
/// reaped, and `expired` says the time is up. Returns `None` when no child is left, or the
/// children left: empty when they could not be listed, which is not "none".
pub fn reap_with(
    children: &mut dyn FnMut() -> Option<Vec<i32>>,
    kill: &mut dyn FnMut(i32),
    reap: &mut dyn FnMut(i32) -> bool,
    expired: &mut dyn FnMut() -> bool,
) -> Option<Vec<i32>> {
    loop {
        // A list that cannot be read is not an empty one.
        let Some(kids) = children() else {
            return Some(Vec::new());
        };
        if kids.is_empty() {
            return None;
        }
        if expired() {
            return Some(kids);
        }
        for &k in &kids {
            kill(k);
        }
        for &k in &kids {
            reap(k);
        }
    }
}

/// Supervisor: pass SIGTERM on to the session instead of dying of it, so that a caller who
/// stops zwinger stops the command, and this process still reaps what the session leaves.
#[cfg(target_os = "linux")]
pub fn forward_termination(child: i32) {
    sys::forward_termination(child);
}

/// Supervisor of a run with `network.allow`: fork the proxy into a process of its own
/// (zwinger#120), so that this process, unconfined, can still signal the session. `Ok(None)` in
/// the proxy process. Killed when the supervisor dies, as the session is.
#[cfg(target_os = "linux")]
pub fn fork_proxy() -> Result<Option<i32>, String> {
    // fork_with_parent_death needs a single-threaded caller, as in fork_supervisor.
    let threads = std::fs::read_dir("/proc/self/task")
        .map(|d| d.count())
        .map_err(|e| format!("network.allow: reading /proc/self/task: {e}; refusing"))?;
    if threads != 1 {
        return Err(format!(
            "network.allow: the supervisor runs {threads} threads before fork; refusing"
        ));
    }
    match sys::fork_with_parent_death() {
        Err(e) => Err(format!("network.allow: fork: {e}; refusing")),
        Ok(0) => Ok(None),
        Ok(pid) => Ok(Some(pid)),
    }
}

/// Supervisor: wait up to two seconds for the proxy to flush its audit log and exit;
/// `reap_orphans` ends it if it has not.
#[cfg(target_os = "linux")]
pub fn reap_proxy(proxy: i32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    sys::reap_until(proxy, deadline);
}

/// Supervisor: wait for the session and say how it ended.
#[cfg(target_os = "linux")]
pub fn wait_outcome(child: i32) -> Result<Outcome, String> {
    sys::wait_outcome(child).map_err(|e| format!("waitpid: {e}"))
}

/// Supervisor: end the session at once (SIGKILL), when the proxy cannot serve it.
#[cfg(target_os = "linux")]
pub fn kill_session(child: i32) {
    sys::kill(child);
}

/// Supervisor: leave the terminal's SIGINT, SIGQUIT and SIGHUP to the session.
#[cfg(target_os = "linux")]
pub fn ignore_terminal_signals() {
    sys::ignore_terminal_signals();
}

/// Read-only trees the proxy needs to resolve names: the resolver's configuration, the C
/// library's NSS modules, and systemd-resolved's stub. Absent ones are skipped.
pub const PROXY_READ: [&str; 6] = [
    "/etc",
    "/usr",
    "/lib",
    "/lib64",
    "/lib32",
    "/run/systemd/resolve",
];

/// TCP ports the proxy may connect to: its upstreams, and DNS over TCP when a UDP answer was
/// truncated.
pub const PROXY_CONNECT: [u16; 2] = [crate::proxy::PORT, 53];

/// Directories whose UNIX sockets the proxy may connect to, for name lookup: systemd-resolved's
/// and nscd's. Used from Landlock ABI 9, where pathname connections can be confined; below it
/// the proxy's seccomp filter refuses `AF_UNIX`, and lookup falls back to DNS over UDP and TCP.
pub const PROXY_RESOLVER_SOCKETS: [&str; 3] =
    ["/run/systemd/resolve", "/run/nscd", "/var/run/nscd"];

/// Confine the supervisor before it serves the proxy, which reads bytes the session controls.
/// Landlock: read-only `PROXY_READ` without the right to execute, no write anywhere (the audit
/// log is already open), TCP connect to `PROXY_CONNECT` only and no bind; from ABI 6 signals and
/// abstract UNIX sockets scoped to itself; from ABI 9 UNIX connections only to
/// `PROXY_RESOLVER_SOCKETS`; from ABI 10 UDP only to port 53. seccomp: the session's filter with
/// `AF_INET` and `AF_INET6`, and `AF_UNIX` from ABI 9. The core limit is 0. A parsing bug in the
/// proxy then gets a process that can read system files and reach ports 443 and 53, not one
/// that runs as the user unconfined. Below ABI 10 its UDP is not limited by port.
#[cfg(target_os = "linux")]
pub fn confine_proxy() -> Result<(), String> {
    use landlock::BitFlags;
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
    };
    let raw = kernel_abi();
    if raw < 4 {
        return Err(format!(
            "proxy: needs Landlock ABI 4 to confine itself; this kernel: {raw}; refusing"
        ));
    }
    let abi = ABI::from(raw.min(MAX_KNOWN_ABI));
    let err = |e: landlock::RulesetError| format!("proxy: Landlock: {e}; refusing");
    let arch = native_arch().ok_or("proxy: no seccomp syscall table for this architecture")?;
    // From ABI 9 every access is handled, ResolveUnix included; below it seccomp refuses AF_UNIX.
    let fs_all = AccessFs::from_all(abi);
    let mut read = AccessFs::from_read(abi);
    read.remove(AccessFs::Execute);
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(fs_all)
        .map_err(err)?
        .handle_access(AccessNet::from_all(abi))
        .map_err(err)?;
    if raw >= 6 {
        ruleset = ruleset
            .scope(Scope::Signal | Scope::AbstractUnixSocket)
            .map_err(err)?;
    }
    let mut created = ruleset.create().map_err(err)?;
    for tree in PROXY_READ {
        let Ok(f) = std::fs::File::open(tree) else {
            continue;
        };
        let is_dir = f.metadata().map(|m| m.is_dir()).unwrap_or(false);
        let access = if is_dir {
            read
        } else {
            read & AccessFs::from_file(abi)
        };
        created = created.add_rule(PathBeneath::new(f, access)).map_err(err)?;
    }
    for port in PROXY_CONNECT {
        created = created
            .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
            .map_err(err)?;
    }
    if raw >= 10 {
        // DNS over UDP to port 53, and the implicit bind to an ephemeral port that sending from
        // an unbound socket makes.
        created = created
            .add_rule(NetPort::new(53, AccessNet::ConnectSendUdp))
            .map_err(err)?
            .add_rule(NetPort::new(0, AccessNet::BindUdp))
            .map_err(err)?;
    }
    if raw >= UNIX_SOCKET_ABI {
        for dir in PROXY_RESOLVER_SOCKETS {
            let Ok(f) = std::fs::File::open(dir) else {
                continue;
            };
            created = created
                .add_rule(PathBeneath::new(f, BitFlags::from(AccessFs::ResolveUnix)))
                .map_err(err)?;
        }
    }
    let status = created.restrict_self().map_err(err)?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(format!(
            "proxy: Landlock not fully enforced ({status:?}); refusing"
        ));
    }
    sys::core_limit_zero().map_err(|e| format!("proxy: setrlimit(RLIMIT_CORE): {e}; refusing"))?;
    // AF_INET and AF_INET6 for the upstreams and DNS; AF_UNIX only where Landlock confines its
    // connections (ABI 9), to the resolver sockets above.
    let mut filter: Vec<libc::sock_filter> =
        seccomp_program(arch, raw >= UNIX_SOCKET_ABI, Inet::Ip, None)
            .as_slice()
            .iter()
            .map(|i| libc::sock_filter {
                code: i.code,
                jt: i.jt,
                jf: i.jf,
                k: i.k,
            })
            .collect();
    sys::set_seccomp_filter(&mut filter).map_err(|e| format!("proxy: seccomp: {e}; refusing"))?;
    Ok(())
}

/// Open a granted path the plan resolved, once, for its Landlock rule, and refuse unless the
/// object opened is still at that path. `planned` is canonical, so `O_NOFOLLOW` refuses a symlink
/// swapped in for the last component, and reading the descriptor's path back through
/// /proc/self/fd catches any earlier component swapped since planning: the object would then
/// lie elsewhere, possibly in a tree the plan denied. The rule is built from this descriptor, so
/// the object checked is the object enforced.
#[cfg(target_os = "linux")]
fn open_planned(planned: &Path) -> Result<std::fs::File, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(planned)
        .map_err(|e| format!("{}: {e}; refusing", planned.display()))?;
    // With O_PATH, O_NOFOLLOW opens a symlink itself instead of failing; refuse that too.
    let is_link = f
        .metadata()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true);
    if is_link {
        return Err(format!(
            "{} is a symlink now, not the object planned; refusing",
            planned.display()
        ));
    }
    let now = std::fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd())).map_err(|e| {
        format!(
            "{}: cannot read back the opened path: {e}; refusing",
            planned.display()
        )
    })?;
    if now != planned {
        return Err(format!(
            "{} changed between planning and confinement (it now resolves to {}); refusing",
            planned.display(),
            now.display()
        ));
    }
    Ok(f)
}

/// The kernel's Landlock ABI version, or 0 when Landlock is unavailable.
#[cfg(target_os = "linux")]
fn kernel_abi() -> i32 {
    i32::try_from(sys::landlock_abi()).unwrap_or(0).max(0)
}

/// The Linux backend's unsafe code (docs/trusted-base.md), with `home_dir` below: three raw
/// syscalls the landlock crate does not wrap. Everything they are given is computed and checked
/// by the safe code above.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod sys {
    /// Mark every inherited descriptor from 3 up close-on-exec.
    pub(super) fn close_range_cloexec() -> std::io::Result<()> {
        // SAFETY: a plain syscall on integer arguments.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    /// A private user namespace, with a mount namespace for `protect:` (REQ-ZW-039) and a network
    /// namespace for `network.allow` (REQ-ZW-054). The uid and gid map to themselves, so files
    /// keep their owner. The network namespace starts with only `lo`, which is brought up here;
    /// it has no route anywhere else.
    ///
    /// For `protect:`, every pinned directory becomes a mount point of
    /// itself, which rename(2) and rmdir(2) refuse with EBUSY. Every protected path is bound
    /// onto itself and remounted read-only, keeping the flags the kernel locks on a mount
    /// from another user namespace. This runs before Landlock and seccomp; Landlock then
    /// forbids the session any mount change.
    pub(super) fn namespaces(
        net: bool,
        protect: &[crate::protect::Protected],
    ) -> Result<(), String> {
        use std::path::Path;
        // SAFETY: getuid and getgid take no arguments and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        // SAFETY: a plain syscall on flags. zwinger is single-threaded here, as a new user
        // namespace requires.
        if unsafe { libc::unshare(namespace_flags(net, !protect.is_empty())) } != 0 {
            return Err(format!(
                "unshare failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let put = |file: &str, s: String| {
            std::fs::write(file, s).map_err(|e| format!("writing {file} failed: {e}"))
        };
        put("/proc/self/setgroups", "deny".into())?;
        put("/proc/self/uid_map", format!("{uid} {uid} 1"))?;
        put("/proc/self/gid_map", format!("{gid} {gid} 1"))?;
        if net {
            loopback_up()?;
        }
        if protect.is_empty() {
            return Ok(());
        }
        // Nothing done below propagates back to the host's mount namespace.
        mount(None, Path::new("/"), libc::MS_REC | libc::MS_PRIVATE)?;
        // Outer paths first: a bind of a directory would otherwise hide a mount made below it.
        let outer_first = |v: &mut Vec<&Path>| {
            v.sort_by(|a, b| (a.components().count(), a).cmp(&(b.components().count(), b)));
            v.dedup();
        };
        // A pin inside a protected path is left out: the read-only tree above it already
        // refuses renaming and removing there, and a writable bind inside it would reopen it.
        let inside_protected = |a: &Path| protect.iter().any(|p| a.starts_with(&p.resolved));
        let mut pins: Vec<&Path> = protect
            .iter()
            .flat_map(|p| p.pinned.iter().map(|a| a.as_path()))
            .filter(|a| !inside_protected(a))
            .collect();
        outer_first(&mut pins);
        for a in pins {
            mount(Some(a), a, libc::MS_BIND | libc::MS_REC)?;
        }
        let mut paths: Vec<&Path> = protect.iter().map(|p| p.resolved.as_path()).collect();
        outer_first(&mut paths);
        for p in paths {
            mount(Some(p), p, libc::MS_BIND | libc::MS_REC)?;
            read_only_recursive(p)?;
        }
        Ok(())
    }

    fn cstring(p: &std::path::Path) -> Result<std::ffi::CString, String> {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::CString::new(p.as_os_str().as_bytes())
            .map_err(|_| format!("{} contains NUL", p.display()))
    }

    fn mount(
        src: Option<&std::path::Path>,
        target: &std::path::Path,
        flags: libc::c_ulong,
    ) -> Result<(), String> {
        let t = cstring(target)?;
        let s = src.map(cstring).transpose()?;
        let src_ptr = s.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
        // SAFETY: t and s are live NUL-terminated strings; a null fstype and data are what
        // mount(2) takes for a bind, a remount and a propagation change.
        let rc = unsafe {
            libc::mount(
                src_ptr,
                t.as_ptr(),
                std::ptr::null(),
                flags,
                std::ptr::null(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(format!(
                "mount {} failed: {}",
                target.display(),
                std::io::Error::last_os_error()
            ))
        }
    }

    /// Make the mount at `p` and every mount below it read-only (mount_setattr, Linux 5.12;
    /// Landlock ABI 3 already needs 6.2). It sets the read-only flag and changes no other, so
    /// the flags the kernel locks on a mount from another user namespace stay as they are.
    fn read_only_recursive(p: &std::path::Path) -> Result<(), String> {
        /// struct mount_attr (linux/mount.h).
        #[repr(C)]
        struct MountAttr {
            attr_set: u64,
            attr_clr: u64,
            propagation: u64,
            userns_fd: u64,
        }
        const MOUNT_ATTR_RDONLY: u64 = 0x1;
        const AT_RECURSIVE: libc::c_uint = 0x8000;
        let c = cstring(p)?;
        let attr = MountAttr {
            attr_set: MOUNT_ATTR_RDONLY,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        // SAFETY: c is a live NUL-terminated string; attr is a mount_attr of the size passed.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                libc::AT_FDCWD,
                c.as_ptr(),
                AT_RECURSIVE,
                &attr as *const MountAttr,
                std::mem::size_of::<MountAttr>(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(format!(
                "mount_setattr {} read-only failed: {}",
                p.display(),
                std::io::Error::last_os_error()
            ))
        }
    }

    /// The unshare(2) flags for `namespaces`: a user namespace always, a mount namespace for
    /// `protect:`, a network namespace for `network.allow`.
    pub(super) fn namespace_flags(net: bool, mounts: bool) -> libc::c_int {
        let mut flags = libc::CLONE_NEWUSER;
        if mounts {
            flags |= libc::CLONE_NEWNS;
        }
        if net {
            flags |= libc::CLONE_NEWNET;
        }
        flags
    }

    /// Bring up `lo` in the network namespace just created (SIOCSIFFLAGS, which needs
    /// CAP_NET_ADMIN there: the namespace's creator has it until the exec).
    fn loopback_up() -> Result<(), String> {
        let fail = |what: &str| format!("{what} failed: {}", std::io::Error::last_os_error());
        // SAFETY: a plain syscall on constants.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(fail("socket for lo"));
        }
        // SAFETY: an all-zero ifreq is valid; the name is copied in below, NUL-terminated.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (d, s) in req.ifr_name.iter_mut().zip(b"lo\0") {
            *d = *s as libc::c_char;
        }
        // SAFETY: fd is an open socket and req a live ifreq for the whole call; SIOCGIFFLAGS
        // writes ifru_flags, which is then read from the union it wrote.
        let up = unsafe {
            libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut req) == 0 && {
                req.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
                libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &req) == 0
            }
        };
        let e = fail("bringing lo up");
        // SAFETY: closes the socket opened above, once.
        unsafe { libc::close(fd) };
        if up { Ok(()) } else { Err(e) }
    }

    /// Send `listener`'s descriptor over `bridge` (SCM_RIGHTS), with one data byte.
    pub(super) fn send_fd(
        bridge: &std::os::unix::net::UnixStream,
        listener: &std::net::TcpListener,
    ) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        let fd: libc::c_int = listener.as_raw_fd();
        let mut byte = [1u8];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        // SAFETY: CMSG_SPACE is a pure size computation.
        let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
        let mut cbuf = vec![0u8; space];
        // SAFETY: an all-zero msghdr is valid; every pointer set below outlives the sendmsg.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: msg_control points at `space` bytes, room for one header and one int, so
        // CMSG_FIRSTHDR is non-null and CMSG_DATA lies inside the buffer.
        let rc = unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>(), fd);
            libc::sendmsg(bridge.as_raw_fd(), &msg, libc::MSG_NOSIGNAL)
        };
        if rc == 1 {
            Ok(())
        } else if rc < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Err(std::io::Error::other("short send"))
        }
    }

    /// Receive one descriptor sent by `send_fd`, close-on-exec. `Ok(None)` when the other end
    /// closed without sending one.
    pub(super) fn recv_fd(
        bridge: &std::os::unix::net::UnixStream,
    ) -> std::io::Result<Option<std::os::fd::OwnedFd>> {
        use std::os::fd::{AsRawFd, FromRawFd};
        let mut byte = [0u8];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        // SAFETY: CMSG_SPACE is a pure size computation.
        let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
        let mut cbuf = vec![0u8; space];
        // SAFETY: an all-zero msghdr is valid; every pointer set below outlives the recvmsg.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        let n = loop {
            // SAFETY: msg points at live buffers for the whole call.
            let n = unsafe { libc::recvmsg(bridge.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
            if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break n;
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if n == 0 {
            return Ok(None);
        }
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(std::io::Error::other("control data truncated"));
        }
        // SAFETY: the kernel filled msg_control; CMSG_FIRSTHDR checks its length, and the
        // header is read only when it is SCM_RIGHTS with room for exactly one int.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            if c.is_null()
                || (*c).cmsg_level != libc::SOL_SOCKET
                || (*c).cmsg_type != libc::SCM_RIGHTS
                || (*c).cmsg_len as usize
                    != libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as usize
            {
                return Err(std::io::Error::other("no descriptor in the message"));
            }
            let fd = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>());
            Ok(Some(std::os::fd::OwnedFd::from_raw_fd(fd)))
        }
    }

    /// fork(2). In the child, ask for SIGKILL when the parent dies, so the session never
    /// outlives the supervisor serving its proxy. Returns the child's PID, or 0 in the child.
    /// The caller must be single-threaded: the child goes on running ordinary Rust code.
    pub(super) fn fork_with_parent_death() -> std::io::Result<libc::pid_t> {
        // SAFETY: getpid takes no arguments.
        let parent = unsafe { libc::getpid() };
        // SAFETY: the caller is single-threaded (checked by fork_supervisor and fork_proxy), so the child's
        // copy of the heap and its locks is consistent.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if pid == 0 {
            // SAFETY: plain syscalls on constants. If the parent died before prctl took
            // effect, getppid no longer names it, and the child ends itself.
            unsafe {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                    || libc::getppid() != parent
                {
                    libc::_exit(crate::EXIT_REFUSED);
                }
            }
        }
        Ok(pid)
    }

    /// Wait for `pid`: its exit code, or the signal that ended it.
    pub(super) fn wait_outcome(pid: libc::pid_t) -> std::io::Result<super::Outcome> {
        let mut status = 0;
        loop {
            // SAFETY: waits for a child of this process; status is a valid out pointer.
            let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
            if rc == pid {
                break;
            }
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        Ok(if libc::WIFEXITED(status) {
            super::Outcome::Exited(libc::WEXITSTATUS(status))
        } else {
            super::Outcome::Signalled(libc::WTERMSIG(status))
        })
    }

    /// prctl(PR_SET_CHILD_SUBREAPER, 1).
    pub(super) fn set_child_subreaper() -> std::io::Result<()> {
        // SAFETY: a plain syscall on constants.
        if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// This process's children, as the kernel lists them in /proc/self/task/*/children, which
    /// can hold nothing but its children. `None` when a list cannot be read (a kernel without
    /// CONFIG_PROC_CHILDREN): the caller must not take that for "no children".
    pub(super) fn children_of_self() -> Option<Vec<libc::pid_t>> {
        let mut kids = Vec::new();
        for task in std::fs::read_dir("/proc/self/task").ok()? {
            let list = std::fs::read_to_string(task.ok()?.path().join("children")).ok()?;
            for pid in list.split_ascii_whitespace() {
                kids.push(pid.parse().ok()?);
            }
        }
        Some(kids)
    }

    /// SIGKILL to `pid`, only if its parent is this process, read again from /proc/<pid>/stat
    /// just before: a second check, independent of how the PID was found, so that no fault in
    /// listing children can turn the reaper on a process that is not one.
    pub(super) fn kill_child(pid: libc::pid_t) {
        // SAFETY: getpid takes no arguments.
        let me = unsafe { libc::getpid() };
        let parent = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|t| super::stat_ppid(&t));
        if pid > 1 && parent == Some(me) {
            kill(pid);
        }
    }

    /// Reap `pid` without blocking past `deadline`. True when it is reaped or is no longer a
    /// child of this process.
    pub(super) fn reap_until(pid: libc::pid_t, deadline: std::time::Instant) -> bool {
        loop {
            let mut status = 0;
            // SAFETY: waits for a child of this process without blocking; status is a valid
            // out pointer.
            let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if rc == pid {
                return true;
            }
            if rc < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() != std::io::ErrorKind::Interrupted {
                    return true; // ECHILD: not a child of this process
                }
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// The session's PID, for the SIGTERM handler.
    static SESSION: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

    extern "C" fn pass_on(sig: libc::c_int) {
        let pid = SESSION.load(std::sync::atomic::Ordering::Relaxed);
        if pid > 0 {
            // SAFETY: kill(2) is async-signal-safe.
            unsafe { libc::kill(pid, sig) };
        }
    }

    /// Send SIGTERM that reaches this process on to `child`.
    pub(super) fn forward_termination(child: libc::pid_t) {
        SESSION.store(child, std::sync::atomic::Ordering::Relaxed);
        // SAFETY: pass_on only loads an atomic and calls kill(2), both async-signal-safe.
        unsafe {
            libc::signal(
                libc::SIGTERM,
                pass_on as extern "C" fn(libc::c_int) as libc::sighandler_t,
            )
        };
    }

    /// SIGKILL to `pid`.
    pub(super) fn kill(pid: libc::pid_t) {
        // SAFETY: a plain syscall on integers.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }

    /// Ignore the terminal's SIGINT, SIGQUIT and SIGHUP in the supervisor. The session is in
    /// the same process group and gets them itself; the supervisor leaves when it exits.
    pub(super) fn ignore_terminal_signals() {
        for sig in [libc::SIGINT, libc::SIGQUIT, libc::SIGHUP] {
            // SAFETY: SIG_IGN for a catchable signal.
            unsafe { libc::signal(sig, libc::SIG_IGN) };
        }
    }

    /// Whether `namespaces` could set up its namespaces, tried in a forked child so that
    /// nothing changes here. The child makes only system calls, on buffers prepared before
    /// the fork, so a multi-threaded caller such as a test harness is safe as well.
    pub(super) fn namespace_probe(egress: &[String]) -> Result<(), String> {
        let net = !egress.is_empty();
        // SAFETY: getuid and getgid take no arguments and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let files: [(&std::ffi::CStr, Vec<u8>); 3] = [
            (c"/proc/self/setgroups", b"deny".to_vec()),
            (c"/proc/self/uid_map", format!("{uid} {uid} 1").into_bytes()),
            (c"/proc/self/gid_map", format!("{gid} {gid} 1").into_bytes()),
        ];
        // SAFETY: the child runs probe_child, which makes only system calls, then _exit.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(format!("fork failed: {}", std::io::Error::last_os_error()));
        }
        if pid == 0 {
            let code = probe_child(&files, namespace_flags(net, true));
            // SAFETY: ends the child without running the parent's destructors or atexit.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: waits for the child just forked; status is a valid out pointer.
        if unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
            return Err(format!(
                "waitpid failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        match (libc::WIFEXITED(status), libc::WEXITSTATUS(status)) {
            (true, 0) => Ok(()),
            (true, code) => Err(format!(
                "a trial in a child process failed: {}",
                std::io::Error::from_raw_os_error(code)
            )),
            _ => Err("a trial in a child process ended abnormally".into()),
        }
    }

    /// The probe's child: unshare, map the ids, make the mounts private. Returns 0 or the
    /// errno of the first step that failed.
    fn probe_child(files: &[(&std::ffi::CStr, Vec<u8>); 3], flags: libc::c_int) -> i32 {
        let errno = || {
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(255)
        };
        // SAFETY: plain syscalls on flags, string literals and buffers owned by the caller.
        unsafe {
            if libc::unshare(flags) != 0 {
                return errno();
            }
            for (file, data) in files {
                let fd = libc::open(file.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    return errno();
                }
                let n = libc::write(fd, data.as_ptr().cast(), data.len());
                let e = errno();
                libc::close(fd);
                if n < 0 || n as usize != data.len() {
                    return e;
                }
            }
            if libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) != 0
            {
                return errno();
            }
        }
        0
    }

    /// RLIMIT_CORE to 0, soft and hard: no core file, and an unprivileged process cannot
    /// raise a hard limit again.
    pub(super) fn core_limit_zero() -> std::io::Result<()> {
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: setrlimit reads one struct owned by this frame.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    /// Lower `r` to `value`, soft and hard, so the command cannot raise it again (REQ-ZW-058). A
    /// hard limit already below `value` is kept.
    pub(super) fn set_limit(r: crate::profile::Rlimit, value: u64) -> Result<(), String> {
        let (res, name) = match r {
            crate::profile::Rlimit::OpenFiles => (libc::RLIMIT_NOFILE, "RLIMIT_NOFILE"),
            crate::profile::Rlimit::FileSize => (libc::RLIMIT_FSIZE, "RLIMIT_FSIZE"),
        };
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes one struct owned by this frame.
        if unsafe { libc::getrlimit(res, &mut cur) } != 0 {
            return Err(format!(
                "getrlimit({name}): {}; refusing",
                std::io::Error::last_os_error()
            ));
        }
        let v = value.min(cur.rlim_max);
        let lim = libc::rlimit {
            rlim_cur: v,
            rlim_max: v,
        };
        // SAFETY: setrlimit reads one struct owned by this frame.
        if unsafe { libc::setrlimit(res, &lim) } != 0 {
            return Err(format!(
                "setrlimit({name}, {v}): {}; refusing",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    /// Install `filter` as the seccomp filter. no_new_privs is already set by Landlock's
    /// restrict_self, which runs first.
    pub(super) fn set_seccomp_filter(filter: &mut [libc::sock_filter]) -> std::io::Result<()> {
        let len = u16::try_from(filter.len())
            .map_err(|_| std::io::Error::other("seccomp program longer than u16::MAX"))?;
        let prog = libc::sock_fprog {
            len,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: `prog` points at `filter`, which is live and correctly laid out for the whole
        // call; the kernel copies the program before returning.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                0u32,
                &prog as *const libc::sock_fprog,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    /// LANDLOCK_CREATE_RULESET_VERSION: the ABI version, or a negative value without Landlock.
    pub(super) fn landlock_abi() -> libc::c_long {
        // SAFETY: a null attr with size 0 and the version flag only query the kernel.
        unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<u8>(),
                0usize,
                1u32,
            )
        }
    }
}

/// The object a rule is built from is the object the plan checked (REQ-ZW-026).
#[cfg(all(test, target_os = "linux"))]
mod bind_tests {
    use super::*;

    // rivet: verifies REQ-ZW-054
    #[test]
    fn namespaces_are_unshared_only_for_what_the_profile_needs() {
        use sys::namespace_flags as f;
        assert_eq!(f(false, false), libc::CLONE_NEWUSER);
        assert_eq!(f(false, true), libc::CLONE_NEWUSER | libc::CLONE_NEWNS);
        assert_eq!(f(true, false), libc::CLONE_NEWUSER | libc::CLONE_NEWNET);
        assert_eq!(
            f(true, true),
            libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWNET
        );
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zw-bind-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    // rivet: verifies REQ-ZW-026
    #[test]
    fn an_unchanged_planned_path_opens() {
        let d = tmp("same");
        std::fs::create_dir_all(d.join("grant")).unwrap();
        let planned = d.join("grant").canonicalize().unwrap();
        let f = open_planned(&planned).unwrap();
        assert!(f.metadata().unwrap().is_dir());
        let _ = std::fs::remove_dir_all(&d);
    }

    // rivet: verifies REQ-ZW-026
    #[test]
    fn a_last_component_swapped_for_a_symlink_is_refused() {
        let d = tmp("last");
        std::fs::create_dir_all(d.join("grant")).unwrap();
        std::fs::create_dir_all(d.join("denied")).unwrap();
        let planned = d.join("grant").canonicalize().unwrap();
        // After planning, the granted directory is replaced by a symlink into a denied tree.
        std::fs::rename(d.join("grant"), d.join("old")).unwrap();
        std::os::unix::fs::symlink(d.join("denied"), d.join("grant")).unwrap();
        let e = open_planned(&planned).unwrap_err();
        assert!(e.contains("is a symlink now"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    // rivet: verifies REQ-ZW-026
    #[test]
    fn an_earlier_component_swapped_for_a_symlink_is_refused() {
        let d = tmp("mid");
        std::fs::create_dir_all(d.join("p/q")).unwrap();
        std::fs::create_dir_all(d.join("denied/q")).unwrap();
        let planned = d.join("p/q").canonicalize().unwrap();
        // After planning, a parent is replaced by a symlink: the same path now names an object
        // inside the denied tree.
        std::fs::rename(d.join("p"), d.join("p0")).unwrap();
        std::os::unix::fs::symlink(d.join("denied"), d.join("p")).unwrap();
        let e = open_planned(&planned).unwrap_err();
        assert!(
            e.contains("changed between planning and confinement"),
            "{e}"
        );
        assert!(e.contains("denied"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// The invoking user's home directory from the password database (`getpwuid_r`), never from
/// `$HOME`: a profile's `~/` must not follow the caller's environment (REQ-ZW-031).
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn home_dir() -> Result<std::path::PathBuf, String> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    // SAFETY: an all-zero passwd is a valid out-parameter; buf outlives every use of the
    // strings getpwuid_r points into it, and result is checked before pw is read.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwuid_r(
            libc::getuid(),
            &mut pw,
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        )
    };
    if !crate::profile::passwd_found(rc, !result.is_null(), !pw.pw_dir.is_null()) {
        return Err("~: no home directory for this user in the password database".into());
    }
    // SAFETY: pw_dir is a NUL-terminated string inside buf, checked non-null above.
    let dir = unsafe { CStr::from_ptr(pw.pw_dir) };
    Ok(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(
        dir.to_bytes(),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    // rivet: verifies REQ-ZW-062
    #[test]
    fn the_parent_pid_is_read_after_the_last_parenthesis_of_the_name() {
        assert_eq!(stat_ppid("4242 (sh) S 4200 4242 4242 0 -1"), Some(4200));
        // A command name may hold spaces and parentheses, and look like more fields.
        assert_eq!(stat_ppid("77 (a) S 1 (b) ) R 31 1 1"), Some(31));
        assert_eq!(stat_ppid("77 (x"), None);
        assert_eq!(stat_ppid("77 (x) S"), None);
        assert_eq!(stat_ppid("77 (x) S notapid"), None);
    }

    /// A process table for `reap_with`: pid -> (parent, alive), and pids that fork a child
    /// once, before the SIGKILL sent to them lands, and pids that never die.
    struct Table {
        procs: std::collections::BTreeMap<i32, (i32, bool)>,
        forks_once: Vec<i32>,
        unkillable: Vec<i32>,
        next: i32,
    }

    const SUP: i32 = 1000;

    impl Table {
        fn children(&self) -> Vec<i32> {
            self.procs
                .iter()
                .filter(|(_, (parent, _))| *parent == SUP)
                .map(|(pid, _)| *pid)
                .collect()
        }
        fn kill(&mut self, pid: i32) {
            if let Some(i) = self.forks_once.iter().position(|&p| p == pid) {
                self.forks_once.remove(i);
                self.next += 1;
                self.procs.insert(self.next, (pid, true));
            }
            if !self.unkillable.contains(&pid)
                && let Some(p) = self.procs.get_mut(&pid)
            {
                p.1 = false;
            }
        }
        /// Reap a dead child; its children are passed to the subreaper.
        fn reap(&mut self, pid: i32) -> bool {
            if self.procs.get(&pid).is_some_and(|p| p.1) {
                return false;
            }
            self.procs.remove(&pid);
            for p in self.procs.values_mut() {
                if p.0 == pid {
                    p.0 = SUP;
                }
            }
            true
        }
    }

    fn reap_table(t: &mut Table, rounds: usize) -> Option<Vec<i32>> {
        let t = std::cell::RefCell::new(t);
        let mut left = rounds;
        reap_with(
            &mut || Some(t.borrow().children()),
            &mut |pid| t.borrow_mut().kill(pid),
            &mut |pid| t.borrow_mut().reap(pid),
            &mut || {
                left = left.saturating_sub(1);
                left == 0
            },
        )
    }

    // rivet: verifies REQ-ZW-062
    #[test]
    fn every_descendant_is_killed_and_reaped_however_deep_and_however_it_forks() {
        // The session (1) exited; 2 left the group with setsid and has a child 3 with a child
        // 4; 5 forks once more while being killed.
        let mut t = Table {
            procs: [
                (2, (SUP, true)),
                (3, (2, true)),
                (4, (3, true)),
                (5, (SUP, true)),
            ]
            .into_iter()
            .collect(),
            forks_once: vec![5],
            unkillable: vec![],
            next: 100,
        };
        assert_eq!(reap_table(&mut t, 100), None, "left: {:?}", t.procs);
        assert!(t.procs.is_empty(), "{:?}", t.procs);
        // Nothing to do: no children at all.
        let mut empty = Table {
            procs: Default::default(),
            forks_once: vec![],
            unkillable: vec![],
            next: 0,
        };
        assert_eq!(reap_table(&mut empty, 1), None);
    }

    // rivet: verifies REQ-ZW-062
    #[test]
    fn children_that_cannot_be_listed_are_reported_not_taken_for_none() {
        let mut killed = 0;
        let left = reap_with(
            &mut || None,
            &mut |_| killed += 1,
            &mut |_| true,
            &mut || false,
        );
        assert_eq!(left, Some(vec![]));
        assert_eq!(killed, 0);
    }

    // rivet: verifies REQ-ZW-062
    #[test]
    fn a_process_that_does_not_die_in_time_is_reported() {
        let mut t = Table {
            procs: [(2, (SUP, true)), (3, (SUP, true))].into_iter().collect(),
            forks_once: vec![],
            unkillable: vec![2],
            next: 100,
        };
        assert_eq!(reap_table(&mut t, 10), Some(vec![2]));
        assert_eq!(t.procs.keys().copied().collect::<Vec<_>>(), vec![2]);
    }

    // rivet: verifies REQ-ZW-058
    #[test]
    fn a_write_grant_reaching_the_cgroup_mount_is_found_through_links() {
        let t = tree();
        let cg = t.0.join("cgmount");
        std::fs::create_dir_all(cg.join("user.slice")).unwrap();
        std::os::unix::fs::symlink(&cg, t.0.join("home/cglink")).unwrap();
        let cg = cg.canonicalize().unwrap();
        let found = |body: &str| cgroup_reaching_grant(&profile(&t, body), &cg);
        // Through a link, through a link to a path not made yet, directly, and from above.
        assert!(found("write: [\"@/home/cglink\"]\n").is_some());
        assert!(found("write_if_present: [\"@/home/cglink/user.slice/new\"]\n").is_some());
        assert!(found("write: [\"@/cgmount/user.slice\"]\n").is_some());
        let e = found("write: [\"@\"]\n").unwrap();
        assert!(
            e.starts_with("write: ") && e.contains("lift its own limits"),
            "{e}"
        );
        // Control: a write grant beside the mount does not reach it.
        assert!(found("write: [\"@/home/repo\"]\n").is_none());
    }

    // rivet: verifies REQ-ZW-058
    #[test]
    fn the_session_cgroup_needs_a_delegated_cgroup_with_both_controllers() {
        assert_eq!(
            cgroup_path("0::/user.slice/s.scope\n"),
            Some("/user.slice/s.scope")
        );
        assert_eq!(cgroup_path("1:name=x:/a\n0::/b\n"), Some("/b"));
        assert_eq!(cgroup_path("1:cpu:/a\n"), None);
        assert_eq!(cgroup_path("0::relative\n"), None);
        assert_eq!(
            delegation_problem("42\n", 42, "cpu memory pids", None),
            None
        );
        assert_eq!(delegation_problem("", 42, "memory pids", None), None);
        let not = |p: &str, c: &str, w| delegation_problem(p, 42, c, w).unwrap();
        let denied = Some(std::io::ErrorKind::PermissionDenied);
        assert!(not("42\n", "memory pids", denied).contains("not writable"));
        let ro = not(
            "42\n",
            "memory pids",
            Some(std::io::ErrorKind::ReadOnlyFilesystem),
        );
        assert!(
            ro.contains("read-only") && ro.contains("ProtectControlGroups"),
            "{ro}"
        );
        // Both say "was not delegated", which the cgroup tests skip on.
        assert!(ro.contains("was not delegated"));
        assert!(not("42\n7\n", "memory pids", None).contains("1 other process"));
        assert!(not("42\n", "pids", None).contains("memory controller"));
        assert!(not("42\n", "memory", None).contains("pids controller"));
        // 420 is not 42.
        assert!(not("420\n", "memory pids", None).contains("1 other process"));
        let events = "low 0\nhigh 0\nmax 3\noom 1\noom_kill 2\n";
        assert_eq!(keyed(events, "oom_kill"), Some(2));
        assert_eq!(keyed(events, "oom"), Some(1));
        assert_eq!(keyed(events, "absent"), None);
        assert_eq!(keyed("populated 0\nfrozen 0\n", "populated"), Some(0));
        assert_eq!(Outcome::Exited(3).code(), 3);
        assert_eq!(Outcome::Signalled(9).code(), 137);
    }

    // rivet: verifies REQ-ZW-058
    #[test]
    fn a_cgroup_that_does_not_empty_in_time_is_reported_as_left_running() {
        let zero = std::time::Duration::ZERO;
        // Empties on the third read: not left running, and no read after that.
        let mut reads = 0;
        let left = still_populated(
            || {
                reads += 1;
                Some(u64::from(reads < 3))
            },
            50,
            zero,
        );
        assert!(!left);
        assert_eq!(reads, 3);
        // A process that never dies (the fault a stuck process causes): every try is used.
        let mut reads = 0;
        assert!(still_populated(
            || {
                reads += 1;
                Some(1)
            },
            50,
            zero
        ));
        assert_eq!(reads, 50);
        // Unreadable is not "empty".
        assert!(still_populated(|| None, 3, zero));
        assert!(!still_populated(|| Some(0), 1, zero));
    }

    // rivet: verifies REQ-ZW-058
    #[test]
    fn session_limits_with_network_allow_or_without_a_cgroup_are_refused() {
        let t = tree();
        assert!(check_session_limits(&profile(&t, "read: [\"@/usr\"]\n")).is_ok());
        let p = profile(
            &t,
            "limits: {memory_mib: 64}\nnetwork:\n  allow: [api.github.com]\n",
        );
        let e = check_session_limits(&p).unwrap_err();
        assert!(e.starts_with("limits.memory_mib with network.allow"), "{e}");
        // Wherever the test runs, its cgroup holds the test harness too, so it is not one
        // zwinger could have been delegated.
        let p = profile(&t, "limits: {processes: 10}\n");
        let e = check_session_limits(&p).unwrap_err();
        assert!(
            e.starts_with("limits.processes: needs a cgroup") && e.contains("systemd-run"),
            "{e}"
        );
        assert_eq!(
            cgroup_settings(&profile(&t, "limits: {memory_mib: 64, processes: 7}\n")),
            vec![
                ("memory.max", "67108864".to_string()),
                ("memory.swap.max", "0".to_string()),
                ("pids.max", "7".to_string()),
            ]
        );
        assert!(cgroup_settings(&profile(&t, "limits: {open_files: 64}\n")).is_empty());
    }

    use std::sync::atomic::{AtomicU32, Ordering};

    // ---- enforcement(abi, network) ----

    fn net(mode: NetworkMode, unix: UnixSockets) -> Network {
        Network {
            mode,
            unix_sockets: unix,
            ..Network::default()
        }
    }

    // rivet: verifies REQ-ZW-004
    #[test]
    fn abi_below_minimum_refuses() {
        for abi in [-1, 0, 1, 2] {
            assert!(enforcement(abi, &Network::default()).is_err(), "abi {abi}");
        }
        assert!(enforcement(MIN_ABI, &Network::default()).is_ok());
    }

    #[test]
    fn abi_refusals_say_why() {
        let none = Network::default();
        assert_eq!(enforcement(0, &none), Err(AbiRefusal::Unavailable));
        assert_eq!(enforcement(-5, &none), Err(AbiRefusal::Unavailable));
        assert_eq!(enforcement(2, &none), Err(AbiRefusal::TooOld(2)));
        assert!(
            AbiRefusal::Unavailable
                .to_string()
                .starts_with("Landlock is not available")
        );
        assert!(
            AbiRefusal::TooOld(2)
                .to_string()
                .starts_with("Landlock ABI 2 cannot restrict")
        );
    }

    #[test]
    fn abi_features_switch_on_at_their_versions() {
        let e = |abi| enforcement(abi, &Network::default()).unwrap();
        assert_eq!(
            e(3),
            Enforcement {
                abi: 3,
                network: NetworkMode::None,
                inet_sockets: false,
                tcp: false,
                udp: false,
                unix_sockets: false,
                resolve_unix: false,
                scope_abstract_unix: false,
                scope_signals: false,
                ioctl_dev: false,
                audit_log: false,
                self_signals: false,
                yama: Yama::NotRead,
                egress_port: None,
            }
        );
        assert!(e(4).tcp && !e(4).ioctl_dev);
        assert!(e(5).ioctl_dev && !e(5).scope_signals);
        assert!(e(6).scope_signals && e(6).scope_abstract_unix && !e(6).audit_log);
        assert!(e(7).audit_log && !e(8).unix_sockets);
        assert!(e(9).unix_sockets && e(9).resolve_unix && !e(9).udp);
        assert!(e(10).udp);
        assert_eq!(
            e(42).abi,
            MAX_KNOWN_ABI,
            "newer kernels run at the known ABI"
        );
    }

    // rivet: verifies REQ-ZW-009
    #[test]
    fn unfiltered_network_drops_every_network_rule() {
        for abi in [3, 4, 10] {
            let e = enforcement(abi, &net(NetworkMode::Unfiltered, UnixSockets::Confined)).unwrap();
            assert!(e.inet_sockets && !e.tcp && !e.udp, "abi {abi}");
            assert_eq!(e.unix_sockets, abi >= UNIX_SOCKET_ABI, "abi {abi}");
        }
    }

    // rivet: verifies REQ-ZW-009
    #[test]
    fn unfiltered_unix_sockets_drop_landlock_unix_confinement() {
        for abi in [3, 6, 9, 10] {
            let e = enforcement(abi, &net(NetworkMode::None, UnixSockets::Unfiltered)).unwrap();
            assert!(
                e.unix_sockets && !e.resolve_unix && !e.scope_abstract_unix,
                "abi {abi}"
            );
            assert!(!e.inet_sockets);
            assert_eq!(e.scope_signals, abi >= 6, "signals stay scoped, abi {abi}");
        }
    }

    // rivet: verifies REQ-ZW-010
    // rivet: verifies REQ-ZW-052
    #[test]
    fn yama_scope_0_or_none_is_listed_as_not_enforced() {
        assert_eq!(Yama::parse("1\n"), Yama::Scope(1));
        assert_eq!(Yama::parse("0"), Yama::Scope(0));
        assert_eq!(Yama::parse("x"), Yama::Absent);
        let mut e = enforcement(6, &Network::default()).unwrap();
        let has = |e: &Enforcement| {
            e.not_enforced()
                .iter()
                .any(|g| g.starts_with("memory reads by this user's other processes"))
        };
        assert!(!has(&e), "not read: nothing claimed either way");
        for (y, gap) in [
            (Yama::Absent, true),
            (Yama::Scope(0), true),
            (Yama::Scope(1), false),
            (Yama::Scope(3), false),
        ] {
            e.yama = y;
            assert_eq!(has(&e), gap, "{y:?}");
        }
    }

    #[test]
    fn only_protect_or_network_allow_needs_namespaces() {
        // preflight's namespace probe depends on this: on a host that allows the namespaces, skipping the
        // probe changes nothing end to end, so only this test pins the condition down.
        assert!(!empty_plan().needs_namespaces());
        let protected = crate::protect::Protected {
            stated: PathBuf::from("/w/.git/hooks"),
            resolved: PathBuf::from("/w/.git/hooks"),
            root: PathBuf::from("/w"),
            pinned: vec![PathBuf::from("/w/.git")],
        };
        let protect = Plan {
            protect: vec![protected.clone()],
            ..empty_plan()
        };
        assert!(protect.needs_namespaces());
        let egress = Plan {
            egress: vec!["api.github.com".into()],
            ..empty_plan()
        };
        assert!(egress.needs_namespaces());
        let both = Plan {
            protect: vec![protected],
            egress: vec!["api.github.com".into()],
            ..empty_plan()
        };
        assert!(both.needs_namespaces());
    }

    fn empty_plan() -> Plan {
        Plan {
            read: vec![],
            write: vec![],
            list: vec![],
            skipped: vec![],
            noexec: vec![],
            socket_dirs: vec![],
            protect: vec![],
            egress: vec![],
        }
    }

    #[test]
    fn summary_names_the_abi_mode_and_gaps() {
        let plan = Plan {
            read: vec![],
            write: vec![],
            list: vec![],
            skipped: vec![PathBuf::from("/opt/x")],
            noexec: vec![],
            socket_dirs: vec![],
            protect: vec![],
            egress: vec![],
        };
        let e = enforcement(4, &net(NetworkMode::Unfiltered, UnixSockets::Confined)).unwrap();
        assert_eq!(
            e.summary("runner19", &plan),
            "zwinger: runner19 confined: landlock abi 4; 0 read, 0 write grants (absent, \
             skipped: /opt/x); network: unfiltered; unix sockets: refused (path rules need Landlock ABI \
             9; this kernel: 4); denial audit log: off (abi 7); not enforced: network (mode = unfiltered), device ioctls (abi 5), signal \
             scoping (abi 6)"
        );
        let plan = Plan {
            read: vec![],
            write: vec![],
            list: vec![],
            skipped: vec![],
            noexec: vec![],
            socket_dirs: vec![],
            protect: vec![],
            egress: vec![],
        };
        let e = enforcement(10, &Network::default()).unwrap();
        assert_eq!(
            e.summary("agent", &plan),
            "zwinger: agent confined: landlock abi 10; 0 read, 0 write grants; network: none; \
             unix sockets: confined to socket directories; denial audit log: on"
        );
        let e = enforcement(10, &net(NetworkMode::None, UnixSockets::Unfiltered)).unwrap();
        assert!(e.summary("a", &plan).ends_with(
            "unix sockets: unrestricted (unix_sockets = unfiltered); denial audit log: on; not \
             enforced: unix socket connections (unix_sockets = unfiltered)"
        ));
        let e = enforcement(4, &net(NetworkMode::Unfiltered, UnixSockets::Unfiltered)).unwrap();
        assert!(
            e.summary("r", &plan).contains(
                "unix sockets: unrestricted (unix_sockets = unfiltered; Landlock ABI 4);"
            ),
            "{}",
            e.summary("r", &plan)
        );
        // At ABI 9 the kernel could confine them, so the line names only the profile's choice.
        let e = enforcement(9, &net(NetworkMode::None, UnixSockets::Unfiltered)).unwrap();
        assert!(
            e.summary("r", &plan)
                .contains("unix sockets: unrestricted (unix_sockets = unfiltered);"),
            "{}",
            e.summary("r", &plan)
        );
    }

    // ---- plan(profile) ----

    struct Tree(PathBuf);
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn tree() -> Tree {
        static N: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "zwinger-plan-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        for d in ["home/.ssh", "home/repo/.claude", "usr"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("home/.ssh/k.pub"), "k").unwrap();
        Tree(root)
    }
    fn profile(t: &Tree, body: &str) -> Profile {
        let text = format!("name: \"t\"\n{}", body.replace("@", t.0.to_str().unwrap()));
        Profile::parse(Path::new("t.yaml"), &text).unwrap()
    }

    // rivet: verifies REQ-ZW-039
    #[test]
    fn protect_is_planned_explained_and_listed_as_not_writable() {
        let t = tree();
        let p = profile(
            &t,
            "write: [\"@/home/repo\"]\nprotect: [\"@/home/repo/.claude\"]\n",
        );
        let plan = plan(&p).unwrap();
        let claude = t.0.join("home/repo/.claude").canonicalize().unwrap();
        assert_eq!(plan.protect.len(), 1);
        assert_eq!(plan.protect[0].resolved, claude);
        let ex = explain(&p, &plan, claude.join("x").to_str().unwrap());
        assert!(ex.iter().any(|l| l.starts_with("read: allowed")), "{ex:?}");
        assert!(
            ex.iter().any(|l| l.starts_with("write: denied (protect")),
            "{ex:?}"
        );
        let elsewhere = explain(&p, &plan, t.0.join("home/repo/a").to_str().unwrap());
        assert!(
            elsewhere.iter().any(|l| l.starts_with("write: allowed")),
            "{elsewhere:?}"
        );
        assert!(session_grants(&p, &plan).deny_write.contains(&claude));
    }

    // rivet: verifies REQ-ZW-004
    #[test]
    fn plan_resolves_granted_paths() {
        let t = tree();
        let p = plan(&profile(
            &t,
            "read: [\"@/usr\"]\nwrite: [\"@/home/repo\"]\n",
        ))
        .unwrap();
        let resolved = |gs: &[Grant]| gs.iter().map(|g| g.resolved.clone()).collect::<Vec<_>>();
        assert_eq!(
            resolved(&p.read),
            vec![t.0.join("usr").canonicalize().unwrap()]
        );
        assert_eq!(
            resolved(&p.write),
            vec![t.0.join("home/repo").canonicalize().unwrap()]
        );
        assert!(p.skipped.is_empty());
    }

    // rivet: verifies REQ-ZW-008
    #[test]
    fn missing_granted_path_refuses() {
        let t = tree();
        assert!(plan(&profile(&t, "read: [\"@/nope\"]\n")).is_err());
        assert!(plan(&profile(&t, "write: [\"@/nope\"]\n")).is_err());
    }

    // rivet: verifies REQ-ZW-008
    #[test]
    fn deny_read_inside_a_granted_tree_refuses() {
        let t = tree();
        assert!(
            plan(&profile(
                &t,
                "read: [\"@/home\"]\ndeny_read: [\"@/home/.ssh\"]\n"
            ))
            .is_err()
        );
        assert!(
            plan(&profile(
                &t,
                "write: [\"@/home\"]\ndeny_read: [\"@/home/.ssh\"]\n"
            ))
            .is_err()
        );
        // Not-yet-existing denied paths are checked too.
        assert!(
            plan(&profile(
                &t,
                "read: [\"@/home\"]\ndeny_read: [\"@/home/later\"]\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn deny_read_outside_granted_trees_is_enforced_by_omission() {
        let t = tree();
        assert!(
            plan(&profile(
                &t,
                "read: [\"@/usr\"]\ndeny_read: [\"@/home/.ssh\"]\n"
            ))
            .is_ok()
        );
    }

    #[test]
    fn stated_read_exception_inside_deny_read_is_allowed() {
        let t = tree();
        let p = "read: [\"@/home/.ssh/k.pub\"]\ndeny_read: [\"@/home/.ssh\"]\n";
        assert!(plan(&profile(&t, p)).is_ok());
    }

    // rivet: verifies REQ-ZW-008
    #[cfg(unix)]
    #[test]
    fn read_through_a_symlink_into_deny_read_refuses() {
        let t = tree();
        std::os::unix::fs::symlink(t.0.join("home/.ssh"), t.0.join("usr/keys")).unwrap();
        std::os::unix::fs::symlink(t.0.join("home/.ssh/k.pub"), t.0.join("usr/k")).unwrap();
        for read in ["@/usr/keys", "@/usr/k"] {
            let body = format!("read: [\"{read}\"]\ndeny_read: [\"@/home/.ssh\"]\n");
            assert!(plan(&profile(&t, &body)).is_err(), "{read}");
        }
    }

    // rivet: verifies REQ-ZW-008
    #[cfg(unix)]
    #[test]
    fn deny_read_under_a_symlinked_grant_refuses() {
        let t = tree();
        std::os::unix::fs::symlink(t.0.join("home"), t.0.join("h")).unwrap();
        let body = "read: [\"@/h\"]\ndeny_read: [\"@/home/.ssh\"]\n";
        assert!(plan(&profile(&t, body)).is_err());
        let body = "read: [\"@/home\"]\ndeny_read: [\"@/h/.ssh\"]\n";
        assert!(plan(&profile(&t, body)).is_err());
    }

    // rivet: verifies REQ-ZW-008
    #[cfg(unix)]
    #[test]
    fn write_through_a_symlink_into_a_denied_tree_refuses() {
        let t = tree();
        std::os::unix::fs::symlink(t.0.join("home/.ssh"), t.0.join("usr/keys")).unwrap();
        let body = "write: [\"@/usr/keys\"]\ndeny_read: [\"@/home/.ssh\"]\n";
        assert!(plan(&profile(&t, body)).is_err());
        let body = "write: [\"@/usr/keys\"]\ndeny_write: [\"@/home/.ssh\"]\n";
        assert!(plan(&profile(&t, body)).is_err());
    }

    #[test]
    fn carve_refusals_name_the_paths() {
        let g = |field, s: &str, r: &str| Grant {
            field,
            stated: s.into(),
            resolved: r.into(),
        };
        let d = |s: &str, r: &str| Denied {
            stated: s.into(),
            resolved: r.into(),
        };
        let e = check_carve_outs(
            &[g("read", "/h", "/h")],
            &[],
            &[d("/h/.ssh", "/h/.ssh")],
            &[],
        )
        .unwrap_err();
        assert_eq!(
            e.to_string(),
            "deny_read: /h/.ssh lies inside read /h (resolved: /h/.ssh in /h); Landlock cannot \
             carve a denied path out of a granted tree; refusing"
        );
        let e = check_carve_outs(&[], &[g("write", "/r", "/r")], &[], &[d("/r/.c", "/r/.c")])
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            "deny_write: /r/.c lies inside write /r; Landlock cannot carve a read-only path out \
             of a writable tree; refusing"
        );
        let e = check_carve_outs(
            &[g("read", "/u/k", "/h/.ssh/k")],
            &[],
            &[d("/h/.ssh", "/h/.ssh")],
            &[],
        )
        .unwrap_err();
        assert_eq!(
            e.to_string(),
            "read: /u/k resolves to /h/.ssh/k, inside deny_read /h/.ssh; refusing"
        );
        assert_eq!(check_carve_outs(&[], &[], &[], &[]), Ok(()));
        // With a read grant listed first, a violation by the write grant names the write grant.
        let e = check_carve_outs(
            &[g("read", "/u", "/u")],
            &[g("write", "/h", "/h")],
            &[d("/h/.ssh", "/h/.ssh")],
            &[],
        )
        .unwrap_err();
        assert!(e.to_string().contains("lies inside write /h "), "{e}");
    }

    // rivet: verifies REQ-ZW-008
    #[test]
    fn deny_write_inside_write_refuses() {
        let t = tree();
        let body = "write: [\"@/home/repo\"]\ndeny_write: [\"@/home/repo/.claude\"]\n";
        assert!(plan(&profile(&t, body)).is_err());
    }

    #[test]
    fn deny_write_inside_read_only_tree_is_enforced_by_omission() {
        let t = tree();
        let body = "read: [\"@/home/repo\"]\ndeny_write: [\"@/home/repo/.claude\"]\n";
        assert!(plan(&profile(&t, body)).is_ok());
    }

    // rivet: verifies REQ-ZW-009
    #[test]
    fn missing_if_present_grants_are_skipped_not_refused() {
        let t = tree();
        let body = "read_if_present: [\"@/nope\", \"@/usr\"]\nwrite_if_present: [\"@/gone\"]\n";
        let p = plan(&profile(&t, body)).unwrap();
        assert_eq!(p.read.len(), 1);
        assert_eq!(p.read[0].field, "read_if_present");
        assert!(p.write.is_empty());
        assert_eq!(p.skipped, vec![t.0.join("nope"), t.0.join("gone")]);
    }

    // rivet: verifies REQ-ZW-009
    #[test]
    fn if_present_grants_obey_the_carve_out_rules() {
        let t = tree();
        let body = "write_if_present: [\"@/home\"]\ndeny_read: [\"@/home/.ssh\"]\n";
        assert!(plan(&profile(&t, body)).is_err());
        let body = "write_if_present: [\"@/home/repo\"]\ndeny_write: [\"@/home/repo/.claude\"]\n";
        assert!(plan(&profile(&t, body)).is_err());
        let body = "read_if_present: [\"@/home/.ssh/k.pub\"]\ndeny_read: [\"@/home/.ssh\"]\n";
        assert!(plan(&profile(&t, body)).is_ok(), "a stated read exception");
    }

    // rivet: verifies REQ-ZW-010
    #[test]
    fn explain_names_the_deciding_grant() {
        let t = tree();
        let pr = profile(&t, "read: [\"@/home\"]\nwrite: [\"@/home/repo\"]\n");
        let pl = plan(&pr).unwrap();
        let home = t.0.join("home");
        let ex = |p: &Path| explain(&pr, &pl, p.to_str().unwrap());
        let w = ex(&home.join("repo/src/x.rs"));
        assert_eq!(
            w[1],
            format!("read: allowed (write {})", home.join("repo").display())
        );
        assert_eq!(
            w[2],
            format!("write: allowed (write {})", home.join("repo").display())
        );
        let r = ex(&home.join(".ssh/k.pub"));
        assert_eq!(r[1], format!("read: allowed (read {})", home.display()));
        assert!(r[2].starts_with("write: denied"), "{r:?}");
        let o = ex(&t.0.join("usr/bin"));
        assert!(
            o[1].starts_with("read: denied") && o[2].starts_with("write: denied"),
            "{o:?}"
        );
        assert_eq!(o.len(), 4);
        assert_eq!(o[3], "execute: denied (no read or write grant covers it)");
    }

    #[test]
    fn require_answers_from_the_plan_through_symlinks_and_protect() {
        use crate::profile::Access::{Read, Write};
        let t = tree();
        std::fs::create_dir_all(t.0.join("home/repo/.claude")).unwrap();
        std::os::unix::fs::symlink(t.0.join("home/repo"), t.0.join("link")).unwrap();
        let pr = profile(
            &t,
            "read: [\"@/home\"]\nwrite: [\"@/home/repo\"]\nprotect: [\"@/home/repo/.claude\"]\n",
        );
        let pl = plan(&pr).unwrap();
        let repo = t.0.join("home/repo");
        let v = require(&pl, Write, &t.0.join("link/x"));
        assert_eq!(v.path, t.0.join("link/x"));
        assert_eq!(v.resolved, repo.canonicalize().unwrap().join("x"));
        assert!(v.allowed, "{v:?}");
        assert_eq!(v.reason, format!("write {}", repo.display()));
        let v = require(&pl, Write, &repo.join(".claude/settings.json"));
        assert!(!v.allowed && v.reason.starts_with("protect "), "{v:?}");
        assert!(require(&pl, Read, &repo.join(".claude/settings.json")).allowed);
        assert!(!require(&pl, Write, &t.0.join("home/.ssh/k")).allowed);
        assert!(!require(&pl, Read, &t.0.join("usr/bin")).allowed);
    }

    #[test]
    fn explain_picks_the_most_specific_read_grant() {
        let t = tree();
        let pr = profile(&t, "read: [\"@/home\", \"@/home/repo\"]\n");
        let pl = plan(&pr).unwrap();
        let x = explain(&pr, &pl, t.0.join("home/repo/a").to_str().unwrap());
        assert_eq!(
            x[1],
            format!("read: allowed (read {})", t.0.join("home/repo").display())
        );
        let pr = profile(&t, "read: [\"@/home/repo\", \"@/home\"]\n");
        let pl = plan(&pr).unwrap();
        let x = explain(&pr, &pl, t.0.join("home/repo/a").to_str().unwrap());
        assert_eq!(
            x[1],
            format!("read: allowed (read {})", t.0.join("home/repo").display())
        );
    }

    // rivet: verifies REQ-ZW-010
    #[test]
    fn explain_answers_ports_by_mode() {
        let t = tree();
        let none = profile(&t, "");
        let pl = plan(&none).unwrap();
        assert!(explain(&none, &pl, "tcp:443")[0].starts_with("tcp port 443: denied"));
        assert!(explain(&none, &pl, "udp:53")[0].starts_with("udp port 53: denied"));
        let open = profile(&t, "network:\n  mode: \"unfiltered\"\n");
        let pl = plan(&open).unwrap();
        assert!(explain(&open, &pl, "tcp:443")[0].starts_with("tcp port 443: allowed"));
        // Only tcp: and udp: are ports; anything else is a path.
        assert!(explain(&open, &pl, "http:x")[0].starts_with("path http:x"));
    }

    // rivet: verifies REQ-ZW-030
    #[cfg(target_os = "linux")]
    #[test]
    fn the_agent_linux_preset_plans() {
        let t = tree();
        std::fs::create_dir_all(t.0.join("repo")).unwrap();
        std::fs::create_dir_all(t.0.join("state")).unwrap();
        let s = |d: &str| t.0.join(d).to_str().unwrap().to_string();
        let text = crate::presets::render(
            "agent-linux",
            &[("repo".into(), s("repo")), ("state".into(), s("state"))],
        )
        .unwrap();
        let p = Profile::parse(Path::new("agent-linux.yaml"), &text).unwrap();
        let pl = plan(&p).unwrap();
        assert!(pl.write.iter().any(|g| g.resolved.ends_with("repo")));
    }

    // rivet: verifies REQ-ZW-011
    #[test]
    fn runner_template_refuses_until_substituted_then_plans() {
        let template = include_str!("../profiles/github-runner.yaml");
        assert!(matches!(
            Profile::parse(Path::new("github-runner.yaml"), template),
            Err(crate::profile::ProfileError::Invalid(..))
        ));
        let t = tree();
        for d in [
            "runner/_work",
            "runner/_tmp",
            "runner/_diag",
            "runner/_home",
            "runner/.cache",
        ] {
            std::fs::create_dir_all(t.0.join(d)).unwrap();
        }
        let home = t.0.join("runner");
        let text = template.replace("{{home}}", home.to_str().unwrap());
        assert!(!text.contains("{{"), "the only placeholder is {{home}}");
        let p = Profile::parse(Path::new("runner.yaml"), &text).unwrap();
        assert_eq!(p.network.mode, NetworkMode::Unfiltered);
        assert!(
            p.write
                .iter()
                .all(|w| w.starts_with(&home) || w.starts_with("/tmp") || w.starts_with("/dev"))
        );
        assert!(!p.write.contains(&home), "the home itself stays read-only");
        // The system trees exist on Linux runners, not on every test host; check the planner
        // on the runner's own part only.
        let mut own = p.clone();
        own.read.retain(|r| r.starts_with(&home));
        own.write.retain(|w| w.starts_with(&home));
        own.read_if_present.clear();
        let pl = plan(&own).unwrap();
        assert_eq!(
            pl.write.len(),
            4 + 1,
            "_work, _tmp, _diag, _home and the one cache present"
        );
        assert_eq!(pl.skipped.len(), own.write_if_present.len() - 1);
    }

    // rivet: verifies REQ-ZW-013
    #[test]
    fn noexec_drops_execute_at_and_beneath_the_tree_only() {
        let t = tree();
        let pr = profile(
            &t,
            "read: [\"@/usr\"]\nwrite: [\"@/home\", \"@/home/repo\"]\nnoexec: [\"@/home\"]\n",
        );
        let pl = plan(&pr).unwrap();
        let trees: Vec<&Path> = pl.noexec.iter().map(PathBuf::as_path).collect();
        assert!(may_exec(&pl.read[0].resolved, &trees), "/usr keeps execute");
        assert!(!may_exec(&pl.write[0].resolved, &trees), "the tree itself");
        assert!(
            !may_exec(&pl.write[1].resolved, &trees),
            "a grant beneath it"
        );
        let e = explain(&pr, &pl, &format!("{}/home/repo/x", t.0.display()));
        assert!(e[3].starts_with("execute: denied (noexec "), "{e:?}");
        let e = explain(&pr, &pl, &format!("{}/usr/bin/x", t.0.display()));
        assert!(e[3].starts_with("execute: allowed (read "), "{e:?}");
        let e = explain(&pr, &pl, &format!("{}/elsewhere", t.0.display()));
        assert_eq!(
            e.last().unwrap(),
            "execute: denied (no read or write grant covers it)"
        );
    }

    // rivet: verifies REQ-ZW-013
    #[test]
    fn noexec_inside_a_wider_grant_is_refused_and_names_both() {
        let t = tree();
        let e = plan(&profile(
            &t,
            "read: [\"@/usr\"]\nwrite: [\"@/home\"]\nnoexec: [\"@/home/repo\"]\n",
        ))
        .unwrap_err();
        let root = t.0.display();
        assert_eq!(
            e,
            format!(
                "noexec: {root}/home/repo lies inside write {root}/home, which allows \
                 execution; Landlock cannot take that right away beneath a grant; refusing"
            )
        );
        // Under a read grant too, and the index names the right grant when there are several.
        let e = plan(&profile(
            &t,
            "read: [\"@/home/.ssh\", \"@/usr\"]\nnoexec: [\"@/usr/bin\"]\n",
        ))
        .unwrap_err();
        assert!(e.contains(&format!("lies inside read {root}/usr,")), "{e}");
        // A noexec tree no grant reaches changes nothing and is accepted.
        assert!(plan(&profile(&t, "read: [\"@/usr\"]\nnoexec: [\"@/home\"]\n")).is_ok());
    }

    #[test]
    fn first_noexec_violation_reports_indices() {
        let g = [Path::new("/a"), Path::new("/b")];
        assert_eq!(first_noexec_violation(&g, &[Path::new("/a")]), None);
        assert_eq!(
            first_noexec_violation(&g, &[Path::new("/c"), Path::new("/b/x")]),
            Some(NoexecViolation {
                noexec: 1,
                grant: 1
            })
        );
        assert_eq!(first_noexec_violation(&g, &[Path::new("/")]), None);
    }

    // rivet: verifies REQ-ZW-054
    #[test]
    fn a_host_allow_list_plans_egress_through_the_proxy_only() {
        let t = tree();
        let p = profile(&t, "network:\n  allow: [\"github.com\", \"Crates.io.\"]\n");
        let plan = plan(&p).unwrap();
        assert_eq!(plan.egress, ["github.com", "Crates.io."]);
        // Names the proxy would not take are refused here, before anything runs.
        for bad in ["*.github.com", "1.2.3.4", "github.com:443", "[::1]"] {
            let text = format!("name: \"t\"\nnetwork:\n  allow: [\"{bad}\"]\n");
            // The profile loader refuses most such names; whatever it lets through, the plan
            // refuses.
            if let Ok(p) = Profile::parse(Path::new("t.yaml"), &text) {
                let e = super::plan(&p).unwrap_err();
                assert!(e.starts_with("network.allow: "), "{bad}: {e}");
                assert!(!e.contains("proxy: "), "{bad}: {e}");
            }
        }
        // UNIX sockets that reach outside the namespace would carry DNS around the proxy.
        let e = super::plan(&profile(
            &t,
            "network:\n  allow: [\"github.com\"]\n  unix_sockets: \"unfiltered\"\n",
        ))
        .unwrap_err();
        assert!(
            e.starts_with("network.allow with network.unix_sockets"),
            "{e}"
        );
        // Without a list there is no egress.
        assert!(super::plan(&profile(&t, "")).unwrap().egress.is_empty());
    }

    // rivet: verifies REQ-ZW-054
    #[test]
    fn explain_and_summary_name_the_proxy_port_and_nothing_else() {
        let t = tree();
        let p = profile(&t, "network:\n  allow: [\"github.com\"]\n");
        let plan = plan(&p).unwrap();
        let to = |w: &str| explain(&p, &plan, w).join("\n");
        assert!(
            to(&format!("tcp:{SESSION_PROXY_PORT}")).contains("connect allowed, to the proxy only"),
            "{}",
            to(&format!("tcp:{SESSION_PROXY_PORT}"))
        );
        for other in [
            "tcp:443",
            "tcp:80",
            "udp:53",
            &format!("udp:{SESSION_PROXY_PORT}"),
        ] {
            assert!(
                to(other).contains(": denied (network.allow"),
                "{other}: {}",
                to(other)
            );
        }
        // Without network.allow, the same ports keep mode none's answer.
        let none = profile(&t, "");
        let none_plan = super::plan(&none).unwrap();
        for w in ["tcp:443", &format!("tcp:{SESSION_PROXY_PORT}")] {
            let got = explain(&none, &none_plan, w).join("\n");
            assert!(got.contains("denied (network.mode = none"), "{w}: {got}");
        }
        let mut e = enforcement(4, &p.network).unwrap();
        e.egress_port = Some(SESSION_PROXY_PORT);
        assert_eq!(e.inet(), Inet::Ip);
        assert!(
            e.summary("agent", &plan).contains(&format!(
                "network: 1 host(s) through the proxy on 127.0.0.1:{SESSION_PROXY_PORT}, in a \
                 network namespace with loopback only;"
            )),
            "{}",
            e.summary("agent", &plan)
        );
    }

    // rivet: verifies REQ-ZW-046
    #[test]
    fn list_takes_directories_without_a_deny_read_inside() {
        let t = tree();
        let p = profile(&t, "list: [\"@/home\"]\n");
        assert_eq!(plan(&p).unwrap().list.len(), 1);
        let e = plan(&profile(&t, "list: [\"@/home/.ssh/k.pub\"]\n")).unwrap_err();
        assert!(e.contains("is not a directory"), "{e}");
        let e = plan(&profile(
            &t,
            "list: [\"@/home\"]\ndeny_read: [\"@/home/.ssh\"]\n",
        ))
        .unwrap_err();
        assert!(e.contains("overlaps deny_read"), "{e}");
        // The other direction: a list entry inside a deny_read tree.
        let e = plan(&profile(
            &t,
            "list: [\"@/home/.ssh\"]\ndeny_read: [\"@/home\"]\n",
        ))
        .unwrap_err();
        assert!(e.contains("overlaps deny_read"), "{e}");
    }

    // rivet: verifies REQ-ZW-049
    // preflight reads the running kernel's Landlock ABI, so this runs where Landlock exists.
    #[cfg(target_os = "linux")]
    #[test]
    fn preflight_reports_signals_self_as_enforced() {
        // qemu-user (the riscv64 job) forwards no Landlock syscalls, so preflight refuses there.
        // The x86_64 and aarch64 jobs and the mutants job run this on a Landlock kernel.
        if kernel_abi() < MIN_ABI {
            eprintln!("skipped: no Landlock on this kernel (abi {})", kernel_abi());
            return;
        }
        let t = tree();
        let own = profile(&t, "network:\n  mode: none\nsignals: self\n");
        let (enf, plan) = preflight(&own).unwrap();
        assert!(enf.self_signals);
        let s = enf.summary("t", &plan);
        assert!(s.contains("signals: own process only"), "{s}");
        let (enf, plan) = preflight(&profile(&t, "network:\n  mode: none\n")).unwrap();
        assert!(!enf.self_signals);
        let s = enf.summary("t", &plan);
        assert!(!s.contains("own process"), "{s}");
    }

    // rivet: verifies REQ-ZW-047
    #[test]
    fn unfiltered_unix_sockets_are_refused_where_a_user_manager_listens() {
        let t = tree();
        let run = t.0.join("run-user");
        assert!(
            user_manager_unreachable(&run).is_ok(),
            "no runtime directory: allowed"
        );
        // An empty runtime directory already refuses: a manager can start in it later.
        std::fs::create_dir_all(&run).unwrap();
        let e = user_manager_unreachable(&run).unwrap_err();
        assert!(e.contains("systemd-run --user"), "{e}");
        std::fs::create_dir_all(run.join("systemd")).unwrap();
        std::fs::write(run.join("systemd/private"), "").unwrap();
        assert!(
            user_manager_unreachable(&run).is_err(),
            "with the manager's socket present"
        );
        // plan applies the guard to unfiltered only: confined passes with the directory present,
        // and unfiltered passes once it is gone.
        let unfiltered = profile(&t, "network:\n  unix_sockets: unfiltered\n");
        let e = plan_in(&unfiltered, &run).unwrap_err();
        assert!(e.contains("systemd-run --user"), "{e}");
        assert!(plan_in(&profile(&t, ""), &run).is_ok(), "confined");
        std::fs::remove_dir_all(&run).unwrap();
        assert!(plan_in(&unfiltered, &run).is_ok(), "no runtime directory");
    }

    // rivet: verifies REQ-ZW-047
    // /proc/self exists only on Linux; elsewhere the uid falls back to u32::MAX.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_runtime_directory_is_named_by_the_users_uid() {
        use std::os::unix::fs::MetadataExt;
        let t = tree();
        let mine = std::fs::metadata(&t.0).unwrap().uid();
        assert_eq!(
            user_runtime_dir(),
            PathBuf::from(format!("/run/user/{mine}"))
        );
    }

    // rivet: verifies REQ-ZW-005
    #[test]
    fn local_binding_refuses_on_linux() {
        let t = tree();
        assert!(plan(&profile(&t, "network:\n  allow_local_binding: true\n")).is_err());
    }

    // rivet: verifies REQ-ZW-044
    #[test]
    fn loopback_ports_refuse_on_linux() {
        let t = tree();
        let e = plan(&profile(&t, "network:\n  allow_loopback_ports: [3128]\n")).unwrap_err();
        assert!(
            e.starts_with("network.allow_loopback_ports: Landlock filters ports"),
            "{e}"
        );
    }

    #[test]
    fn resolve_keeps_the_missing_tail() {
        let t = tree();
        let r = resolve(&t.0.join("home/a/b"));
        assert_eq!(r, t.0.canonicalize().unwrap().join("home/a/b"));
        assert_eq!(resolve(Path::new("/")), PathBuf::from("/"));
    }

    // ---- seccomp_program: run it in a classic-BPF interpreter ----

    use super::bpf_run as run;

    const AF_NETLINK: u32 = 16;
    const AF_PACKET: u32 = 17;

    const SELF: u32 = 4242;

    fn every_case(arch: Arch) {
        for self_pid in [None, Some(SELF)] {
            every_case_signals(arch, self_pid);
        }
    }

    fn every_case_signals(arch: Arch, self_pid: Option<u32>) {
        for (unix, inet) in [false, true]
            .into_iter()
            .flat_map(|u| [Inet::Refused, Inet::Ip, Inet::Any].map(|i| (u, i)))
        {
            let program = seccomp_program(arch, unix, inet, self_pid);
            let prog = program.as_slice();
            let r = |nr, a0| run(prog, arch.audit_arch, nr, a0, 0);
            let verdict = |allowed: bool| {
                if allowed {
                    RET_ALLOW
                } else {
                    RET_ERRNO | EACCES
                }
            };
            // The program agrees with the independent spec on a grid of interesting inputs (the Kani
            // proof extends this to every input).
            let audits = [arch.audit_arch, arch.audit_arch ^ 1, 0x4000_0003];
            let nrs = [
                0,
                arch.socket,
                arch.socketpair,
                arch.ioctl,
                arch.keyrings[0],
                arch.keyrings[1],
                arch.keyrings[2],
                arch.keyrings[0] - 1,
                arch.keyrings[2] + 1,
                arch.signals[0],
                arch.signals[1],
                arch.signals[2],
                arch.signals[3],
                arch.signals[4],
                arch.fcntl,
                424,
                425,
                426,
                427,
                428,
                0x3fff_ffff,
                0x4000_0000,
            ];
            let vals = [
                0,
                AF_UNIX,
                AF_INET,
                TIOCSTI,
                TIOCLINUX,
                F_SETOWN,
                F_SETSIG,
                F_SETOWN_EX,
                FIOSETOWN,
                SIOCSPGRP,
                TIOCSIG,
                SELF,
                SELF + 1,
                u32::MAX,
                // Socket types: datagram, raw, seqpacket, and each with the two flags.
                3,
                SOCK_SEQPACKET,
                SOCK_STREAM | 0x800,
                SOCK_STREAM | 0x8_0800,
                SOCK_SEQPACKET | 0x8_0000,
                AF_INET | 0x8_0800,
                3 | 0x800,
                SOCK_STREAM | 0x1000,
            ];
            for (&a, &nr) in audits.iter().flat_map(|a| nrs.iter().map(move |n| (a, n))) {
                for (&a0, &a1) in vals.iter().flat_map(|x| vals.iter().map(move |y| (x, y))) {
                    assert_eq!(
                        run(prog, a, nr, a0, a1),
                        seccomp_spec(arch, unix, inet, self_pid, a, nr, a0, a1),
                        "audit {a:#x} nr {nr} a0 {a0} a1 {a1:#x}"
                    );
                }
            }
            for fam in [AF_INET, AF_INET6] {
                assert_eq!(
                    r(arch.socket, fam),
                    verdict(inet != Inet::Refused),
                    "family {fam}, inet {inet:?}"
                );
            }
            // AF_VSOCK (40) is not confined by a network namespace: only Any allows it.
            for fam in [AF_NETLINK, AF_PACKET, 40, 0, 0xffff_ffff] {
                assert_eq!(
                    r(arch.socket, fam),
                    verdict(inet == Inet::Any),
                    "family {fam}, inet {inet:?}"
                );
            }
            // rivet: verifies REQ-ZW-006
            let pair = |kind| run(prog, arch.audit_arch, arch.socketpair, AF_UNIX, kind);
            for flags in [0, 0x800, 0x8_0000, 0x8_0800] {
                assert_eq!(pair(SOCK_STREAM | flags), RET_ALLOW);
                assert_eq!(pair(SOCK_SEQPACKET | flags), RET_ALLOW);
                // 2 is SOCK_DGRAM; AF_UNIX treats 3, SOCK_RAW, as the same.
                for kind in [2, 3] {
                    assert_eq!(
                        pair(kind | flags),
                        verdict(unix),
                        "type {kind}, unix {unix}"
                    );
                }
            }
            // Other families pair as socket(2) allows them; AF_TIPC (30) has pairs too.
            for fam in [0, AF_INET, 30, 40] {
                for kind in [SOCK_STREAM, 2, 3, SOCK_SEQPACKET] {
                    assert_eq!(
                        run(prog, arch.audit_arch, arch.socketpair, fam, kind),
                        verdict(inet == Inet::Any),
                        "pair of family {fam}, type {kind}, inet {inet:?}"
                    );
                }
            }
            let unix_expect = if unix { RET_ALLOW } else { RET_ERRNO | EACCES };
            assert_eq!(r(arch.socket, AF_UNIX), unix_expect);
            for nr in arch.io_uring {
                assert_eq!(r(nr, 0), RET_ERRNO | EPERM, "io_uring {nr}");
            }
            for nr in arch.keyrings {
                assert_eq!(r(nr, 0), RET_ERRNO | EPERM, "keyring syscall {nr}");
            }
            for nr in [0, 1, 59, 221, 428] {
                assert_eq!(r(nr, AF_INET), RET_ALLOW, "nr {nr}");
            }
            // Signals: without self_pid nothing is filtered; with it, only the process itself.
            for nr in arch.signals {
                let other = if self_pid.is_some() {
                    RET_ERRNO | EPERM
                } else {
                    RET_ALLOW
                };
                assert_eq!(r(nr, SELF), RET_ALLOW, "signal {nr} to itself");
                for target in [0, 1, SELF + 1, u32::MAX] {
                    assert_eq!(r(nr, target), other, "signal {nr} to {target}");
                }
            }
            assert_eq!(
                r(arch.pidfd_send_signal, 3),
                if self_pid.is_some() {
                    RET_ERRNO | EPERM
                } else {
                    RET_ALLOW
                }
            );
            // Owner commands that make the kernel signal another process: refused only with
            // self_pid; every other fcntl and ioctl passes.
            let owner = if self_pid.is_some() {
                RET_ERRNO | EPERM
            } else {
                RET_ALLOW
            };
            let fc = |cmd| run(prog, arch.audit_arch, arch.fcntl, 3, cmd);
            for cmd in [F_SETOWN, F_SETSIG, F_SETOWN_EX] {
                assert_eq!(fc(cmd), owner, "fcntl {cmd}");
            }
            for cmd in [0, 1, 2, 3, 4, 9, 11, 16] {
                assert_eq!(fc(cmd), RET_ALLOW, "fcntl {cmd}");
            }
            for req in [FIOSETOWN, SIOCSPGRP, TIOCSIG] {
                assert_eq!(
                    run(prog, arch.audit_arch, arch.ioctl, 0, req),
                    owner,
                    "ioctl {req:#x}"
                );
            }
            // ioctl: only the two terminal-injection requests are refused, on any fd.
            let io = |fd, req| run(prog, arch.audit_arch, arch.ioctl, fd, req);
            for fd in [0, 1, 2, 7] {
                assert_eq!(io(fd, TIOCSTI), RET_ERRNO | EPERM, "TIOCSTI on fd {fd}");
                assert_eq!(io(fd, TIOCLINUX), RET_ERRNO | EPERM, "TIOCLINUX on fd {fd}");
            }
            for req in [0x5401, 0x5413, 0x541B, 0x5411, 0, TIOCSTI + 0x1_0000] {
                assert_eq!(io(0, req), RET_ALLOW, "ioctl {req:#x}");
            }
            if let Some(from) = arch.foreign_from {
                assert_eq!(r(from + arch.socket, AF_INET), RET_ERRNO | EPERM);
                assert_eq!(r(from, 0), RET_ERRNO | EPERM);
                assert_eq!(r(from - 1, 0), RET_ALLOW);
            }
            assert_eq!(
                run(prog, 0x4000_0003, 0, 0, 0),
                RET_KILL_PROCESS,
                "i386 on x86_64"
            );
            assert_eq!(
                run(prog, arch.audit_arch ^ 1, arch.socket, AF_UNIX, 0),
                RET_KILL_PROCESS
            );
        }
    }

    // rivet: verifies REQ-ZW-005
    #[test]
    fn seccomp_program_x86_64() {
        every_case(X86_64);
    }

    // rivet: verifies REQ-ZW-005
    #[test]
    fn seccomp_program_aarch64() {
        every_case(AARCH64);
    }

    // rivet: verifies REQ-ZW-005
    #[test]
    fn seccomp_program_riscv64() {
        every_case(RISCV64);
    }

    /// The table zwinger uses on this target matches the C library's numbers for it, so a
    /// typo in a table is caught on every architecture CI builds and runs.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_native_table_matches_libc() {
        let arch = native_arch().expect("a table on every Linux target zwinger builds for");
        assert_eq!(arch.socket, libc::SYS_socket as u32);
        assert_eq!(arch.socketpair, libc::SYS_socketpair as u32);
        assert_eq!(arch.ioctl, libc::SYS_ioctl as u32);
        assert_eq!(
            arch.io_uring,
            [
                libc::SYS_io_uring_setup as u32,
                libc::SYS_io_uring_enter as u32,
                libc::SYS_io_uring_register as u32
            ]
        );
        assert_eq!(
            arch.keyrings,
            [
                libc::SYS_add_key as u32,
                libc::SYS_request_key as u32,
                libc::SYS_keyctl as u32
            ]
        );
        assert_eq!(
            arch.signals,
            [
                libc::SYS_kill as u32,
                libc::SYS_tkill as u32,
                libc::SYS_tgkill as u32,
                libc::SYS_rt_sigqueueinfo as u32,
                libc::SYS_rt_tgsigqueueinfo as u32
            ]
        );
        assert_eq!(arch.pidfd_send_signal, libc::SYS_pidfd_send_signal as u32);
        assert_eq!(arch.fcntl, libc::SYS_fcntl as u32);
        // The libc crate has no F_SETSIG or F_SETOWN_EX; both are 10 and 15 in
        // asm-generic/fcntl.h, which x86_64, aarch64 and riscv64 share.
        assert_eq!(F_SETOWN, libc::F_SETOWN as u32);
        // FIOSETOWN and SIOCSPGRP (0x8901, 0x8902) are not in the libc crate for every target;
        // they are the same on every Linux architecture (uapi/linux/sockios.h).
        assert_eq!(TIOCSIG, libc::TIOCSIG as u32);
        assert_eq!(TIOCSTI, libc::TIOCSTI as u32);
        assert_eq!(TIOCLINUX, libc::TIOCLINUX as u32);
        assert_eq!(AF_UNIX, libc::AF_UNIX as u32);
    }

    #[test]
    fn native_arch_has_a_table_on_supported_targets() {
        assert_eq!(
            native_arch().is_some(),
            cfg!(any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            ))
        );
    }
}

/// Kani proofs (`cargo kani`). They run over the shipped `seccomp_program` and `enforcement`,
/// not over a copy. Inputs are symbolic over their full range, so the only bound is loop
/// unwinding, and that is checked: `#[kani::unwind]` exceeds the longest program, and Kani
/// fails if a loop would need more.
///
/// Trusted base, named so it is not mistaken for coverage: `bpf_run` is this repository's model
/// of classic-BPF semantics, and Kani/CBMC itself. The kernel's interpreter is the external
/// check: tests/linux.rs runs the same program in real kernels.
#[cfg(kani)]
mod proofs {
    use super::*;

    // Unwind bound 58: the longest program (x86_64, AF_UNIX refused, AF_INET and AF_INET6
    // allowed, signals limited to the process itself) is 55 instructions.
    // Kani fails if a loop needs more.

    /// Structure (every instruction in the emitted subset, every jump inside the program, a `ret`
    /// last), then the spec for every (audit_arch, nr, arg0, arg1). One harness per architecture
    /// and socket mode, so each program is concrete and only the syscall is symbolic.
    fn meets_spec(arch: Arch, unix: bool, inet: Inet, self_pid: Option<u32>) {
        let program = seccomp_program(arch, unix, inet, self_pid);
        let prog = program.as_slice();
        assert!(!prog.is_empty() && prog.len() <= MAX_PROGRAM);
        assert_eq!(prog[prog.len() - 1].code, BPF_RET_K, "ends in a return");
        for (i, insn) in prog.iter().enumerate() {
            match insn.code {
                BPF_LD_W_ABS => {
                    assert!(matches!(insn.k, OFF_NR | OFF_ARCH | OFF_ARG0 | OFF_ARG1));
                }
                BPF_JEQ_K | BPF_JGE_K => {
                    assert!(i + 1 + usize::from(insn.jt) < prog.len());
                    assert!(i + 1 + usize::from(insn.jf) < prog.len());
                }
                BPF_RET_K | BPF_AND_K => {}
                _ => panic!("instruction outside the emitted subset"),
            }
        }
        let (audit, nr, a0, a1): (u32, u32, u32, u32) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        let got = bpf_run(prog, audit, nr, a0, a1);
        assert_eq!(
            got,
            seccomp_spec(arch, unix, inet, self_pid, audit, nr, a0, a1)
        );
        // Non-vacuity: the verdicts this mode can produce are each reached.
        kani::cover!(got == RET_ALLOW, "allow");
        kani::cover!(got == RET_ERRNO | EPERM, "eperm");
        kani::cover!(got == RET_KILL_PROCESS, "kill");
        if !(unix && inet == Inet::Any) {
            kani::cover!(got == RET_ERRNO | EACCES, "eacces");
        }
    }

    macro_rules! meets_spec_harness {
        ($name:ident, $arch:expr, $unix:expr, $inet:expr) => {
            meets_spec_harness!($name, $arch, $unix, $inet, None);
        };
        ($name:ident, $arch:expr, $unix:expr, $inet:expr, $pid:expr) => {
            #[kani::proof]
            #[kani::unwind(58)]
            fn $name() {
                meets_spec($arch, $unix, $inet, $pid);
            }
        };
    }

    meets_spec_harness!(seccomp_x86_64_no_unix_no_inet, X86_64, false, Inet::Refused);
    meets_spec_harness!(seccomp_x86_64_unix_no_inet, X86_64, true, Inet::Refused);
    meets_spec_harness!(seccomp_x86_64_no_unix_inet, X86_64, false, Inet::Any);
    meets_spec_harness!(seccomp_x86_64_unix_inet, X86_64, true, Inet::Any);
    meets_spec_harness!(
        seccomp_aarch64_no_unix_no_inet,
        AARCH64,
        false,
        Inet::Refused
    );
    meets_spec_harness!(seccomp_aarch64_unix_no_inet, AARCH64, true, Inet::Refused);
    meets_spec_harness!(seccomp_aarch64_no_unix_inet, AARCH64, false, Inet::Any);
    meets_spec_harness!(seccomp_aarch64_unix_inet, AARCH64, true, Inet::Any);
    meets_spec_harness!(
        seccomp_riscv64_no_unix_no_inet,
        RISCV64,
        false,
        Inet::Refused
    );
    meets_spec_harness!(seccomp_riscv64_unix_no_inet, RISCV64, true, Inet::Refused);
    meets_spec_harness!(seccomp_riscv64_no_unix_inet, RISCV64, false, Inet::Any);
    meets_spec_harness!(seccomp_riscv64_unix_inet, RISCV64, true, Inet::Any);
    // network.allow: AF_INET and AF_INET6 only, with and without AF_UNIX.
    meets_spec_harness!(seccomp_x86_64_ip, X86_64, false, Inet::Ip);
    meets_spec_harness!(seccomp_x86_64_unix_ip, X86_64, true, Inet::Ip);
    meets_spec_harness!(seccomp_aarch64_ip, AARCH64, false, Inet::Ip);
    meets_spec_harness!(seccomp_aarch64_unix_ip, AARCH64, true, Inet::Ip);
    meets_spec_harness!(seccomp_riscv64_ip, RISCV64, false, Inet::Ip);
    meets_spec_harness!(seccomp_riscv64_unix_ip, RISCV64, true, Inet::Ip);
    meets_spec_harness!(
        seccomp_x86_64_unix_ip_self_signals,
        X86_64,
        true,
        Inet::Ip,
        Some(kani::any())
    );
    // The longest program: every family check, the pair types and the signal rules.
    meets_spec_harness!(
        seccomp_x86_64_ip_self_signals,
        X86_64,
        false,
        Inet::Ip,
        Some(kani::any())
    );
    // signals: self (REQ-ZW-049), for every PID: the PID is symbolic too.
    meets_spec_harness!(
        seccomp_x86_64_self_signals,
        X86_64,
        false,
        Inet::Refused,
        Some(kani::any())
    );
    meets_spec_harness!(
        seccomp_x86_64_unix_self_signals,
        X86_64,
        true,
        Inet::Refused,
        Some(kani::any())
    );
    meets_spec_harness!(
        seccomp_aarch64_self_signals,
        AARCH64,
        false,
        Inet::Refused,
        Some(kani::any())
    );
    meets_spec_harness!(
        seccomp_riscv64_self_signals,
        RISCV64,
        false,
        Inet::Refused,
        Some(kani::any())
    );

    /// Vacuity controls: the same check must reject a program with one planted bug. Each takes the
    /// real x86_64 program (no AF_UNIX, no network: every verdict occurs), breaks one thing, and
    /// asserts the spec; Kani must find the counterexample (`should_panic`). If the spec or the
    /// interpreter stopped looking, a control would pass and the proof job would fail.
    fn planted(mutate: fn(&mut [Insn])) {
        planted_in(false, Inet::Refused, None, mutate)
    }

    fn planted_in(unix: bool, inet: Inet, self_pid: Option<u32>, mutate: fn(&mut [Insn])) {
        let mut program = seccomp_program(X86_64, unix, inet, self_pid);
        mutate(program.as_mut_slice());
        let prog = program.as_slice();
        let (audit, nr, a0, a1): (u32, u32, u32, u32) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        assert_eq!(
            bpf_run(prog, audit, nr, a0, a1),
            seccomp_spec(X86_64, unix, inet, self_pid, audit, nr, a0, a1)
        );
    }

    fn set_jeq(prog: &mut [Insn], code: u16, from: u32, to: u32) {
        for i in prog.iter_mut().filter(|i| i.code == code && i.k == from) {
            i.k = to;
        }
    }

    fn set_ret(prog: &mut [Insn], from: u32, to: u32) {
        for i in prog
            .iter_mut()
            .filter(|i| i.code == BPF_RET_K && i.k == from)
        {
            i.k = to;
        }
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_tiocsti_not_checked() {
        planted(|p| {
            for i in p
                .iter_mut()
                .filter(|i| i.code == BPF_JEQ_K && i.k == TIOCSTI)
            {
                i.k = 0xffff_0000;
            }
        });
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_eperm_becomes_allow() {
        planted(|p| set_ret(p, RET_ERRNO | EPERM, RET_ALLOW));
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_eacces_becomes_allow() {
        planted(|p| set_ret(p, RET_ERRNO | EACCES, RET_ALLOW));
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_arch_check_skipped() {
        planted(|p| p[1].jf = p[1].jt);
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_tioclinux_not_checked() {
        planted(|p| set_jeq(p, BPF_JEQ_K, TIOCLINUX, 0xffff_0000));
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_x32_not_refused() {
        planted(|p| set_jeq(p, BPF_JGE_K, 0x4000_0000, u32::MAX));
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_io_uring_register_not_refused() {
        planted(|p| set_jeq(p, BPF_JEQ_K, 427, 0xffff_ffff));
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_keyctl_not_refused() {
        // x86_64 keyctl is 250 (planted() builds the x86_64 program).
        planted(|p| set_jeq(p, BPF_JEQ_K, 250, 0xffff_ffff));
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_socketpair_allows_datagram() {
        // "== SOCK_SEQPACKET" becomes ">= 2", which only allows more.
        planted(|p| {
            for i in p
                .iter_mut()
                .filter(|i| i.code == BPF_JEQ_K && i.k == SOCK_SEQPACKET)
            {
                (i.code, i.k) = (BPF_JGE_K, 2);
            }
        });
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_socketpair_not_checked() {
        // x86_64 socketpair is 53.
        planted(|p| set_jeq(p, BPF_JEQ_K, 53, 0xffff_ffff));
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_af_unix_check_tests_af_inet() {
        // The mode where only AF_UNIX is allowed: the family test is the whole decision.
        planted_in(true, Inet::Refused, None, |p| {
            set_jeq(p, BPF_JEQ_K, AF_UNIX, 2)
        });
    }

    /// signals: self with PID 4242 on x86_64 (kill is 62, pidfd_send_signal 424).
    fn planted_signals(mutate: fn(&mut [Insn])) {
        planted_in(false, Inet::Refused, Some(4242), mutate)
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_signal_target_is_another_pid() {
        planted_signals(|p| set_jeq(p, BPF_JEQ_K, 4242, 4243));
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_kill_not_checked() {
        planted_signals(|p| set_jeq(p, BPF_JEQ_K, 62, 0xffff_ffff));
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_pidfd_send_signal_not_refused() {
        planted_signals(|p| set_jeq(p, BPF_JEQ_K, 424, 0xffff_ffff));
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_f_setsig_not_refused() {
        planted_signals(|p| set_jeq(p, BPF_JEQ_K, F_SETSIG, 0xffff_ffff));
    }

    #[kani::proof]
    #[kani::unwind(58)]
    #[kani::should_panic]
    fn planted_tiocsig_not_refused() {
        planted_signals(|p| set_jeq(p, BPF_JEQ_K, TIOCSIG, 0xffff_ffff));
    }

    /// REQ-ZW-005, REQ-ZW-006, REQ-ZW-009 end to end, from the profile and the kernel ABI to the
    /// filter's verdict on socket(2), stated from the requirement text rather than from the
    /// booleans `enforcement` hands the builder: AF_UNIX is allowed iff the profile says
    /// unix_sockets = "unfiltered" or Landlock confines it (ABI 9); any other family iff the
    /// profile says mode = "unfiltered".
    fn socket_verdict_follows_the_profile(arch: Arch) {
        let abi: i32 = kani::any();
        kani::assume(abi >= MIN_ABI);
        let network = Network {
            mode: if kani::any() {
                NetworkMode::Unfiltered
            } else {
                NetworkMode::None
            },
            unix_sockets: if kani::any() {
                UnixSockets::Unfiltered
            } else {
                UnixSockets::Confined
            },
            allow: Vec::new(),
            allow_local_binding: false,
            allow_loopback_ports: Vec::new(),
        };
        let e = enforcement(abi, &network).expect("abi >= MIN_ABI is accepted");
        let program = seccomp_program(arch, e.unix_sockets, Inet::from(e.inet_sockets), None);
        let family: u32 = kani::any();
        let got = bpf_run(
            program.as_slice(),
            arch.audit_arch,
            arch.socket,
            family,
            kani::any(),
        );
        let allowed = if family == AF_UNIX {
            network.unix_sockets == UnixSockets::Unfiltered || abi >= UNIX_SOCKET_ABI
        } else {
            network.mode == NetworkMode::Unfiltered
        };
        assert_eq!(
            got,
            if allowed {
                RET_ALLOW
            } else {
                RET_ERRNO | EACCES
            }
        );
        kani::cover!(family == AF_UNIX && allowed && network.unix_sockets == UnixSockets::Confined);
        kani::cover!(family == AF_UNIX && !allowed);
        kani::cover!(family != AF_UNIX && allowed);
        kani::cover!(family != AF_UNIX && !allowed);
    }

    #[kani::proof]
    #[kani::unwind(58)]
    fn socket_verdict_follows_the_profile_x86_64() {
        socket_verdict_follows_the_profile(X86_64);
    }

    #[kani::proof]
    #[kani::unwind(58)]
    fn socket_verdict_follows_the_profile_aarch64() {
        socket_verdict_follows_the_profile(AARCH64);
    }

    #[kani::proof]
    #[kani::unwind(58)]
    fn socket_verdict_follows_the_profile_riscv64() {
        socket_verdict_follows_the_profile(RISCV64);
    }

    /// A short absolute path in normal form over {'/', 'a', 'b'}: "/", "/a", "/ab", "/a/b", ...
    /// (no repeated or trailing separator, as `normalize` and `canonicalize` produce). Enough for
    /// equal paths, nesting, and siblings sharing a byte prefix ("/a" vs "/ab", which must not
    /// count as nested). Kept on the stack: no allocation for CBMC to model.
    fn any_normal_path() -> ([u8; 4], usize) {
        let len: usize = kani::any();
        kani::assume((1..=4).contains(&len));
        let mut bytes = [b'/'; 4];
        for b in bytes.iter_mut().skip(1) {
            let c: u8 = kani::any();
            kani::assume(c == b'/' || c == b'a' || c == b'b');
            *b = c;
        }
        for i in 1..len {
            kani::assume(!(bytes[i] == b'/' && bytes[i - 1] == b'/'));
        }
        kani::assume(len == 1 || bytes[len - 1] != b'/');
        (bytes, len)
    }

    fn as_path(p: &([u8; 4], usize)) -> &Path {
        use std::os::unix::ffi::OsStrExt;
        Path::new(std::ffi::OsStr::from_bytes(&p.0[..p.1]))
    }

    /// Lemma: two ancestors of the same path are nested one in the other. This is what lets
    /// the carve-out rules, which only compare grants with denied paths, speak for every path
    /// beneath them.
    #[kani::proof]
    #[kani::unwind(6)]
    fn ancestors_of_a_path_are_nested() {
        let (x, a, b) = (any_normal_path(), any_normal_path(), any_normal_path());
        let (x, a, b) = (as_path(&x), as_path(&a), as_path(&b));
        if within(x, a) && within(x, b) {
            assert!(within(a, b) || within(b, a));
        }
        kani::cover!(within(x, a) && within(x, b) && a != b);
    }

    /// REQ-ZW-008, end to end: if the carve-out rules accept the profile, then for every path x
    /// beneath a denied path, no write grant covers x, and a read grant covers x only as a read
    /// exception the profile stated inside that deny_read. Landlock, which only grants, then
    /// denies x. Stated and resolved paths vary independently (symlink aliasing).
    #[kani::proof]
    #[kani::unwind(6)]
    fn accepted_profiles_leave_every_denied_path_denied() {
        let raw: [([u8; 4], usize); 9] = [
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
        ];
        let view = |field, i: usize| PathView {
            field,
            stated: as_path(&raw[i]),
            resolved: as_path(&raw[i + 1]),
        };
        let (r, w) = (view("read", 0), view("write", 2));
        let (dr, dw) = (view("deny_read", 4), view("deny_write", 6));
        let x = as_path(&raw[8]);
        let accepted = first_carve_violation(&[r], &[w], &[dr], &[dw]).is_none();
        if accepted && within(x, dr.resolved) {
            assert!(
                !within(x, w.resolved),
                "a write grant covers a deny_read path"
            );
            assert!(
                !within(x, r.resolved)
                    || (within(r.stated, dr.stated) && !within(dr.stated, r.stated)),
                "a read grant covers a deny_read path without a stated exception"
            );
        }
        if accepted && within(x, dw.resolved) {
            assert!(
                !within(x, w.resolved),
                "a write grant covers a deny_write path"
            );
        }
        kani::cover!(
            accepted && within(x, dr.resolved),
            "a denied path under an accepted profile"
        );
        kani::cover!(
            accepted && within(x, dr.resolved) && within(x, r.resolved),
            "the stated read exception"
        );
        kani::cover!(!accepted, "refused");
    }

    /// Vacuity control: a checker without the deny_write rules must be caught.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::should_panic]
    fn planted_deny_write_rules_dropped() {
        let (a, b, c, d, e) = (
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
        );
        let w = PathView {
            field: "write",
            stated: as_path(&a),
            resolved: as_path(&b),
        };
        let dw = PathView {
            field: "deny_write",
            stated: as_path(&c),
            resolved: as_path(&d),
        };
        let x = as_path(&e);
        // The real rules with the deny_write list withheld: a checker that forgot them.
        if first_carve_violation(&[], &[w], &[], &[]).is_none() && within(x, dw.resolved) {
            assert!(!within(x, w.resolved));
        }
    }

    /// Vacuity control: a checker that accepts any read inside a deny_read (the "stated" test
    /// skipped, by naming the grant so the real rule treats it as a write would be stricter;
    /// the lax rule is spelled out instead) must be caught.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::should_panic]
    fn planted_read_exception_unconditional() {
        let (a, b, c, d, e) = (
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
        );
        let r = PathView {
            field: "read",
            stated: as_path(&a),
            resolved: as_path(&b),
        };
        let dr = PathView {
            field: "deny_read",
            stated: as_path(&c),
            resolved: as_path(&d),
        };
        let x = as_path(&e);
        let lax_accepts = !within(dr.resolved, r.resolved);
        if lax_accepts && within(x, dr.resolved) {
            assert!(
                !within(x, r.resolved)
                    || (within(r.stated, dr.stated) && !within(dr.stated, r.stated))
            );
        }
    }

    /// Vacuity control: dropping the "deny under a grant" rule must be caught.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::should_panic]
    fn planted_deny_under_grant_unchecked() {
        let (a, b, c, d, e) = (
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
        );
        let w = PathView {
            field: "write",
            stated: as_path(&a),
            resolved: as_path(&b),
        };
        let dr = PathView {
            field: "deny_read",
            stated: as_path(&c),
            resolved: as_path(&d),
        };
        let x = as_path(&e);
        let lax_accepts = !within(w.resolved, dr.resolved);
        if lax_accepts && within(x, dr.resolved) {
            assert!(!within(x, w.resolved));
        }
    }

    /// DD-ZW-003, REQ-ZW-005/006/009: for every kernel ABI and every network mode, a channel the
    /// backend leaves open is either confined by Landlock at that ABI or explicitly opted into by
    /// the profile; nothing is enforced that the ABI does not have; and ABIs below the minimum
    /// are refused.
    #[kani::proof]
    #[kani::unwind(4)]
    fn enforcement_never_opens_an_unstated_channel() {
        let abi: i32 = kani::any();
        let network = Network {
            mode: if kani::any() {
                NetworkMode::Unfiltered
            } else {
                NetworkMode::None
            },
            unix_sockets: if kani::any() {
                UnixSockets::Unfiltered
            } else {
                UnixSockets::Confined
            },
            allow: Vec::new(),
            allow_local_binding: false,
            allow_loopback_ports: Vec::new(),
        };
        match enforcement(abi, &network) {
            Err(_) => {
                assert!(abi < MIN_ABI);
            }
            Ok(e) => {
                assert!(abi >= MIN_ABI);
                assert!(e.abi >= MIN_ABI && e.abi <= MAX_KNOWN_ABI && e.abi <= abi);
                // Network sockets only when the profile says unfiltered.
                assert_eq!(e.inet_sockets, network.mode == NetworkMode::Unfiltered);
                // AF_UNIX only when Landlock confines it, or the profile says unfiltered.
                assert!(
                    !e.unix_sockets
                        || (e.resolve_unix && e.scope_abstract_unix)
                        || network.unix_sockets == UnixSockets::Unfiltered
                );
                // Landlock is never asked for a right its ABI lacks.
                assert!(!e.tcp || e.abi >= 4);
                assert!(!e.udp || e.abi >= 10);
                assert!(!e.ioctl_dev || e.abi >= 5);
                assert!(!(e.scope_signals || e.scope_abstract_unix) || e.abi >= 6);
                assert!(!e.audit_log || e.abi >= 7);
                assert!(!e.resolve_unix || e.abi >= UNIX_SOCKET_ABI);
                // ...and is asked for every right it has that the profile did not opt out of.
                assert_eq!(e.tcp, network.mode == NetworkMode::None && e.abi >= 4);
                assert_eq!(e.scope_signals, e.abi >= 6);
                kani::cover!(e.unix_sockets && network.unix_sockets == UnixSockets::Confined);
                kani::cover!(!e.unix_sockets);
            }
        }
    }

    /// REQ-ZW-013: if the noexec rule accepts the profile, then for every path x beneath a
    /// noexec tree, every grant that covers x has lost the execute right. Landlock allows execve
    /// only through a rule on an ancestor of x that carries it, so execve beneath the tree fails.
    #[kani::proof]
    #[kani::unwind(6)]
    fn accepted_profiles_execute_nothing_under_noexec() {
        let (a, b, n, x) = (
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
            any_normal_path(),
        );
        let grants = [as_path(&a), as_path(&b)];
        let noexec = [as_path(&n)];
        let x = as_path(&x);
        let accepted = first_noexec_violation(&grants, &noexec).is_none();
        if accepted && within(x, noexec[0]) {
            for g in grants {
                if within(x, g) {
                    assert!(!may_exec(g, &noexec), "a grant keeps execute under noexec");
                }
            }
        }
        kani::cover!(
            accepted && within(x, noexec[0]) && within(x, grants[0]),
            "a granted path under an accepted noexec tree"
        );
        kani::cover!(!accepted, "refused");
    }

    /// Vacuity control: accepting every profile (the inside-grant rule dropped) must be caught,
    /// because a wider grant then keeps execute beneath the noexec tree.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::should_panic]
    fn planted_noexec_inside_grant_unchecked() {
        let (a, n, x) = (any_normal_path(), any_normal_path(), any_normal_path());
        let grants = [as_path(&a)];
        let noexec = [as_path(&n)];
        let x = as_path(&x);
        if within(x, noexec[0]) && within(x, grants[0]) {
            assert!(!may_exec(grants[0], &noexec));
        }
    }
}
