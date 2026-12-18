//! macOS backend, prototype: Seatbelt (`sandbox_init` with an SBPL policy), REQ-ZW-003.
//!
//! The target is an Endpoint Security descendants client (`bridge/`, DD-ZW-002); Seatbelt is the
//! stepping stone (DD-ZW-007). `sandbox_init` is deprecated and Apple calls SBPL "not API", but
//! it needs no entitlement and every process zwinger execs inherits the policy.
//!
//! The planning half (`plan`, `policy`, `summary`) is plain Rust and compiles on every platform,
//! so it is unit- and mutation-tested on Linux CI too. Only `confine`, which calls
//! `sandbox_init`, is macOS-only. An Endpoint Security client can reuse `plan` as it is.
//!
//! How the profile maps, and what fails closed:
//! - The policy starts from `(deny default)` plus `BASE`, the minimum a process needs to start
//!   (each entry says why).
//! - `read` trees get `file-read*`, `process-exec` and `file-map-executable` (read trees are
//!   executable, as on Linux); `write` trees get those plus `file-write*`.
//! - Seatbelt applies the last matching rule, so unlike Landlock it can take a subtree back out
//!   of a read-only grant: `deny_read` and `deny_write` are emitted after the grants. Inside a
//!   write grant a carve-out is refused, as on Linux: Seatbelt matches paths, and the session
//!   could rename a directory above the carve-out or hard-link a file out of it. A `read` the profile
//!   states inside a `deny_read` (one public key in a secrets directory) is re-allowed after the
//!   denials. A grant that *resolves* into a denied tree without being stated there is refused.
//! - A `noexec` tree denies `process-exec` and `file-map-executable` after every grant and
//!   exception, so it is enforced inside a wider read-only grant (Linux refuses that profile).
//! - Seatbelt matches resolved paths, so every grant and denial is written as resolved
//!   (`canonicalize`, or the longest existing prefix for a denied path that does not exist yet).
//! - Seatbelt filters sockets by address and port, not host name: a non-empty `network.allow`
//!   or `allow_local_binding` is refused, as on Linux.
//! - `network.mode = none`: only `AF_UNIX` sockets, which connect and bind only inside write
//!   trees (`unix_sockets = confined`) or anywhere (`unfiltered`). `network.mode = unfiltered`
//!   opens IP sockets only; `unix_sockets` alone decides UNIX sockets in either mode.
//! - Denials are plain `subpath` rules. On a case-insensitive volume Seatbelt holds them for any
//!   spelling of the path, including a denied path that does not exist yet (measured end to end
//!   in tests/macos.rs), so no case-folding is needed here.
//! - A path or Mach name containing `"`, `\` or a control character is refused rather than
//!   escaped: SBPL is not API, so its string syntax is not something to rely on.
//! - Inherited file descriptors above 2 are marked close-on-exec before the policy is applied,
//!   because Seatbelt does not revoke descriptors opened before it.
//! - `ioctl(TIOCSTI)` is denied, so the session cannot push input into the caller's terminal.

use crate::linux::{Denied, Grant};
use crate::profile::{NetworkMode, Profile, Signals, UnixSockets, normalize, within};

use std::path::{Path, PathBuf};

/// The resolved grants and denials the policy is written from, and the optional grants that
/// were absent.
#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub read: Vec<Grant>,
    pub write: Vec<Grant>,
    /// The resolved `list` directories: listing only (REQ-ZW-046).
    pub list: Vec<Grant>,
    pub skipped: Vec<PathBuf>,
    pub deny_read: Vec<Denied>,
    pub deny_write: Vec<Denied>,
    /// Trees nothing may be executed or mapped executable from, resolved like the denials.
    pub noexec: Vec<Denied>,
    /// `protect:` entries with the directories pinned above each (REQ-ZW-039).
    pub protect: Vec<crate::protect::Protected>,
    /// The resolved `unix_socket_dirs`: with the per-session socket directory, the only places
    /// whose UNIX sockets the session may connect to (REQ-ZW-027).
    pub socket_dirs: Vec<Grant>,
}

/// What every confined process gets, whatever the profile says. Each entry is the minimum for
/// a process to start and use libSystem; the profile grants everything else.
pub const BASE: &str = r#";; ---- base: what a process needs to start ----
;; Children inherit the policy, so forking cannot escape it; shells and build tools fork.
(allow process-fork)
;; Signals and process info only within the confined tree (the caller is outside it).
(allow signal (target same-sandbox))
(allow process-info* (target same-sandbox))
;; libSystem, the Rust and Go runtimes and most tools read sysctls (hw.ncpu, kern.osversion).
;; Reading is not confined; writing is.
(allow sysctl-read)
;; dyld: system libraries and frameworks, the shared cache (in the OS cryptex on macOS 13 and
;; later, under /System/Library/dyld before), read and mapped executable.
(allow file-read* file-map-executable
  (subpath "/usr/lib")
  (subpath "/System/Library")
  (subpath "/System/Cryptexes/OS")
  (subpath "/System/Volumes/Preboot/Cryptexes/OS"))
;; Path resolution: dyld, realpath and getcwd stat and readlink every component of a path.
;; Metadata only (no content, no directory listing), as on Linux, where Landlock does not
;; restrict stat either. A deny_read takes it back for its tree.
(allow file-read-metadata file-test-existence)
;; dyld opens "/" as the root for its openat() calls and aborts the process without it
;; (Apple's dyld-support.sb allows the same). Lists the root directory, nothing beneath it.
(allow file-read* (literal "/"))
;; Local time: /etc/localtime links into the timezone database; without it time is UTC.
(allow file-read* (subpath "/private/var/db/timezone"))
;; Standard special files.
(allow file-read* file-write-data
  (literal "/dev/null")
  (literal "/dev/zero"))
(allow file-read*
  (literal "/dev/random")
  (literal "/dev/urandom"))
;; /dev/fd/N and /dev/stdin re-open descriptors the process already holds.
(allow file-read-data file-write-data (subpath "/dev/fd"))
;; The controlling terminal, and terminal ioctls (window size, raw mode) on the terminal the
;; session inherited. TIOCSTI is denied at the end of the policy.
(allow file-read* file-write-data file-ioctl (literal "/dev/tty"))
(allow file-ioctl (regex #"^/dev/ttys[0-9]+$"))
;; libnotify's shared page (time zone and other change notifications).
(allow ipc-posix-shm-read* (ipc-posix-name "apple.shm.notification_center"))
;; getpwuid/getgrgid and group membership (shells, git, ssh look up the user), notify(3).
(allow mach-lookup
  (global-name "com.apple.system.opendirectoryd.libinfo")
  (global-name "com.apple.system.opendirectoryd.membership")
  (global-name "com.apple.system.notification_center"))
"#;

/// Mach services the resolver needs, added when `network.mode = unfiltered`: getaddrinfo asks
/// mDNSResponder and reads the DNS configuration from configd.
pub const DNS_SERVICES: [&str; 3] = [
    "com.apple.dnssd.service",
    "com.apple.SystemConfiguration.DNSConfiguration",
    "com.apple.SystemConfiguration.configd",
];

/// `network.mode = unfiltered`: any socket may be created, and IP sockets may connect, accept
/// and bind anywhere. UNIX-socket connect and bind are not in these rules: `unix_sockets` alone
/// decides them, so `unfiltered` network does not unconfine them.
pub const UNFILTERED_IP: [&str; 4] = [
    "(allow system-socket)",
    "(allow network-outbound (remote ip))",
    "(allow network-inbound (local ip))",
    "(allow network-bind (local ip))",
];

const READ_OPS: &str = "file-read* file-test-existence process-exec file-map-executable";
const WRITE_OPS: &str =
    "file-read* file-test-existence file-write* process-exec file-map-executable";
/// A `deny_read` takes everything back: reading, executing, writing, and reaching or creating
/// a UNIX socket there (an agent socket in a secrets directory).
const DENY_READ_OPS: &str = "file-read* file-test-existence file-write* process-exec file-map-executable network-outbound network-bind";
/// A `deny_write` takes writing back, including creating a UNIX socket there.
const DENY_WRITE_OPS: &str = "file-write* network-bind";
/// A `noexec` tree: nothing executes from it, and no library or plugin there is mapped
/// executable.
const NOEXEC_OPS: &str = "process-exec file-map-executable";

/// Whether an access control list on `path` allows anybody anything (`trusted_links`).
#[cfg(target_os = "macos")]
pub fn acl_allows(path: &Path) -> bool {
    enforce::acl_allows(path)
}

/// Canonicalize the longest existing prefix of `p` and append the rest, so a symlink anywhere
/// above a not-yet-existing denied path is still seen (as `linux::plan` does).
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

/// Resolve granted paths: a missing `read`/`write` path refuses, a missing `*_if_present` path
/// is recorded in `skipped`.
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

/// A grant that resolves into a denied tree, unless it is a read the profile stated inside that
/// `deny_read`. A denied path inside a read-only grant is fine here: Seatbelt carves it out
/// (`carve_inside_write` refuses one inside a write grant).
fn grant_inside_deny(plan: &Plan) -> Option<String> {
    let refuse = |g: &Grant, field: &str, d: &Denied| {
        format!(
            "{}: {} resolves to {}, inside {field} {}; refusing",
            g.field,
            g.stated.display(),
            g.resolved.display(),
            d.stated.display()
        )
    };
    for d in &plan.deny_read {
        for g in plan.read.iter().chain(&plan.write) {
            let stated = g.field.starts_with("read")
                && within(&g.stated, &d.stated)
                && !within(&d.stated, &g.stated);
            if within(&g.resolved, &d.resolved) && !stated {
                return Some(refuse(g, "deny_read", d));
            }
        }
    }
    for d in &plan.deny_write {
        for g in &plan.write {
            if within(&g.resolved, &d.resolved) {
                return Some(refuse(g, "deny_write", d));
            }
        }
    }
    None
}

/// A carve-out (deny_read, deny_write, noexec) strictly inside a write grant. Seatbelt matches
/// paths, and the session can change which path a file has there: rename a directory above the
/// carve-out, or hard-link a file out of it, and the rule no longer matches. Refused, as on
/// Linux. Inside a read-only grant the session can do neither, so carve-outs stay enforceable.
fn carve_inside_write(plan: &Plan) -> Option<String> {
    for (field, denied) in [
        ("deny_read", &plan.deny_read),
        ("deny_write", &plan.deny_write),
        ("noexec", &plan.noexec),
    ] {
        for d in denied {
            for g in &plan.write {
                if within(&d.resolved, &g.resolved) && !within(&g.resolved, &d.resolved) {
                    return Some(format!(
                        "{field}: {} lies inside {} {}, which the session can write: it could \
                         rename a directory above it or hard-link a file out of it, and Seatbelt \
                         matches paths; refusing",
                        d.stated.display(),
                        g.field,
                        g.stated.display()
                    ));
                }
            }
        }
    }
    None
}

/// Resolve the profile's paths and refuse what Seatbelt cannot enforce as written.
pub fn plan(p: &Profile) -> Result<Plan, String> {
    p.limits.refuse_session_wide(
        "macOS has no per-session process or memory limit: RLIMIT_NPROC counts every process of \
         the user, and setrlimit refuses RLIMIT_AS and RLIMIT_DATA (EINVAL)",
    )?;
    // network.allow (REQ-ZW-054, owner decision zwinger-embed): run serves the proxy outside
    // the session, and Seatbelt lets the session reach only that proxy's loopback port.
    if !p.network.allow.is_empty() && p.network.unix_sockets == UnixSockets::Unfiltered {
        return Err(
            "network.allow with unix_sockets = unfiltered: a UNIX socket to a service outside \
             the session could reach the network around the proxy; refusing"
                .into(),
        );
    }
    if p.network.allow_local_binding {
        return Err(
            "network.allow_local_binding: the macOS backend does not confine binds to \
             loopback yet; refusing rather than allowing all binds"
                .into(),
        );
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
    let mut no_skips = Vec::new();
    let socket_dirs = grants(
        p.unix_socket_dirs.iter().map(|d| ("unix_socket_dirs", d)),
        &mut no_skips,
    )?;
    let denied = |stated: &[PathBuf]| -> Vec<Denied> {
        stated
            .iter()
            .map(|d| Denied {
                stated: d.clone(),
                resolved: resolve(d),
            })
            .collect()
    };
    let deny_read = denied(&p.deny_read);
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
    let protect = crate::protect::plan(
        &p.protect,
        &write
            .iter()
            .map(|g| (g.stated.clone(), g.resolved.clone()))
            .collect::<Vec<_>>(),
    )?;
    let plan = Plan {
        read,
        write,
        list,
        skipped,
        deny_read,
        deny_write: denied(&p.deny_write),
        noexec: denied(&p.noexec),
        protect,
        socket_dirs,
    };
    if let Some(e) = grant_inside_deny(&plan).or_else(|| carve_inside_write(&plan)) {
        return Err(e);
    }
    let grants = [&plan.read, &plan.write, &plan.list, &plan.socket_dirs];
    let grants = grants.into_iter().flatten();
    let denials = [
        ("deny_read", &plan.deny_read),
        ("deny_write", &plan.deny_write),
        ("noexec", &plan.noexec),
    ];
    let denials = denials
        .into_iter()
        .flat_map(|(f, ds)| ds.iter().map(move |d| (f, d)));
    let protects = plan.protect.iter();
    let protects = protects.map(|r| ("protect", r.stated.as_path(), r.resolved.as_path()));
    let used = grants
        .map(|g| (g.field, g.stated.as_path(), g.resolved.as_path()))
        .chain(denials.map(|(f, d)| (f, d.stated.as_path(), d.resolved.as_path())))
        .chain(protects);
    crate::profile::confirm_links(p, used)?;
    Ok(plan)
}

/// `s` as an SBPL string literal. A `"`, a `\` or a control character is refused, not escaped.
pub fn quote(field: &str, s: &str) -> Result<String, String> {
    if s.contains(['"', '\\']) || s.contains(char::is_control) {
        return Err(format!(
            "{field}: {s:?} contains '\"', '\\' or a control character, which the macOS backend \
             does not write into a Seatbelt policy; refusing"
        ));
    }
    Ok(format!("\"{s}\""))
}

/// Seatbelt rules for the per-session socket directory (`q` already quoted). bind() needs
/// file-write-create, so creating and unlinking are allowed for sockets only: no regular file,
/// directory or hard link can be made here. Seatbelt checks a rename's target as the same
/// file-write-create, so a socket already in a write tree can be renamed in (measured in
/// tests/macos_sockdir.rs; documented in docs/profile.md). The directory lies outside every
/// write grant, so no broader rule allows anything else here.
pub fn session_socket_rules(q: &str) -> String {
    format!(
        "(allow file-read* network-bind network-outbound (subpath {q})) ; per-session socket directory\n\
         (allow file-write-create file-write-unlink (require-all (subpath {q}) (vnode-type SOCKET))) ; its sockets\n"
    )
}

fn quote_path(field: &str, p: &Path) -> Result<String, String> {
    let s = p
        .to_str()
        .ok_or_else(|| format!("{field}: {} is not valid UTF-8; refusing", p.display()))?;
    quote(field, s)
}

/// The SBPL policy for `p` as planned: `(deny default)`, the base, the grants, the network,
/// then the carve-outs (Seatbelt applies the last matching rule). Without a per-session socket
/// directory: what `check` shows.
pub fn policy(p: &Profile, plan: &Plan) -> Result<String, String> {
    policy_with_session(p, plan, None, None)
}

/// `policy`, plus the per-session socket directory `run` creates (ZWINGER_SOCKET_DIR) and the
/// loopback port of the proxy `run` serves for `network.allow` (`egress`). Without `egress`,
/// a profile with `network.allow` gets no route at all: that is what `check` shows, and
/// `confine` refuses it.
pub fn policy_with_session(
    p: &Profile,
    plan: &Plan,
    session_sockets: Option<&Path>,
    egress: Option<u16>,
) -> Result<String, String> {
    let mut s = String::from("(version 1)\n(deny default)\n");
    s += BASE;
    if p.signals == Signals::OwnProcess {
        // The last matching rule wins: this takes back BASE's same-sandbox signal rule.
        s += ";; ---- signals: the process itself only (REQ-ZW-049) ----\n";
        s += "(deny signal)\n(allow signal (target self))\n";
    }

    s += ";; ---- grants ----\n";
    for (grants, ops) in [(&plan.read, READ_OPS), (&plan.write, WRITE_OPS)] {
        for g in grants {
            let q = quote_path(g.field, &g.resolved)?;
            s += &format!(
                "(allow {ops} (subpath {q})) ; {} {}\n",
                g.field,
                quote_path(g.field, &g.stated)?
            );
        }
    }
    // Listing only (REQ-ZW-046): reading a directory's entries, for directories, nothing else.
    for g in &plan.list {
        let q = quote_path(g.field, &g.resolved)?;
        s += &format!(
            "(allow file-read-data (require-all (subpath {q}) (vnode-type DIRECTORY))) ; list {}\n",
            quote_path(g.field, &g.stated)?
        );
    }

    for m in &p.mach_lookup {
        s += &format!(
            "(allow mach-lookup (global-name {})) ; mach_lookup\n",
            quote("mach_lookup", m)?
        );
    }

    s += ";; ---- network ----\n";
    match p.network.mode {
        NetworkMode::None => {
            s += "(allow system-socket (socket-domain AF_UNIX))\n";
            let mut ports = p.network.allow_loopback_ports.clone();
            if let Some(port) = egress.filter(|_| !p.network.allow.is_empty()) {
                ports.push(port);
            }
            s += &loopback_rules(&ports);
        }
        NetworkMode::Unfiltered => {
            // IP only: a UNIX socket's connect and bind stay governed by unix_sockets below.
            s += &UNFILTERED_IP.join("\n");
            s += "\n";
            for m in DNS_SERVICES {
                s += &format!("(allow mach-lookup (global-name {m:?})) ; resolver\n");
            }
        }
    }
    match p.network.unix_sockets {
        UnixSockets::Confined => {
            // Sockets may be created in write trees, but connected to only in the socket
            // directories (REQ-ZW-027).
            for g in &plan.write {
                let q = quote_path(g.field, &g.resolved)?;
                s += &format!("(allow network-bind (subpath {q})) ; unix sockets: bind\n");
            }
            if let Some(dir) = session_sockets {
                let q = quote_path("socket directory", dir)?;
                s += &session_socket_rules(&q);
            }
            for d in &plan.socket_dirs {
                let q = quote_path(d.field, &d.resolved)?;
                s += &format!("(allow network-outbound (subpath {q})) ; unix_socket_dirs\n");
            }
        }
        UnixSockets::Unfiltered => {
            s += "(allow network-outbound network-bind (subpath \"/\")) ; unix_sockets = unfiltered\n";
        }
    }

    s += ";; ---- carve-outs (after the grants: the last matching rule applies) ----\n";
    for (denied, field, ops) in [
        (&plan.deny_read, "deny_read", DENY_READ_OPS),
        (&plan.deny_write, "deny_write", DENY_WRITE_OPS),
    ] {
        for d in denied {
            let q = quote_path(field, &d.resolved)?;
            s += &format!(
                "(deny {ops} (subpath {q})) ; {field} {}\n",
                quote_path(field, &d.stated)?
            );
        }
    }
    // A read stated inside a deny_read is an exception to it (one public key in a secrets
    // directory): allowed again, after the denial. `plan` refused any other grant in there.
    for g in &plan.read {
        if plan
            .deny_read
            .iter()
            .any(|d| within(&g.resolved, &d.resolved))
        {
            let q = quote_path(g.field, &g.resolved)?;
            s += &format!(
                "(allow {READ_OPS} (subpath {q})) ; exception: {} {}\n",
                g.field,
                quote_path(g.field, &g.stated)?
            );
        }
    }
    // A denial inside a read exception (deny_read /h/.ssh, read /h/.ssh/keys, deny_read
    // /h/.ssh/keys/secret) is emitted again after the exceptions: otherwise the exception, the
    // later rule, would re-open the inner denied tree.
    let exceptions: Vec<&Grant> = plan
        .read
        .iter()
        .filter(|g| {
            plan.deny_read
                .iter()
                .any(|d| within(&g.resolved, &d.resolved))
        })
        .collect();
    for (denied, field, ops) in [
        (&plan.deny_read, "deny_read", DENY_READ_OPS),
        (&plan.deny_write, "deny_write", DENY_WRITE_OPS),
    ] {
        for d in denied {
            if exceptions.iter().any(|g| within(&d.resolved, &g.resolved)) {
                let q = quote_path(field, &d.resolved)?;
                s += &format!(
                    "(deny {ops} (subpath {q})) ; {field} {}, inside a read exception\n",
                    quote_path(field, &d.stated)?
                );
            }
        }
    }
    // noexec after every grant and exception, so nothing re-allows exec there. Seatbelt can
    // take exec out of a granted tree, so unlike Landlock nothing needs refusing.
    for d in &plan.noexec {
        let q = quote_path("noexec", &d.resolved)?;
        s += &format!(
            "(deny {NOEXEC_OPS} (subpath {q})) ; noexec {}\n",
            quote_path("noexec", &d.stated)?
        );
    }
    // protect: (REQ-ZW-039), after every grant and exception so nothing re-allows writing.
    // The path: no write, create, rename, removal or hard link out. Each directory between the
    // write root and the path: nothing on the directory node itself (rename, removal, mode),
    // so the protected tree cannot be moved aside and replaced. tests/macos.rs measures each.
    for pr in &plan.protect {
        let q = quote_path("protect", &pr.resolved)?;
        let stated = quote_path("protect", &pr.stated)?;
        s += &format!("(deny {DENY_WRITE_OPS} file-link (subpath {q})) ; protect {stated}\n");
        for a in &pr.pinned {
            let qa = quote_path("protect", a)?;
            s += &format!("(deny file-write* (literal {qa})) ; protect {stated}: pinned\n");
        }
    }
    // Write roots (DD-ZW-037): nothing on a root directory's own node. Its subpath grant covers
    // the node, so without this the session could move the root aside and leave a symlink
    // that the next run would resolve and grant. Files and directories inside stay writable.
    // A file root: its data stays writable, but it cannot be unlinked, renamed over or
    // re-created as a link (Seatbelt checks a rename's target as file-write-create). An atomic
    // save onto a file write root is therefore refused. Devices are left alone.
    for g in &plan.write {
        let q = quote_path(g.field, &g.resolved)?;
        if g.resolved.is_dir() {
            s += &format!(
                "(deny file-write* (literal {q})) ; {} root pinned\n",
                g.field
            );
        } else if g.resolved.is_file() {
            s += &format!(
                "(deny file-write-create file-write-unlink (literal {q})) ; {} file root pinned\n",
                g.field
            );
        }
    }
    // Last, so no grant re-allows it: pushing input into the inherited terminal would run
    // commands in the caller's unconfined shell after the session exits.
    s += "(deny file-ioctl (ioctl-command TIOCSTI))\n";
    Ok(s)
}

/// Everything `confine` decides before it changes the process: the plan and the policy.
/// `zwinger check` runs it, so `check` refuses whatever `run` would refuse.
pub fn preflight(p: &Profile) -> Result<(Plan, String), String> {
    let plan = plan(p)?;
    let policy = policy(p, &plan)?;
    Ok((plan, policy))
}

/// The plan as `ZWINGER_GRANTS` carries it, with every path as the policy resolved it.
pub fn session_grants(plan: &Plan) -> crate::grants::Grants {
    let resolved = |v: &[Denied]| v.iter().map(|d| d.resolved.clone()).collect();
    crate::grants::Grants {
        read: plan.read.iter().map(|g| g.resolved.clone()).collect(),
        write: plan.write.iter().map(|g| g.resolved.clone()).collect(),
        deny_read: resolved(&plan.deny_read),
        deny_write: resolved(&plan.deny_write)
            .into_iter()
            .chain(plan.protect.iter().map(|p| p.resolved.clone()))
            .collect(),
        noexec: resolved(&plan.noexec),
        exec: Vec::new(),
    }
}

/// What the profile leaves unconfined, for the startup line.
pub fn not_enforced(p: &Profile) -> Vec<&'static str> {
    let mut gaps = Vec::new();
    if p.network.mode == NetworkMode::Unfiltered {
        gaps.push("network (mode = unfiltered)");
    }
    if p.network.unix_sockets == UnixSockets::Unfiltered {
        gaps.push("unix socket connections (unix_sockets = unfiltered)");
    } else if p.writes().next().is_some() {
        // Seatbelt checks a rename's target as file-write-create, which bind() needs in the
        // session socket directory (session_socket_rules; tests/macos_sockdir.rs).
        gaps.push("unix sockets renamed from a write tree into the session socket directory");
    }
    if p.signals == Signals::OwnProcess {
        // Seatbelt's (target self) also matched the process's own children on the macOS runner:
        // signal 0 and SIGTERM to a forked child both succeeded (tests/macos.rs).
        gaps.push("signals to the process's own children (signals = self)");
        // The sweeper runs in the session's sandbox, so it is held to signals: self as well.
        gaps.push("ending processes the session leaves running (signals = self)");
    }
    gaps
}

/// Rules for `network.allow_loopback_ports`: IPv4 and IPv6 TCP sockets, connecting only to this
/// host on the listed ports. Seatbelt's `localhost` matches this host's own addresses, not only
/// loopback (measured in tests/macos.rs).
pub fn loopback_rules(ports: &[u16]) -> String {
    if ports.is_empty() {
        return String::new();
    }
    let mut s = String::from(
        "(allow system-socket (socket-domain AF_INET) (socket-type SOCK_STREAM))\n\
         (allow system-socket (socket-domain AF_INET6) (socket-type SOCK_STREAM))\n",
    );
    for p in ports {
        s += &format!(
            "(allow network-outbound (remote tcp \"localhost:{p}\")) ; allow_loopback_ports\n"
        );
    }
    s
}

/// `check --require` on the macOS plan: grants, the `deny_read` trees and the read exceptions
/// inside them, and `protect`, decided as the policy's rule order decides them
/// (`profile::decide`).
pub fn require(
    plan: &Plan,
    access: crate::profile::Access,
    path: &Path,
) -> crate::profile::Verdict {
    use crate::profile::Rule;
    fn grants(gs: &[Grant]) -> Vec<Rule<'_>> {
        gs.iter()
            .map(|g| Rule {
                field: g.field,
                stated: &g.stated,
                resolved: &g.resolved,
            })
            .collect()
    }
    let deny_read: Vec<Rule> = plan
        .deny_read
        .iter()
        .map(|d| Rule {
            field: "deny_read",
            stated: &d.stated,
            resolved: &d.resolved,
        })
        .collect();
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
        &grants(&plan.read),
        &grants(&plan.write),
        &deny_read,
        &protect,
    )
}

/// The single startup line written to stderr.
pub fn summary(p: &Profile, plan: &Plan) -> String {
    summary_with(p, plan, None)
}

/// `summary`, naming the proxy's port when `run` serves one (`egress`).
pub fn summary_with(p: &Profile, plan: &Plan, egress: Option<u16>) -> String {
    let network = match p.network.mode {
        NetworkMode::None if !p.network.allow.is_empty() => {
            let via = match egress {
                Some(port) => format!("through the proxy on 127.0.0.1:{port}"),
                None => "through a proxy run serves".to_string(),
            };
            let mut n = format!("{} host(s) {via}", p.network.allow.len());
            if !p.network.allow_loopback_ports.is_empty() {
                let ports: Vec<String> = p
                    .network
                    .allow_loopback_ports
                    .iter()
                    .map(u16::to_string)
                    .collect();
                n += &format!(", loopback ports {}", ports.join(", "));
            }
            n
        }
        NetworkMode::None => {
            if p.network.allow_loopback_ports.is_empty() {
                "none".to_string()
            } else {
                let ports: Vec<String> = p
                    .network
                    .allow_loopback_ports
                    .iter()
                    .map(u16::to_string)
                    .collect();
                format!("none except loopback ports {}", ports.join(", "))
            }
        }
        NetworkMode::Unfiltered => "unfiltered".to_string(),
    };
    let unix = match p.network.unix_sockets {
        UnixSockets::Confined => "confined to socket directories",
        UnixSockets::Unfiltered => "unfiltered",
    };
    let mut s = format!(
        "zwinger: {} confined: seatbelt; {} read, {} write grants",
        p.name,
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
    s += &format!(
        "; {} deny_read, {} deny_write",
        plan.deny_read.len(),
        plan.deny_write.len()
    );
    if !plan.noexec.is_empty() {
        s += &format!(", {} noexec", plan.noexec.len());
    }
    s += &format!("; network: {network}; unix sockets: {unix}");
    let gaps = not_enforced(p);
    if !gaps.is_empty() {
        s += &format!("; not enforced: {}", gaps.join(", "));
    }
    s
}

/// Confine the calling process to `p`. On success every later `exec` runs confined.
#[cfg(target_os = "macos")]
pub fn confine(p: &Profile, session_sockets: &Path, egress: Option<u16>) -> Result<Plan, String> {
    if !p.network.allow.is_empty() && egress.is_none() {
        return Err("network.allow: no proxy is serving the session; refusing".into());
    }
    let (plan, _) = preflight(p)?;
    let policy = policy_with_session(p, &plan, Some(session_sockets), egress)?;
    enforce::close_inherited_on_exec()?;
    // No core file (REQ-ZW-052): soft and hard limit 0, kept across exec.
    enforce::core_limit_zero()?;
    for (r, v) in p.limits.rlimits() {
        enforce::set_limit(r, v)?;
    }
    enforce::apply(&policy)?;
    Ok(plan)
}

/// The macOS-only half: the calls into libSystem, and the only unsafe code in the macOS backend
/// (docs/trusted-base.md).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod enforce {
    use crate::linux::Outcome;
    use std::ffi::{CStr, CString, c_char};

    // libsandbox, re-exported by libSystem (sandbox.h). Deprecated since macOS 10.8, still
    // shipped and used by sandbox-exec.
    unsafe extern "C" {
        fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> i32;
        fn sandbox_free_error(errorbuf: *mut c_char);
        fn acl_get_link_np(path: *const c_char, kind: libc::c_int) -> *mut libc::c_void;
        fn acl_get_entry(
            acl: *mut libc::c_void,
            which: libc::c_int,
            entry: *mut *mut libc::c_void,
        ) -> i32;
        fn acl_get_tag_type(entry: *mut libc::c_void, tag: *mut libc::c_int) -> i32;
        fn acl_free(acl: *mut libc::c_void) -> i32;
    }

    /// Whether `path` has an access control list that allows anybody anything. One that cannot
    /// be read counts as allowing; entries that only deny do not.
    pub fn acl_allows(path: &std::path::Path) -> bool {
        use std::os::unix::ffi::OsStrExt;
        // sys/acl.h: acl_type_t, acl_entry_id_t and acl_tag_t.
        const ACL_TYPE_EXTENDED: libc::c_int = 0x100;
        const ACL_FIRST_ENTRY: libc::c_int = 0;
        const ACL_NEXT_ENTRY: libc::c_int = -1;
        const ACL_EXTENDED_DENY: libc::c_int = 2;
        let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
            return true;
        };
        // SAFETY: c is a live NUL-terminated string; the list returned is freed below.
        let acl = unsafe { acl_get_link_np(c.as_ptr(), ACL_TYPE_EXTENDED) };
        if acl.is_null() {
            // ENOENT: the path has no list (a path that does not exist was refused before).
            return std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT);
        }
        let mut allows = false;
        let mut which = ACL_FIRST_ENTRY;
        loop {
            let mut entry = std::ptr::null_mut();
            // SAFETY: acl is live and entry a valid out pointer. After the last entry it
            // returns -1.
            if unsafe { acl_get_entry(acl, which, &raw mut entry) } != 0 {
                break;
            }
            which = ACL_NEXT_ENTRY;
            let mut tag = 0;
            // SAFETY: entry belongs to the live list; tag is a valid out pointer.
            let rc = unsafe { acl_get_tag_type(entry, &raw mut tag) };
            allows |= rc != 0 || tag != ACL_EXTENDED_DENY;
        }
        // SAFETY: acl came from acl_get_link_np and is not used again.
        unsafe { acl_free(acl) };
        allows
    }

    /// Apply `policy` (SBPL source: flags 0, not a named profile) to this process.
    pub fn apply(policy: &str) -> Result<(), String> {
        let src = CString::new(policy).map_err(|_| "policy contains NUL; refusing".to_string())?;
        let mut err: *mut c_char = std::ptr::null_mut();
        // SAFETY: src is a live NUL-terminated string; err is a valid out pointer, and an error
        // string sandbox_init returns is read once and freed with sandbox_free_error.
        let rc = unsafe { sandbox_init(src.as_ptr(), 0, &mut err) };
        if rc == 0 {
            return Ok(());
        }
        let why = if err.is_null() {
            std::io::Error::last_os_error().to_string()
        } else {
            // SAFETY: non-null err is a NUL-terminated string owned by libsandbox.
            let s = unsafe { CStr::from_ptr(err) }
                .to_string_lossy()
                .into_owned();
            unsafe { sandbox_free_error(err) };
            s
        };
        Err(format!("sandbox_init: {}; refusing", why.trim_end()))
    }

    /// RLIMIT_CORE to 0, soft and hard: no core file, and an unprivileged process cannot raise a
    /// hard limit again.
    pub fn core_limit_zero() -> Result<(), String> {
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: setrlimit reads one struct owned by this frame.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) } != 0 {
            return Err(format!(
                "setrlimit(RLIMIT_CORE): {}; refusing",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    /// Lower `r` to `value`, soft and hard, so the command cannot raise it again (REQ-ZW-058). A
    /// hard limit already below `value` is kept.
    pub fn set_limit(r: crate::profile::Rlimit, value: u64) -> Result<(), String> {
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

    /// fork(2). Called while the process has one thread, before the proxy's threads start.
    pub fn fork() -> Result<Option<i32>, String> {
        // SAFETY: fork takes no arguments; the caller is single-threaded, so the child holds no
        // lock another thread owned.
        match unsafe { libc::fork() } {
            -1 => Err(format!(
                "fork: {}; refusing",
                std::io::Error::last_os_error()
            )),
            0 => Ok(None),
            pid => Ok(Some(pid)),
        }
    }

    /// What waitpid says about this process's child `pid`: `None` when it has not changed yet.
    fn poll_child(pid: i32, flags: i32) -> Result<Option<Change>, String> {
        let mut status = 0;
        loop {
            // SAFETY: waitpid writes one int owned by this frame.
            let rc = unsafe { libc::waitpid(pid, &mut status, flags) };
            if rc == pid {
                return Ok(Some(if libc::WIFEXITED(status) {
                    Change::Ended(Outcome::Exited(libc::WEXITSTATUS(status)))
                } else if libc::WIFSIGNALED(status) {
                    Change::Ended(Outcome::Signalled(libc::WTERMSIG(status)))
                } else {
                    Change::Stopped
                }));
            }
            if rc == 0 {
                return Ok(None);
            }
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(format!("waitpid: {e}"));
            }
        }
    }

    enum Change {
        Ended(Outcome),
        Stopped,
    }

    /// Wait for `pid` to end.
    fn wait(pid: i32) -> Result<Outcome, String> {
        loop {
            if let Some(Change::Ended(o)) = poll_child(pid, 0)? {
                return Ok(o);
            }
        }
    }

    /// What the supervisor learned about the sweeper.
    pub enum Watch {
        /// Nothing new.
        On,
        /// It runs, with this PID: watch that as well.
        Pid(i32),
        /// It is gone, or the session interfered with it.
        Lost,
    }

    /// One event the supervisor waits for.
    fn event(ident: usize, filter: i16, fflags: u32) -> libc::kevent {
        libc::kevent {
            ident,
            filter,
            flags: libc::EV_ADD | libc::EV_CLEAR,
            fflags,
            data: 0,
            udata: std::ptr::null_mut(),
        }
    }

    /// Register `e` with the kqueue `kq`.
    fn register(kq: i32, e: libc::kevent) -> bool {
        // SAFETY: kevent reads one event owned by this frame.
        let rc = unsafe { libc::kevent(kq, &e, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
        rc == 0
    }

    /// Whether this process is in the foreground of a terminal, so that someone can continue it.
    fn in_foreground() -> bool {
        // SAFETY: plain syscalls on integers.
        unsafe { (0..3).any(|fd| libc::tcgetpgrp(fd) == libc::getpgrp()) }
    }

    /// Wait for the session `pid` to end. With `follow_stops`, when `pid` stops in the
    /// foreground of a terminal, stop this process too and continue `pid` when this process is
    /// continued, so a shell's job control (Ctrl-Z, fg) works on the session as if it were the
    /// shell's own child. Elsewhere a stopped session must not stop its supervisor.
    ///
    /// Meanwhile `check` is called whenever the sweeper wrote or closed its pipe `answers`, and
    /// (true) every `PING`. Nobody has reason to signal the sweeper, so any signal sent to it
    /// counts as interference. When the sweeper is lost the session is killed: without it,
    /// nothing would end the session if this process were killed.
    pub fn wait_watched(
        pid: i32,
        follow_stops: bool,
        answers: Option<i32>,
        check: &mut dyn FnMut(bool) -> Watch,
    ) -> Result<Outcome, String> {
        let Some(answers) = answers else {
            return wait(pid);
        };
        let kill_session = || {
            eprintln!(
                "zwinger: the session signalled the process that ends what it leaves, or that \
                 process failed; ending the session"
            );
            // SAFETY: a plain syscall; pid is this process's unreaped child, so the number
            // cannot name another process.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        };
        // SAFETY: kqueue takes no arguments.
        let kq = unsafe { libc::kqueue() };
        // SIGCHLD keeps its default action (ignored); kqueue still reports it, from here on.
        // So a change between waitpid and kevent below is not missed.
        if kq < 0
            || !register(kq, event(libc::SIGCHLD as usize, libc::EVFILT_SIGNAL, 0))
            || !register(kq, event(answers as usize, libc::EVFILT_READ, 0))
        {
            let e = format!("kqueue: {}", std::io::Error::last_os_error());
            kill_session();
            let _ = wait(pid);
            return Err(e);
        }
        // SAFETY: kq is a descriptor this function opened and nothing else uses.
        let owned = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(kq) };
        let mut look = |ping: bool| -> bool {
            match check(ping) {
                Watch::On => true,
                Watch::Lost => false,
                Watch::Pid(sweeper) => {
                    // Asked after the watch is set: had the sweeper been stopped or gone
                    // before, it does not answer.
                    register(
                        kq,
                        event(
                            sweeper as usize,
                            libc::EVFILT_PROC,
                            libc::NOTE_EXIT | libc::NOTE_SIGNAL,
                        ),
                    ) && matches!(check(true), Watch::On)
                }
            }
        };
        let flags = libc::WNOHANG | if follow_stops { libc::WUNTRACED } else { 0 };
        let mut watching = true;
        let mut pinged = std::time::Instant::now();
        loop {
            match poll_child(pid, flags)? {
                Some(Change::Ended(o)) => {
                    drop(owned);
                    return Ok(o);
                }
                Some(Change::Stopped) => {
                    if in_foreground() {
                        // SAFETY: a plain syscall on this process.
                        unsafe { libc::kill(libc::getpid(), libc::SIGSTOP) };
                        if watching && !look(true) {
                            watching = false;
                            kill_session();
                        }
                        // SAFETY: as in kill_session.
                        unsafe { libc::kill(pid, libc::SIGCONT) };
                    }
                    continue;
                }
                None => {}
            }
            let wait = libc::timespec {
                tv_sec: PING.as_secs() as libc::time_t,
                tv_nsec: 0,
            };
            let mut got = event(0, 0, 0);
            // SAFETY: kevent writes at most one event owned by this frame.
            let n = unsafe { libc::kevent(kq, std::ptr::null(), 0, &mut got, 1, &wait) };
            let ping = pinged.elapsed() >= PING;
            if ping {
                pinged = std::time::Instant::now();
            }
            let fine = match got.filter {
                libc::EVFILT_PROC if n == 1 => false,
                libc::EVFILT_READ if n == 1 => look(false),
                _ => !ping || look(true),
            };
            if watching && !fine {
                watching = false;
                kill_session();
            }
        }
    }

    /// How often the supervisor also asks the sweeper whether it still answers, and how long it
    /// waits for the answer. Signals sent to the sweeper are reported at once without this.
    const PING: std::time::Duration = std::time::Duration::from_secs(5);
    const PONG: std::time::Duration = std::time::Duration::from_secs(10);

    /// Supervisor: continue the sweeper, if the session stopped it.
    pub fn resume(sweeper: i32) {
        // SAFETY: a plain syscall; SIGCONT does nothing to a process that is not stopped.
        unsafe { libc::kill(sweeper, libc::SIGCONT) };
    }

    /// Supervisor: whether the sweeper answers an order that names no process.
    pub fn ping(orders: i32, answers: i32) -> bool {
        order(orders, answers, &[0], std::time::Instant::now() + PONG).is_some()
    }

    /// Ignore the signals a terminal sends its foreground group, so this process outlives the
    /// session and reports how it ended. `stop` also ignores SIGTSTP, for the process serving
    /// the proxy.
    pub fn ignore_terminal_signals(stop: bool) {
        for sig in [libc::SIGINT, libc::SIGQUIT, libc::SIGTSTP] {
            if sig == libc::SIGTSTP && !stop {
                continue;
            }
            // SAFETY: SIG_IGN installs no handler code.
            unsafe { libc::signal(sig, libc::SIG_IGN) };
        }
    }

    /// The session's PID, for the SIGTERM handler.
    static SESSION: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

    extern "C" fn pass_on(sig: libc::c_int) {
        let pid = SESSION.load(std::sync::atomic::Ordering::Relaxed);
        if pid > 1 {
            // SAFETY: kill(2) is async-signal-safe.
            unsafe { libc::kill(pid, sig) };
        }
    }

    /// Send SIGTERM that reaches this process on to `child`; 0 stops sending it on, once
    /// `child` is reaped and its number may name another process.
    pub fn forward_termination(child: i32) {
        SESSION.store(child, std::sync::atomic::Ordering::Relaxed);
        // SAFETY: pass_on only loads an atomic and calls kill(2), both async-signal-safe.
        unsafe {
            libc::signal(
                libc::SIGTERM,
                pass_on as extern "C" fn(libc::c_int) as libc::sighandler_t,
            )
        };
    }

    /// In the confined session process, before it execs: fork the sweeper (zwinger#120), which
    /// inherits the session's sandbox and so can signal the session's processes and no others.
    /// It is orphaned at once, so the command finds no child it did not start. Refused unless
    /// the sandbox already keeps this process from signalling `supervisor`, which is outside
    /// it: a sweeper that could would kill the user's other processes.
    pub fn fork_sweeper(supervisor: i32, orders: i32, answers: i32) -> Result<(), String> {
        let last = std::io::Error::last_os_error;
        // SAFETY: signal 0 sends nothing.
        let rc = unsafe { libc::kill(supervisor, 0) };
        if rc == 0 || last().raw_os_error() != Some(libc::EPERM) {
            return Err(
                "the sandbox does not scope signals to the session, so what it leaves cannot \
                 be ended; refusing"
                    .into(),
            );
        }
        // SAFETY: the process has one thread, so each child's copy of the heap is consistent;
        // every child path ends in _exit.
        unsafe {
            match libc::fork() {
                -1 => Err(format!("fork: {}; refusing", last())),
                0 => {
                    // Out of the terminal's foreground group: Ctrl-C must not end the sweeper.
                    libc::setsid();
                    match libc::fork() {
                        -1 => libc::_exit(1),
                        0 => {
                            sweeper(orders, answers);
                            libc::_exit(0)
                        }
                        // Before the session goes on, so before any command runs.
                        pid => {
                            let told = send(answers, &[pid], None).is_some();
                            libc::_exit(i32::from(!told))
                        }
                    }
                }
                pid => match wait(pid) {
                    Ok(Outcome::Exited(0)) => Ok(()),
                    _ => Err("the sweeper could not be started; refusing".into()),
                },
            }
        }
    }

    /// The sweeper: for each order, a list of PIDs, SIGKILL each and answer which accepted it.
    /// An empty list ends it. End-of-file is the supervisor's death: then end the session.
    fn sweeper(orders: i32, answers: i32) {
        // Hold nothing of the caller's open: it may wait for end-of-file on run's output.
        for fd in 0..OPEN_MAX {
            if fd != orders && fd != answers {
                // SAFETY: this process uses no descriptor but the two kept.
                unsafe { libc::close(fd) };
            }
        }
        // SAFETY: getpid takes no arguments.
        let me = unsafe { libc::getpid() };
        while let Some(pids) = recv(orders, None) {
            if pids.is_empty() {
                return;
            }
            let mut reply = vec![0];
            for p in pids {
                if p <= 1 || p == me {
                    continue;
                }
                // SAFETY: the sandbox refuses (EPERM) every process outside the session, as
                // fork_sweeper checked.
                if unsafe { libc::kill(p, libc::SIGKILL) } == 0 {
                    reply.push(p);
                } else if std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                    reply[0] = 1;
                }
            }
            if send(answers, &reply, None).is_none() {
                break;
            }
        }
        // No supervisor to list processes: try every PID until two passes in a row find none
        // that accepts the signal and is not a zombie. The time limit is for a zombie the
        // sandbox does not let this process recognise and whose parent never reaps it.
        let (mut clean, mut passes) = (0, 0u32);
        let until = std::time::Instant::now() + std::time::Duration::from_secs(600);
        while clean < 2 && std::time::Instant::now() < until {
            let mut found = false;
            for p in 2..=PID_MAX {
                // SAFETY: as above.
                if p != me && !is_zombie(p) && unsafe { libc::kill(p, libc::SIGKILL) } == 0 {
                    found = true;
                }
            }
            clean = if found { 0 } else { clean + 1 };
            passes = passes.saturating_add(1);
            let pause = if passes < 50 { 20 } else { 1000 };
            std::thread::sleep(std::time::Duration::from_millis(pause));
        }
    }

    /// The most descriptors a process has by default (OPEN_MAX in sys/syslimits.h).
    const OPEN_MAX: i32 = 10_240;

    /// The largest PID (PID_MAX in xnu's bsd/sys/proc_internal.h).
    const PID_MAX: i32 = 99_999;

    /// Wait until `fd` is ready for `events`, or `deadline` has passed (false).
    fn ready(fd: i32, events: i16, deadline: Option<std::time::Instant>) -> bool {
        loop {
            let ms = match deadline {
                None => -1,
                Some(d) => {
                    let left = d.saturating_duration_since(std::time::Instant::now());
                    if left.is_zero() {
                        return false;
                    }
                    i32::try_from(left.as_millis()).unwrap_or(i32::MAX).max(1)
                }
            };
            let mut p = libc::pollfd {
                fd,
                events,
                revents: 0,
            };
            // SAFETY: poll reads and writes one pollfd owned by this frame.
            match unsafe { libc::poll(&mut p, 1, ms) } {
                1.. => return true,
                0 => {}
                _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {}
                _ => return false,
            }
        }
    }

    /// Write a length and that many integers to a pipe. `None` on error or past `deadline`.
    fn send(fd: i32, v: &[i32], deadline: Option<std::time::Instant>) -> Option<()> {
        let n = i32::try_from(v.len()).ok()?;
        let bytes: Vec<u8> = std::iter::once(&n)
            .chain(v)
            .flat_map(|x| x.to_ne_bytes())
            .collect();
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            if !ready(fd, libc::POLLOUT, deadline) {
                return None;
            }
            // At most PIPE_BUF: poll reports a pipe writable once that much fits.
            let len = rest.len().min(libc::PIPE_BUF);
            // SAFETY: write reads len bytes of a live slice.
            let rc = unsafe { libc::write(fd, rest.as_ptr().cast(), len) };
            match usize::try_from(rc) {
                Ok(n) => rest = &rest[n..],
                Err(_)
                    if std::io::Error::last_os_error().kind()
                        == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        Some(())
    }

    /// Read what `send` wrote. `None` on end-of-file, error or past `deadline`.
    fn recv(fd: i32, deadline: Option<std::time::Instant>) -> Option<Vec<i32>> {
        let n = usize::try_from(recv_ints(fd, 1, deadline)?[0]).ok()?;
        if n > PID_MAX as usize + 1 {
            return None;
        }
        recv_ints(fd, n, deadline)
    }

    fn recv_ints(fd: i32, n: usize, deadline: Option<std::time::Instant>) -> Option<Vec<i32>> {
        let mut buf = vec![0u8; n * 4];
        let mut got = 0;
        while got < buf.len() {
            if !ready(fd, libc::POLLIN, deadline) {
                return None;
            }
            let rest = &mut buf[got..];
            // SAFETY: read writes at most rest.len() bytes into a live slice.
            let rc = unsafe { libc::read(fd, rest.as_mut_ptr().cast(), rest.len()) };
            match usize::try_from(rc) {
                Ok(0) => return None,
                Ok(n) => got += n,
                Err(_)
                    if std::io::Error::last_os_error().kind()
                        == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        Some(
            buf.as_chunks::<4>()
                .0
                .iter()
                .map(|b| i32::from_ne_bytes(*b))
                .collect(),
        )
    }

    /// Supervisor: whether the sweeper closed its pipe, that is, died. Call only when no answer
    /// is due, so that nothing but end-of-file can make the pipe readable.
    pub fn closed(answers: i32) -> bool {
        ready(
            answers,
            libc::POLLIN,
            Some(std::time::Instant::now() + std::time::Duration::from_millis(1)),
        )
    }

    /// Supervisor: the sweeper's PID, which the session passes on before it runs a command, if
    /// it has. The sweeper holds the pipe open, so end-of-file may not come when the session
    /// died before; hence the time limit, which a written PID does not need.
    pub fn started(answers: i32) -> Option<i32> {
        let soon = std::time::Instant::now() + std::time::Duration::from_millis(100);
        recv(answers, Some(soon))?
            .first()
            .copied()
            .filter(|p| *p > 1)
    }

    /// Supervisor: order one pass over `pids` and take the sweeper's answer.
    pub fn order(
        orders: i32,
        answers: i32,
        pids: &[i32],
        deadline: std::time::Instant,
    ) -> Option<super::Pass> {
        send(orders, pids, Some(deadline))?;
        let reply = recv(answers, Some(deadline))?;
        let (vanished, answered) = reply.split_first()?;
        Some(super::Pass {
            answered: answered.to_vec(),
            vanished: *vanished != 0,
        })
    }

    /// Supervisor: tell the sweeper to leave.
    pub fn dismiss(orders: i32) {
        let soon = std::time::Instant::now() + std::time::Duration::from_secs(1);
        let _ = send(orders, &[], Some(soon));
    }

    /// Every PID, zombies included: one snapshot by the kernel. Not only this user's: a session
    /// run as root can change its UID.
    pub fn all_pids() -> Option<Vec<i32>> {
        /// sys/proc_info.h.
        const PROC_ALL_PIDS: u32 = 1;
        let mut buf = vec![0i32; PID_MAX as usize + 1];
        let size = i32::try_from(buf.len() * 4).ok()?;
        // SAFETY: proc_listpids writes at most size bytes into buf.
        let n = unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, buf.as_mut_ptr().cast(), size) };
        // This process is always in the list, so an empty one is a failure.
        let n = usize::try_from(n).ok().filter(|n| *n > 0)? / 4;
        buf.truncate(n);
        Some(buf)
    }

    /// Whether `pid` is a zombie: dead, and not yet reaped by its parent. Asked through
    /// sysctl, which answers for every user's processes: proc_pidinfo refuses another user's,
    /// and kill(2) succeeds on any zombie, so root's would pass for processes of the session.
    pub fn is_zombie(pid: i32) -> bool {
        /// sizeof(struct kinfo_proc), and the offsets of kp_proc.p_stat and kp_proc.p_pid in it
        /// (sys/sysctl.h, sys/proc.h; the same on arm64 and x86_64).
        const SIZE: usize = 648;
        const STAT: usize = 36;
        const PID: usize = 40;
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
        let mut info = [0u8; SIZE];
        let mut len = SIZE;
        // SAFETY: sysctl reads the four integers of mib and writes at most len bytes into info.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                4,
                info.as_mut_ptr().cast(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        // No such process leaves len 0. The PID read back guards the offsets.
        rc == 0
            && len == SIZE
            && info[PID..PID + 4] == pid.to_ne_bytes()
            && u32::from(info[STAT]) == libc::SZOMB
    }

    /// Mark every inherited descriptor above 2 close-on-exec: Seatbelt checks opens, not
    /// descriptors the process already holds.
    pub fn close_inherited_on_exec() -> Result<(), String> {
        let fail =
            |e: std::io::Error| format!("/dev/fd: {e}; refusing to leak inherited descriptors");
        let fds: Vec<i32> = std::fs::read_dir("/dev/fd")
            .map_err(fail)?
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .filter(|fd| *fd > 2)
            .collect();
        for fd in fds {
            // SAFETY: fcntl on an integer descriptor; F_GETFD/F_SETFD take no pointers.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags < 0 {
                // The directory handle read_dir used, closed since.
                continue;
            }
            if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } != 0 {
                return Err(fail(std::io::Error::last_os_error()));
            }
        }
        Ok(())
    }
}

/// What one pass of the sweeper over a list of PIDs found (zwinger#120).
pub struct Pass {
    /// The PIDs that accepted SIGKILL: processes of the session, zombies included.
    pub answered: Vec<i32>,
    /// A PID of the list no longer existed. It may have been a process of the session that
    /// forked before it exited, so the pass proves nothing.
    pub vanished: bool,
}

/// How long the sweep tries to end what the session left.
pub const SWEEP_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The loop that ends every process a session left, over what it is given. `candidates` lists
/// the processes that may belong to the session, in one snapshot, without those that were
/// already zombies before it; `pass` has the sweeper send each SIGKILL; `zombie` says whether
/// a PID is one now; `expired` says the time is up. Returns `None` when nothing of the session
/// runs, or the PIDs still running: empty when they could not be listed, which is not "none".
///
/// Only a pass in which every candidate refused the signal counts as clean: a candidate that
/// accepted it, or was gone, may have forked after the snapshot.
pub fn sweep_with(
    candidates: &mut dyn FnMut() -> Option<Vec<i32>>,
    pass: &mut dyn FnMut(&[i32]) -> Option<Pass>,
    zombie: &mut dyn FnMut(i32) -> bool,
    expired: &mut dyn FnMut() -> bool,
) -> Option<Vec<i32>> {
    loop {
        let Some(found) = candidates().and_then(|c| pass(&c)) else {
            return Some(Vec::new());
        };
        if found.answered.is_empty() && !found.vanished {
            return None;
        }
        if expired() {
            return Some(found.answered.into_iter().filter(|p| !zombie(*p)).collect());
        }
    }
}

/// The session's half of the pipes to the sweeper, until the sweeper has them.
#[cfg(target_os = "macos")]
pub struct SweeperEnds {
    orders: std::io::PipeReader,
    answers: std::io::PipeWriter,
    supervisor: i32,
}

/// The supervisor's half of the pipes to the sweeper.
#[cfg(target_os = "macos")]
pub struct Sweeper {
    orders: std::io::PipeWriter,
    answers: std::io::PipeReader,
    state: State,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, PartialEq)]
enum State {
    Starting,
    /// With this PID.
    Running(i32),
    Lost,
}

/// Supervisor, before it forks the session: the pipes to the sweeper. `None` with
/// `signals: self`, under which a sweeper could signal nothing but itself; `not_enforced` says
/// so.
#[cfg(target_os = "macos")]
pub fn sweeper_pipes(p: &Profile) -> Result<Option<(Sweeper, SweeperEnds)>, String> {
    if p.signals == Signals::OwnProcess {
        return Ok(None);
    }
    let pipe = || std::io::pipe().map_err(|e| format!("pipe: {e}; refusing"));
    let (orders_r, orders) = pipe()?;
    let (answers, answers_w) = pipe()?;
    Ok(Some((
        Sweeper {
            orders,
            answers,
            state: State::Starting,
        },
        SweeperEnds {
            orders: orders_r,
            answers: answers_w,
            supervisor: std::process::id() as i32,
        },
    )))
}

/// Session, confined and about to exec: start the sweeper and tell the supervisor its PID.
#[cfg(target_os = "macos")]
pub fn start_sweeper(ends: SweeperEnds) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    enforce::fork_sweeper(
        ends.supervisor,
        ends.orders.as_raw_fd(),
        ends.answers.as_raw_fd(),
    )
}

#[cfg(target_os = "macos")]
impl Sweeper {
    /// While the session runs: the sweeper wrote or closed its pipe, or (`ping`) it is time to
    /// ask.
    fn check(&mut self, ping: bool) -> enforce::Watch {
        use std::os::fd::AsRawFd;
        let (orders, answers) = (self.orders.as_raw_fd(), self.answers.as_raw_fd());
        if self.state == State::Starting {
            // End-of-file is the session's refusal: it has run no command.
            return match enforce::started(answers) {
                Some(pid) => {
                    self.state = State::Running(pid);
                    enforce::Watch::Pid(pid)
                }
                None => enforce::Watch::On,
            };
        }
        let fine = self.state != State::Lost
            && if ping {
                enforce::ping(orders, answers)
            } else {
                !enforce::closed(answers)
            };
        if fine {
            enforce::Watch::On
        } else {
            self.state = State::Lost;
            enforce::Watch::Lost
        }
    }

    /// After the session exited: have the sweeper end what it left, then leave. Returns as
    /// `sweep_with`. `None` too when the session refused before it started the sweeper, since
    /// it then ran no command.
    pub fn sweep(mut self) -> Option<Vec<i32>> {
        use std::os::fd::AsRawFd;
        let (orders, answers) = (self.orders.as_raw_fd(), self.answers.as_raw_fd());
        let _ = self.check(false);
        match self.state {
            State::Starting => {
                enforce::dismiss(orders);
                return None;
            }
            State::Lost => return Some(Vec::new()),
            // The session may have stopped it. Its pipe is open, so the PID is still its own.
            State::Running(pid) => enforce::resume(pid),
        }
        let deadline = std::time::Instant::now() + SWEEP_WAIT;
        let left = sweep_with(
            &mut || {
                let dead: std::collections::BTreeSet<i32> = enforce::all_pids()?
                    .into_iter()
                    .filter(|p| enforce::is_zombie(*p))
                    .collect();
                let mut now = enforce::all_pids()?;
                now.retain(|p| *p > 1 && !dead.contains(p));
                Some(now)
            },
            &mut |pids| enforce::order(orders, answers, pids, deadline),
            &mut enforce::is_zombie,
            &mut || {
                std::thread::sleep(std::time::Duration::from_millis(1));
                // Short of the deadline, so that the last pass still gets its answer.
                std::time::Instant::now() + SWEEP_WAIT / 5 >= deadline
            },
        );
        enforce::dismiss(orders);
        left
    }
}

/// Fork the session: `Some(child)` in the parent, which stays outside it as its supervisor,
/// `None` in the child, which becomes the session. Call only while single-threaded.
#[cfg(target_os = "macos")]
pub fn fork_supervisor() -> Result<Option<i32>, String> {
    enforce::fork()
}

/// Supervisor: wait for the session. It ignores SIGINT and SIGQUIT from the terminal and passes
/// SIGTERM on to the session. Serving the proxy (`proxy`), it also ignores SIGTSTP; otherwise it
/// stops and continues with the session, on a terminal. If the session signals its sweeper, the
/// session is killed.
#[cfg(target_os = "macos")]
pub fn wait_session(
    pid: i32,
    proxy: bool,
    sweeper: Option<&mut Sweeper>,
) -> Result<crate::linux::Outcome, String> {
    use std::os::fd::AsRawFd;
    enforce::ignore_terminal_signals(proxy);
    enforce::forward_termination(pid);
    let outcome = match sweeper {
        None => enforce::wait_watched(pid, false, None, &mut |_| enforce::Watch::On),
        Some(s) => {
            let answers = s.answers.as_raw_fd();
            enforce::wait_watched(pid, !proxy, Some(answers), &mut |ping| s.check(ping))
        }
    };
    enforce::forward_termination(0);
    outcome
}

/// The invoking user's home directory from the password database (`getpwuid_r`), never from
/// `$HOME`: a profile's `~/` must not follow the caller's environment (REQ-ZW-031).
#[cfg(target_os = "macos")]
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
    use std::sync::atomic::{AtomicU32, Ordering};

    struct Tree(PathBuf);
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    /// A scratch tree, canonical (macOS temp dirs live behind the /var symlink).
    fn tree() -> Tree {
        static N: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "zwinger-macos-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        for d in ["home/.ssh", "home/repo/.claude", "usr"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("home/.ssh/k.pub"), "k").unwrap();
        Tree(root.canonicalize().unwrap())
    }
    fn profile(t: &Tree, body: &str) -> Profile {
        let text = format!("name: \"t\"\n{}", body.replace('@', t.0.to_str().unwrap()));
        Profile::parse(Path::new("t.yaml"), &text).unwrap()
    }
    fn at(t: &Tree, rel: &str) -> String {
        t.0.join(rel).to_str().unwrap().to_string()
    }
    fn generate(t: &Tree, body: &str) -> String {
        let p = profile(t, body);
        policy(&p, &plan(&p).unwrap()).unwrap()
    }
    /// The policy's rule lines after the base, without comments.
    fn rules(policy: &str) -> Vec<String> {
        let tail = policy.split_once(BASE).expect("base included").1;
        tail.lines()
            .filter(|l| !l.starts_with(";;"))
            .map(|l| l.split(" ; ").next().unwrap().to_string())
            .collect()
    }

    // ---- plan ----

    // rivet: verifies REQ-ZW-015
    #[test]
    fn plan_resolves_grants_and_denials() {
        let t = tree();
        std::os::unix::fs::symlink(t.0.join("home/repo"), t.0.join("link")).unwrap();
        let p = plan(&profile(
            &t,
            "read: [\"@/usr\", \"@/link\"]\ndeny_read: [\"@/link/.claude/new/x\"]\n\
             deny_write: [\"@/home/repo/.claude\"]\n",
        ))
        .unwrap();
        assert_eq!(p.read[0].resolved, t.0.join("usr"));
        assert_eq!(p.read[0].field, "read");
        assert_eq!(p.read[1].resolved, t.0.join("home/repo"));
        assert_eq!(p.read[1].stated, t.0.join("link"));
        // A denied path that does not exist yet resolves through the symlink above it.
        assert_eq!(p.deny_read[0].resolved, t.0.join("home/repo/.claude/new/x"));
        assert_eq!(p.deny_read[0].stated, t.0.join("link/.claude/new/x"));
        assert_eq!(p.deny_write[0].resolved, t.0.join("home/repo/.claude"));
        assert!(p.skipped.is_empty());
    }

    #[test]
    fn resolve_keeps_a_path_with_no_existing_prefix() {
        assert_eq!(resolve(Path::new("nowhere/a")), PathBuf::from("nowhere/a"));
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn plan_refuses_a_missing_grant_and_skips_a_missing_optional_one() {
        let t = tree();
        for field in ["read", "write"] {
            let e = plan(&profile(&t, &format!("{field}: [\"@/absent\"]\n"))).unwrap_err();
            assert!(
                e.starts_with(&format!("{field}: {}: ", at(&t, "absent"))),
                "{e}"
            );
            assert!(e.ends_with("; refusing"), "{e}");
        }
        let p = plan(&profile(
            &t,
            "read_if_present: [\"@/absent\", \"@/usr\"]\nwrite_if_present: [\"@/gone\"]\n",
        ))
        .unwrap();
        assert_eq!(p.skipped, vec![t.0.join("absent"), t.0.join("gone")]);
        assert_eq!(p.read.len(), 1);
        assert_eq!(p.read[0].field, "read_if_present");
        assert!(p.write.is_empty());
    }

    #[test]
    fn plan_refuses_an_optional_grant_that_exists_but_cannot_be_resolved() {
        // Not NotFound: a path through a regular file (ENOTDIR) is refused, not skipped.
        let t = tree();
        let e = plan(&profile(&t, "read_if_present: [\"@/home/.ssh/k.pub/x\"]\n")).unwrap_err();
        assert!(e.starts_with("read_if_present: "), "{e}");
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn plan_takes_host_lists_only_with_confined_unix_sockets_and_refuses_loopback_binding() {
        let t = tree();
        let p = profile(&t, "network:\n  allow: [\"github.com\", \"x.org\"]\n");
        let pl = plan(&p).unwrap();
        // The proxy's port is the session's only route: none without one (check, and confine
        // refuses), exactly that one with it.
        let without = policy_with_session(&p, &pl, None, None).unwrap();
        assert!(!without.contains("remote tcp"), "{without}");
        let with = policy_with_session(&p, &pl, None, Some(40123)).unwrap();
        assert_eq!(with.matches("remote tcp").count(), 1, "{with}");
        assert!(with.contains("(remote tcp \"localhost:40123\")"), "{with}");
        let line = summary_with(&p, &pl, Some(40123));
        assert!(
            line.contains("network: 2 host(s) through the proxy on 127.0.0.1:40123; "),
            "{line}"
        );
        assert!(!line.contains("loopback ports"), "{line}");
        assert!(summary(&p, &pl).contains("network: 2 host(s) through a proxy run serves; "));
        // Hosts and loopback ports together: both named, both allowed.
        let both = profile(
            &t,
            "network:\n  allow: [\"github.com\"]\n  allow_loopback_ports: [3128]\n",
        );
        let pb = plan(&both).unwrap();
        let line = summary_with(&both, &pb, Some(40123));
        assert!(
            line.contains(
                "network: 1 host(s) through the proxy on 127.0.0.1:40123, loopback ports 3128; "
            ),
            "{line}"
        );
        let pol = policy_with_session(&both, &pb, None, Some(40123)).unwrap();
        assert!(
            pol.contains("localhost:3128") && pol.contains("localhost:40123"),
            "{pol}"
        );
        // A port alone, without hosts, opens nothing.
        let none = profile(&t, "");
        let pn = plan(&none).unwrap();
        assert!(
            !policy_with_session(&none, &pn, None, Some(40123))
                .unwrap()
                .contains("remote tcp")
        );
        let e = plan(&profile(
            &t,
            "network:\n  allow: [\"github.com\"]\n  unix_sockets: \"unfiltered\"\n",
        ))
        .unwrap_err();
        assert!(
            e.starts_with("network.allow with unix_sockets = unfiltered"),
            "{e}"
        );
        let e = plan(&profile(&t, "network:\n  allow_local_binding: true\n")).unwrap_err();
        assert!(e.starts_with("network.allow_local_binding: "), "{e}");
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn carve_outs_inside_read_grants_are_enforced_and_inside_write_grants_refused() {
        // Inside a read-only grant the session cannot rename or hard-link, so Seatbelt's path
        // rules hold: accepted (Landlock would refuse).
        let t = tree();
        let ok = |body: &str| plan(&profile(&t, body)).is_ok();
        assert!(ok("read: [\"@/home\"]\ndeny_read: [\"@/home/.ssh\"]\n"));
        assert!(ok("read: [\"@/home\"]\nnoexec: [\"@/home/repo\"]\n"));
        // A noexec tree equal to a write grant: its root cannot be renamed.
        assert!(ok("write: [\"@/home/repo\"]\nnoexec: [\"@/home/repo\"]\n"));
        // Strictly inside a write grant: renaming a directory above it, or hard-linking a file
        // out of it, would leave the rule matching nothing. Refused, each kind.
        for body in [
            "write: [\"@/home\"]\ndeny_read: [\"@/home/.ssh\"]\n",
            "write: [\"@/home/repo\"]\ndeny_write: [\"@/home/repo/.claude\"]\n",
            "write: [\"@/home\"]\nnoexec: [\"@/home/repo\"]\n",
        ] {
            let e = plan(&profile(&t, body)).unwrap_err();
            assert!(e.contains("which the session can write"), "{body}: {e}");
        }
        let e = plan(&profile(
            &t,
            "write: [\"@/home/repo\"]\ndeny_write: [\"@/home/repo/.claude\"]\n",
        ))
        .unwrap_err();
        assert_eq!(
            e,
            format!(
                "deny_write: {} lies inside write {}, which the session can write: it could \
                 rename a directory above it or hard-link a file out of it, and Seatbelt \
                 matches paths; refusing",
                at(&t, "home/repo/.claude"),
                at(&t, "home/repo")
            )
        );
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn plan_refuses_a_grant_that_resolves_into_a_denied_tree() {
        let t = tree();
        std::os::unix::fs::symlink(t.0.join("home/.ssh"), t.0.join("keys")).unwrap();
        std::os::unix::fs::symlink(t.0.join("home/repo/.claude"), t.0.join("cfg")).unwrap();
        // read through a symlink into deny_read
        let e = plan(&profile(
            &t,
            "read: [\"@/keys\"]\ndeny_read: [\"@/home/.ssh\"]\n",
        ))
        .unwrap_err();
        assert_eq!(
            e,
            format!(
                "read: {} resolves to {}, inside deny_read {}; refusing",
                at(&t, "keys"),
                at(&t, "home/.ssh"),
                at(&t, "home/.ssh")
            )
        );
        // write through a symlink into deny_read
        let e = plan(&profile(
            &t,
            "write: [\"@/keys\"]\ndeny_read: [\"@/home/.ssh\"]\n",
        ))
        .unwrap_err();
        assert!(e.starts_with("write: "), "{e}");
        // write through a symlink into deny_write
        let e = plan(&profile(
            &t,
            "write: [\"@/cfg\"]\ndeny_write: [\"@/home/repo/.claude\"]\n",
        ))
        .unwrap_err();
        assert!(e.contains("inside deny_write"), "{e}");
        // a read into a deny_write tree is fine: deny_write only takes writing back
        assert!(
            plan(&profile(
                &t,
                "read: [\"@/cfg\"]\ndeny_write: [\"@/home/repo/.claude\"]\n"
            ))
            .is_ok()
        );
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn plan_accepts_a_read_stated_inside_a_deny_read() {
        let t = tree();
        let p = profile(
            &t,
            "read: [\"@/home/.ssh/k.pub\"]\ndeny_read: [\"@/home/.ssh\"]\n",
        );
        assert!(plan(&p).is_ok());
        // The same file reached through a symlink stated outside the denied tree is not an
        // exception the profile stated.
        std::os::unix::fs::symlink(t.0.join("home/.ssh/k.pub"), t.0.join("pub")).unwrap();
        let p = profile(&t, "read: [\"@/pub\"]\ndeny_read: [\"@/home/.ssh\"]\n");
        assert!(plan(&p).is_err());
    }

    #[test]
    fn require_follows_denials_exceptions_symlinks_and_protect() {
        use crate::profile::Access::{Read, Write};
        let t = tree();
        std::fs::write(t.0.join("home/.ssh/id"), "k").unwrap();
        std::os::unix::fs::symlink(t.0.join("home/repo"), t.0.join("link")).unwrap();
        let p = profile(
            &t,
            "read: [\"@/home\", \"@/home/.ssh/k.pub\"]\nwrite: [\"@/home/repo\"]\n\
             deny_read: [\"@/home/.ssh\"]\nprotect: [\"@/home/repo/.claude\"]\n",
        );
        let pl = plan(&p).unwrap();
        let ssh = t.0.join("home/.ssh");
        let v = require(&pl, Read, &ssh.join("id"));
        assert_eq!(
            (v.allowed, v.reason),
            (false, format!("deny_read {}", ssh.display()))
        );
        assert!(require(&pl, Read, &ssh.join("k.pub")).allowed);
        assert!(require(&pl, Read, &t.0.join("home/notes")).allowed);
        let v = require(&pl, Write, &t.0.join("link/x"));
        assert_eq!(v.resolved, t.0.join("home/repo/x"));
        assert!(v.allowed, "{v:?}");
        let v = require(&pl, Write, &t.0.join("home/repo/.claude/s.json"));
        assert!(!v.allowed && v.reason.starts_with("protect "), "{v:?}");
        assert!(!require(&pl, Write, &t.0.join("home/notes")).allowed);
    }

    #[test]
    fn a_read_exception_must_lie_strictly_inside_the_deny() {
        // stated read == stated deny can only arise through normalization; build it directly.
        let t = tree();
        let g = Grant {
            field: "read",
            stated: t.0.join("home/.ssh"),
            resolved: t.0.join("home/.ssh"),
        };
        let d = Denied {
            stated: t.0.join("home/.ssh"),
            resolved: t.0.join("home/.ssh"),
        };
        let mk = |field| Plan {
            read: vec![Grant { field, ..g.clone() }],
            write: vec![],
            list: vec![],
            skipped: vec![],
            deny_read: vec![d.clone()],
            deny_write: vec![],
            noexec: vec![],
            protect: vec![],
            socket_dirs: vec![],
        };
        assert!(grant_inside_deny(&mk("read")).is_some());
        // inside, stated inside: an exception, for read grants only
        let inner = Grant {
            field: "read_if_present",
            stated: t.0.join("home/.ssh/k.pub"),
            resolved: t.0.join("home/.ssh/k.pub"),
        };
        let mut p = mk("read");
        p.read = vec![inner.clone()];
        assert!(grant_inside_deny(&p).is_none());
        p.read = vec![];
        p.write = vec![Grant {
            field: "write",
            ..inner
        }];
        assert!(grant_inside_deny(&p).is_some());
    }

    // ---- quoting ----

    // rivet: verifies REQ-ZW-015
    #[test]
    fn quote_refuses_what_it_cannot_write_safely() {
        assert_eq!(quote("read", "/a b/c").unwrap(), "\"/a b/c\"");
        for bad in ["/a\"b", "/a\\b", "/a\nb", "/a\tb", "/a\u{7f}b"] {
            let e = quote("read", bad).unwrap_err();
            assert!(e.starts_with("read: "), "{e}");
            assert!(e.ends_with("; refusing"), "{e}");
        }
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn policy_refuses_a_quote_in_a_resolved_path_or_mach_name() {
        let t = tree();
        std::fs::create_dir_all(t.0.join("we\"ird")).unwrap();
        std::fs::create_dir_all(t.0.join("back\\slash")).unwrap();
        for (body, field) in [
            ("read: [\"@/we\\\"ird\"]\n", "read:"),
            ("write: [\"@/back\\\\slash\"]\n", "write:"),
            ("deny_read: [\"@/we\\\"ird/x\"]\n", "deny_read:"),
            ("deny_write: [\"@/we\\\"ird/x\"]\n", "deny_write:"),
            ("noexec: [\"@/we\\\"ird/x\"]\n", "noexec:"),
            ("mach_lookup: [\"com.x\\\"y\"]\n", "mach_lookup:"),
        ] {
            let p = profile(&t, body);
            let e = policy(&p, &plan(&p).unwrap()).unwrap_err();
            assert!(e.starts_with(field), "{body}: {e}");
            assert!(preflight(&p).is_err(), "{body}");
        }
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn policy_refuses_a_stated_path_that_would_break_out_of_a_comment() {
        // The policy names each grant as stated in a comment. A stated path with a newline
        // that resolves (through a symlink) to a clean path must not end the comment and
        // start a rule of its own.
        let t = tree();
        let evil = t.0.join("x\n(allow default)");
        std::os::unix::fs::symlink(t.0.join("usr"), &evil).unwrap();
        std::os::unix::fs::symlink(t.0.join("home/.ssh"), t.0.join("k\nk")).unwrap();
        let q = |rel: &str| at(&t, rel).replace('\n', "\\n");
        for (body, field) in [
            (
                format!("read: [\"{}\"]\n", q("x\n(allow default)")),
                "read: ",
            ),
            (
                format!("write: [\"{}\"]\n", q("x\n(allow default)")),
                "write: ",
            ),
            (
                format!("deny_read: [\"{}\"]\n", q("x\n(allow default)")),
                "deny_read: ",
            ),
            (
                format!("deny_write: [\"{}\"]\n", q("x\n(allow default)")),
                "deny_write: ",
            ),
        ] {
            let p = profile(&t, &body);
            let pl = plan(&p).unwrap();
            let e = policy(&p, &pl).unwrap_err();
            assert!(e.starts_with(field), "{body}: {e}");
        }
        // A read exception stated through such a path: refused too.
        let mut pl = plan(&profile(
            &t,
            "read: [\"@/home/.ssh/k.pub\"]\ndeny_read: [\"@/home/.ssh\"]\n",
        ))
        .unwrap();
        pl.read[0].stated = t.0.join("k\nk/k.pub");
        let e = policy(&profile(&t, ""), &pl).unwrap_err();
        assert!(e.starts_with("read: "), "{e}");
    }

    #[test]
    fn policy_refuses_a_non_utf8_path() {
        use std::os::unix::ffi::OsStrExt;
        let e =
            quote_path("write", Path::new(std::ffi::OsStr::from_bytes(b"/a\xffb"))).unwrap_err();
        assert!(e.starts_with("write: "), "{e}");
        assert!(e.contains("not valid UTF-8"), "{e}");
    }

    // ---- policy ----

    // rivet: verifies REQ-ZW-044
    #[test]
    fn loopback_ports_allow_only_loopback_on_those_ports() {
        let t = tree();
        let none = profile(&t, "");
        let pol = policy(&none, &plan(&none).unwrap()).unwrap();
        assert!(!pol.contains("AF_INET"), "{pol}");
        assert!(!pol.contains("network-outbound (remote tcp"), "{pol}");
        let p = profile(&t, "network:\n  allow_loopback_ports: [3128, 18480]\n");
        let pol = policy(&p, &plan(&p).unwrap()).unwrap();
        for port in [3128, 18480] {
            assert!(
                pol.contains(&format!(
                    "(allow network-outbound (remote tcp \"localhost:{port}\"))"
                )),
                "{pol}"
            );
        }
        assert!(
            pol.contains("(socket-domain AF_INET) (socket-type SOCK_STREAM)"),
            "{pol}"
        );
        assert!(!pol.contains("(remote ip)"), "no other outbound: {pol}");
        assert!(
            summary(&p, &plan(&p).unwrap())
                .contains("network: none except loopback ports 3128, 18480;"),
            "{}",
            summary(&p, &plan(&p).unwrap())
        );
    }

    // rivet: verifies REQ-ZW-046
    #[test]
    fn list_takes_directories_without_a_deny_read_inside() {
        let t = tree();
        let p = profile(&t, "list: [\"@/home\"]\n");
        let pl = plan(&p).unwrap();
        let pol = policy(&p, &pl).unwrap();
        assert!(
            pol.contains(&format!(
                "(allow file-read-data (require-all (subpath \"{}\") (vnode-type DIRECTORY)))",
                at(&t, "home")
            )),
            "{pol}"
        );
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

    // rivet: verifies REQ-ZW-030
    #[cfg(target_os = "macos")]
    #[test]
    fn the_agent_macos_preset_plans_and_generates_a_policy() {
        let t = tree();
        std::fs::create_dir_all(t.0.join("repo")).unwrap();
        std::fs::create_dir_all(t.0.join("state")).unwrap();
        let text = crate::presets::render(
            "agent-macos",
            &[
                ("repo".into(), at(&t, "repo")),
                ("state".into(), at(&t, "state")),
                ("proxy_port".into(), "3128".into()),
            ],
        )
        .unwrap();
        let p = Profile::parse(Path::new("agent-macos.yaml"), &text).unwrap();
        let pl = plan(&p).unwrap();
        let pol = policy(&p, &pl).unwrap();
        assert!(pol.contains("(remote tcp \"localhost:3128\")"), "{pol}");
        assert!(summary(&p, &pl).contains("network: none except loopback ports 3128"));
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn policy_starts_closed_and_includes_the_base() {
        let t = tree();
        let s = generate(&t, "");
        assert!(s.starts_with("(version 1)\n(deny default)\n"), "{s}");
        assert!(s.contains(BASE));
        assert_eq!(
            rules(&s),
            vec![
                "(allow system-socket (socket-domain AF_UNIX))",
                "(deny file-ioctl (ioctl-command TIOCSTI))",
            ]
        );
    }

    /// A session's processes for `sweep_with`: the sweeper's kill, forks while being killed,
    /// processes that exit on their own, and zombies nobody reaps.
    #[derive(Default)]
    struct Procs {
        live: Vec<i32>,
        zombies: Vec<i32>,
        /// Forks a child just before it is killed, once per entry.
        forks: Vec<i32>,
        /// Forks a child and exits between the snapshot and the pass, this many times.
        hops: usize,
        unkillable: Vec<i32>,
        next: i32,
        passes: usize,
    }

    impl Procs {
        fn pass(&mut self, pids: &[i32]) -> Pass {
            self.passes += 1;
            if self.hops > 0 {
                self.hops -= 1;
                self.live.clear();
                self.next += 1;
                self.live.push(self.next);
            }
            let mut found = Pass {
                answered: vec![],
                vanished: false,
            };
            for &p in pids {
                // 1000 and up: other processes, outside the sandbox (EPERM).
                if p >= 1000 {
                    continue;
                }
                if self.live.contains(&p) {
                    if let Some(i) = self.forks.iter().position(|f| *f == p) {
                        self.forks.remove(i);
                        self.next += 1;
                        self.live.push(self.next);
                    }
                    if !self.unkillable.contains(&p) {
                        self.live.retain(|l| *l != p);
                        self.zombies.push(p);
                    }
                    found.answered.push(p);
                } else if self.zombies.contains(&p) {
                    found.answered.push(p);
                } else {
                    found.vanished = true;
                }
            }
            found
        }
    }

    fn sweep_procs(procs: &mut Procs, rounds: usize) -> Option<Vec<i32>> {
        let t = std::cell::RefCell::new(procs);
        let mut left = rounds;
        sweep_with(
            &mut || {
                Some(
                    t.borrow()
                        .live
                        .iter()
                        .copied()
                        .chain([1000, 1001])
                        .collect(),
                )
            },
            &mut |pids| Some(t.borrow_mut().pass(pids)),
            &mut |p| t.borrow().zombies.contains(&p),
            &mut || {
                left = left.saturating_sub(1);
                left == 0
            },
        )
    }

    // rivet: verifies REQ-ZW-062
    #[test]
    fn the_sweep_ends_every_process_of_the_session() {
        // Nothing left: one pass, and it is clean.
        let mut none = Procs::default();
        assert_eq!(sweep_procs(&mut none, 10), None);
        assert_eq!(none.passes, 1);
        // Two processes, one of which forks while it is killed: the fork is found.
        let mut t = Procs {
            live: vec![2, 3],
            forks: vec![3],
            next: 10,
            ..Procs::default()
        };
        assert_eq!(sweep_procs(&mut t, 10), None);
        assert!(t.live.is_empty(), "{:?}", t.live);
    }

    // rivet: verifies REQ-ZW-062
    #[test]
    fn a_process_that_vanished_is_not_taken_for_a_clean_pass() {
        // Each process forks and exits between the snapshot and the pass, so no PID of the
        // snapshot answers; only `vanished` shows that something ran.
        let mut t = Procs {
            live: vec![2],
            hops: 3,
            next: 10,
            ..Procs::default()
        };
        assert_eq!(sweep_procs(&mut t, 10), None);
        assert!(t.live.is_empty(), "{:?}", t.live);
        // One that never stops hopping is reported, though no PID can be named.
        let mut t = Procs {
            live: vec![2],
            hops: usize::MAX,
            next: 10,
            ..Procs::default()
        };
        assert_eq!(sweep_procs(&mut t, 10), Some(vec![]));
    }

    // rivet: verifies REQ-ZW-062
    #[test]
    fn the_sweep_names_what_it_could_not_end_and_not_the_zombies() {
        let mut t = Procs {
            live: vec![2, 3],
            unkillable: vec![2],
            ..Procs::default()
        };
        assert_eq!(sweep_procs(&mut t, 1), Some(vec![2]));
        assert_eq!(sweep_procs(&mut t, 5), Some(vec![2]));
        // No list, or no answer from the sweeper: not listed, which is not "none".
        let clean = || Pass {
            answered: vec![],
            vanished: false,
        };
        let left = sweep_with(
            &mut || None,
            &mut |_| Some(clean()),
            &mut |_| false,
            &mut || false,
        );
        assert_eq!(left, Some(vec![]));
        let left = sweep_with(
            &mut || Some(vec![2]),
            &mut |_| None,
            &mut |_| false,
            &mut || false,
        );
        assert_eq!(left, Some(vec![]));
    }

    // rivet: verifies REQ-ZW-072
    #[cfg(target_os = "macos")]
    #[test]
    fn an_access_control_list_that_allows_is_found_and_one_that_denies_is_not() {
        let t = tree();
        let chmod = |args: &[&str]| {
            let s = std::process::Command::new("/bin/chmod")
                .args(args)
                .arg(&t.0)
                .status();
            assert!(s.unwrap().success(), "chmod {args:?}");
        };
        chmod(&["-N"]);
        assert!(!acl_allows(&t.0));
        chmod(&["+a", "everyone deny delete"]);
        assert!(!acl_allows(&t.0));
        chmod(&["+a", "everyone allow add_file"]);
        assert!(acl_allows(&t.0));
        chmod(&["-N"]);
        assert!(!acl_allows(&t.0));
    }

    // rivet: verifies REQ-ZW-062
    #[cfg(target_os = "macos")]
    #[test]
    fn a_zombie_is_told_from_a_running_process() {
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let pid = child.id() as i32;
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !enforce::is_zombie(pid) && std::time::Instant::now() < until {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(enforce::is_zombie(pid), "exited and not reaped");
        assert!(
            enforce::all_pids().unwrap().contains(&pid),
            "listed while a zombie"
        );
        child.wait().unwrap();
        assert!(!enforce::is_zombie(pid), "reaped");
        let me = std::process::id() as i32;
        assert!(!enforce::is_zombie(me));
        assert!(enforce::all_pids().unwrap().contains(&me));
    }

    // rivet: verifies REQ-ZW-062
    #[cfg(target_os = "macos")]
    #[test]
    fn the_session_is_killed_when_its_sweeper_is_gone() {
        use crate::linux::Outcome;
        use std::io::Write;
        use std::os::fd::AsRawFd;
        // wait_watched reaps it.
        #[allow(clippy::zombie_processes)]
        let spawn = |secs: &str| {
            let child = std::process::Command::new("/bin/sleep")
                .arg(secs)
                .spawn()
                .unwrap();
            child.id() as i32
        };
        // The pipe stays open: the wait ends with the command, promptly.
        let (answers, sweeper) = std::io::pipe().unwrap();
        let begun = std::time::Instant::now();
        let fd = Some(answers.as_raw_fd());
        let o = enforce::wait_watched(spawn("0.3"), false, fd, &mut |_| enforce::Watch::On);
        assert_eq!(o, Ok(Outcome::Exited(0)));
        let took = begun.elapsed();
        assert!(took < std::time::Duration::from_secs(3), "{took:?}");
        // The sweeper's end closes while the command runs: the command is killed.
        let closer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            drop(sweeper);
        });
        let begun = std::time::Instant::now();
        let o = enforce::wait_watched(spawn("60"), false, fd, &mut |_| {
            if enforce::closed(answers.as_raw_fd()) {
                enforce::Watch::Lost
            } else {
                enforce::Watch::On
            }
        });
        closer.join().unwrap();
        assert_eq!(o, Ok(Outcome::Signalled(libc::SIGKILL)));
        let took = begun.elapsed();
        assert!(took < std::time::Duration::from_secs(3), "{took:?}");
        // A signal to the sweeper is seen at once, though it is stopped and continued in one go
        // and would answer again.
        let (answers, open) = std::io::pipe().unwrap();
        let mut stand_in = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let sweeper = stand_in.id() as i32;
        let signaller = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            for sig in ["-STOP", "-CONT"] {
                let pid = sweeper.to_string();
                let sent = std::process::Command::new("/bin/kill")
                    .args([sig, &pid])
                    .status();
                assert!(sent.unwrap().success());
            }
        });
        let begun = std::time::Instant::now();
        let mut first = true;
        let fd = Some(answers.as_raw_fd());
        (&open).write_all(&[0]).unwrap();
        let o = enforce::wait_watched(spawn("60"), false, fd, &mut |_| {
            if std::mem::take(&mut first) {
                enforce::Watch::Pid(sweeper)
            } else {
                enforce::Watch::On
            }
        });
        let took = begun.elapsed();
        signaller.join().unwrap();
        stand_in.kill().unwrap();
        stand_in.wait().unwrap();
        assert_eq!(o, Ok(Outcome::Signalled(libc::SIGKILL)));
        assert!(took < std::time::Duration::from_secs(3), "{took:?}");
    }

    // rivet: verifies REQ-ZW-049
    #[test]
    fn signals_self_takes_back_the_same_sandbox_rule() {
        let t = tree();
        let s = generate(&t, "signals: self\n");
        let r = rules(&s);
        assert_eq!(
            r[..2],
            ["(deny signal)", "(allow signal (target self))"],
            "right after the base, so every later rule still applies: {s}"
        );
        assert!(
            !rules(&generate(&t, ""))
                .iter()
                .any(|l| l.contains("signal"))
        );
        assert!(
            !rules(&generate(&t, "signals: sandbox\n"))
                .iter()
                .any(|l| l.contains("signal"))
        );
        // The measured gap is declared: the process's own children stay signallable.
        let gap = "signals to the process's own children (signals = self)";
        assert!(not_enforced(&profile(&t, "signals: self\n")).contains(&gap));
        assert!(!not_enforced(&profile(&t, "signals: sandbox\n")).contains(&gap));
        // rivet: verifies REQ-ZW-062
        let gap = "ending processes the session leaves running (signals = self)";
        assert!(not_enforced(&profile(&t, "signals: self\n")).contains(&gap));
        assert!(!not_enforced(&profile(&t, "signals: sandbox\n")).contains(&gap));
        assert!(!not_enforced(&profile(&t, "")).contains(&gap));
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn grants_map_to_read_and_write_rules() {
        let t = tree();
        let s = generate(
            &t,
            "read: [\"@/usr\"]\nread_if_present: [\"@/home/.ssh/k.pub\"]\nwrite: [\"@/home/repo\"]\n",
        );
        let r = rules(&s);
        let mut expect = vec![
            format!("(allow {READ_OPS} (subpath \"{}\"))", at(&t, "usr")),
            format!(
                "(allow {READ_OPS} (subpath \"{}\"))",
                at(&t, "home/.ssh/k.pub")
            ),
            format!("(allow {WRITE_OPS} (subpath \"{}\"))", at(&t, "home/repo")),
        ];
        expect.push("(allow system-socket (socket-domain AF_UNIX))".into());
        expect.push(format!(
            "(allow network-bind (subpath \"{}\"))",
            at(&t, "home/repo")
        ));
        // the write root is pinned after every grant (DD-ZW-037)
        expect.push(format!(
            "(deny file-write* (literal \"{}\"))",
            at(&t, "home/repo")
        ));
        expect.push("(deny file-ioctl (ioctl-command TIOCSTI))".into());
        assert_eq!(r, expect, "{s}");
        // the comment names the field and the path as stated
        assert!(s.contains(&format!(
            "; read_if_present \"{}\"\n",
            at(&t, "home/.ssh/k.pub")
        )));
        assert!(READ_OPS.contains("process-exec") && READ_OPS.contains("file-map-executable"));
        assert!(!READ_OPS.contains("file-write"));
        assert!(WRITE_OPS.contains("file-write*") && WRITE_OPS.contains("process-exec"));
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn denials_follow_the_grants_and_read_exceptions_follow_the_denials() {
        let t = tree();
        let s = generate(
            &t,
            "read: [\"@/home\", \"@/home/.ssh/k.pub\", \"@/usr\"]\nwrite: [\"@/home/repo\"]\n\
             deny_read: [\"@/home/.ssh\"]\ndeny_write: [\"@/home/usr-cache\"]\n",
        );
        let r = rules(&s);
        let pos = |needle: &str| {
            r.iter()
                .position(|l| l == needle)
                .unwrap_or_else(|| panic!("missing {needle}\n{s}"))
        };
        let home = pos(&format!(
            "(allow {READ_OPS} (subpath \"{}\"))",
            at(&t, "home")
        ));
        let repo = pos(&format!(
            "(allow {WRITE_OPS} (subpath \"{}\"))",
            at(&t, "home/repo")
        ));
        let deny_r = pos(&format!(
            "(deny {DENY_READ_OPS} (subpath \"{}\"))",
            at(&t, "home/.ssh")
        ));
        let deny_w = pos(&format!(
            "(deny {DENY_WRITE_OPS} (subpath \"{}\"))",
            at(&t, "home/usr-cache")
        ));
        let key = format!(
            "(allow {READ_OPS} (subpath \"{}\"))",
            at(&t, "home/.ssh/k.pub")
        );
        let first_key = pos(&key);
        let last_key = r.iter().rposition(|l| *l == key).unwrap();
        let tiocsti = pos("(deny file-ioctl (ioctl-command TIOCSTI))");
        assert!(home < deny_r && repo < deny_w && first_key < deny_r, "{s}");
        assert!(
            deny_r < deny_w && deny_w < last_key && last_key < tiocsti,
            "{s}"
        );
        assert_eq!(tiocsti, r.len() - 1);
        // only the exception is re-allowed after the denials: /home and /usr are not
        // then the write root's pin (DD-ZW-037), right before TIOCSTI
        let pin = format!("(deny file-write* (literal \"{}\"))", at(&t, "home/repo"));
        assert_eq!(r[tiocsti - 1], pin, "{s}");
        let exceptions: Vec<_> = r[deny_w + 1..tiocsti - 1].to_vec();
        assert_eq!(exceptions, vec![key], "{s}");
        assert!(s.contains(&format!(
            "; exception: read \"{}\"\n",
            at(&t, "home/.ssh/k.pub")
        )));
        assert!(s.contains(&format!("; deny_read \"{}\"\n", at(&t, "home/.ssh"))));
        // a deny_read takes reading, writing, exec and sockets back; a deny_write only writes
        for op in [
            "file-read*",
            "file-write*",
            "process-exec",
            "network-outbound",
            "network-bind",
        ] {
            assert!(DENY_READ_OPS.contains(op), "{op}");
        }
        assert!(!DENY_WRITE_OPS.contains("file-read"));
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn a_denial_inside_a_read_exception_comes_after_the_exception() {
        let t = tree();
        std::fs::create_dir_all(t.0.join("home/.ssh/keys/secret")).unwrap();
        let s = generate(
            &t,
            "read: [\"@/home/.ssh/keys\"]\n\
             deny_read: [\"@/home/.ssh\", \"@/home/.ssh/keys/secret\"]\n",
        );
        let r = rules(&s);
        let allow = format!(
            "(allow {READ_OPS} (subpath \"{}\"))",
            at(&t, "home/.ssh/keys")
        );
        let deny = format!(
            "(deny {DENY_READ_OPS} (subpath \"{}\"))",
            at(&t, "home/.ssh/keys/secret")
        );
        let last_allow = r.iter().rposition(|l| *l == allow).unwrap();
        let last_deny = r.iter().rposition(|l| *l == deny).unwrap();
        assert!(
            last_deny > last_allow,
            "the exception re-opens the inner denial\n{s}"
        );
        // Without an exception around it, a denial is not repeated.
        let s = generate(&t, "read: [\"@/usr\"]\ndeny_read: [\"@/home/.ssh\"]\n");
        assert!(!s.contains("inside a read exception"), "{s}");
    }

    #[test]
    fn denials_are_written_resolved() {
        let t = tree();
        std::os::unix::fs::symlink(t.0.join("home"), t.0.join("h")).unwrap();
        let s = generate(&t, "read: [\"@/usr\"]\ndeny_read: [\"@/h/.ssh\"]\n");
        assert!(
            rules(&s).contains(&format!(
                "(deny {DENY_READ_OPS} (subpath \"{}\"))",
                at(&t, "home/.ssh")
            )),
            "{s}"
        );
    }

    // rivet: verifies REQ-ZW-013
    #[test]
    fn noexec_takes_exec_back_after_every_grant_and_exception() {
        // Seatbelt can take exec out of a read-only grant, so a noexec inside one is enforced
        // rather than refused (Linux refuses it); one equal to a write grant is enforced too. Written resolved, last but TIOCSTI.
        let t = tree();
        std::os::unix::fs::symlink(t.0.join("home"), t.0.join("h")).unwrap();
        let p = profile(
            &t,
            "read: [\"@/home\", \"@/home/.ssh/k.pub\"]\nwrite: [\"@/home/repo\"]\n\
             deny_read: [\"@/home/.ssh\"]\nnoexec: [\"@/h/repo\", \"@/home/.ssh/k.pub\", \"@/gone\"]\n",
        );
        let pl = plan(&p).unwrap();
        assert_eq!(pl.noexec[0].resolved, t.0.join("home/repo"));
        assert_eq!(pl.noexec[0].stated, t.0.join("h/repo"));
        assert_eq!(pl.noexec[2].resolved, t.0.join("gone"));
        let s = policy(&p, &pl).unwrap();
        let r = rules(&s);
        let n = r.len();
        assert_eq!(
            r[n - 5..],
            [
                format!("(deny {NOEXEC_OPS} (subpath \"{}\"))", at(&t, "home/repo")),
                format!(
                    "(deny {NOEXEC_OPS} (subpath \"{}\"))",
                    at(&t, "home/.ssh/k.pub")
                ),
                format!("(deny {NOEXEC_OPS} (subpath \"{}\"))", at(&t, "gone")),
                format!("(deny file-write* (literal \"{}\"))", at(&t, "home/repo")),
                "(deny file-ioctl (ioctl-command TIOCSTI))".to_string(),
            ],
            "{s}"
        );
        // after the read exception that re-allows exec for k.pub
        let exception = r
            .iter()
            .rposition(|l| {
                *l == format!(
                    "(allow {READ_OPS} (subpath \"{}\"))",
                    at(&t, "home/.ssh/k.pub")
                )
            })
            .unwrap();
        assert!(exception < n - 4, "{s}");
        assert!(s.contains(&format!("; noexec \"{}\"\n", at(&t, "h/repo"))));
        assert!(NOEXEC_OPS.contains("process-exec") && NOEXEC_OPS.contains("file-map-executable"));
        assert!(summary(&p, &pl).contains("; 1 deny_read, 0 deny_write, 3 noexec; network:"));
        // no noexec, no rule and no count
        let p = profile(&t, "read: [\"@/usr\"]\n");
        let pl = plan(&p).unwrap();
        assert!(!policy(&p, &pl).unwrap().contains("(deny process-exec"));
        assert!(summary(&p, &pl).contains("0 deny_write; network:"));
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn mach_lookup_adds_exactly_the_named_services() {
        let t = tree();
        let s = generate(
            &t,
            "mach_lookup: [\"com.apple.server.bluetooth\", \"com.x.y\"]\n",
        );
        assert_eq!(
            rules(&s)[..2],
            [
                "(allow mach-lookup (global-name \"com.apple.server.bluetooth\"))".to_string(),
                "(allow mach-lookup (global-name \"com.x.y\"))".to_string(),
            ]
        );
        // the base set stays small and fixed
        assert_eq!(BASE.matches("(global-name ").count(), 3);
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn network_none_allows_only_unix_sockets_in_write_trees() {
        let t = tree();
        let s = generate(&t, "write: [\"@/home/repo\", \"@/usr\"]\n");
        let r = rules(&s);
        assert!(!s.contains("network*") && !s.contains("DNSConfiguration"));
        let net: Vec<_> = r.iter().filter(|l| l.contains("network")).collect();
        assert_eq!(
            net,
            vec![
                &format!("(allow network-bind (subpath \"{}\"))", at(&t, "home/repo")),
                &format!("(allow network-bind (subpath \"{}\"))", at(&t, "usr")),
            ]
        );
        assert!(r.contains(&"(allow system-socket (socket-domain AF_UNIX))".to_string()));
    }

    // rivet: verifies REQ-ZW-015
    #[test]
    fn unfiltered_modes_open_what_they_name() {
        let t = tree();
        let s = generate(
            &t,
            "write: [\"@/home/repo\"]\nnetwork:\n  mode: \"unfiltered\"\n",
        );
        let r = rules(&s);
        for rule in UNFILTERED_IP {
            assert!(r.contains(&rule.to_string()), "{rule}\n{s}");
        }
        assert!(!r.contains(&"(allow system-socket (socket-domain AF_UNIX))".to_string()));
        // Unfiltered network opens IP only: no rule reaches a UNIX socket path except the
        // write-tree rules unix_sockets = confined gives, and no wildcard operation.
        assert!(!s.contains("network*"), "{s}");
        for l in r.iter().filter(|l| l.contains("network-")) {
            assert!(
                l.contains("(remote ip)")
                    || l.contains("(local ip)")
                    || l.ends_with(&format!("(subpath \"{}\"))", at(&t, "home/repo"))),
                "{l}"
            );
        }
        for m in DNS_SERVICES {
            assert!(
                r.contains(&format!("(allow mach-lookup (global-name \"{m}\"))")),
                "{m}"
            );
        }
        // unix sockets stay confined unless they are unfiltered too
        assert!(r.contains(&format!(
            "(allow network-bind (subpath \"{}\"))",
            at(&t, "home/repo")
        )));
        let s = generate(
            &t,
            "write: [\"@/home/repo\"]\nnetwork:\n  unix_sockets: \"unfiltered\"\n",
        );
        let r = rules(&s);
        let net: Vec<_> = r.iter().filter(|l| l.contains("network")).collect();
        assert_eq!(
            net,
            vec!["(allow network-outbound network-bind (subpath \"/\"))"]
        );
        assert!(r.contains(&"(allow system-socket (socket-domain AF_UNIX))".to_string()));
    }

    // ---- summary ----

    // rivet: verifies REQ-ZW-015
    #[test]
    fn summary_names_seatbelt_counts_modes_and_gaps() {
        let t = tree();
        let p = profile(
            &t,
            "read: [\"@/usr\"]\nwrite: [\"@/home/repo\"]\nwrite_if_present: [\"@/gone\", \"@/no\"]\n\
             deny_read: [\"@/home/.ssh\"]\n",
        );
        let pl = plan(&p).unwrap();
        assert_eq!(
            summary(&p, &pl),
            format!(
                "zwinger: t confined: seatbelt; 1 read, 1 write grants (absent, skipped: {}, {}); \
                 1 deny_read, 0 deny_write; network: none; unix sockets: confined to socket directories; \
                 not enforced: unix sockets renamed from a write tree into the session socket directory",
                at(&t, "gone"),
                at(&t, "no")
            )
        );
        let p = profile(
            &t,
            "deny_write: [\"@/x\"]\nnetwork:\n  mode: \"unfiltered\"\n  unix_sockets: \"unfiltered\"\n",
        );
        assert_eq!(
            summary(&p, &plan(&p).unwrap()),
            "zwinger: t confined: seatbelt; 0 read, 0 write grants; 0 deny_read, 1 deny_write; \
             network: unfiltered; unix sockets: unfiltered; not enforced: network (mode = \
             unfiltered), unix socket connections (unix_sockets = unfiltered)"
        );
        let p = profile(&t, "network:\n  unix_sockets: \"unfiltered\"\n");
        assert_eq!(
            not_enforced(&p),
            vec!["unix socket connections (unix_sockets = unfiltered)"]
        );
    }

    #[test]
    fn preflight_is_plan_then_policy() {
        let t = tree();
        let p = profile(&t, "read: [\"@/usr\"]\n");
        let (pl, pol) = preflight(&p).unwrap();
        assert_eq!(pl, plan(&p).unwrap());
        assert_eq!(pol, policy(&p, &pl).unwrap());
        assert!(preflight(&profile(&t, "read: [\"@/absent\"]\n")).is_err());
    }
}
