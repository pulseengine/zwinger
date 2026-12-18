//! The per-session profile: what a confined session may read, write, reach and look up.
//!
//! Profiles are YAML, read by rivet-yaml, the parser every pulseengine artifact file goes through.
//! Loading fails closed (REQ-ZW-001): a missing or unreadable file, malformed YAML, an unknown or
//! duplicate key, a YAML tag, a second document, an empty or null name, a relative or `..` path, a contradictory pair of entries, a host that is
//! not an exact name or a malformed Mach service name is an error, never a default.
//!
//! Path semantics are an allow list with carve-outs: `read` and `write` grant trees, `deny_read`
//! and `deny_write` take subtrees back out, and an entry inside a denied tree is an exception to
//! it only where that is safe to state (a `read` inside a `deny_read`, e.g. one public key in a
//! secrets directory). A backend that cannot enforce a carve-out refuses the profile
//! (REQ-ZW-008); see `linux::plan` for Landlock's limits.

use serde::Deserialize;
use std::fmt;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// The session's name (e.g. the agent session it confines).
    pub name: String,
    /// Trees the session may read and execute. Nothing else is readable except `write` trees.
    #[serde(default)]
    pub read: Vec<PathBuf>,
    /// Trees the session may write (and read). Everything else is read-only or denied.
    #[serde(default)]
    pub write: Vec<PathBuf>,
    /// Like `read`, but a path that does not exist is skipped instead of refused (per-host
    /// directories such as `/lib32` or a tool cache only some machines have).
    #[serde(default)]
    pub read_if_present: Vec<PathBuf>,
    /// Directories the session may list (names only), and every directory beneath them; no
    /// file in them becomes readable. For programs that check they can list each ancestor of
    /// their root (REQ-ZW-046).
    #[serde(default)]
    pub list: Vec<PathBuf>,
    /// Like `write`, but a path that does not exist is skipped instead of refused.
    #[serde(default)]
    pub write_if_present: Vec<PathBuf>,
    /// Paths the session may not read at all (secrets, other sessions' tokens).
    #[serde(default)]
    pub deny_read: Vec<PathBuf>,
    /// Paths the session may not write even inside a `write` tree (its own launcher settings).
    #[serde(default)]
    pub deny_write: Vec<PathBuf>,
    /// Trees nothing may be executed from, even where `read` or `write` grants them (a scratch
    /// or download directory the session writes to). Every grant at or beneath one loses the
    /// right to execute. On Linux a `noexec` tree inside a wider grant is refused, because that
    /// grant's execute right would still cover it.
    #[serde(default)]
    pub noexec: Vec<PathBuf>,
    /// Existing paths inside a write tree that the session may read but not write, rename,
    /// remove or hard-link out of, such as `.git/hooks` and `.git/config` (REQ-ZW-039). The
    /// directories between the write root and each path cannot be renamed or removed either.
    /// Refused (exit 78) where the backend cannot enforce it.
    #[serde(default)]
    pub protect: Vec<PathBuf>,
    /// Directories whose UNIX sockets the session may connect to, besides the per-session socket
    /// directory zwinger creates (ZWINGER_SOCKET_DIR). Sockets elsewhere, including in write
    /// trees, cannot be connected to while UNIX sockets are confined (REQ-ZW-027).
    #[serde(default)]
    pub unix_socket_dirs: Vec<PathBuf>,
    /// Outbound network.
    #[serde(default)]
    pub network: Network,
    /// macOS Mach services the session may look up beyond the base set. Ignored on Linux, where
    /// there is nothing for it to allow.
    #[serde(default)]
    pub mach_lookup: Vec<String>,
    /// Variables on zwinger's scrub list (src/env.rs) that the session keeps. Every other
    /// scrubbed variable is removed before exec.
    #[serde(default)]
    pub env_keep: Vec<String>,
    /// `run` creates a fresh private temporary directory outside every write grant, grants it,
    /// and sets TMPDIR to it, so files the session puts in temp are not where unconfined
    /// processes of the same user look (REQ-ZW-045).
    #[serde(default)]
    pub session_tmp: bool,
    /// Refuse a stated path that goes through a symlink anyone but root could have made or
    /// replaced (REQ-ZW-072). Unset means true for a profile file owned by root and false for
    /// any other; `inputs::open` decides that, since only it knows the file.
    #[serde(default)]
    pub trusted_links: Option<bool>,
    /// Which processes the session may signal. `sandbox` (default): processes in the same
    /// sandbox, as far as the backend scopes signals (Landlock from ABI 6, Seatbelt always).
    /// `self`: only the confined process itself, on every ABI (REQ-ZW-049).
    #[serde(default)]
    pub signals: Signals,
    /// Resource limits for the session (REQ-ZW-058). A limit the platform cannot enforce is
    /// refused (exit 78).
    #[serde(default)]
    pub limits: Limits,
}

/// The session's resource limits. Absent means unchanged from what zwinger inherited.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Open file descriptors per process (RLIMIT_NOFILE).
    #[serde(default)]
    pub open_files: Option<u64>,
    /// The largest file a process may write, in MiB (RLIMIT_FSIZE).
    #[serde(default)]
    pub file_size_mib: Option<u64>,
    /// Processes in the session. Needs a delegated cgroup v2 subtree; refused until then.
    #[serde(default)]
    pub processes: Option<u64>,
    /// Memory of the session, in MiB. Needs a delegated cgroup v2 subtree; refused until then.
    #[serde(default)]
    pub memory_mib: Option<u64>,
}

/// A limit zwinger sets with setrlimit, soft and hard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rlimit {
    OpenFiles,
    FileSize,
}

impl Limits {
    /// The per-process limits as (resource, value in the kernel's unit), in a fixed order.
    pub fn rlimits(&self) -> Vec<(Rlimit, u64)> {
        let mut v = Vec::new();
        if let Some(n) = self.open_files {
            v.push((Rlimit::OpenFiles, n));
        }
        if let Some(m) = self.file_size_mib {
            v.push((Rlimit::FileSize, m << 20));
        }
        v
    }

    /// Refuse a limit this backend cannot enforce for the whole session yet. A cgroup v2 subtree
    /// is what bounds processes and memory per session; RLIMIT_NPROC counts every process of
    /// the user, and macOS refuses RLIMIT_AS and RLIMIT_DATA with EINVAL.
    pub fn refuse_session_wide(&self, why: &str) -> Result<(), String> {
        for (field, set) in [
            ("processes", self.processes.is_some()),
            ("memory_mib", self.memory_mib.is_some()),
        ] {
            if set {
                return Err(format!("limits.{field}: {why}; remove it"));
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), String> {
        for (field, v) in [
            ("open_files", self.open_files),
            ("file_size_mib", self.file_size_mib),
            ("processes", self.processes),
            ("memory_mib", self.memory_mib),
        ] {
            if v == Some(0) {
                return Err(format!(
                    "limits.{field}: 0 leaves the session unable to run; remove it or raise it"
                ));
            }
        }
        for (field, v) in [
            ("file_size_mib", self.file_size_mib),
            ("memory_mib", self.memory_mib),
        ] {
            if v.is_some_and(|m| m > u64::MAX >> 20) {
                return Err(format!("limits.{field}: too large to count in bytes"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// `none` (default): no egress except the hosts in `allow`. `unfiltered`: the network is not
    /// confined at all; only paths are. A profile has to say `unfiltered` to get it.
    #[serde(default)]
    pub mode: NetworkMode,
    /// Exact host names the session may connect to. Empty means no egress.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Whether the session may bind and listen on loopback ports.
    #[serde(default)]
    pub allow_local_binding: bool,
    /// Loopback TCP ports the session may connect to while `mode` is `none`, for example a
    /// network proxy outside the session. macOS only: Landlock filters ports, not addresses.
    #[serde(default)]
    pub allow_loopback_ports: Vec<u16>,
    /// `confined` (default): UNIX sockets only where the backend can confine where they connect.
    /// `unfiltered`: `socket(AF_UNIX)` is allowed and its connections are not confined.
    #[serde(default)]
    pub unix_sockets: UnixSockets,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    #[default]
    None,
    Unfiltered,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnixSockets {
    #[default]
    Confined,
    Unfiltered,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub enum Signals {
    /// The backend's own scoping: the same sandbox.
    #[default]
    #[serde(rename = "sandbox")]
    Sandbox,
    /// Only the confined process itself: on Linux the PID zwinger had when it confined, which
    /// the command keeps across exec.
    #[serde(rename = "self")]
    OwnProcess,
}

#[derive(Debug)]
pub enum ProfileError {
    Read(PathBuf, std::io::Error),
    Parse(PathBuf, String),
    Invalid(PathBuf, String),
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProfileError::Read(p, e) => write!(f, "{}: cannot read profile: {e}", p.display()),
            ProfileError::Parse(p, e) => write!(f, "{}: not a valid profile: {e}", p.display()),
            ProfileError::Invalid(p, e) => write!(f, "{}: {e}", p.display()),
        }
    }
}

impl std::error::Error for ProfileError {}

/// `p` in normal form: its components collected back into a path. Repeated separators collapse,
/// `.` segments vanish (except a leading `.` of a relative path), a trailing separator goes,
/// `..` stays. Profile paths are normalized when the profile is parsed, and resolved paths are
/// normal already, so every path the rules compare is in this form.
pub fn normalize(p: &Path) -> PathBuf {
    p.components().collect()
}

/// `inner` equals `outer` or lies beneath it, for paths in normal form (`normalize`): `outer`
/// is a byte prefix of `inner` that ends at a component boundary, or `outer` is the root (which
/// contains every absolute path) or empty (no components, so a prefix of everything). On normal
/// paths this is exactly `Path::starts_with`; a unit test checks `within(normalize(a),
/// normalize(b)) == a.starts_with(b)` for every pair of paths up to 5 bytes over
/// {'/', 'a', 'b', '.'}. It is a single comparison so the Kani proofs can reason about it.
pub fn within(inner: &Path, outer: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    crate::pathrules::within_bytes(inner.as_os_str().as_bytes(), outer.as_os_str().as_bytes())
}

/// The first symlink on `stated` whose parent directory lies in one of `write_trees`
/// (resolved), so the session could have made or replaced it. Every run resolves its grants
/// again, so such a link would let a session choose what its next run is granted (DD-ZW-037).
/// A symlink above every write tree is the operator's and is followed as before. A path that
/// stops existing is not a link (nothing is granted there). Any other error refuses when the
/// path lies in a write tree.
pub fn session_link(stated: &Path, write_trees: &[PathBuf]) -> Result<Option<PathBuf>, String> {
    let mut p = PathBuf::new();
    for c in stated.components() {
        p.push(c);
        let m = match std::fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            // A path zwinger cannot inspect is refused only where the session could have
            // made it; elsewhere it is the operator's (a deny_read zwinger itself cannot stat).
            Err(e) => {
                let parent = p.parent().unwrap_or(Path::new("/"));
                return match parent.canonicalize() {
                    Ok(d) if !write_trees.iter().any(|w| within(&d, w)) => Ok(None),
                    _ => Err(format!("{}: {e}; refusing", p.display())),
                };
            }
        };
        if m.file_type().is_symlink() {
            let parent = p.parent().unwrap_or(Path::new("/"));
            let parent = parent
                .canonicalize()
                .map_err(|e| format!("{}: {e}; refusing", parent.display()))?;
            if write_trees.iter().any(|w| within(&parent, w)) {
                return Ok(Some(p));
            }
        }
    }
    Ok(None)
}

/// Whether only root can change what `dir` (resolved) holds and where it is: `dir` and every
/// directory above it belong to root and nobody else can write them.
fn only_root_changes(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    dir.ancestors().all(|d| {
        std::fs::symlink_metadata(d)
            .is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)
            && !acl_allows(d)
    })
}

/// Whether an access control list gives anybody more than the mode bits show. On Linux it
/// cannot: the group bits hold the list's mask.
#[cfg(target_os = "macos")]
fn acl_allows(dir: &Path) -> bool {
    crate::macos::acl_allows(dir)
}
#[cfg(not(target_os = "macos"))]
fn acl_allows(_: &Path) -> bool {
    false
}

/// What resolving a path one component at a time met.
#[derive(Debug, PartialEq, Eq)]
enum Walk {
    /// A symlink in a directory that is not trusted.
    Untrusted(PathBuf),
    /// No such link: the path it resolves to, the rest appended where it stops existing.
    Resolved(PathBuf),
}

/// Resolve `stated`, stopping at the first symlink whose directory is not `trusted`. Links are
/// expanded one by one, so one behind a trusted link is found too.
fn walk_links(stated: &Path, trusted: &dyn Fn(&Path) -> bool) -> Result<Walk, String> {
    use std::path::Component;
    let parts = |p: &Path| -> Vec<std::ffi::OsString> {
        let v = p.components().map(|c| c.as_os_str().to_owned());
        v.rev().collect()
    };
    // `at` is free of links throughout, so `..` is its parent.
    let mut at = PathBuf::from("/");
    let mut rest = parts(stated);
    let mut hops = 0;
    while let Some(c) = rest.pop() {
        match Path::new(&c).components().next() {
            Some(Component::RootDir) => {
                at = PathBuf::from("/");
                continue;
            }
            Some(Component::ParentDir) => {
                at.pop();
                continue;
            }
            Some(Component::Normal(_)) => {}
            _ => continue,
        }
        let next = at.join(&c);
        let m = match std::fs::symlink_metadata(&next) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let whole = rest.iter().rev().fold(next, |acc, c| acc.join(c));
                return Ok(Walk::Resolved(normalize(&whole)));
            }
            Err(e) => return Err(format!("{}: {e}; refusing", next.display())),
        };
        if !m.file_type().is_symlink() {
            at = next;
            continue;
        }
        if !trusted(&at) {
            return Ok(Walk::Untrusted(next));
        }
        hops += 1;
        if hops > 40 {
            return Err(format!("{}: too many symlinks; refusing", stated.display()));
        }
        let target =
            std::fs::read_link(&next).map_err(|e| format!("{}: {e}; refusing", next.display()))?;
        rest.extend(parts(&target));
    }
    Ok(Walk::Resolved(normalize(&at)))
}

fn untrusted(field: &str, stated: &Path, link: &Path) -> String {
    format!(
        "{field}: {} goes through the symlink {}, which somebody other than root could have \
         made; trusted_links refuses it (on by default for a profile owned by root); name the \
         target instead",
        stated.display(),
        link.display()
    )
}

/// With `trusted_links`, walk each path of a finished plan again and refuse unless the walk
/// ends at the very path the plan uses (REQ-ZW-072). The plan resolved its paths before or
/// after the walk that refuses untrusted links, so on its own that walk would miss a link
/// swapped in between. Both planners call this last.
pub fn confirm_links<'a>(
    p: &Profile,
    used: impl Iterator<Item = (&'static str, &'a Path, &'a Path)>,
) -> Result<(), String> {
    if p.trusted_links != Some(true) {
        return Ok(());
    }
    confirm_links_with(used, &only_root_changes)
}

fn confirm_links_with<'a>(
    used: impl Iterator<Item = (&'static str, &'a Path, &'a Path)>,
    trusted: &dyn Fn(&Path) -> bool,
) -> Result<(), String> {
    for (field, stated, resolved) in used {
        match walk_links(stated, trusted).map_err(|e| format!("{field}: {e}"))? {
            Walk::Untrusted(link) => return Err(untrusted(field, stated, &link)),
            Walk::Resolved(r) if r != resolved => {
                return Err(format!(
                    "{field}: {} resolved to {} and then to {}; it changed while zwinger \
                     checked it, or is spelled differently on disk; refusing",
                    stated.display(),
                    resolved.display(),
                    r.display()
                ));
            }
            Walk::Resolved(_) => {}
        }
    }
    Ok(())
}

/// With `trusted_links`, refuse every stated path that goes through a link somebody other than
/// root could have made (REQ-ZW-072).
fn refuse_untrusted_links(p: &Profile, trusted: &dyn Fn(&Path) -> bool) -> Result<(), String> {
    if p.trusted_links != Some(true) {
        return Ok(());
    }
    for (field, paths) in p.path_fields() {
        for stated in paths {
            if let Walk::Untrusted(link) =
                walk_links(stated, trusted).map_err(|e| format!("{field}: {e}"))?
            {
                return Err(untrusted(field, stated, &link));
            }
        }
    }
    Ok(())
}

/// Refuse every path the profile states, other than `protect` (which has its own, stricter
/// check), that goes through a symlink the session could have made; and, with `trusted_links`,
/// every path through a link that is not root's.
pub fn refuse_session_links(p: &Profile, write_trees: &[PathBuf]) -> Result<(), String> {
    refuse_untrusted_links(p, &only_root_changes)?;
    for (field, paths) in p.path_fields() {
        if field == "protect" {
            continue;
        }
        for stated in paths {
            if let Some(link) = session_link(stated, write_trees)? {
                return Err(format!(
                    "{field}: {} goes through the symlink {}, which lies in a write tree, so \
                     the session could point it elsewhere for the next run; name the target \
                     instead",
                    stated.display(),
                    link.display()
                ));
            }
        }
    }
    Ok(())
}

/// A write grant whose stated path ends in a symlink to anything but a directory: a file, a
/// device or a socket. On macOS a file root is pinned so the session cannot replace it with a
/// link, and this refusal is the second line: a link that is there anyway makes the next run
/// refuse, not grant its target (DD-ZW-037). A linked directory is the operator's usual case
/// (~/.cargo on another volume) and is followed; the pin on directory roots keeps the session
/// from making one.
pub fn refuse_linked_file_root(field: &str, stated: &Path, resolved: &Path) -> Result<(), String> {
    let Ok(target) = std::fs::metadata(resolved) else {
        return Ok(());
    };
    if target.is_dir() {
        return Ok(());
    }
    match std::fs::symlink_metadata(stated) {
        Ok(m) if m.file_type().is_symlink() => Err(format!(
            "{field}: {} is a symlink to {}, which is not a directory; a write grant to a \
             file or device must name it directly",
            stated.display(),
            resolved.display()
        )),
        _ => Ok(()),
    }
}

/// Resolve each grant again after the checks above and refuse one that now resolves elsewhere,
/// so the plan is not built on a link swapped while it was checked (DD-ZW-037).
pub fn refuse_moved<'a>(
    grants: impl Iterator<Item = (&'static str, &'a Path, &'a Path)>,
) -> Result<(), String> {
    for (field, stated, resolved) in grants {
        let again = stated
            .canonicalize()
            .map_err(|e| format!("{field}: {}: {e}; refusing", stated.display()))?;
        if again != resolved {
            return Err(format!(
                "{field}: {} resolved to {} and then to {}; it changed while zwinger checked \
                 it, refusing",
                stated.display(),
                resolved.display(),
                again.display()
            ));
        }
    }
    Ok(())
}

/// `~/rest` becomes the invoking user's home joined with `rest`. A bare `~` is YAML's null and
/// stays as written, so it is refused as not absolute. Nothing else is expanded.
pub(crate) fn expand_home(p: &Path) -> Result<PathBuf, String> {
    match p.strip_prefix("~") {
        Ok(rest) if p.as_os_str().len() > 1 => Ok(home_dir()?.join(rest)),
        _ => Ok(p.to_path_buf()),
    }
}

/// Whether getpwuid_r found the user and a home directory: a zero return, an entry, and a
/// directory string. The backends' `home_dir` collects the three facts in unsafe code; the
/// decision is here, where it can be tested.
pub(crate) fn passwd_found(rc: i32, entry: bool, dir: bool) -> bool {
    rc == 0 && entry && dir
}

/// An access `check --require` asserts the session will have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

impl Access {
    pub fn as_str(self) -> &'static str {
        match self {
            Access::Read => "read",
            Access::Write => "write",
        }
    }
}

/// Parse a `--require` argument: `read:PATH` or `write:PATH`, PATH absolute or `~/...` (expanded
/// from the password database, as profile paths are).
pub fn parse_requirement(arg: &str) -> Result<(Access, PathBuf), String> {
    let (access, path) = match arg.split_once(':') {
        Some(("read", p)) => (Access::Read, p),
        Some(("write", p)) => (Access::Write, p),
        _ => {
            return Err(format!("--require {arg}: expected read:PATH or write:PATH"));
        }
    };
    let expanded = expand_home(Path::new(path))?;
    if !expanded.is_absolute() {
        return Err(format!(
            "--require {arg}: the path must be absolute or start with ~/"
        ));
    }
    Ok((access, normalize(&expanded)))
}

/// One rule that can decide a path: a grant or a denial, as stated and as resolved.
#[derive(Debug, Clone, Copy)]
pub struct Rule<'a> {
    pub field: &'static str,
    pub stated: &'a Path,
    pub resolved: &'a Path,
}

/// What a backend's plan says about one path, for `check --require`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub access: Access,
    /// As the requirement named it, after `~/` expansion.
    pub path: PathBuf,
    /// What the kernel resolves it to: different when a symlink lies on the way.
    pub resolved: PathBuf,
    pub allowed: bool,
    /// The rule that decides, or why none does.
    pub reason: String,
}

/// The deepest rule whose resolved path contains `path`. Two rules that both contain a normal
/// path are nested (linux::proofs::ancestors_of_a_path_are_nested), so the longest is the
/// innermost.
fn innermost<'a>(path: &Path, rules: &[Rule<'a>]) -> Option<Rule<'a>> {
    rules
        .iter()
        .filter(|r| within(path, r.resolved))
        .max_by_key(|r| r.resolved.as_os_str().len())
        .copied()
}

/// Decide `access` to `resolved` from the plan's resolved rules. Both backends' plans make the
/// innermost covering rule the deciding one:
/// - Linux (Landlock) only grants; a `deny_read` is enforced by omission, so `deny_read` is
///   empty, and a read stated inside a denied tree is a grant like any other.
/// - macOS (Seatbelt, last matching rule wins) emits grants, then denials, then the read
///   exceptions stated inside a `deny_read`, then denials inside those exceptions, then
///   `protect`. `plan` refuses a denial inside a write grant, a write grant inside a denial and
///   a read equal to a `deny_read`, so each later layer lies strictly inside the earlier one,
///   and the innermost rule is the last one that matches.
///
/// `protect` takes writing back wherever it lies. Paths every session gets from the backend's
/// base policy (the system libraries, /dev/null) are not rules here: they count as denied, so
/// `--require` errs towards reporting a gap, never towards a grant that is not there.
pub fn decide(
    access: Access,
    path: &Path,
    resolved: &Path,
    read: &[Rule],
    write: &[Rule],
    deny_read: &[Rule],
    protect: &[Rule],
) -> Verdict {
    let grants: Vec<Rule> = match access {
        Access::Read => write.iter().chain(read).copied().collect(),
        Access::Write => write.to_vec(),
    };
    let grant = innermost(resolved, &grants);
    let deny = innermost(resolved, deny_read);
    let shown = |r: Rule| format!("{} {}", r.field, r.stated.display());
    let (allowed, reason) = match (grant, deny) {
        (None, Some(d)) => (false, shown(d)),
        (None, None) => (
            false,
            format!(
                "no {} grant covers it",
                if access == Access::Read {
                    "read or write"
                } else {
                    "write"
                }
            ),
        ),
        (Some(g), Some(d)) if g.resolved.as_os_str().len() <= d.resolved.as_os_str().len() => {
            (false, shown(d))
        }
        (Some(g), _) => match protect.iter().find(|p| within(resolved, p.resolved)) {
            Some(p) if access == Access::Write => (false, shown(*p)),
            _ => (true, shown(g)),
        },
    };
    Verdict {
        access,
        path: path.to_path_buf(),
        resolved: resolved.to_path_buf(),
        allowed,
        reason,
    }
}

#[cfg(target_os = "linux")]
use crate::linux::home_dir;
#[cfg(target_os = "macos")]
use crate::macos::home_dir;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn home_dir() -> Result<PathBuf, String> {
    Err("~: no home directory lookup on this platform".into())
}

/// The largest profile accepted, in bytes (REQ-ZW-057). The presets are under 4 KiB.
pub const MAX_PROFILE_BYTES: usize = 256 * 1024;
/// The deepest nesting accepted (REQ-ZW-057), as `nesting_bound` counts it. A profile nests
/// three levels; a parser that recurses per level overflowed its stack near 10,000.
pub const MAX_PROFILE_DEPTH: usize = 64;

/// An upper bound on how deep `text` nests, computed without parsing it, so a recursive parser
/// never sees text deep enough to overflow its stack (REQ-ZW-057). Block nesting needs one more
/// column of indentation per level, or one more `- `, `? ` or `: ` on the same line, so a line
/// adds its indentation plus those indicators. Flow brackets outside quotes and comments add
/// their open depth, carried across lines. The bound may exceed the real depth (brackets in a
/// block scalar count too), never fall short of it.
pub fn nesting_bound(text: &str) -> usize {
    let (mut flow, mut deepest) = (0usize, 0usize);
    for line in text.lines() {
        let body = line.trim_start_matches(' ');
        let mut block = line.len() - body.len();
        let mut rest = body;
        while let Some(r) = ["- ", "? ", ": "].iter().find_map(|i| rest.strip_prefix(i)) {
            block += 1;
            rest = r.trim_start_matches(' ');
        }
        let (mut quote, mut prev) = (None, ' ');
        let mut line_max = flow;
        for c in body.chars() {
            match (quote, c) {
                (Some(q), c) if c == q => quote = None,
                (None, '\'' | '"') => quote = Some(c),
                (None, '#') if prev == ' ' || prev == '\t' => break,
                (None, '[' | '{') => {
                    flow += 1;
                    line_max = line_max.max(flow);
                }
                (None, ']' | '}') => flow = flow.saturating_sub(1),
                _ => {}
            }
            prev = c;
        }
        deepest = deepest.max(block + line_max);
    }
    deepest
}

/// Refuse a profile text over `MAX_PROFILE_BYTES` or deeper than `MAX_PROFILE_DEPTH`.
pub fn within_bounds(text: &str) -> Result<(), String> {
    if text.len() > MAX_PROFILE_BYTES {
        return Err(format!(
            "the profile is {} bytes, over the limit of {MAX_PROFILE_BYTES}; refusing before \
             parsing it",
            text.len()
        ));
    }
    let depth = nesting_bound(text);
    if depth > MAX_PROFILE_DEPTH {
        return Err(format!(
            "the profile nests {depth} levels deep, over the limit of {MAX_PROFILE_DEPTH}; \
             refusing before parsing it"
        ));
    }
    Ok(())
}

/// Read at most `MAX_PROFILE_BYTES + 1` bytes from `r`, so a larger file is refused without
/// being read into memory whole.
pub fn read_bounded(r: impl std::io::Read) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    r.take(MAX_PROFILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

impl Profile {
    pub fn load(path: &Path) -> Result<Self, ProfileError> {
        let read = |e| ProfileError::Read(path.into(), e);
        let bytes = read_bounded(std::fs::File::open(path).map_err(read)?).map_err(read)?;
        let text = String::from_utf8(bytes).map_err(|_| {
            ProfileError::Invalid(path.into(), "the profile is not UTF-8; refusing".into())
        })?;
        Self::parse(path, &text)
    }

    pub fn parse(path: &Path, text: &str) -> Result<Self, ProfileError> {
        // REQ-ZW-057: before the parser recurses over anything.
        within_bounds(text).map_err(|e| ProfileError::Invalid(path.into(), e))?;
        let mut p: Profile = rivet_yaml::from_str(text)
            .map_err(|e| ProfileError::Parse(path.into(), e.to_string()))?;
        // Normal form at the boundary: every later comparison (`within`) relies on it.
        for list in [
            &mut p.read,
            &mut p.write,
            &mut p.read_if_present,
            &mut p.write_if_present,
            &mut p.deny_read,
            &mut p.deny_write,
            &mut p.noexec,
            &mut p.protect,
            &mut p.unix_socket_dirs,
            &mut p.list,
        ] {
            for entry in list.iter_mut() {
                let expanded =
                    expand_home(entry).map_err(|e| ProfileError::Invalid(path.into(), e))?;
                *entry = normalize(&expanded);
            }
        }
        p.validate()
            .map_err(|e| ProfileError::Invalid(path.into(), e))?;
        Ok(p)
    }

    /// The path lists by field name, in a fixed order.
    pub fn path_fields(&self) -> [(&'static str, &[PathBuf]); 10] {
        [
            ("read", &self.read),
            ("write", &self.write),
            ("read_if_present", &self.read_if_present),
            ("write_if_present", &self.write_if_present),
            ("deny_read", &self.deny_read),
            ("deny_write", &self.deny_write),
            ("noexec", &self.noexec),
            ("protect", &self.protect),
            ("unix_socket_dirs", &self.unix_socket_dirs),
            ("list", &self.list),
        ]
    }

    /// Every read grant with its field name: `read`, then `read_if_present`.
    pub fn reads(&self) -> impl Iterator<Item = (&'static str, &PathBuf)> {
        let r = self.read.iter().map(|p| ("read", p));
        r.chain(self.read_if_present.iter().map(|p| ("read_if_present", p)))
    }

    /// Every write grant with its field name: `write`, then `write_if_present`.
    pub fn writes(&self) -> impl Iterator<Item = (&'static str, &PathBuf)> {
        let w = self.write.iter().map(|p| ("write", p));
        w.chain(
            self.write_if_present
                .iter()
                .map(|p| ("write_if_present", p)),
        )
    }

    fn validate(&self) -> Result<(), String> {
        // rivet-yaml reads a plain `~` or `null` as that text when the field is a string
        // (rivet#1354), so a name left null would otherwise load as the name "~".
        let name = self.name.trim();
        if name.is_empty() || matches!(name, "~" | "null" | "Null" | "NULL") {
            return Err("name is empty".into());
        }
        for (field, paths) in self.path_fields() {
            for p in paths {
                if !p.is_absolute() {
                    return Err(format!("{field}: {} is not absolute", p.display()));
                }
                if p.components().any(|c| matches!(c, Component::ParentDir)) {
                    return Err(format!("{field}: {} contains ..", p.display()));
                }
            }
        }
        // A writable tree inside a denied one would re-open the denied tree for writing.
        for (field, w) in self.writes() {
            if let Some(d) = self.deny_read.iter().find(|d| within(w, d)) {
                return Err(format!(
                    "{field}: {} lies inside deny_read {}",
                    w.display(),
                    d.display()
                ));
            }
            if let Some(d) = self.deny_write.iter().find(|d| within(w, d)) {
                return Err(format!(
                    "{field}: {} lies inside deny_write {}",
                    w.display(),
                    d.display()
                ));
            }
        }
        // The same path allowed and denied says nothing; refuse it rather than pick a winner.
        for (field, r) in self.reads() {
            if self.deny_read.contains(r) {
                return Err(format!(
                    "{field}: {} is also listed in deny_read",
                    r.display()
                ));
            }
        }
        // protect: (REQ-ZW-039) only means something strictly inside a write tree.
        for p in &self.protect {
            if !self.writes().any(|(_, w)| within(p, w) && p != w) {
                return Err(format!(
                    "protect: {} lies strictly inside no write tree; outside one it is read-only \
                     already, and a write root itself belongs out of write",
                    p.display()
                ));
            }
        }
        // A socket directory overlapping a denied tree: from Landlock ABI 9 the socket rule
        // covers the whole hierarchy, so the session could connect to sockets deny_read keeps.
        for s in &self.unix_socket_dirs {
            if let Some(d) = self.deny_read.iter().find(|d| within(s, d) || within(d, s)) {
                return Err(format!(
                    "unix_socket_dirs: {} overlaps deny_read {}; name a directory outside every \
                     deny_read tree",
                    s.display(),
                    d.display()
                ));
            }
        }
        self.limits.validate()?;
        let mut ports = self.network.allow_loopback_ports.clone();
        ports.sort_unstable();
        if ports.contains(&0) {
            return Err("network.allow_loopback_ports: port 0 is not a port; remove it".into());
        }
        if let Some(w) = ports.windows(2).find(|w| w[0] == w[1]) {
            return Err(format!(
                "network.allow_loopback_ports lists {} twice; remove one",
                w[0]
            ));
        }
        if self.network.mode == NetworkMode::Unfiltered {
            if !self.network.allow_loopback_ports.is_empty() {
                return Err(
                    "network.allow_loopback_ports is implied by mode = \"unfiltered\"; \
                            remove one of them"
                        .into(),
                );
            }
            if !self.network.allow.is_empty() {
                return Err(
                    "network.allow lists hosts, but mode = \"unfiltered\" allows every \
                            host; remove one of them"
                        .into(),
                );
            }
            if self.network.allow_local_binding {
                return Err(
                    "network.allow_local_binding is implied by mode = \"unfiltered\"; \
                            remove one of them"
                        .into(),
                );
            }
        }
        for h in &self.network.allow {
            if h.is_empty() || h.contains(['*', '/', ':']) || h.contains(char::is_whitespace) {
                return Err(format!("network.allow: {h:?} is not an exact host name"));
            }
        }
        for m in &self.mach_lookup {
            if m.is_empty() || m.contains('*') || m.contains(char::is_whitespace) {
                return Err(format!("mach_lookup: {m:?} is not an exact service name"));
            }
        }
        crate::env::validate_keep(&self.env_keep)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule<'a>(field: &'static str, p: &'a str) -> Rule<'a> {
        Rule {
            field,
            stated: Path::new(p),
            resolved: Path::new(p),
        }
    }

    /// decide(access, path) against: read /r, write /w, read exception /o/pub inside
    /// deny_read /o, deny_read /o/pub/in inside that exception, protect /w/keep.
    fn decided(access: Access, path: &str) -> (bool, String) {
        let read = [rule("read", "/r"), rule("read", "/o/pub")];
        let write = [rule("write", "/w")];
        let deny = [rule("deny_read", "/o"), rule("deny_read", "/o/pub/in")];
        let protect = [rule("protect", "/w/keep")];
        let v = decide(
            access,
            Path::new(path),
            Path::new(path),
            &read,
            &write,
            &deny,
            &protect,
        );
        assert_eq!((v.access, v.path.as_path()), (access, Path::new(path)));
        (v.allowed, v.reason)
    }

    #[test]
    fn require_is_decided_by_the_innermost_rule() {
        let r = Access::Read;
        let w = Access::Write;
        assert_eq!(decided(r, "/r/a"), (true, "read /r".into()));
        assert_eq!(decided(r, "/w/a"), (true, "write /w".into()));
        assert_eq!(decided(w, "/w/a"), (true, "write /w".into()));
        assert_eq!(
            decided(w, "/r/a"),
            (false, "no write grant covers it".into())
        );
        assert_eq!(
            decided(r, "/x"),
            (false, "no read or write grant covers it".into())
        );
        // a denial with no grant around it, the exception inside it, a denial inside that
        assert_eq!(decided(r, "/o/a"), (false, "deny_read /o".into()));
        assert_eq!(decided(r, "/o/pub/k"), (true, "read /o/pub".into()));
        assert_eq!(
            decided(r, "/o/pub/in/k"),
            (false, "deny_read /o/pub/in".into())
        );
        // protect takes writing back, not reading
        assert_eq!(decided(w, "/w/keep/f"), (false, "protect /w/keep".into()));
        assert_eq!(decided(r, "/w/keep/f"), (true, "write /w".into()));
        assert_eq!(decided(w, "/w/keeper"), (true, "write /w".into()));
        // "/rx" shares a byte prefix with "/r" but is not inside it
        assert!(!decided(r, "/rx").0);
    }

    #[test]
    fn a_grant_and_a_denial_on_the_same_path_deny() {
        // plan refuses this profile; decide still errs towards denied
        let v = decide(
            Access::Read,
            Path::new("/d/f"),
            Path::new("/d/f"),
            &[rule("read", "/d")],
            &[],
            &[rule("deny_read", "/d")],
            &[],
        );
        assert_eq!((v.allowed, v.reason.as_str()), (false, "deny_read /d"));
    }

    #[test]
    fn the_verdict_keeps_the_path_as_asked_and_decides_on_the_resolved_one() {
        let v = decide(
            Access::Read,
            Path::new("/link/f"),
            Path::new("/r/f"),
            &[rule("read", "/r")],
            &[],
            &[],
            &[],
        );
        assert_eq!(v.path, Path::new("/link/f"));
        assert_eq!(v.resolved, Path::new("/r/f"));
        assert!(v.allowed);
    }

    #[test]
    fn requirements_parse_read_and_write_with_absolute_or_home_paths() {
        assert_eq!(
            parse_requirement("read:/a//b/").unwrap(),
            (Access::Read, PathBuf::from("/a/b"))
        );
        assert_eq!(
            parse_requirement("write:/a").unwrap(),
            (Access::Write, PathBuf::from("/a"))
        );
        let (_, home) = parse_requirement("read:~/x").unwrap();
        assert!(home.is_absolute() && home.ends_with("x"), "{home:?}");
        for bad in ["exec:/a", "read", "read:a/b", "/a", "read:~"] {
            assert!(parse_requirement(bad).is_err(), "{bad}");
        }
        assert_eq!(Access::Read.as_str(), "read");
        assert_eq!(Access::Write.as_str(), "write");
    }

    fn parse(t: &str) -> Result<Profile, ProfileError> {
        Profile::parse(Path::new("t.yaml"), t)
    }

    fn invalid(t: &str) -> bool {
        matches!(parse(t), Err(ProfileError::Invalid(..)))
    }

    const OK: &str = r#"
name: demo
read: [/usr, /Users/me/.ssh/id_ed25519.pub]
write:
  - /Users/me/git/demo
  - /tmp/demo
deny_read: [/Users/me/.ssh]
deny_write: [/Users/me/git/demo/.claude/settings.json]
mach_lookup: [com.apple.server.bluetooth]
network:
  allow: [model-api.example, github.com]
  allow_local_binding: true
"#;

    // rivet: verifies REQ-ZW-002
    #[test]
    fn valid_profile_loads() {
        let p = parse(OK).unwrap();
        assert_eq!(p.name, "demo");
        assert_eq!(p.read.len(), 2);
        assert_eq!(p.write.len(), 2);
        assert_eq!(p.deny_read.len(), 1);
        assert_eq!(p.deny_write.len(), 1);
        assert_eq!(p.network.allow.len(), 2);
        assert!(p.network.allow_local_binding);
        assert_eq!(p.mach_lookup.len(), 1);
    }

    #[test]
    fn defaults_are_the_closed_ones() {
        let p = parse("name: \"x\"\n").unwrap();
        assert!(p.read.is_empty() && p.write.is_empty());
        assert!(p.network.allow.is_empty(), "empty allow means no egress");
        assert!(!p.network.allow_local_binding);
        assert_eq!(p.signals, Signals::Sandbox);
    }

    // rivet: verifies REQ-ZW-049
    #[test]
    fn signals_take_sandbox_or_self_and_nothing_else() {
        let s = |v: &str| parse(&format!("name: \"x\"\nsignals: {v}\n"));
        assert_eq!(s("self").unwrap().signals, Signals::OwnProcess);
        assert_eq!(s("sandbox").unwrap().signals, Signals::Sandbox);
        for bad in ["Self", "own", "none", "true", "[self]"] {
            assert!(s(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn missing_file_fails_closed() {
        assert!(matches!(
            Profile::load(Path::new("/nonexistent/zwinger.yaml")),
            Err(ProfileError::Read(..))
        ));
    }

    #[test]
    fn unknown_key_fails_closed() {
        assert!(matches!(
            parse("name: \"x\"\nallow_all: true\n"),
            Err(ProfileError::Parse(..))
        ));
        assert!(matches!(
            parse("name: \"x\"\nnetwork:\n  allow: []\n  open: true\n"),
            Err(ProfileError::Parse(..))
        ));
    }

    // rivet: verifies REQ-ZW-001
    #[test]
    fn yaml_constructs_that_could_change_meaning_fail_closed() {
        for (why, t) in [
            ("duplicate key", "name: x\nname: y\n"),
            (
                "duplicate nested key",
                "name: x\nnetwork:\n  mode: none\n  mode: unfiltered\n",
            ),
            (
                "YAML 1.1 yes is not a boolean",
                "name: x\nnetwork:\n  allow_local_binding: yes\n",
            ),
            (
                "YAML 1.1 on is not a boolean",
                "name: x\nnetwork:\n  allow_local_binding: on\n",
            ),
            ("tag", "name: !!str x\n"),
            ("second document", "name: x\n---\nname: y\nread: [/]\n"),
            ("merge key", "name: x\n<<: {read: [/usr]}\n"),
            ("empty document", ""),
            ("scalar where a list belongs", "name: x\nread: /usr\n"),
        ] {
            assert!(
                matches!(parse(t), Err(ProfileError::Parse(..))),
                "{why}: {t:?}"
            );
        }
    }

    #[test]
    fn null_name_fails_closed() {
        for t in ["name:\n", "name: ~\n", "name: null\n", "name: NULL\n"] {
            assert!(invalid(t), "{t:?}");
        }
    }

    #[test]
    fn a_password_lookup_needs_every_part() {
        assert!(passwd_found(0, true, true));
        assert!(!passwd_found(34, true, true), "ERANGE");
        assert!(!passwd_found(0, false, true), "no entry");
        assert!(!passwd_found(0, true, false), "no directory");
    }

    // rivet: verifies REQ-ZW-031
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_leading_tilde_is_the_users_home_from_the_password_database() {
        let home = home_dir().unwrap();
        assert!(home.is_absolute(), "{}", home.display());
        let p = parse("name: x\nwrite: [\"~/repo\"]\ndeny_read: [\"~/.ssh\"]\n").unwrap();
        assert_eq!(p.write, vec![home.join("repo")]);
        assert_eq!(p.deny_read, vec![home.join(".ssh")]);
        // Not expanded: another user's home, the environment, a tilde later in the path.
        assert!(invalid("name: x\nread: [\"~root/x\"]\n"));
        assert!(invalid("name: x\nread: [\"$HOME/x\"]\n"));
        let p = parse("name: x\nread: [\"/a/~/b\"]\n").unwrap();
        assert_eq!(p.read, vec![PathBuf::from("/a/~/b")]);
    }

    #[test]
    fn null_paths_fail_closed() {
        // `~` reads as the text "~", which is not absolute.
        assert!(invalid("name: x\nread: [~]\n"));
        assert!(invalid("name: x\nwrite: [null]\n"));
    }

    #[test]
    fn wrong_type_fails_closed() {
        assert!(matches!(
            parse("name: \"x\"\nread: \"/usr\"\n"),
            Err(ProfileError::Parse(..))
        ));
        assert!(matches!(
            parse("name: \"x\"\nnetwork:\n  allow_local_binding: \"yes\"\n"),
            Err(ProfileError::Parse(..))
        ));
    }

    #[test]
    fn missing_name_fails_closed() {
        assert!(matches!(parse("write: []\n"), Err(ProfileError::Parse(..))));
        assert!(invalid("name: \" \"\n"));
    }

    #[test]
    fn relative_paths_fail_closed_in_every_path_field() {
        for field in [
            "read",
            "write",
            "read_if_present",
            "write_if_present",
            "deny_read",
            "deny_write",
            "noexec",
            "protect",
        ] {
            assert!(
                invalid(&format!("name: \"x\"\n{field}: [\"repo\"]\n")),
                "{field}"
            );
        }
    }

    #[test]
    fn dotdot_paths_fail_closed_in_every_path_field() {
        for field in [
            "read",
            "write",
            "read_if_present",
            "write_if_present",
            "deny_read",
            "deny_write",
            "noexec",
        ] {
            assert!(
                invalid(&format!("name: \"x\"\n{field}: [\"/repo/../etc\"]\n")),
                "{field}"
            );
        }
    }

    #[test]
    fn write_inside_deny_read_fails_closed() {
        assert!(invalid(
            "name: \"x\"\nwrite: [\"/Users/me/.ssh/x\"]\ndeny_read: [\"/Users/me/.ssh\"]\n"
        ));
        assert!(invalid(
            "name: \"x\"\nwrite: [\"/Users/me/.ssh\"]\ndeny_read: [\"/Users/me/.ssh\"]\n"
        ));
    }

    #[test]
    fn write_inside_deny_write_fails_closed() {
        assert!(invalid(
            "name: \"x\"\nwrite: [\"/r/.claude/x\"]\ndeny_write: [\"/r/.claude\"]\n"
        ));
    }

    #[test]
    fn deny_write_inside_write_is_a_carve_out() {
        assert!(parse("name: \"x\"\nwrite: [\"/r\"]\ndeny_write: [\"/r/.claude\"]\n").is_ok());
    }

    // rivet: verifies REQ-ZW-039
    #[test]
    fn protect_must_lie_strictly_inside_a_write_tree() {
        assert!(parse("name: \"x\"\nwrite: [\"/r\"]\nprotect: [\"/r/.git/hooks\"]\n").is_ok());
        assert!(parse("name: \"x\"\nwrite_if_present: [\"/r\"]\nprotect: [\"/r/.git\"]\n").is_ok());
        assert!(invalid(
            "name: \"x\"\nread: [\"/r\"]\nprotect: [\"/r/.git\"]\n"
        ));
        assert!(invalid("name: \"x\"\nwrite: [\"/r\"]\nprotect: [\"/r\"]\n"));
        assert!(invalid(
            "name: \"x\"\nwrite: [\"/r\"]\nprotect: [\"/q/.git\"]\n"
        ));
    }

    #[test]
    fn read_equal_to_deny_read_fails_closed() {
        assert!(invalid(
            "name: \"x\"\nread: [\"/Users/me/.ssh\"]\ndeny_read: [\"/Users/me/.ssh\"]\n"
        ));
    }

    #[test]
    fn read_inside_deny_read_is_an_exception() {
        assert!(
            parse(
                "name: \"x\"\nread: [\"/Users/me/.ssh/k.pub\"]\ndeny_read: [\"/Users/me/.ssh\"]\n"
            )
            .is_ok()
        );
    }

    #[test]
    fn non_exact_hosts_fail_closed() {
        for h in [
            "*.github.com",
            "",
            "github.com/x",
            "github.com:443",
            "git hub.com",
        ] {
            assert!(
                invalid(&format!("name: \"x\"\nnetwork:\n  allow: [{h:?}]\n")),
                "{h:?}"
            );
        }
    }

    #[test]
    fn non_exact_mach_services_fail_closed() {
        for m in ["", "com.apple.*", "com.apple. x"] {
            assert!(
                invalid(&format!("name: \"x\"\nmach_lookup: [{m:?}]\n")),
                "{m:?}"
            );
        }
    }

    #[test]
    fn refusals_name_the_file_and_the_reason() {
        let read = Profile::load(Path::new("/nonexistent/z.yaml"))
            .unwrap_err()
            .to_string();
        assert!(
            read.starts_with("/nonexistent/z.yaml: cannot read profile: "),
            "{read}"
        );
        let p = parse("name: x\nread: /usr\n").unwrap_err().to_string();
        assert!(p.starts_with("t.yaml: not a valid profile: "), "{p}");
        let i = parse("name: \"x\"\nwrite: [\"repo\"]\n")
            .unwrap_err()
            .to_string();
        assert_eq!(i, "t.yaml: write: repo is not absolute");
    }
    // rivet: verifies REQ-ZW-009
    #[test]
    fn network_modes_parse_and_default_to_none() {
        let p = parse("name: \"x\"\n").unwrap();
        assert_eq!(p.network.mode, NetworkMode::None);
        assert_eq!(p.network.unix_sockets, UnixSockets::Confined);
        let p = parse(
            "name: \"x\"\nnetwork:\n  mode: \"unfiltered\"\n  unix_sockets: \"unfiltered\"\n",
        )
        .unwrap();
        assert_eq!(p.network.mode, NetworkMode::Unfiltered);
        assert_eq!(p.network.unix_sockets, UnixSockets::Unfiltered);
    }

    // rivet: verifies REQ-ZW-009
    #[test]
    fn unknown_network_values_fail_closed() {
        for body in [
            "mode: \"ports\"",
            "mode: \"all\"",
            "mode: \"Unfiltered\"",
            "unix_sockets: \"any\"",
            "mode: true",
        ] {
            assert!(
                matches!(
                    parse(&format!("name: \"x\"\nnetwork:\n  {body}\n")),
                    Err(ProfileError::Parse(..))
                ),
                "{body}"
            );
        }
    }

    // rivet: verifies REQ-ZW-009
    #[test]
    fn unfiltered_with_host_or_binding_allowances_fails_closed() {
        assert!(invalid(
            "name: \"x\"\nnetwork:\n  mode: \"unfiltered\"\n  allow: [\"github.com\"]\n"
        ));
        assert!(invalid(
            "name: \"x\"\nnetwork:\n  mode: \"unfiltered\"\n  allow_local_binding: true\n"
        ));
    }

    // rivet: verifies REQ-ZW-044
    #[test]
    fn loopback_ports_are_checked() {
        assert!(parse("name: \"x\"\nnetwork:\n  allow_loopback_ports: [3128, 18480]\n").is_ok());
        assert!(invalid(
            "name: \"x\"\nnetwork:\n  allow_loopback_ports: [0]\n"
        ));
        assert!(invalid(
            "name: \"x\"\nnetwork:\n  allow_loopback_ports: [3128, 3128]\n"
        ));
        // Not a u16: a parse error.
        assert!(parse("name: \"x\"\nnetwork:\n  allow_loopback_ports: [70000]\n").is_err());
        assert!(invalid(
            "name: \"x\"\nnetwork:\n  mode: \"unfiltered\"\n  allow_loopback_ports: [3128]\n"
        ));
    }

    #[test]
    fn if_present_grants_follow_the_same_contradiction_rules() {
        assert!(invalid(
            "name: \"x\"\nwrite_if_present: [\"/s/x\"]\ndeny_read: [\"/s\"]\n"
        ));
        assert!(invalid(
            "name: \"x\"\nwrite_if_present: [\"/r/.c/x\"]\ndeny_write: [\"/r/.c\"]\n"
        ));
        assert!(invalid(
            "name: \"x\"\nread_if_present: [\"/s\"]\ndeny_read: [\"/s\"]\n"
        ));
        let e = parse("name: \"x\"\nwrite_if_present: [\"/s/x\"]\ndeny_read: [\"/s\"]\n")
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("write_if_present: /s/x lies inside deny_read /s"),
            "{e}"
        );
    }

    // rivet: verifies REQ-ZW-057
    #[test]
    fn the_nesting_bound_never_falls_short_of_the_depth() {
        let n = nesting_bound;
        assert_eq!(n(""), 0);
        assert_eq!(n("name: x\n"), 0);
        assert_eq!(n("a: [b, c]\n"), 1);
        assert_eq!(n("a: [[b], {c: [d]}]\n"), 3);
        // Brackets in quotes and comments do not nest.
        assert_eq!(n("a: \"[[[[\"\nb: '{{' # [[[[\n"), 0);
        // After a quote closes, brackets count again.
        assert_eq!(n("a: \"x\" [y]\n"), 1);
        assert_eq!(n("a: '[' [[y]]\n"), 2);
        // A # inside a word is not a comment.
        assert_eq!(n("a: x#[\n"), 1);
        // Block nesting: one column, or one compact indicator, per level.
        assert_eq!(n("a:\n  b:\n    - c\n"), 5);
        assert_eq!(n("- - - - x\n"), 4);
        assert_eq!(n("? ? x\n"), 2);
        // Flow depth carries across lines.
        assert_eq!(n("a: [\n  [\n    [x]\n  ]\n]\n"), 7);
        // The presets stay far below the limit.
        for name in crate::presets::names() {
            let text = crate::presets::get(name).unwrap();
            assert!(n(text) < MAX_PROFILE_DEPTH / 4, "{name}: {}", n(text));
        }
    }

    // rivet: verifies REQ-ZW-060
    #[test]
    fn a_path_through_a_symlink_in_a_write_tree_is_found_and_one_above_it_is_not() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("zw-sl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("w/real")).unwrap();
        std::fs::create_dir_all(root.join("elsewhere")).unwrap();
        symlink(root.join("elsewhere"), root.join("w/vendor")).unwrap();
        symlink(root.join("w"), root.join("op")).unwrap();
        let trees = vec![root.join("w").canonicalize().unwrap()];
        let found = |p: &str| session_link(&root.join(p), &trees).unwrap();
        assert_eq!(found("w/vendor/x"), Some(root.join("w/vendor")));
        assert_eq!(found("w/vendor"), Some(root.join("w/vendor")));
        assert_eq!(found("w/real"), None);
        // The operator's link above the write tree is followed; one inside it is found.
        assert_eq!(found("op/real"), None);
        assert_eq!(found("op/vendor"), Some(root.join("op/vendor")));
        assert_eq!(found("absent/x"), None);
        // A path that does not exist yet inside a write tree is not a link either.
        assert_eq!(found("w/absent/x"), None);
        // A path zwinger cannot inspect (ENOTDIR through a file, not NotFound) is refused in
        // a write tree, where the session could have made it, and left alone outside them.
        std::fs::write(root.join("w/file"), "").unwrap();
        std::fs::write(root.join("elsewhere/file"), "").unwrap();
        let e = session_link(&root.join("w/file/x"), &trees).unwrap_err();
        assert!(e.contains("refusing"), "{e}");
        assert_eq!(
            session_link(&root.join("elsewhere/file/x"), &trees),
            Ok(None)
        );
        // Negative control: with no write tree, the same link is nobody's to change.
        assert_eq!(session_link(&root.join("w/vendor/x"), &[]), Ok(None));
        let w = root.join("w");
        let text = format!(
            "name: s\nwrite: [{w:?}]\nread_if_present: [{:?}]\n",
            w.join("vendor")
        );
        let p = parse(&text).unwrap();
        let e = refuse_session_links(&p, &trees).unwrap_err();
        assert!(
            e.starts_with("read_if_present: ") && e.contains("symlink"),
            "{e}"
        );
        let text = format!("name: s\nwrite: [{w:?}]\nread: [{:?}]\n", w.join("real"));
        assert!(refuse_session_links(&parse(&text).unwrap(), &trees).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    // rivet: verifies REQ-ZW-072
    #[test]
    fn trusted_links_refuses_a_link_that_is_not_roots_and_follows_one_that_is() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("zw-tl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["sys", "mine/repo/sub", "other"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let root = root.canonicalize().unwrap();
        symlink(root.join("mine/repo"), root.join("sys/ok")).unwrap();
        symlink("../mine/repo", root.join("sys/rel")).unwrap();
        symlink(root.join("other"), root.join("mine/swapped")).unwrap();
        symlink(root.join("mine/swapped"), root.join("sys/chain")).unwrap();
        symlink(root.join("sys/loop"), root.join("sys/loop")).unwrap();
        // Stands in for root's directories, which a test cannot make.
        let sys = root.join("sys");
        let trusted = |d: &Path| within(d, &sys);
        let walk = |p: &str| walk_links(&root.join(p), &trusted);
        let found = |p: &str| {
            walk(p).map(|w| match w {
                Walk::Untrusted(l) => Some(l),
                Walk::Resolved(_) => None,
            })
        };
        let resolved = |p: &str| Ok(Walk::Resolved(root.join(p)));
        assert_eq!(walk("sys/ok/sub"), resolved("mine/repo/sub"));
        assert_eq!(walk("sys/rel/absent/x"), resolved("mine/repo/absent/x"));
        // The path a plan uses must be the one the walk ends at.
        let confirm = |stated: &str, used: &str| {
            let (stated, used) = (root.join(stated), root.join(used));
            confirm_links_with(
                [("write", stated.as_path(), used.as_path())].into_iter(),
                &trusted,
            )
        };
        assert!(confirm("sys/ok", "mine/repo").is_ok());
        assert!(confirm("mine/repo", "mine/repo").is_ok());
        // Resolved through a link that was gone again when the first walk looked.
        let e = confirm("mine/repo", "other").unwrap_err();
        assert!(e.contains("changed while zwinger checked it"), "{e}");
        // The link is back.
        let e = confirm("mine/swapped", "other").unwrap_err();
        assert!(e.contains("somebody other than root"), "{e}");
        assert_eq!(found("mine/repo/sub"), Ok(None));
        assert_eq!(found("sys/ok/sub"), Ok(None));
        assert_eq!(found("sys/rel/sub"), Ok(None));
        assert_eq!(found("mine/absent/x"), Ok(None));
        assert_eq!(found("mine/swapped"), Ok(Some(root.join("mine/swapped"))));
        // Also behind a trusted link.
        assert_eq!(found("sys/chain/x"), Ok(Some(root.join("mine/swapped"))));
        assert!(found("sys/loop").unwrap_err().contains("too many symlinks"));

        // In a profile: refused when set, followed (as before) when not.
        let profile = |line: &str| {
            let w = root.join("mine/swapped");
            parse(&format!("name: s\nwrite: [{w:?}]\n{line}")).unwrap()
        };
        let e = refuse_session_links(&profile("trusted_links: true\n"), &[]).unwrap_err();
        assert!(
            e.starts_with("write: ") && e.contains("trusted_links"),
            "{e}"
        );
        assert!(refuse_session_links(&profile("trusted_links: false\n"), &[]).is_ok());
        assert!(refuse_session_links(&profile(""), &[]).is_ok());

        // The real rule: root's directories count, this user's and shared ones do not.
        assert!(only_root_changes(Path::new("/usr/bin")));
        assert!(!only_root_changes(
            Path::new("/tmp").canonicalize().unwrap().as_path()
        ));
        assert!(!only_root_changes(&root.join("absent")));
        if std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&root).unwrap()) != 0 {
            assert!(!only_root_changes(&root));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    // rivet: verifies REQ-ZW-060
    #[test]
    fn a_file_write_root_through_a_link_and_a_grant_that_moved_are_refused() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("zw-fr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("d")).unwrap();
        std::fs::write(root.join("f"), "x").unwrap();
        symlink(root.join("f"), root.join("lf")).unwrap();
        symlink(root.join("d"), root.join("ld")).unwrap();
        let rf = root.join("f").canonicalize().unwrap();
        let rd = root.join("d").canonicalize().unwrap();
        let e = refuse_linked_file_root("write", &root.join("lf"), &rf).unwrap_err();
        assert!(
            e.starts_with("write: ") && e.contains("must name it directly"),
            "{e}"
        );
        // Controls: the file named directly and a linked directory are kept.
        assert!(refuse_linked_file_root("write", &root.join("f"), &rf).is_ok());
        assert!(refuse_linked_file_root("write", &root.join("ld"), &rd).is_ok());
        // A link to a device is refused as well: the session could point one into /dev.
        let null = Path::new("/dev/null");
        symlink(null, root.join("ln")).unwrap();
        assert!(refuse_linked_file_root("write", &root.join("ln"), null).is_err());
        assert!(refuse_linked_file_root("write", null, null).is_ok());
        // A grant that resolves elsewhere on the second look is refused; the same one is not.
        let same = [("read", root.join("ld"), rd.clone())];
        fn it<'a>(
            v: &'a [(&'static str, PathBuf, PathBuf)],
        ) -> Vec<(&'static str, &'a Path, &'a Path)> {
            v.iter()
                .map(|(f, s, r)| (*f, s.as_path(), r.as_path()))
                .collect()
        }
        assert!(refuse_moved(it(&same).into_iter()).is_ok());
        let moved = [("read", root.join("ld"), rf.clone())];
        let e = refuse_moved(it(&moved).into_iter()).unwrap_err();
        assert!(e.contains("changed while zwinger checked it"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }

    // rivet: verifies REQ-ZW-060
    #[test]
    fn a_socket_directory_overlapping_deny_read_is_refused() {
        for dirs in ["[/r/run]", "[/r/run/gnupg/s]", "[/r/run/gnupg]"] {
            let t = format!("name: s\ndeny_read: [/r/run/gnupg]\nunix_socket_dirs: {dirs}\n");
            assert!(invalid(&t), "{dirs}");
        }
        let ok = "name: s\ndeny_read: [/r/run/gnupg]\nunix_socket_dirs: [/r/run/sccache]\n";
        assert!(parse(ok).is_ok());
    }

    // rivet: verifies REQ-ZW-058
    #[test]
    fn limits_parse_and_zero_overflow_or_unknown_ones_are_refused() {
        let p = parse("name: s\nlimits: {open_files: 64, file_size_mib: 3}\n").unwrap();
        assert_eq!(
            p.limits.rlimits(),
            vec![(Rlimit::OpenFiles, 64), (Rlimit::FileSize, 3 << 20)]
        );
        assert!(p.limits.refuse_session_wide("x").is_ok());
        assert!(parse("name: s\n").unwrap().limits.rlimits().is_empty());
        for bad in [
            "open_files: 0",
            "file_size_mib: 0",
            "processes: 0",
            "memory_mib: 0",
            "file_size_mib: 17592186044416",
            "memory_mib: 17592186044416",
        ] {
            assert!(invalid(&format!("name: s\nlimits: {{{bad}}}\n")), "{bad}");
        }
        // The largest MiB count that fits in bytes is accepted.
        let max = parse("name: s\nlimits: {file_size_mib: 17592186044415}\n").unwrap();
        assert_eq!(max.limits.rlimits()[0].1, 17592186044415 << 20);
        assert!(parse("name: s\nlimits: {cpu: 1}\n").is_err());
        for (field, text) in [
            ("processes", "processes: 10"),
            ("memory_mib", "memory_mib: 10"),
        ] {
            let p = parse(&format!("name: s\nlimits: {{{text}}}\n")).unwrap();
            let e = p.limits.refuse_session_wide("why").unwrap_err();
            assert_eq!(e, format!("limits.{field}: why; remove it"));
        }
    }

    // rivet: verifies REQ-ZW-057
    #[test]
    fn a_profile_at_the_limits_parses_and_one_past_them_is_refused() {
        let nested = |d: usize| format!("name: s\nread: {}{}\n", "[".repeat(d), "]".repeat(d));
        // At the depth limit the text reaches the parser (which refuses it as a profile for its
        // shape, not its depth); one past it never does.
        let at = parse(&nested(MAX_PROFILE_DEPTH)).unwrap_err().to_string();
        assert!(!at.contains("levels deep"), "{at}");
        let past = parse(&nested(MAX_PROFILE_DEPTH + 1))
            .unwrap_err()
            .to_string();
        assert!(past.contains("nests 65 levels deep"), "{past}");
        let indented = format!("name: s\n{}x: 1\n", " ".repeat(MAX_PROFILE_DEPTH + 1));
        assert!(
            parse(&indented)
                .unwrap_err()
                .to_string()
                .contains("levels deep"),
            "deep indentation counts"
        );
        // Size: exactly the limit is read and parsed, one byte more is refused.
        let pad = |len: usize| {
            let head = "name: s\n#";
            format!("{head}{}", "x".repeat(len - head.len()))
        };
        assert!(parse(&pad(MAX_PROFILE_BYTES)).is_ok());
        let over = parse(&pad(MAX_PROFILE_BYTES + 1)).unwrap_err().to_string();
        assert!(over.contains("bytes, over the limit"), "{over}");
        // read_bounded stops one byte past the limit.
        let huge = vec![b'#'; MAX_PROFILE_BYTES * 4];
        assert_eq!(
            read_bounded(&huge[..]).unwrap().len(),
            MAX_PROFILE_BYTES + 1
        );
    }
}

#[cfg(test)]
mod within_tests {
    use super::{normalize, within};
    use std::path::Path;

    /// Every string up to `max` bytes over the alphabet.
    fn all_paths(max: usize) -> Vec<String> {
        let mut out = vec![String::new()];
        let mut frontier = vec![String::new()];
        for _ in 0..max {
            let mut next = Vec::new();
            for p in &frontier {
                for c in ['/', 'a', 'b', '.'] {
                    next.push(format!("{p}{c}"));
                }
            }
            out.extend(next.iter().cloned());
            frontier = next;
        }
        out
    }

    /// The Kani proofs rely on `within` of normal forms meaning `Path::starts_with` of the raw
    /// paths: checked exhaustively for
    /// every pair of paths up to 5 bytes over {'/', 'a', 'b', '.'} (1365 paths, ~1.9M pairs).
    #[test]
    fn within_agrees_with_path_starts_with() {
        let paths = all_paths(5);
        let mut checked = 0usize;
        for a in &paths {
            for b in &paths {
                let (pa, pb) = (Path::new(a), Path::new(b));
                assert_eq!(
                    within(&normalize(pa), &normalize(pb)),
                    pa.starts_with(pb),
                    "within({a:?}, {b:?})"
                );
                checked += 1;
            }
        }
        assert_eq!(checked, paths.len() * paths.len());
        assert_eq!(paths.len(), 1365);
    }
}
