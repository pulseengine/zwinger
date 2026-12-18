//! Confinement events for warte's probe (pulseengine/warte#223, option A, owner decision
//! 2026-11-27): one JSON file per `zwinger run`, in the state dir the probe collects from.
//!
//! Only the fields agreed in warte#223 leave the machine: the profile's name and sha256, the
//! verdict, a refusal category, the Landlock ABI, the network mode, the not-enforced list and
//! grant counts. No path, argument or command line is written, because refusal texts and
//! grants name paths; a refusal is reduced to its category.
//!
//! Events never decide confinement. A directory that cannot be created or a file that cannot
//! be written is reported on stderr and the session proceeds (or is refused) exactly as it
//! would without events.

use serde::Serialize;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

/// The schema name in every event. A new field or a changed meaning bumps it.
pub const SCHEMA: &str = "zwinger.event.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Confined,
    Refused,
}

/// One session's outcome, as the probe receives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Event {
    pub schema: &'static str,
    pub zwinger_version: &'static str,
    /// Unix seconds when zwinger decided.
    pub time: u64,
    /// The zwinger process, which becomes the session's process after exec.
    pub pid: u32,
    /// `None` when the profile could not be loaded.
    pub profile: Option<String>,
    /// sha256 of the profile file's bytes, `None` when it could not be read.
    pub profile_sha256: Option<String>,
    pub verdict: Verdict,
    /// Why a session was refused, as one of [`CATEGORIES`]; `None` when confined.
    pub category: Option<&'static str>,
    pub landlock_abi: Option<i32>,
    pub network: Option<&'static str>,
    pub not_enforced: Vec<String>,
    pub read_grants: usize,
    pub write_grants: usize,
    pub skipped_grants: usize,
    /// The directory beside this record, `<stem>.nested`, where zwinger runs inside the session
    /// write their events (zwinger#128). Its records are written from inside the session and
    /// prove only what the session chose to leave there. Absent when none was created.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nested_events: Option<String>,
    /// What `run --join` was given (seam zwinger-warte/event-join-keys): the CI runner's name as
    /// GitHub reports it, the CI run, the agent session. Labels from the caller, not proof.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ci_runner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ci_run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_session_id: Option<String>,
}

/// The join keys of a run, from `--join KEY=VALUE` (REQ-ZW-073).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Join {
    pub ci_runner: Option<String>,
    pub ci_run_id: Option<String>,
    pub agent_session_id: Option<String>,
}

/// The longest value a join key takes, in bytes.
const MAX_JOIN_VALUE: usize = 128;

impl Join {
    /// Take one `KEY=VALUE`. An unknown key, a key given twice and a malformed value are errors.
    pub fn set(&mut self, arg: &str) -> Result<(), String> {
        let (key, value) = arg
            .split_once('=')
            .ok_or_else(|| format!("--join {arg}: expected KEY=VALUE"))?;
        let (slot, ok): (_, fn(u8) -> bool) = match key {
            // A runner's name may hold spaces.
            "ci_runner" => (&mut self.ci_runner, |b| b == b' ' || b.is_ascii_graphic()),
            "ci_run_id" => (&mut self.ci_run_id, |b| b.is_ascii_digit()),
            "agent_session_id" => (&mut self.agent_session_id, |b| b.is_ascii_graphic()),
            _ => {
                return Err(format!(
                    "--join {key}: unknown key; keys: ci_runner, ci_run_id, agent_session_id"
                ));
            }
        };
        if value.is_empty()
            || value.len() > MAX_JOIN_VALUE
            || value.trim() != value
            || !value.bytes().all(ok)
        {
            return Err(format!("--join {key}: malformed value"));
        }
        if slot.is_some() {
            return Err(format!("--join {key}: given twice"));
        }
        *slot = Some(value.to_string());
        Ok(())
    }

    /// Whether any key was given. Such a run always writes its end record.
    pub fn any(&self) -> bool {
        *self != Join::default()
    }
}

/// Every refusal category an event can carry.
pub const CATEGORIES: [&str; 7] = [
    "profile",
    "path",
    "carve-out",
    "noexec",
    "network",
    "kernel",
    "backend",
];

impl Event {
    fn base(profile: Option<String>, profile_sha256: Option<String>, verdict: Verdict) -> Event {
        Event {
            schema: SCHEMA,
            zwinger_version: env!("CARGO_PKG_VERSION"),
            time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            pid: std::process::id(),
            profile,
            profile_sha256,
            verdict,
            category: None,
            landlock_abi: None,
            network: None,
            not_enforced: Vec::new(),
            read_grants: 0,
            write_grants: 0,
            skipped_grants: 0,
            nested_events: None,
            ci_runner: None,
            ci_run_id: None,
            agent_session_id: None,
        }
    }

    /// A refused session: the category only, never the refusal text.
    pub fn refused(
        profile: Option<String>,
        profile_sha256: Option<String>,
        category: &'static str,
    ) -> Event {
        Event {
            category: Some(category),
            ..Event::base(profile, profile_sha256, Verdict::Refused)
        }
    }

    /// A confined session. `landlock_abi` is `None` on a backend without Landlock (macOS).
    #[allow(clippy::too_many_arguments)]
    pub fn confined(
        profile: String,
        profile_sha256: Option<String>,
        landlock_abi: Option<i32>,
        network: &'static str,
        not_enforced: Vec<String>,
        read_grants: usize,
        write_grants: usize,
        skipped_grants: usize,
    ) -> Event {
        Event {
            landlock_abi,
            network: Some(network),
            not_enforced,
            read_grants,
            write_grants,
            skipped_grants,
            ..Event::base(Some(profile), profile_sha256, Verdict::Confined)
        }
    }

    /// The record as YAML, written with rivet-yaml (warte#223): strings that would read as
    /// another type (`'123'`, `'true'`, `'~'`) are quoted, and readers use YAML 1.2.
    pub fn to_yaml(&self) -> String {
        // Serializing a struct of strings, numbers and options cannot fail.
        rivet_yaml::to_string(self).unwrap_or_default()
    }
}

/// The variable that names the events directory; a session's nested runs get theirs here.
pub const DIR_VAR: &str = "ZWINGER_EVENTS_DIR";

/// The directory events go to. `ZWINGER_EVENTS_DIR` wins (an empty value turns events off),
/// then `$XDG_STATE_HOME/warte/zwinger`, then `$HOME/.local/state/warte/zwinger`. A relative
/// value is ignored, as the XDG spec says.
pub fn resolve_dir(
    events_dir: Option<OsString>,
    xdg_state_home: Option<OsString>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    let absolute = |v: OsString| Some(PathBuf::from(v)).filter(|p| p.is_absolute());
    if let Some(v) = events_dir {
        return absolute(v);
    }
    if let Some(p) = xdg_state_home.and_then(absolute) {
        return Some(p.join("warte/zwinger"));
    }
    home.and_then(absolute)
        .map(|h| h.join(".local/state/warte/zwinger"))
}

/// `resolve_dir` from this process's environment.
pub fn default_dir() -> Option<PathBuf> {
    resolve_dir(
        std::env::var_os(DIR_VAR),
        std::env::var_os("XDG_STATE_HOME"),
        std::env::var_os("HOME"),
    )
}

/// The category of a refusal text from `linux::preflight` (or `confine`, which runs it). The
/// texts are this crate's own; tests derive them from the planner, not from copies.
pub fn category(refusal: &str) -> &'static str {
    if refusal.starts_with("network.") {
        "network"
    } else if refusal.starts_with("noexec:") {
        "noexec"
    } else if refusal.contains("deny_read")
        || refusal.contains("deny_write")
        || refusal.starts_with("protect:")
    {
        "carve-out"
    } else if refusal.contains("Landlock") || refusal.contains("seccomp") {
        "kernel"
    } else if refusal.starts_with("read") || refusal.starts_with("write") {
        "path"
    } else {
        "backend"
    }
}

/// sha256 of a file's bytes, as lowercase hex.
pub fn sha256_file(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).ok()?;
    Some(
        Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// An event file, created before the session is confined so that writing it afterwards needs
/// no grant: Landlock checks a file when it is opened, not when an open descriptor is written.
pub struct Pending {
    file: std::fs::File,
    path: PathBuf,
    /// The nested events directory, once `nested_dir` made it; removed again by a refusal.
    nested: Option<PathBuf>,
    /// The run's join keys, written into whatever event ends this file.
    join: Join,
}

impl Pending {
    /// Create `<dir>/<unix-nanos>-<pid>.yaml` (mode 0600, the directory 0700 when created).
    pub fn create(dir: &Path) -> std::io::Result<Pending> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = dir.join(format!("{nanos}-{}.yaml", std::process::id()));
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok(Pending {
            file,
            path,
            nested: None,
            join: Join::default(),
        })
    }

    /// Create a file beside the event, named like it with `ext` in place of `yaml` (mode 0600),
    /// for a log written by a process outside the session, such as the proxy's.
    pub fn sibling(&self, ext: &str) -> std::io::Result<(std::fs::File, PathBuf)> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = self.path.with_extension(ext);
        let file = std::fs::OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok((file, path))
    }

    /// Create `<stem>.nested/` beside the start record (mode 0700; it must not exist yet), for
    /// the events of zwinger runs inside the session (zwinger#128). It lies in the events
    /// directory, outside every write grant (`begin_in` checked that), and the caller grants
    /// write to it alone. On failure nested runs write no events, as before, and stderr says so.
    pub fn nested_dir(&mut self) -> Option<PathBuf> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = self.path.with_extension("nested");
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                self.nested = Some(dir.clone());
                dir.canonicalize().ok()
            }
            Err(e) => {
                eprintln!(
                    "zwinger: events: cannot create {}: {e}; runs inside the session write no events",
                    dir.display()
                );
                None
            }
        }
    }

    /// Write `join` into the event, confined or refused.
    pub fn set_join(&mut self, join: &Join) {
        self.join = join.clone();
    }

    /// The start record's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Remove the still-empty file, before the session is confined.
    fn discard(self) {
        let _ = std::fs::remove_file(&self.path);
    }

    /// Write the event as one YAML document, in one write.
    pub fn finish(mut self, event: &Event) -> std::io::Result<()> {
        let event = Event {
            ci_runner: self.join.ci_runner.take(),
            ci_run_id: self.join.ci_run_id.take(),
            agent_session_id: self.join.agent_session_id.take(),
            ..event.clone()
        };
        let mut text = event.to_yaml();
        if !text.ends_with('\n') {
            text.push('\n');
        }
        self.file.write_all(text.as_bytes())
    }
}

/// The write grant (resolved) that covers `dir` (resolved), if any. A confined session can
/// create, change and delete files under its write grants, so events written there could be
/// forged or removed by the session they report on.
pub fn covering_grant<'a>(dir: &Path, write_grants: &'a [PathBuf]) -> Option<&'a PathBuf> {
    write_grants.iter().find(|g| crate::profile::within(dir, g))
}

/// `Pending::create` in the default dir, reporting (not failing on) any error. When a write
/// grant covers the dir, no event is written and stderr says why: an event the session could
/// forge is worse than none. Landlock cannot carve the dir out of the grant.
pub fn begin(write_grants: &[PathBuf]) -> Option<Pending> {
    begin_in(&default_dir()?, write_grants)
}

/// `begin` for an explicit dir.
pub fn begin_in(dir: &Path, write_grants: &[PathBuf]) -> Option<Pending> {
    let pending = Pending::create(dir).map_err(|e| {
        eprintln!(
            "zwinger: events: cannot create an event file in {}: {e}; continuing without",
            dir.display()
        );
    });
    let pending = pending.ok()?;
    let resolved = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    if let Some(g) = covering_grant(&resolved, write_grants) {
        eprintln!(
            "zwinger: events: {} lies inside the write grant {}, so the session could forge \
             or delete its events; writing none",
            resolved.display(),
            g.display()
        );
        pending.discard();
        return None;
    }
    Some(pending)
}

/// The schema of the record the supervisor writes when a measured session ends (warte#223,
/// option A for the end record): a file of its own, `<start stem>-end.yaml`.
pub const END_SCHEMA: &str = "zwinger.session-end.v1";

/// How a measured session ended, as the probe receives it. Only numbers, the exit status and
/// the profile name. A counter the kernel does not offer is left out, never written as 0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionEnd {
    pub schema: &'static str,
    pub zwinger_version: &'static str,
    /// The start record's file stem, `<nanos>-<pid>`, to join on.
    pub start: String,
    pub profile: String,
    /// Whole seconds from fork to the session's exit.
    pub duration_s: u64,
    /// The session's exit code, when it exited.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// The signal that ended it, when one did. An out-of-memory kill is SIGKILL (9) with
    /// `oom_kills` at least 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_peak_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oom_kills: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pids_peak: Option<u64>,
    /// A process of the session was still live when this record was written: cgroup.kill had
    /// not emptied the cgroup after the supervisor's wait. Left out when false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub left_running: bool,
    /// The PIDs left running, as far as zwinger could list them (zwinger#120), for an
    /// operator to find before trusting what the session wrote. Left out when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub left_pids: Vec<i32>,
}

impl SessionEnd {
    pub fn to_yaml(&self) -> String {
        // Serializing a struct of strings, numbers and options cannot fail.
        rivet_yaml::to_string(self).unwrap_or_default()
    }
}

/// How a supervisor that measured nothing saw the session end.
pub struct Ended {
    pub duration_s: u64,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// The PIDs left running, empty when they could not be listed; `None` when none was.
    pub left: Option<Vec<i32>>,
}

/// Write the end record of an unmeasured session to `path` (from `end_path`).
pub fn write_unmeasured_end(path: &Path, profile: &str, ended: Ended) {
    let name = path.file_name().and_then(|n| n.to_str());
    let Some(start) = name.and_then(|n| n.strip_suffix("-end.yaml")) else {
        return;
    };
    write_end(
        path,
        &SessionEnd {
            schema: END_SCHEMA,
            zwinger_version: env!("CARGO_PKG_VERSION"),
            start: start.to_string(),
            profile: profile.to_string(),
            duration_s: ended.duration_s,
            exit_code: ended.exit_code,
            signal: ended.signal,
            memory_peak_bytes: None,
            oom_kills: None,
            pids_peak: None,
            left_running: ended.left.is_some(),
            left_pids: ended.left.unwrap_or_default(),
        },
    );
}

/// Where the end record of the run whose start record is `start` goes: the same directory,
/// `<stem>-end.yaml`.
pub fn end_path(start: &Path) -> Option<PathBuf> {
    let stem = start.file_stem()?.to_str()?;
    Some(start.with_file_name(format!("{stem}-end.yaml")))
}

/// Write `end` to `path` as one YAML document, in one write: a new file, mode 0600. Errors are
/// reported, not fatal, as for the start record.
pub fn write_end(path: &Path, end: &SessionEnd) {
    use std::os::unix::fs::OpenOptionsExt;
    let mut text = end.to_yaml();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()));
    if let Err(e) = written {
        eprintln!("zwinger: events: cannot write the session's end record: {e}");
    }
}

/// Write `event` to `pending` if there is one, reporting (not failing on) any error.
pub fn end(pending: Option<Pending>, event: &Event) {
    // A refused run starts no session, so its nested events directory stays empty: remove it.
    if event.verdict == Verdict::Refused
        && let Some(n) = pending.as_ref().and_then(|p| p.nested.as_ref())
    {
        let _ = std::fs::remove_dir(n);
    }
    if let Some(p) = pending
        && let Err(e) = p.finish(event)
    {
        eprintln!("zwinger: events: cannot write the event: {e}; continuing without");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // rivet: verifies REQ-ZW-073
    #[test]
    fn join_takes_the_agreed_keys_once_and_refuses_everything_else() {
        let mut j = Join::default();
        assert!(!j.any());
        j.set("ci_runner=rack 2/runner-19").unwrap();
        assert!(j.any());
        j.set("ci_run_id=50259547383").unwrap();
        j.set("agent_session_id=a=b").unwrap();
        assert_eq!(j.ci_runner.as_deref(), Some("rack 2/runner-19"));
        assert_eq!(j.ci_run_id.as_deref(), Some("50259547383"));
        assert_eq!(j.agent_session_id.as_deref(), Some("a=b"));
        assert!(j.set("ci_runner=x").unwrap_err().contains("twice"));
        let long = format!("ci_runner={}", "x".repeat(MAX_JOIN_VALUE + 1));
        for bad in [
            "ci_job_id=1",
            "ci_runner",
            "ci_runner=",
            "ci_runner= x",
            "ci_runner=a\nb",
            "ci_runner=é",
            "ci_run_id=12a",
            "agent_session_id=a b",
            &long,
        ] {
            assert!(Join::default().set(bad).is_err(), "{bad:?}");
        }
        let max = format!("ci_runner={}", "x".repeat(MAX_JOIN_VALUE));
        assert!(Join::default().set(&max).is_ok());
    }

    // rivet: verifies REQ-ZW-073
    #[test]
    fn join_keys_are_in_the_event_of_a_refused_run_and_absent_when_not_given() {
        let dir = std::env::temp_dir().join(format!("zw-join-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let write = |join: &Join| {
            let mut p = Pending::create(&dir).unwrap();
            p.set_join(join);
            let path = p.path().to_path_buf();
            end(Some(p), &Event::refused(Some("t".into()), None, "path"));
            std::fs::read_to_string(path).unwrap()
        };
        let mut j = Join::default();
        j.set("ci_runner=runner-19").unwrap();
        j.set("ci_run_id=123").unwrap();
        j.set("agent_session_id=s-1").unwrap();
        let v: rivet_yaml::Value = rivet_yaml::from_str(&write(&j)).unwrap();
        // A string of digits stays a string.
        assert_eq!(v["ci_runner"], "runner-19");
        assert_eq!(v["ci_run_id"], "123");
        assert_eq!(v["agent_session_id"], "s-1");
        assert_eq!(v["verdict"], "refused");
        let none = write(&Join::default());
        for key in ["ci_runner", "ci_run_id", "agent_session_id"] {
            assert!(!none.contains(key), "{none}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // rivet: verifies REQ-ZW-063
    #[test]
    fn the_nested_dir_lies_beside_its_record_private_and_is_made_once() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("zw-nested-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut pe = Pending::create(&dir).unwrap();
        let nested = pe.nested_dir().expect("created");
        let stem = pe.path().file_stem().unwrap().to_owned();
        assert_eq!(
            nested.file_name().unwrap(),
            format!("{}.nested", stem.to_string_lossy()).as_str()
        );
        assert_eq!(nested.parent().unwrap(), dir.canonicalize().unwrap());
        let mode = std::fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        // A second call finds it present and refuses: the session never gets a directory that
        // existed before this run decided on it.
        assert!(pe.nested_dir().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // rivet: verifies REQ-ZW-063
    #[test]
    fn a_record_names_its_nested_dir_only_when_there_is_one() {
        let mut e = Event::refused(Some("p".into()), None, "path");
        assert!(!e.to_yaml().contains("nested_events"), "{}", e.to_yaml());
        e.nested_events = Some("1-2.nested".into());
        assert!(
            e.to_yaml().contains("nested_events: 1-2.nested"),
            "{}",
            e.to_yaml()
        );
    }

    // rivet: verifies REQ-ZW-058
    #[test]
    fn the_end_record_joins_its_start_and_leaves_out_what_was_not_measured() {
        assert_eq!(
            end_path(Path::new("/ev/123-45.yaml")),
            Some(PathBuf::from("/ev/123-45-end.yaml"))
        );
        let mut e = SessionEnd {
            schema: END_SCHEMA,
            zwinger_version: "0",
            start: "123-45".into(),
            profile: "p".into(),
            duration_s: 7,
            exit_code: None,
            signal: Some(9),
            memory_peak_bytes: None,
            oom_kills: Some(1),
            pids_peak: None,
            left_running: false,
            left_pids: Vec::new(),
        };
        let y = e.to_yaml();
        assert!(y.contains("signal: 9") && y.contains("oom_kills: 1"), "{y}");
        assert!(
            y.contains("start: 123-45") || y.contains("start: '123-45'"),
            "{y}"
        );
        for absent in [
            "exit_code",
            "memory_peak_bytes",
            "pids_peak",
            "left_running",
            "left_pids",
        ] {
            assert!(
                !y.contains(absent),
                "{absent} written though not measured: {y}"
            );
        }
        // REQ-ZW-062: the PIDs left running are named, for the operator.
        e.left_running = true;
        e.left_pids = vec![4242, 4243];
        let y = e.to_yaml();
        assert!(y.contains("left_running: true"), "{y}");
        assert!(
            y.contains("left_pids:") && y.contains("4242") && y.contains("4243"),
            "{y}"
        );
        e.left_running = false;
        e.left_pids.clear();
        e.memory_peak_bytes = Some(0);
        assert!(e.to_yaml().contains("memory_peak_bytes: 0"));
        e.left_running = true;
        assert!(e.to_yaml().contains("left_running: true"));
        e.left_running = false;
        let dir = std::env::temp_dir().join(format!("zw-end-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("1-2-end.yaml");
        write_end(&path, &e);
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        // create_new: a second write does not replace the first.
        e.duration_s = 99;
        write_end(&path, &e);
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(written.contains("duration_s: 7"), "{written}");
        // One document, ending in exactly one newline.
        assert!(
            written.ends_with('\n') && !written.ends_with("\n\n"),
            "{written:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn os(s: &str) -> Option<OsString> {
        Some(OsString::from(s))
    }

    // rivet: verifies REQ-ZW-014
    #[test]
    fn dir_precedence_and_off_switch() {
        let d = |e, x, h| resolve_dir(e, x, h);
        assert_eq!(d(os("/ev"), os("/x"), os("/h")), Some(PathBuf::from("/ev")));
        assert_eq!(
            d(os(""), os("/x"), os("/h")),
            None,
            "empty turns events off"
        );
        assert_eq!(
            d(os("rel"), os("/x"), os("/h")),
            None,
            "relative is ignored"
        );
        assert_eq!(
            d(None, os("/x"), os("/h")),
            Some(PathBuf::from("/x/warte/zwinger"))
        );
        assert_eq!(
            d(None, os("rel"), os("/h")),
            Some(PathBuf::from("/h/.local/state/warte/zwinger"))
        );
        assert_eq!(
            d(None, None, os("/h")),
            Some(PathBuf::from("/h/.local/state/warte/zwinger"))
        );
        assert_eq!(d(None, None, os("h")), None);
        assert_eq!(d(None, None, None), None);
    }

    // rivet: verifies REQ-ZW-014
    #[test]
    fn events_carry_exactly_the_agreed_fields() {
        let c = Event::confined(
            "agent".into(),
            Some("ab".into()),
            Some(6),
            "none",
            vec!["denial audit log (abi 7)".into()],
            3,
            2,
            1,
        );
        let v: serde_json::Value = rivet_yaml::from_str(&c.to_yaml()).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "category",
                "landlock_abi",
                "network",
                "not_enforced",
                "pid",
                "profile",
                "profile_sha256",
                "read_grants",
                "schema",
                "skipped_grants",
                "time",
                "verdict",
                "write_grants",
                "zwinger_version"
            ]
        );
        assert_eq!(v["schema"], "zwinger.event.v1");
        assert_eq!(v["verdict"], "confined");
        assert_eq!(v["landlock_abi"], 6);
        assert_eq!(v["network"], "none");
        assert_eq!(
            v["not_enforced"],
            serde_json::json!(["denial audit log (abi 7)"])
        );
        assert_eq!(v["category"], serde_json::Value::Null);
        assert_eq!(v["read_grants"], 3);
        assert_eq!(v["write_grants"], 2);
        assert_eq!(v["skipped_grants"], 1);
        assert_eq!(v["pid"], std::process::id());
        assert!(v["time"].as_u64().unwrap() > 1_700_000_000);
        let r = Event::refused(None, None, "profile");
        let v: serde_json::Value = rivet_yaml::from_str(&r.to_yaml()).unwrap();
        assert_eq!(v["verdict"], "refused");
        assert_eq!(v["category"], "profile");
        assert_eq!(v["landlock_abi"], serde_json::Value::Null);
        assert_eq!(v["profile"], serde_json::Value::Null);
    }

    /// The categories come from the planner's real refusal texts, not from copies of them.
    // rivet: verifies REQ-ZW-014
    #[test]
    fn refusal_categories_follow_the_planner() {
        use crate::linux::plan;
        use crate::profile::Profile;
        let root = std::env::temp_dir().join(format!("zwinger-events-{}", std::process::id()));
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        let r = root.display();
        let refusal = |body: String| {
            let p = Profile::parse(Path::new("t.yaml"), &format!("name: t\n{body}")).unwrap();
            plan(&p).unwrap_err()
        };
        assert_eq!(
            category(&refusal(
                "network:\n  allow_loopback_ports: [8443]\n".into()
            )),
            "network"
        );
        assert_eq!(
            category(&refusal("network:\n  allow_local_binding: true\n".into())),
            "network"
        );
        assert_eq!(category(&refusal(format!("read: [{r}/missing]\n"))), "path");
        assert_eq!(
            category(&refusal(format!("write: [{r}/missing]\n"))),
            "path"
        );
        assert_eq!(
            category(&refusal(format!("read: [{r}/a]\ndeny_read: [{r}/a/b]\n"))),
            "carve-out"
        );
        assert_eq!(
            category(&refusal(format!("write: [{r}/a]\ndeny_write: [{r}/a/b]\n"))),
            "carve-out"
        );
        assert_eq!(
            category(&crate::linux::AbiRefusal::Unavailable.to_string()),
            "kernel"
        );
        assert_eq!(
            category(&crate::linux::AbiRefusal::TooOld(2).to_string()),
            "kernel"
        );
        assert_eq!(category("seccomp: Invalid argument; refusing"), "kernel");
        assert_eq!(category("noexec: /x lies inside write /"), "noexec");
        assert_eq!(
            category("no enforcement backend on this platform"),
            "backend"
        );
        let _ = std::fs::remove_dir_all(&root);
        for c in [
            "network",
            "noexec",
            "carve-out",
            "kernel",
            "path",
            "backend",
        ] {
            assert!(CATEGORIES.contains(&c), "{c}");
        }
    }

    // rivet: verifies REQ-ZW-014
    #[test]
    fn pending_writes_one_document_with_private_modes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("zwinger-ev-{}/x", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = Pending::create(&dir).unwrap();
        p.finish(&Event::refused(Some("t".into()), None, "path"))
            .unwrap();
        let files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1);
        let text = std::fs::read_to_string(&files[0]).unwrap();
        assert!(text.ends_with('\n'), "{text:?}");
        assert!(!text.ends_with("\n\n"), "one trailing newline: {text:?}");
        let v: serde_json::Value = rivet_yaml::from_str(&text).unwrap();
        assert_eq!(v["schema"], SCHEMA, "{text}");
        assert_eq!(v["profile"], "t");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&files[0]), 0o600);
        assert_eq!(mode(&dir), 0o700);
        assert!(
            files[0]
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .ends_with(".yaml")
        );
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    // rivet: verifies REQ-ZW-014
    #[test]
    fn no_event_where_a_write_grant_covers_the_dir() {
        let root = std::env::temp_dir().join(format!("zwinger-evg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("w/events");
        std::fs::create_dir_all(root.join("w")).unwrap();
        let w = root.join("w").canonicalize().unwrap();
        let other = root.canonicalize().unwrap().join("elsewhere");
        assert_eq!(
            covering_grant(&w.join("events"), &[other.clone(), w.clone()]),
            Some(&w)
        );
        assert_eq!(
            covering_grant(&w.join("events"), std::slice::from_ref(&other)),
            None
        );
        assert!(begin_in(&dir, std::slice::from_ref(&w)).is_none());
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert!(left.is_empty(), "the discarded file stays behind");
        let p = begin_in(&dir, &[other]).expect("no covering grant");
        p.finish(&Event::refused(None, None, "path")).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sha256_matches_a_known_digest() {
        let f = std::env::temp_dir().join(format!("zwinger-sha-{}", std::process::id()));
        std::fs::write(&f, "abc").unwrap();
        assert_eq!(
            sha256_file(&f).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = std::fs::remove_file(&f);
        assert_eq!(sha256_file(Path::new("/nonexistent/zwinger")), None);
    }
}
