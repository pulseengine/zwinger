use std::path::Path;
use std::process::ExitCode;
use zwinger::events::{self, Event};
use zwinger::{EXIT_REFUSED, profile::Profile};

const USAGE: &str = "usage: zwinger init --preset NAME [--var KEY=VALUE]... [--output FILE]\n       zwinger init --list\n       zwinger check (PROFILE | --preset NAME) [--var KEY=VALUE]... [--require read:PATH|write:PATH]... [--format text|json]\n       zwinger explain PROFILE PATH|tcp:PORT|udp:PORT\n       zwinger run (PROFILE | --preset NAME) [--var KEY=VALUE]... -- COMMAND [ARG...]\n         run also takes [--join ci_runner=NAME|ci_run_id=ID|agent_session_id=ID]... before --\n       zwinger proxy --listen 127.0.0.1:PORT --allow HOST [--allow HOST]... [--log FILE]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") => match CheckArgs::parse(&args[1..]) {
            Ok(a) => check_command(&a),
            Err(e) => {
                eprintln!("{USAGE}\nzwinger: {e}");
                ExitCode::from(2)
            }
        },
        Some("explain") if args.len() == 3 => match Profile::load(Path::new(&args[1])) {
            Ok(p) => match zwinger::linux::plan(&p) {
                Ok(plan) => {
                    for line in zwinger::linux::explain(&p, &plan, &args[2]) {
                        println!("{line}");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => refuse(&e),
            },
            Err(e) => refuse(&e.to_string()),
        },
        Some("run") => match RunArgs::parse(&args[1..]) {
            Ok(a) => {
                let path = a.source.path();
                match zwinger::inputs::open(&a.source.0, &a.vars) {
                    Ok(o) => run(&o, path, &a.join, &a.command[0], &a.command[1..]),
                    Err(e) => {
                        let sha = events::sha256_file(path);
                        let mut pending = events::begin(&[]);
                        if let Some(pe) = &mut pending {
                            pe.set_join(&a.join);
                        }
                        events::end(pending, &Event::refused(None, sha, "profile"));
                        refuse(&e)
                    }
                }
            }
            Err(e) => {
                eprintln!("{USAGE}\nzwinger: {e}");
                ExitCode::from(2)
            }
        },
        Some("init") => init(&args[1..]),
        Some("proxy") => proxy(&args[1..]),
        Some("--version" | "-V") => {
            println!("zwinger {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--help" | "-h") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            // pulseengine CLI convention: an unknown flag or command exits 2, usage on stderr.
            ExitCode::from(2)
        }
    }
}

#[cfg(target_os = "linux")]
fn run(
    opened: &zwinger::inputs::Opened,
    path: &Path,
    join: &events::Join,
    cmd: &str,
    args: &[String],
) -> ExitCode {
    let p = &opened.profile;
    use std::os::unix::process::CommandExt;
    use zwinger::profile::NetworkMode;
    // Open the event file and hash the profile before confining: afterwards neither path is
    // reachable, while the open descriptor stays writable.
    // No event where the session could forge it: a write grant covering the events dir.
    let grants: Vec<std::path::PathBuf> = p
        .writes()
        .filter_map(|(_, w)| w.canonicalize().ok())
        .collect();
    let mut pending = events::begin(&grants);
    if let Some(pe) = &mut pending {
        pe.set_join(join);
    }
    let sha = Some(opened.sha256.clone());
    // The profile and this executable are what the next run trusts: refuse them inside a
    // write grant (REQ-ZW-024).
    if let Err(e) = zwinger::inputs::check(opened, path) {
        events::end(
            pending,
            &Event::refused(Some(p.name.clone()), sha, "profile"),
        );
        return refuse(&e);
    }
    let socket_dir = match zwinger::sockets::session_dir(&grants) {
        Ok(d) => d,
        Err(e) => {
            events::end(pending, &Event::refused(Some(p.name.clone()), sha, "path"));
            return refuse(&e);
        }
    };
    // The per-session temporary directory (REQ-ZW-045): created outside every write grant,
    // then granted, so the session's temp files are not where unconfined processes look.
    let session_tmp = if p.session_tmp {
        match zwinger::sockets::session_tmp_dir(&grants) {
            Ok(d) => Some(d),
            Err(e) => {
                events::end(pending, &Event::refused(Some(p.name.clone()), sha, "path"));
                return refuse(&e);
            }
        }
    } else {
        None
    };
    // Nested runs (zwinger#128, owner decision nested-dir): `<event>.nested/` beside the start
    // record, created outside every write grant, then granted, so a zwinger run inside the
    // session writes its events there. The outer record stays out of the session's reach.
    let nested = pending.as_mut().and_then(events::Pending::nested_dir);
    let extra: Vec<std::path::PathBuf> = session_tmp.iter().chain(nested.iter()).cloned().collect();
    let with_extra;
    let p = if extra.is_empty() {
        p
    } else {
        with_extra = {
            let mut q = p.clone();
            q.write.extend(extra);
            q
        };
        &with_extra
    };
    // network.allow (REQ-ZW-054, zwinger#14 option A): this process forks. The parent stays
    // outside the session as the supervisor and serves the proxy; the child becomes the
    // session, in a network namespace whose only route is the proxy's loopback port.
    let mut bridge = None;
    if !p.network.allow.is_empty() {
        let log = match &pending {
            None => Err(
                "network.allow: the proxy's audit log is written beside the run's \
                         event, and events are off or would lie inside a write grant; refusing"
                    .to_string(),
            ),
            Some(pe) => pe.sibling("proxy.jsonl").map_err(|e| {
                format!("network.allow: cannot create the proxy's audit log: {e}; refusing")
            }),
        };
        let checked = log.and_then(|l| {
            zwinger::proxy::Policy::new(&p.network.allow)
                .map(|pol| (l, pol))
                .map_err(|e| format!("network.allow: {e}"))
        });
        // The supervisor adopts what the session orphans (zwinger#120), as below.
        let forked = checked.and_then(|c| {
            zwinger::linux::become_subreaper()
                .and_then(|()| zwinger::linux::fork_supervisor())
                .map(|f| (c, f))
        });
        match forked {
            Err(e) => {
                events::end(
                    pending,
                    &Event::refused(Some(p.name.clone()), sha, "network"),
                );
                return refuse(&e);
            }
            Ok((c, zwinger::linux::Forked::Supervisor { child, bridge })) => {
                let end = pending.as_ref().and_then(|pe| events::end_path(pe.path()));
                let end = end.filter(|_| join.any());
                return supervise(&p.name, child, bridge, c.1, c.0, end);
            }
            Ok((_, zwinger::linux::Forked::Session(b))) => bridge = Some(b),
        }
    }
    // A supervised session (zwinger#120, REQ-ZW-058, DD-ZW-038): this process stays outside the
    // session as its supervisor, adopts every process the session leaves behind, and ends them
    // all before it returns. Where this process's cgroup is delegated, or the profile limits
    // processes or memory, the session also runs in a cgroup of its own, and the supervisor
    // reports what the kernel measured.
    if bridge.is_none() {
        let cgroup = match zwinger::linux::session_cgroup(p) {
            Ok(c) => c,
            Err(e) => {
                events::end(
                    pending,
                    &Event::refused(Some(p.name.clone()), sha, "kernel"),
                );
                return refuse(&e);
            }
        };
        let end = pending.as_ref().and_then(|pe| events::end_path(pe.path()));
        let started = std::time::Instant::now();
        let forked =
            zwinger::linux::become_subreaper().and_then(|()| zwinger::linux::fork_session());
        match forked {
            Err(e) => {
                if let Some(cg) = &cgroup {
                    let _ = std::fs::remove_dir(cg);
                }
                events::end(
                    pending,
                    &Event::refused(Some(p.name.clone()), sha, "kernel"),
                );
                return refuse(&e);
            }
            // The session writes the start record; this process writes the end record.
            Ok(Some(child)) => {
                return watch(&p.name, child, cgroup.as_deref(), end, join.any(), started);
            }
            Ok(None) => {
                if let Some(cg) = &cgroup
                    && let Err(e) = zwinger::linux::join_cgroup(cg)
                {
                    events::end(
                        pending,
                        &Event::refused(Some(p.name.clone()), sha, "kernel"),
                    );
                    return refuse(&e);
                }
            }
        }
    }
    let confined = zwinger::linux::confine(p, &socket_dir, bridge.as_ref()).and_then(|c| {
        // Exec only once the supervisor's proxy is confined and serving.
        bridge
            .as_ref()
            .map_or(Ok(()), zwinger::linux::await_proxy)?;
        Ok(c)
    });
    let (enf, plan) = match confined {
        Ok(c) => c,
        Err(e) => {
            let ev = Event::refused(Some(p.name.clone()), sha, events::category(&e));
            events::end(pending, &ev);
            return refuse(&e);
        }
    };
    // The plan for the command (ZWINGER_GRANTS). A plan JSON cannot carry is refused, before
    // anything is exec'd.
    let grants_json = match zwinger::linux::session_grants(p, &plan).to_json() {
        Ok(g) => g,
        Err(e) => {
            events::end(pending, &Event::refused(Some(p.name.clone()), sha, "path"));
            return refuse(&e);
        }
    };
    let network = match (enf.network, enf.egress_port) {
        (NetworkMode::None, Some(_)) => "proxy",
        (NetworkMode::None, None) => "none",
        (NetworkMode::Unfiltered, _) => "unfiltered",
    };
    let mut ev = Event::confined(
        p.name.clone(),
        sha,
        Some(enf.abi),
        network,
        enf.not_enforced().into_iter().map(String::from).collect(),
        plan.read.len(),
        plan.write.len(),
        plan.skipped.len(),
    );
    ev.nested_events = nested
        .as_deref()
        .and_then(std::path::Path::file_name)
        .map(|n| n.to_string_lossy().into_owned());
    events::end(pending, &ev);
    let mut command = std::process::Command::new(cmd);
    let removed = scrub_env(&mut command, &p.env_keep);
    eprintln!("{}{removed}", enf.summary(&p.name, &plan));
    // Only returns on failure; the session is already confined either way.
    if let Some(d) = &session_tmp {
        command.env(zwinger::sockets::TMP_VAR, d);
    }
    if let Some(d) = &nested {
        command.env(events::DIR_VAR, d);
    }
    if let Some(port) = enf.egress_port {
        // Plain HTTP is answered 405 by the proxy, which says why instead of timing out.
        let url = format!("http://127.0.0.1:{port}");
        for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
            command.env(k, &url);
        }
        for k in ["NO_PROXY", "no_proxy"] {
            command.env(k, "localhost,127.0.0.1,::1");
        }
    }
    let err = command
        .args(args)
        .env("ZWINGER_PROFILE", &p.name)
        .env("ZWINGER_ABI", enf.abi.to_string())
        .env(zwinger::grants::VAR, &grants_json)
        .env(zwinger::sockets::VAR, &socket_dir)
        .exec();
    eprintln!("zwinger: cannot exec {cmd}: {err}");
    ExitCode::from(if err.kind() == std::io::ErrorKind::NotFound {
        127
    } else {
        126
    })
}

/// The supervisor of a session: wait for it, read what the kernel measured when it has a cgroup,
/// end every process it left behind, report on stderr and in the end record, and leave with its
/// exit status, or `EXIT_LEFT_RUNNING` when a process of the session could not be ended.
#[cfg(target_os = "linux")]
fn watch(
    name: &str,
    child: i32,
    cgroup: Option<&Path>,
    end: Option<std::path::PathBuf>,
    joined: bool,
    started: std::time::Instant,
) -> ExitCode {
    zwinger::linux::ignore_terminal_signals();
    zwinger::linux::forward_termination(child);
    let outcome = zwinger::linux::wait_outcome(child);
    let mut stats = cgroup.map(zwinger::linux::end_cgroup).unwrap_or_default();
    let shown = |v: Option<u64>, unit: &str| match v {
        Some(n) if unit == "MiB" => format!("{} MiB", n >> 20),
        Some(n) => n.to_string(),
        None => "not measured".to_string(),
    };
    if cgroup.is_some() {
        eprintln!(
            "zwinger: {name}: session ended; memory peak {}, oom kills {}, processes peak {}{}",
            shown(stats.memory_peak_bytes, "MiB"),
            shown(stats.oom_kills, ""),
            shown(stats.pids_peak, ""),
            if stats.left_running {
                "; a process is still running, its cgroup is kept"
            } else {
                ""
            }
        );
    }
    // Every process the session started that is still running is now a child of this process.
    if let Some(pids) = zwinger::linux::reap_orphans() {
        stats.left_running = true;
        stats.left_pids.extend(pids);
    }
    if stats.left_running {
        let pids: Vec<String> = stats.left_pids.iter().map(i32::to_string).collect();
        eprintln!(
            "zwinger: {name}: a process of the session could not be ended (pids: {})",
            if pids.is_empty() {
                "not listed".to_string()
            } else {
                pids.join(" ")
            }
        );
    }
    // The end record is for a measured session, one that left a process running, and one with
    // join keys; an ordinary unmeasured run keeps its single start record.
    let measured = cgroup.is_some() && outcome.is_ok();
    if let Some(path) = end.filter(|_| measured || stats.left_running || joined)
        && let Some(start) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix("-end.yaml"))
    {
        let (exit_code, signal) = exit_or_signal(&outcome);
        events::write_end(
            &path,
            &events::SessionEnd {
                schema: events::END_SCHEMA,
                zwinger_version: env!("CARGO_PKG_VERSION"),
                start: start.to_string(),
                profile: name.to_string(),
                duration_s: started.elapsed().as_secs(),
                exit_code,
                signal,
                memory_peak_bytes: stats.memory_peak_bytes,
                oom_kills: stats.oom_kills,
                pids_peak: stats.pids_peak,
                left_running: stats.left_running,
                left_pids: stats.left_pids,
            },
        );
    }
    let outcome = match outcome {
        Ok(o) => o,
        Err(e) if stats.left_running => {
            eprintln!("zwinger: {e}");
            return ExitCode::from(zwinger::EXIT_LEFT_RUNNING as u8);
        }
        Err(e) => return refuse(&e),
    };
    if stats.left_running {
        return ExitCode::from(zwinger::EXIT_LEFT_RUNNING as u8);
    }
    ExitCode::from(u8::try_from(outcome.code()).unwrap_or(1))
}

/// The supervisor of a run with `network.allow`: receive the socket the session listens on in
/// its network namespace, fork the proxy into a process of its own that confines itself and
/// serves there, wait for the session, then end the proxy and every process the session left
/// (zwinger#120), and leave with the session's exit status, or `EXIT_LEFT_RUNNING`. This
/// process stays unconfined so that it can still signal the session; it only waits, kills and
/// reaps. If the proxy cannot start, the session never execs: it waits for `proxy_ready`, and
/// reads EOF on the bridge instead, which only the proxy holds once it is forked.
#[cfg(target_os = "linux")]
fn supervise(
    name: &str,
    child: i32,
    bridge: std::os::unix::net::UnixStream,
    policy: zwinger::proxy::Policy,
    log: (std::fs::File, std::path::PathBuf),
    end: Option<std::path::PathBuf>,
) -> ExitCode {
    use zwinger::linux::{kill_session, wait_outcome};
    let started = std::time::Instant::now();
    zwinger::linux::ignore_terminal_signals();
    zwinger::linux::forward_termination(child);
    // End the session before it execs: it reads EOF on the bridge and refuses; SIGKILL too.
    let stop = |bridge: &std::os::unix::net::UnixStream| {
        let _ = bridge.shutdown(std::net::Shutdown::Both);
        kill_session(child);
        let outcome = wait_outcome(child);
        let left = zwinger::linux::reap_orphans();
        joined_end(end.as_deref(), name, &outcome, left, started);
    };
    let listener = match zwinger::linux::receive_listener(&bridge) {
        Ok(Some(l)) => l,
        // The session refused before it listened, and said why.
        Ok(None) => return ended(name, &wait_outcome(child), end.as_deref(), started),
        Err(e) => {
            stop(&bridge);
            return refuse(&e);
        }
    };
    let (stop_r, stop_w) = match std::io::pipe() {
        Ok(p) => p,
        Err(e) => {
            stop(&bridge);
            return refuse(&format!("network.allow: pipe: {e}; refusing"));
        }
    };
    let proxy = match zwinger::linux::fork_proxy() {
        Err(e) => {
            stop(&bridge);
            return refuse(&e);
        }
        Ok(None) => {
            drop(stop_w);
            std::process::exit(serve_proxy(name, listener, policy, log, &bridge, stop_r));
        }
        Ok(Some(proxy)) => proxy,
    };
    drop((listener, stop_r, bridge));
    let outcome = wait_outcome(child);
    // EOF on the pipe: the proxy flushes its audit log and exits.
    drop(stop_w);
    zwinger::linux::reap_proxy(proxy);
    ended(name, &outcome, end.as_deref(), started)
}

/// How a session ended, as the end record says it: neither when waiting for it failed.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn exit_or_signal(outcome: &Result<zwinger::linux::Outcome, String>) -> (Option<i32>, Option<i32>) {
    use zwinger::linux::Outcome;
    match outcome {
        Ok(Outcome::Exited(c)) => (Some(*c), None),
        Ok(Outcome::Signalled(s)) => (None, Some(*s)),
        Err(_) => (None, None),
    }
}

/// Write the end record of a session without counters to `end`, if it gets one. A run with join
/// keys gets one however its session ended (REQ-ZW-073).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn joined_end(
    end: Option<&Path>,
    name: &str,
    outcome: &Result<zwinger::linux::Outcome, String>,
    left: Option<Vec<i32>>,
    started: std::time::Instant,
) {
    let Some(path) = end else { return };
    let (exit_code, signal) = exit_or_signal(outcome);
    let ended = events::Ended {
        duration_s: started.elapsed().as_secs(),
        exit_code,
        signal,
        left,
    };
    events::write_unmeasured_end(path, name, ended);
}

/// After the session: end every process it left behind (zwinger#120), and leave with its exit
/// status, or `EXIT_LEFT_RUNNING` with the PIDs named when one could not be ended. `end` is
/// where the end record goes, for a run with join keys.
#[cfg(target_os = "linux")]
fn ended(
    name: &str,
    outcome: &Result<zwinger::linux::Outcome, String>,
    end: Option<&Path>,
    started: std::time::Instant,
) -> ExitCode {
    let left = zwinger::linux::reap_orphans();
    joined_end(end, name, outcome, left.clone(), started);
    let code = outcome.as_ref().map_or(zwinger::EXIT_REFUSED, |o| o.code());
    if let Some(pids) = left {
        let pids: Vec<String> = pids.iter().map(i32::to_string).collect();
        eprintln!(
            "zwinger: {name}: a process of the session could not be ended (pids: {})",
            if pids.is_empty() {
                "not listed".to_string()
            } else {
                pids.join(" ")
            }
        );
        return ExitCode::from(zwinger::EXIT_LEFT_RUNNING as u8);
    }
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

/// The proxy process of a run with `network.allow`: confine itself to what the proxy needs,
/// serve on the session's listener, tell the session, and serve until the supervisor closes
/// `stop`; then flush the audit log. Returns its exit status.
#[cfg(target_os = "linux")]
fn serve_proxy(
    name: &str,
    listener: std::net::TcpListener,
    policy: zwinger::proxy::Policy,
    log: (std::fs::File, std::path::PathBuf),
    bridge: &std::os::unix::net::UnixStream,
    stop: std::io::PipeReader,
) -> i32 {
    if let Err(e) = zwinger::linux::confine_proxy() {
        eprintln!("zwinger: refused: {e}");
        return zwinger::EXIT_REFUSED;
    }
    let (file, path) = log;
    let audit = zwinger::proxy::AuditLog::start(Box::new(file));
    let serving = audit.clone();
    let started = std::thread::Builder::new()
        .name("proxy".into())
        .spawn(move || zwinger::proxy::serve_on(listener, policy, serving));
    if let Err(e) = started
        .map_err(|e| e.to_string())
        .and_then(|_| zwinger::linux::proxy_ready(bridge))
    {
        eprintln!("zwinger: refused: network.allow: the proxy did not start: {e}");
        return zwinger::EXIT_REFUSED;
    }
    eprintln!(
        "zwinger: {name}: proxy serving the session's 127.0.0.1:{}, audit log {}",
        zwinger::linux::SESSION_PROXY_PORT,
        path.display()
    );
    // Block until the supervisor closes its end: the session is over.
    let _ = std::io::Read::read_to_end(&mut { stop }, &mut Vec::new());
    if !audit.finish(std::time::Duration::from_secs(2)) {
        eprintln!(
            "zwinger: {name}: the proxy's audit log {} was not flushed at the end",
            path.display()
        );
    }
    0
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn run(_: &zwinger::inputs::Opened, _: &Path, _: &str, _: &[String]) -> ExitCode {
    // Fail closed: never run a command unconfined because no backend exists yet.
    refuse("no enforcement backend on this platform yet; refusing to run unconfined")
}

/// The profile `run` and `check` confine with: a file, or a built-in preset.
struct ProfileSource(zwinger::inputs::Source);

impl ProfileSource {
    /// The file's path, or an empty path for a preset (it names no file).
    fn path(&self) -> &Path {
        match &self.0 {
            zwinger::inputs::Source::File(p) => p,
            zwinger::inputs::Source::Preset(_) => Path::new(""),
        }
    }
}

/// Collects `PROFILE`, `--preset NAME` and `--var KEY=VALUE` from the arguments of `run` and
/// `check`; one of PROFILE and --preset, once.
#[derive(Default)]
struct SourceArgs {
    file: Option<String>,
    preset: Option<String>,
    vars: Vec<(String, String)>,
}

impl SourceArgs {
    /// Take `a` (and its value from `it`) if it is one of ours; Ok(false) if it is not.
    fn take(&mut self, a: &str, it: &mut std::slice::Iter<String>) -> Result<bool, String> {
        match a {
            "--preset" => {
                let n = it.next().ok_or("--preset needs a NAME")?;
                if self.preset.replace(n.clone()).is_some() {
                    return Err("--preset is given twice".into());
                }
            }
            "--var" => {
                let v = it.next().ok_or("--var needs KEY=VALUE")?;
                self.vars.push(zwinger::template::parse_var(v)?);
            }
            f if f.starts_with('-') => return Ok(false),
            p if self.file.is_none() => self.file = Some(p.to_string()),
            p => return Err(format!("unexpected argument {p}")),
        }
        Ok(true)
    }

    fn finish(self, cmd: &str) -> Result<(ProfileSource, Vec<(String, String)>), String> {
        let source = match (self.file, self.preset) {
            (Some(f), None) => zwinger::inputs::Source::File(f.into()),
            (None, Some(n)) => zwinger::inputs::Source::Preset(n),
            (Some(_), Some(_)) => {
                return Err(format!("{cmd} takes a PROFILE or --preset NAME, not both"));
            }
            (None, None) => return Err(format!("{cmd} needs a PROFILE or --preset NAME")),
        };
        Ok((ProfileSource(source), self.vars))
    }
}

/// `zwinger run`'s arguments: the profile and its variables, then `--` and the command.
struct RunArgs {
    source: ProfileSource,
    vars: Vec<(String, String)>,
    join: events::Join,
    command: Vec<String>,
}

impl RunArgs {
    fn parse(args: &[String]) -> Result<Self, String> {
        let split = args
            .iter()
            .position(|a| a == "--")
            .ok_or("run needs -- COMMAND after the profile")?;
        let (head, command) = (&args[..split], &args[split + 1..]);
        if command.is_empty() {
            return Err("run needs a COMMAND after --".into());
        }
        let mut src = SourceArgs::default();
        let mut join = events::Join::default();
        let mut it = head.iter();
        while let Some(a) = it.next() {
            if a == "--join" {
                join.set(it.next().ok_or("--join needs KEY=VALUE")?)?;
                continue;
            }
            if !src.take(a, &mut it)? {
                return Err(format!("run: unknown flag {a}"));
            }
        }
        let (source, vars) = src.finish("run")?;
        Ok(RunArgs {
            source,
            vars,
            join,
            command: command.to_vec(),
        })
    }
}

/// `zwinger check`'s arguments: the profile, the accesses to assert, the output format.
struct CheckArgs {
    source: ProfileSource,
    vars: Vec<(String, String)>,
    require: Vec<(zwinger::profile::Access, std::path::PathBuf)>,
    json: bool,
}

impl CheckArgs {
    fn parse(args: &[String]) -> Result<Self, String> {
        let (mut src, mut require, mut json) = (SourceArgs::default(), Vec::new(), false);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--require" => {
                    let v = it.next().ok_or("--require needs read:PATH or write:PATH")?;
                    require.push(zwinger::profile::parse_requirement(v)?);
                }
                "--format" => match it.next().map(String::as_str) {
                    Some("json") => json = true,
                    Some("text") => json = false,
                    _ => return Err("--format needs text or json".into()),
                },
                other => {
                    if !src
                        .take(other, &mut it)
                        .map_err(|e| format!("check: {e}"))?
                    {
                        return Err(format!("check: unknown flag {other}"));
                    }
                }
            }
        }
        let (source, vars) = src.finish("check")?;
        Ok(CheckArgs {
            source,
            vars,
            require,
            json,
        })
    }
}

/// What `check` found once the backend accepted the profile.
struct Checked {
    name: String,
    /// The startup line `run` would print, as "would be confined".
    summary: String,
    read: Vec<zwinger::linux::Grant>,
    write: Vec<zwinger::linux::Grant>,
    skipped: Vec<std::path::PathBuf>,
    notes: Vec<String>,
    verdicts: Vec<zwinger::profile::Verdict>,
}

/// Exit status when the profile is accepted but a `--require`d access is not granted.
const EXIT_UNMET: u8 = 1;

/// `check`: everything `run` decides, without confining or exec, then each `--require`
/// answered from that plan. Exit 0 when all is well, 1 when a required access is not granted,
/// 78 when `run` would refuse, 2 on a usage error. With `--format json`, stdout carries one
/// JSON object (schema `zwinger-check/1`, docs/profile.md) whatever the result.
fn check_command(a: &CheckArgs) -> ExitCode {
    let path = a.source.path();
    let result = zwinger::inputs::open(&a.source.0, &a.vars).and_then(|o| {
        zwinger::inputs::check(&o, path)?;
        preflight(&o.profile, &a.require)
    });
    let exit = match &result {
        Err(_) => EXIT_REFUSED as u8,
        Ok(c) if c.verdicts.iter().any(|v| !v.allowed) => EXIT_UNMET,
        Ok(_) => 0,
    };
    if a.json {
        println!("{}", check_json(&a.source.0.describe(), &result, exit));
    } else {
        match &result {
            Ok(c) => {
                println!("zwinger: profile {} ok", c.name);
                println!("{}", c.summary);
                for n in &c.notes {
                    println!("zwinger: {n}");
                }
                for v in &c.verdicts {
                    println!("zwinger: require {}", verdict_line(v));
                }
            }
            Err(e) => eprintln!("zwinger: refused: {e}"),
        }
        if exit == EXIT_UNMET {
            eprintln!("zwinger: a required access is not granted by this profile");
        }
    }
    ExitCode::from(exit)
}

fn verdict_line(v: &zwinger::profile::Verdict) -> String {
    let resolved = if v.resolved == v.path {
        String::new()
    } else {
        format!(" (resolves to {})", v.resolved.display())
    };
    format!(
        "{} {}{resolved}: {} ({})",
        v.access.as_str(),
        v.path.display(),
        if v.allowed { "allowed" } else { "denied" },
        v.reason
    )
}

fn check_json(profile: &str, result: &Result<Checked, String>, exit: u8) -> String {
    use serde_json::{Value, json};
    let grants = |gs: &[zwinger::linux::Grant]| -> Value {
        gs.iter()
            .map(|g| json!({"field": g.field, "stated": g.stated, "resolved": g.resolved}))
            .collect()
    };
    let v = match result {
        Ok(c) => json!({
            "schema": "zwinger-check/1",
            "zwinger": env!("CARGO_PKG_VERSION"),
            "profile": profile,
            "name": c.name,
            "result": if exit == 0 { "ok" } else { "unmet" },
            "exit": exit,
            "refusal": Value::Null,
            "summary": c.summary,
            "plan": {"read": grants(&c.read), "write": grants(&c.write), "skipped": c.skipped},
            "requires": c.verdicts.iter().map(|v| json!({
                "access": v.access.as_str(),
                "path": v.path,
                "resolved": v.resolved,
                "allowed": v.allowed,
                "reason": v.reason,
            })).collect::<Value>(),
            "notes": c.notes,
        }),
        Err(e) => json!({
            "schema": "zwinger-check/1",
            "zwinger": env!("CARGO_PKG_VERSION"),
            "profile": profile,
            "name": Value::Null,
            "result": "refused",
            "exit": exit,
            "refusal": e,
            "summary": Value::Null,
            "plan": Value::Null,
            "requires": [],
            "notes": [],
        }),
    };
    v.to_string()
}

/// `check` on Linux is `run` without confining or exec: the same plan, the same kernel ABI
/// test, the same refusals. A pre-flight check that passes means `run` will confine.
#[cfg(target_os = "linux")]
fn preflight(
    p: &Profile,
    require: &[(zwinger::profile::Access, std::path::PathBuf)],
) -> Result<Checked, String> {
    let (enf, plan) = zwinger::linux::preflight(p)?;
    let mut notes = socket_notes(plan.write.iter().map(|g| g.resolved.clone()).collect());
    if enf.unix_sockets && enf.resolve_unix {
        // Evidence, not enforcement: remove when zwinger#41 runs the e2e test on ABI 9.
        notes.push(
            "note: unix connect restriction: enforced by Landlock ABI 9; not CI-verified on \
             Linux (#41)"
                .into(),
        );
    }
    Ok(Checked {
        name: p.name.clone(),
        summary: enf
            .summary(&p.name, &plan)
            .replacen(" confined:", " would be confined:", 1),
        verdicts: require
            .iter()
            .map(|(a, path)| zwinger::linux::require(&plan, *a, path))
            .collect(),
        read: plan.read,
        write: plan.write,
        skipped: plan.skipped,
        notes,
    })
}

/// Without a backend only the profile itself can be checked; say that paths were not.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn preflight(
    p: &Profile,
    require: &[(zwinger::profile::Access, std::path::PathBuf)],
) -> Result<Checked, String> {
    if !require.is_empty() {
        return Err("--require needs an enforcement backend, and this platform has none".into());
    }
    Ok(Checked {
        name: p.name.clone(),
        summary: format!(
            "zwinger: {} readable, {} writable, {} read-denied, {} write-denied, {} hosts, {} \
             mach services; paths not checked (no enforcement backend on this platform)",
            p.read.len(),
            p.write.len(),
            p.deny_read.len(),
            p.deny_write.len(),
            p.network.allow.len(),
            p.mach_lookup.len()
        ),
        read: Vec::new(),
        write: Vec::new(),
        skipped: Vec::new(),
        notes: Vec::new(),
        verdicts: Vec::new(),
    })
}

/// macOS (Seatbelt prototype): apply the policy, then exec, as on Linux.
#[cfg(target_os = "macos")]
fn run(
    opened: &zwinger::inputs::Opened,
    path: &Path,
    join: &events::Join,
    cmd: &str,
    args: &[String],
) -> ExitCode {
    let p = &opened.profile;
    use std::os::unix::process::CommandExt;
    use zwinger::profile::NetworkMode;
    // As on Linux: open the event file and hash the profile before confining.
    let grants: Vec<std::path::PathBuf> = p
        .writes()
        .filter_map(|(_, w)| w.canonicalize().ok())
        .collect();
    let mut pending = events::begin(&grants);
    if let Some(pe) = &mut pending {
        pe.set_join(join);
    }
    let sha = Some(opened.sha256.clone());
    // The profile and this executable are what the next run trusts: refuse them inside a
    // write grant (REQ-ZW-024).
    if let Err(e) = zwinger::inputs::check(opened, path) {
        events::end(
            pending,
            &Event::refused(Some(p.name.clone()), sha, "profile"),
        );
        return refuse(&e);
    }
    let socket_dir = match zwinger::sockets::session_dir(&grants) {
        Ok(d) => d,
        Err(e) => {
            events::end(pending, &Event::refused(Some(p.name.clone()), sha, "path"));
            return refuse(&e);
        }
    };
    // The per-session temporary directory (REQ-ZW-045): created outside every write grant,
    // then granted, so the session's temp files are not where unconfined processes look.
    let session_tmp = if p.session_tmp {
        match zwinger::sockets::session_tmp_dir(&grants) {
            Ok(d) => Some(d),
            Err(e) => {
                events::end(pending, &Event::refused(Some(p.name.clone()), sha, "path"));
                return refuse(&e);
            }
        }
    } else {
        None
    };
    // Nested runs (zwinger#128, owner decision nested-dir): `<event>.nested/` beside the start
    // record, created outside every write grant, then granted, so a zwinger run inside the
    // session writes its events there. The outer record stays out of the session's reach.
    let nested = pending.as_mut().and_then(events::Pending::nested_dir);
    let extra: Vec<std::path::PathBuf> = session_tmp.iter().chain(nested.iter()).cloned().collect();
    let with_extra;
    let p = if extra.is_empty() {
        p
    } else {
        with_extra = {
            let mut q = p.clone();
            q.write.extend(extra);
            q
        };
        &with_extra
    };
    // network.allow (REQ-ZW-054, owner decision zwinger-embed): this process forks. The parent
    // stays outside the session and serves the proxy on a loopback port it bound first; the
    // child becomes the session, and Seatbelt lets it reach that port and no other address.
    // The child waits for the parent's word that the proxy serves: if none comes, it refuses
    // (78) and never execs.
    let mut egress = None;
    // Every run whose sandbox lets one process of the session signal another forks: the
    // supervisor has a sweeper inside the sandbox end what the session leaves (zwinger#120).
    let end = pending.as_ref().and_then(|pe| events::end_path(pe.path()));
    let (mut sweeper, mut ends) = match zwinger::macos::sweeper_pipes(p) {
        Ok(Some((s, e))) => (Some(s), Some(e)),
        Ok(None) => (None, None),
        Err(e) => {
            events::end(
                pending,
                &Event::refused(Some(p.name.clone()), sha, "backend"),
            );
            return refuse(&e);
        }
    };
    if !p.network.allow.is_empty() {
        let prepared = (|| {
            let log = match &pending {
                None => {
                    return Err(
                        "network.allow: the proxy's audit log is written beside the \
                                run's event, and events are off or would lie inside a write \
                                grant; refusing"
                            .to_string(),
                    );
                }
                Some(pe) => pe.sibling("proxy.jsonl").map_err(|e| {
                    format!("network.allow: cannot create the proxy's audit log: {e}; refusing")
                })?,
            };
            let policy = zwinger::proxy::Policy::new(&p.network.allow)
                .map_err(|e| format!("network.allow: {e}"))?;
            // Everything the session's confinement would refuse, refused before anything starts.
            zwinger::macos::preflight(p)?;
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
                .map_err(|e| format!("network.allow: the proxy cannot listen: {e}; refusing"))?;
            let port = listener
                .local_addr()
                .map_err(|e| format!("network.allow: the proxy cannot listen: {e}; refusing"))?
                .port();
            let ready =
                std::io::pipe().map_err(|e| format!("network.allow: pipe: {e}; refusing"))?;
            let forked = zwinger::macos::fork_supervisor()?;
            Ok((log, policy, listener, port, ready, forked))
        })();
        match prepared {
            Err(e) => {
                events::end(
                    pending,
                    &Event::refused(Some(p.name.clone()), sha, "network"),
                );
                return refuse(&e);
            }
            Ok((log, policy, listener, port, (r, w), Some(child))) => {
                drop((r, ends));
                drop(pending);
                let proxy = Proxy {
                    listener,
                    port,
                    policy,
                    log,
                    ready: w,
                };
                return supervise(&p.name, child, proxy, sweeper, end, join.any());
            }
            Ok((_, _, listener, port, (r, w), None)) => {
                // The sweeper must see end-of-file when the supervisor dies.
                drop(sweeper.take());
                drop(listener);
                drop(w);
                let mut byte = [0u8; 1];
                let served = std::io::Read::read(&mut &r, &mut byte).map(|n| n == 1);
                drop(r);
                if !matches!(served, Ok(true)) {
                    events::end(
                        pending,
                        &Event::refused(Some(p.name.clone()), sha, "network"),
                    );
                    // The parent said why on stderr.
                    return ExitCode::from(zwinger::EXIT_REFUSED as u8);
                }
                egress = Some(port);
            }
        }
    } else if sweeper.is_some() || join.any() {
        // With `signals: self` there is no sweeper; a run with join keys forks for its end record.
        match zwinger::macos::fork_supervisor() {
            Err(e) => {
                events::end(
                    pending,
                    &Event::refused(Some(p.name.clone()), sha, "backend"),
                );
                return refuse(&e);
            }
            Ok(Some(child)) => {
                drop(ends);
                drop(pending);
                let started = std::time::Instant::now();
                let outcome = zwinger::macos::wait_session(child, false, sweeper.as_mut());
                return finish(&p.name, outcome, sweeper, end, join.any(), started);
            }
            Ok(None) => drop(sweeper.take()),
        }
    }
    let plan = match zwinger::macos::confine(p, &socket_dir, egress) {
        Ok(plan) => plan,
        Err(e) => {
            let ev = Event::refused(Some(p.name.clone()), sha, events::category(&e));
            events::end(pending, &ev);
            return refuse(&e);
        }
    };
    if let Some(Err(e)) = ends.take().map(zwinger::macos::start_sweeper) {
        let ev = Event::refused(Some(p.name.clone()), sha, "backend");
        events::end(pending, &ev);
        return refuse(&e);
    }
    let grants_json = match zwinger::macos::session_grants(&plan).to_json() {
        Ok(g) => g,
        Err(e) => {
            events::end(pending, &Event::refused(Some(p.name.clone()), sha, "path"));
            return refuse(&e);
        }
    };
    let network = match (p.network.mode, egress) {
        (NetworkMode::None, Some(_)) => "proxy",
        (NetworkMode::None, None) => "none",
        (NetworkMode::Unfiltered, _) => "unfiltered",
    };
    let mut ev = Event::confined(
        p.name.clone(),
        sha,
        None,
        network,
        zwinger::macos::not_enforced(p)
            .into_iter()
            .map(String::from)
            .collect(),
        plan.read.len(),
        plan.write.len(),
        plan.skipped.len(),
    );
    ev.nested_events = nested
        .as_deref()
        .and_then(std::path::Path::file_name)
        .map(|n| n.to_string_lossy().into_owned());
    events::end(pending, &ev);
    let mut command = std::process::Command::new(cmd);
    let removed = scrub_env(&mut command, &p.env_keep);
    eprintln!(
        "{}{removed}",
        zwinger::macos::summary_with(p, &plan, egress)
    );
    // Only returns on failure; the session is already confined either way.
    if let Some(d) = &session_tmp {
        command.env(zwinger::sockets::TMP_VAR, d);
    }
    if let Some(d) = &nested {
        command.env(events::DIR_VAR, d);
    }
    if let Some(port) = egress {
        // Plain HTTP is answered 405 by the proxy, which says why instead of timing out.
        let url = format!("http://127.0.0.1:{port}");
        for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
            command.env(k, &url);
        }
        for k in ["NO_PROXY", "no_proxy"] {
            command.env(k, "localhost,127.0.0.1,::1");
        }
    }
    let err = command
        .args(args)
        .env("ZWINGER_PROFILE", &p.name)
        .env(zwinger::grants::VAR, &grants_json)
        .env(zwinger::sockets::VAR, &socket_dir)
        .exec();
    eprintln!("zwinger: cannot exec {cmd}: {err}");
    ExitCode::from(if err.kind() == std::io::ErrorKind::NotFound {
        127
    } else {
        126
    })
}

/// What the supervisor of a macOS run with `network.allow` serves, prepared before the fork.
#[cfg(target_os = "macos")]
struct Proxy {
    listener: std::net::TcpListener,
    port: u16,
    policy: zwinger::proxy::Policy,
    log: (std::fs::File, std::path::PathBuf),
    ready: std::io::PipeWriter,
}

/// The supervisor of a macOS run with `network.allow`: serve the proxy on the loopback
/// listener bound before the fork, tell the session it serves, and leave with the session's
/// exit status. If the proxy cannot start, the session hears nothing, refuses and never
/// execs; this process refuses too.
#[cfg(target_os = "macos")]
fn supervise(
    name: &str,
    child: i32,
    proxy: Proxy,
    mut sweeper: Option<zwinger::macos::Sweeper>,
    end: Option<std::path::PathBuf>,
    joined: bool,
) -> ExitCode {
    use std::io::Write;
    let begun = std::time::Instant::now();
    let Proxy {
        listener,
        port,
        policy,
        log: (file, path),
        ready,
    } = proxy;
    let audit = zwinger::proxy::AuditLog::start(Box::new(file));
    let serving = audit.clone();
    let started = std::thread::Builder::new()
        .name("proxy".into())
        .spawn(move || zwinger::proxy::serve_on(listener, policy, serving))
        .map_err(|e| e.to_string())
        .and_then(|_| (&ready).write_all(&[1]).map_err(|e| e.to_string()));
    drop(ready);
    if let Err(e) = started {
        let msg = format!("network.allow: the proxy did not start: {e}");
        eprintln!("zwinger: refused: {msg}");
        let outcome = zwinger::macos::wait_session(child, true, None);
        joined_end(
            end.as_deref().filter(|_| joined),
            name,
            &outcome,
            None,
            begun,
        );
        return ExitCode::from(zwinger::EXIT_REFUSED as u8);
    }
    eprintln!(
        "zwinger: {name}: proxy serving the session on 127.0.0.1:{port}, audit log {}",
        path.display()
    );
    let outcome = zwinger::macos::wait_session(child, true, sweeper.as_mut());
    let code = finish(name, outcome, sweeper, end, joined, begun);
    if !audit.finish(std::time::Duration::from_secs(2)) {
        eprintln!(
            "zwinger: {name}: the proxy's audit log {} was not flushed at the end",
            path.display()
        );
    }
    code
}

/// After the session exited: end every process it left (zwinger#120) and leave with its exit
/// status. When one could not be ended, name the PIDs on stderr and in the end record, and
/// leave with `EXIT_LEFT_RUNNING`.
#[cfg(target_os = "macos")]
fn finish(
    name: &str,
    outcome: Result<zwinger::linux::Outcome, String>,
    sweeper: Option<zwinger::macos::Sweeper>,
    end: Option<std::path::PathBuf>,
    joined: bool,
    started: std::time::Instant,
) -> ExitCode {
    let left = sweeper.and_then(zwinger::macos::Sweeper::sweep);
    if let Err(e) = &outcome {
        eprintln!("zwinger: {name}: {e}");
    }
    let code = match &outcome {
        Ok(o) => o.code(),
        Err(_) => 1,
    };
    let end = end.filter(|_| left.is_some() || joined);
    joined_end(end.as_deref(), name, &outcome, left.clone(), started);
    let Some(left_pids) = left else {
        return ExitCode::from(u8::try_from(code).unwrap_or(1));
    };
    let pids: Vec<String> = left_pids.iter().map(i32::to_string).collect();
    eprintln!(
        "zwinger: {name}: a process of the session could not be ended (pids: {})",
        if pids.is_empty() {
            "not listed".to_string()
        } else {
            pids.join(" ")
        }
    );
    ExitCode::from(zwinger::EXIT_LEFT_RUNNING as u8)
}

/// `check` on macOS is `run` without `sandbox_init` or exec: the same plan and policy.
#[cfg(target_os = "macos")]
fn preflight(
    p: &Profile,
    require: &[(zwinger::profile::Access, std::path::PathBuf)],
) -> Result<Checked, String> {
    let (plan, _) = zwinger::macos::preflight(p)?;
    Ok(Checked {
        name: p.name.clone(),
        summary: zwinger::macos::summary(p, &plan).replacen(" confined:", " would be confined:", 1),
        notes: socket_notes(plan.write.iter().map(|g| g.resolved.clone()).collect()),
        verdicts: require
            .iter()
            .map(|(a, path)| zwinger::macos::require(&plan, *a, path))
            .collect(),
        read: plan.read,
        write: plan.write,
        skipped: plan.skipped,
    })
}

/// Remove the scrubbed variables (src/env.rs) that are set and not kept by the profile, and
/// return the startup line's note naming them ("" when nothing was removed).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn scrub_env(command: &mut std::process::Command, keep: &[String]) -> String {
    let names: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .collect();
    let removed = zwinger::env::to_remove(names.iter().map(String::as_str), keep);
    for name in &removed {
        command.env_remove(name);
    }
    if removed.is_empty() {
        String::new()
    } else {
        format!("; environment removed: {}", removed.join(", "))
    }
}

/// `check` only: UNIX sockets already present in write trees. Once confined, the session cannot
/// connect to them unless their directory is listed in `unix_socket_dirs` (REQ-ZW-027).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn socket_notes(write_trees: Vec<std::path::PathBuf>) -> Vec<String> {
    zwinger::sockets::existing_sockets(&write_trees, 3, 10_000)
        .into_iter()
        .map(|s| {
            format!(
                "warning: unix socket {} lies in a write tree; the session cannot connect to it \
                 unless its directory is in unix_socket_dirs",
                s.display()
            )
        })
        .collect()
}

/// `init`: write a profile from a built-in preset (REQ-ZW-030), to stdout or to a new file.
fn init(args: &[String]) -> ExitCode {
    if args == ["--list"] {
        for (name, text) in zwinger::presets::PRESETS {
            let vars: Vec<String> = zwinger::presets::placeholders(text).into_iter().collect();
            println!("{name}: --var {}", vars.join(" --var "));
        }
        return ExitCode::SUCCESS;
    }
    let (mut preset, mut output, mut vars) = (None, None, Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let value = |it: &mut std::slice::Iter<String>| it.next().cloned();
        match a.as_str() {
            "--preset" => preset = value(&mut it),
            "--output" => output = value(&mut it),
            "--var" => match value(&mut it).map(|v| zwinger::presets::parse_var(&v)) {
                Some(Ok(kv)) => vars.push(kv),
                Some(Err(e)) => return refuse(&e),
                None => return refuse("--var needs KEY=VALUE"),
            },
            other => {
                eprintln!("zwinger: init: unknown argument {other:?}\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let Some(preset) = preset else {
        return refuse("init needs --preset NAME (zwinger init --list shows the presets)");
    };
    let text = match zwinger::presets::render(&preset, &vars) {
        Ok(t) => t,
        Err(e) => return refuse(&e),
    };
    match output {
        None => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Some(path) => {
            use std::io::Write;
            let written = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .and_then(|mut f| f.write_all(text.as_bytes()));
            match written {
                Ok(()) => {
                    eprintln!(
                        "zwinger: wrote {path} from preset {preset}; next: zwinger check {path}"
                    );
                    ExitCode::SUCCESS
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => refuse(&format!(
                    "{path} exists; init never overwrites a profile, so remove it or pick another path"
                )),
                Err(e) => refuse(&format!("cannot write {path}: {e}")),
            }
        }
    }
}

/// `proxy`: the egress proxy (REQ-ZW-054). It runs outside any session, so its allow list
/// comes from whoever starts it, never from the session it serves.
fn proxy(args: &[String]) -> ExitCode {
    let (mut listen, mut log, mut allow) = (None, None, Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let Some(v) = it.next().cloned() else {
            eprintln!("zwinger: proxy: {a} needs a value\n{USAGE}");
            return ExitCode::from(2);
        };
        match a.as_str() {
            "--listen" => listen = Some(v),
            "--allow" => allow.push(v),
            "--log" => log = Some(v),
            other => {
                eprintln!("zwinger: proxy: unknown argument {other:?}\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let Some(listen) = listen else {
        return refuse("proxy needs --listen 127.0.0.1:PORT");
    };
    let addr: std::net::SocketAddr = match listen.parse() {
        Ok(a) => a,
        Err(_) => return refuse(&format!("proxy: {listen:?} is not an address and port")),
    };
    if !addr.ip().is_loopback() {
        return refuse(&format!(
            "proxy: {addr} is not a loopback address; the proxy listens only where the host's own sessions reach it"
        ));
    }
    if allow.is_empty() {
        return refuse("proxy needs at least one --allow HOST");
    }
    let policy = match zwinger::proxy::Policy::new(&allow) {
        Ok(p) => p,
        Err(e) => return refuse(&e),
    };
    let sink: Box<dyn std::io::Write + Send> = match &log {
        None => Box::new(std::io::stderr()),
        Some(path) => match std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
        {
            Ok(f) => Box::new(f),
            Err(e) => return refuse(&format!("cannot open {path}: {e}")),
        },
    };
    eprintln!(
        "zwinger: proxy on {addr}: CONNECT to port {} of {} only",
        zwinger::proxy::PORT,
        allow.join(", ")
    );
    match zwinger::proxy::listen(addr, policy, zwinger::proxy::AuditLog::start(sink)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => refuse(&e),
    }
}

fn refuse(why: &str) -> ExitCode {
    eprintln!("zwinger: refused: {why}");
    ExitCode::from(EXIT_REFUSED as u8)
}
