//! End-to-end confinement on macOS: `zwinger run` applies a Seatbelt policy with sandbox_init
//! and execs the command, and the command meets Seatbelt's refusals (REQ-ZW-003, prototype).
//!
//! Every "refused" assertion has a negative control: the same probe run unconfined succeeds, so a
//! red probe means confinement, not a broken probe. sandbox_init cannot be nested, so these tests
//! fail inside another sandbox (zwinger exits 78); CI runs them on a hosted macOS runner.
#![cfg(target_os = "macos")]

use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

const ZWINGER: &str = env!("CARGO_BIN_EXE_zwinger");
// Every spawn sets ZWINGER_EVENTS_DIR to "" (events off) unless a test sets its own: test runs must
// not drop confinement events where a real warte probe collects them.
/// What Seatbelt returns for a denied operation (sys/errno.h: EPERM = 1).
const EPERM: i32 = 1;

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A scratch area: `w` (granted writable), `r` (granted read-only), `o` (outside the profile).
struct Scene {
    root: Dir,
    profile: PathBuf,
}

impl Scene {
    fn new(extra: &str) -> Scene {
        static N: AtomicU32 = AtomicU32::new(0);
        // Short names: a UNIX socket path must fit in 104 bytes.
        let root = std::env::temp_dir().join(format!(
            "zw-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        for d in ["w", "r/private", "o"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("r/public"), "public-data\n").unwrap();
        std::fs::write(root.join("r/private/key"), "private-key\n").unwrap();
        std::fs::write(root.join("r/private/pub"), "public-key\n").unwrap();
        std::fs::write(root.join("o/secret"), "secret-data\n").unwrap();
        let exe_dir = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let read = [
            PathBuf::from("/usr"),
            PathBuf::from("/bin"),
            root.join("r"),
            exe_dir,
        ];
        let list = |v: &[PathBuf]| {
            v.iter()
                .map(|p| format!("{:?}", p.to_str().unwrap()))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let write = [root.join("w"), PathBuf::from("/dev/null")];
        let text = format!(
            "name: \"e2e\"\nread: [{}]\nwrite: [{}]\n{}",
            list(&read),
            list(&write),
            extra.replace('@', root.to_str().unwrap())
        );
        let profile = root.join("profile.yaml");
        std::fs::write(&profile, text).unwrap();
        Scene {
            root: Dir(root),
            profile,
        }
    }

    fn check(&self) -> Output {
        Command::new(ZWINGER)
            .env("ZWINGER_EVENTS_DIR", "")
            .arg("check")
            .arg(&self.profile)
            .output()
            .unwrap()
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.0.join(rel)
    }

    fn run(&self, cmd: &[&str]) -> Output {
        self.run_env(cmd, &[])
    }

    fn run_env(&self, cmd: &[&str], env: &[(&str, &str)]) -> Output {
        let o = Command::new(ZWINGER)
            .env("ZWINGER_EVENTS_DIR", "")
            .arg("run")
            .arg(&self.profile)
            .arg("--")
            .args(cmd)
            .envs(env.iter().copied())
            .output()
            .unwrap();
        assert_ne!(
            o.status.code(),
            Some(78),
            "zwinger refused to confine: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        o
    }
}

fn unconfined(cmd: &[&str]) -> Output {
    Command::new(cmd[0]).args(&cmd[1..]).output().unwrap()
}

fn bash(script: &str) -> [&str; 3] {
    ["/bin/bash", "-c", script]
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// Probe one operation from inside a confined process by re-running this test binary; the
/// exit status is 0 on success or the errno.
fn probe(sc: &Scene, what: &str, arg: &str) -> Option<i32> {
    let exe = std::env::current_exe().unwrap();
    let o = sc.run_env(
        &[
            s(&exe),
            "--exact",
            "probe_entry",
            "--test-threads=1",
            "--nocapture",
        ],
        &[("ZWINGER_PROBE", what), ("ZWINGER_PROBE_ARG", arg)],
    );
    o.status.code()
}

fn probe_unconfined(what: &str, arg: &str) -> Option<i32> {
    let exe = std::env::current_exe().unwrap();
    Command::new(exe)
        .args(["--exact", "probe_entry", "--test-threads=1", "--nocapture"])
        .env("ZWINGER_PROBE", what)
        .env("ZWINGER_PROBE_ARG", arg)
        .output()
        .unwrap()
        .status
        .code()
}

/// Not a test of its own: when ZWINGER_PROBE is set, perform one operation and exit with 0 on
/// success or the errno on failure.
#[test]
fn probe_entry() {
    let Ok(what) = std::env::var("ZWINGER_PROBE") else {
        return;
    };
    let arg = std::env::var("ZWINGER_PROBE_ARG").unwrap_or_default();
    let r: std::io::Result<()> = match what.as_str() {
        "read" => std::fs::read(&arg).map(|_| ()),
        "create" => std::fs::write(&arg, "x").map(|_| ()),
        "tcp_connect" => std::net::TcpStream::connect(&arg).map(|_| ()),
        "unix_connect" => std::os::unix::net::UnixStream::connect(&arg).map(|_| ()),
        "unix_bind" => UnixListener::bind(&arg).map(|_| ()),
        // Bind and connect a socket in the per-session socket directory zwinger created.
        "session_socket" => {
            let dir = std::env::var("ZWINGER_SOCKET_DIR").expect("ZWINGER_SOCKET_DIR set");
            let p = std::path::Path::new(&dir).join("s");
            UnixListener::bind(&p)
                .and_then(|_l| std::os::unix::net::UnixStream::connect(&p).map(|_| ()))
        }
        "mkdir" => std::fs::create_dir(&arg),
        // Map a file executable, as a wasm runtime maps precompiled code or dyld maps a library.
        "map_exec" => std::fs::File::open(&arg).and_then(|f| {
            use std::os::fd::AsRawFd;
            // SAFETY: a fresh private mapping of an open file, never dereferenced.
            let m = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE,
                    f.as_raw_fd(),
                    0,
                )
            };
            if m == libc::MAP_FAILED {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        }),
        // Make anonymous memory executable, as a JIT does.
        // SAFETY: a fresh private anonymous mapping, never dereferenced.
        "anon_exec" => unsafe {
            let m = libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            );
            if m == libc::MAP_FAILED
                || libc::mprotect(m, 4096, libc::PROT_READ | libc::PROT_EXEC) != 0
            {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        },
        // Signal 0: the permission check without a signal.
        "kill" => sig(arg.parse().unwrap()),
        // SAFETY: getpid has no preconditions.
        "kill_self" => sig(unsafe { libc::getpid() }),
        // A forked child of the probe: same sandbox, another PID. It exits by itself, since
        // under signals: self nothing can signal it.
        // SAFETY: the child only sleeps and exits.
        "kill_child" => match unsafe { libc::fork() } {
            0 => unsafe {
                libc::sleep(2);
                libc::_exit(0)
            },
            pid => sig(pid),
        },
        // A real signal, not the permission check alone: SIGTERM ends the child, reaped here.
        "term_child" => match unsafe { libc::fork() } {
            0 => unsafe {
                libc::sleep(2);
                libc::_exit(0)
            },
            pid => {
                // SAFETY: kill and waitpid on the child this process just forked.
                let r = if unsafe { libc::kill(pid, libc::SIGTERM) } == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                };
                unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
                r
            }
        },
        other => panic!("unknown probe {other}"),
    };
    std::process::exit(r.map(|_| 0).unwrap_or_else(|e| {
        eprintln!("probe {what} {arg}: {e}");
        e.raw_os_error().unwrap_or(-1)
    }));
}

// rivet: verifies REQ-ZW-015
#[test]
fn writes_inside_the_write_tree() {
    let sc = Scene::new("");
    let f = sc.path("w/ok");
    let o = sc.run(&["/usr/bin/touch", s(&f)]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(f.exists());
}

// rivet: verifies REQ-ZW-015
#[test]
fn writes_outside_the_profile_are_refused_with_eperm() {
    let sc = Scene::new("");
    assert_eq!(
        probe_unconfined("create", s(&sc.path("o/control"))),
        Some(0),
        "control: the probe can write there unconfined"
    );
    let f = sc.path("o/new");
    assert_eq!(probe(&sc, "create", s(&f)), Some(EPERM));
    assert!(
        !f.exists(),
        "confined session wrote outside its write trees"
    );
    // and through a real tool
    assert!(!sc.run(&["/usr/bin/touch", s(&f)]).status.success());
    assert!(!f.exists());
}

// rivet: verifies REQ-ZW-015
#[test]
fn read_only_tree_is_readable_not_writable() {
    let sc = Scene::new("");
    let o = sc.run(&["/bin/cat", s(&sc.path("r/public"))]);
    assert_eq!(String::from_utf8_lossy(&o.stdout), "public-data\n");
    assert_eq!(probe(&sc, "create", s(&sc.path("r/public"))), Some(EPERM));
    let script = format!(": > {}", s(&sc.path("r/public")));
    assert!(
        !sc.run(&bash(&script)).status.success(),
        "truncate in a read-only tree"
    );
    assert_eq!(
        std::fs::read_to_string(sc.path("r/public")).unwrap(),
        "public-data\n"
    );
}

// rivet: verifies REQ-ZW-015
#[test]
fn reads_outside_the_profile_are_refused() {
    let sc = Scene::new("");
    let secret = sc.path("o/secret");
    assert!(unconfined(&["/bin/cat", s(&secret)]).status.success());
    assert_eq!(probe_unconfined("read", s(&secret)), Some(0));
    assert_eq!(probe(&sc, "read", s(&secret)), Some(EPERM));
    let o = sc.run(&["/bin/cat", s(&secret)]);
    assert!(!o.status.success());
    assert!(!String::from_utf8_lossy(&o.stdout).contains("secret-data"));
}

// rivet: verifies REQ-ZW-015
#[test]
fn deny_read_inside_a_grant_is_refused_and_a_stated_exception_is_not() {
    // What Landlock cannot express: a denied subtree inside a granted one.
    let sc = Scene::new("deny_read: [\"@/r/private\"]\nread_if_present: [\"@/r/private/pub\"]\n");
    let key = sc.path("r/private/key");
    assert_eq!(probe_unconfined("read", s(&key)), Some(0), "control");
    assert_eq!(probe(&sc, "read", s(&key)), Some(EPERM));
    let o = sc.run(&["/bin/cat", s(&key)]);
    assert!(!String::from_utf8_lossy(&o.stdout).contains("private-key"));
    // the rest of the grant, and the exception stated inside the denied tree, stay readable
    assert_eq!(probe(&sc, "read", s(&sc.path("r/public"))), Some(0));
    assert_eq!(probe(&sc, "read", s(&sc.path("r/private/pub"))), Some(0));
}

// rivet: verifies REQ-ZW-015
#[test]
fn carve_outs_inside_a_write_tree_are_refused() {
    // Seatbelt matches paths. Inside a write tree the session could rename a directory above a
    // carve-out, or hard-link a file out of it, and the rule would match nothing: refused, as
    // on Linux, for each kind. Show first that the rename really changes the path.
    let sc = Scene::new("");
    std::fs::create_dir_all(sc.path("w/a/locked")).unwrap();
    let o = sc.run(&bash(&format!(
        "mv {} {} && test -d {}",
        s(&sc.path("w/a")),
        s(&sc.path("w/b")),
        s(&sc.path("w/b/locked"))
    )));
    assert!(
        o.status.success(),
        "control: a write tree allows renaming a directory"
    );
    refused("deny_write: [\"@/w/a/locked\"]\n");
    refused("deny_read: [\"@/w/a/locked\"]\n");
    refused("noexec: [\"@/w/a\"]\n");
}

// rivet: verifies REQ-ZW-044
#[test]
fn loopback_ports_connect_only_on_loopback() {
    let listed = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = listed.local_addr().unwrap().port();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let other_addr = other.local_addr().unwrap().to_string();
    // 443 is listed too, to show that another host on a listed port is refused.
    let sc = Scene::new(&format!(
        "network:\n  allow_loopback_ports: [{port}, 443]\n"
    ));
    assert_eq!(
        probe(&sc, "tcp_connect", &format!("127.0.0.1:{port}")),
        Some(0)
    );
    // IPv6 loopback on the listed port: the listener is IPv4-only, so the connect is refused by
    // the peer (ECONNREFUSED), not by the sandbox.
    assert_ne!(
        probe(&sc, "tcp_connect", &format!("[::1]:{port}")),
        Some(EPERM)
    );
    // An unlisted loopback port.
    assert_eq!(
        probe_unconfined("tcp_connect", &other_addr),
        Some(0),
        "control"
    );
    assert_eq!(probe(&sc, "tcp_connect", &other_addr), Some(EPERM));
    // Seatbelt's localhost matches this host's own addresses, not only loopback (measured): the
    // listed port on the host's own non-loopback address connects. Asserted so a change is
    // noticed; docs/profile.md states it. Found without sending anything.
    let u = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    u.connect("192.0.2.1:9").unwrap();
    let ip = u.local_addr().unwrap().ip();
    assert!(!ip.is_loopback(), "{ip}");
    assert_eq!(probe(&sc, "tcp_connect", &format!("{ip}:{port}")), Some(0));
    // Another host on a listed port is refused. The control needs this runner's internet.
    let remote = "1.1.1.1:443";
    assert_eq!(probe_unconfined("tcp_connect", remote), Some(0), "control");
    assert_eq!(probe(&sc, "tcp_connect", remote), Some(EPERM));
}

// rivet: verifies REQ-ZW-015
#[test]
fn tcp_connect_is_refused_under_mode_none() {
    let sc = Scene::new("");
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    assert_eq!(probe_unconfined("tcp_connect", &addr), Some(0), "control");
    assert_eq!(probe(&sc, "tcp_connect", &addr), Some(EPERM));
}

// rivet: verifies REQ-ZW-015
#[test]
fn unfiltered_network_allows_tcp_but_paths_stay_confined() {
    let sc = Scene::new("network:\n  mode: \"unfiltered\"\n");
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    assert_eq!(probe(&sc, "tcp_connect", &addr), Some(0));
    let f = sc.path("o/new");
    assert_eq!(probe(&sc, "create", s(&f)), Some(EPERM));
    assert!(
        !f.exists(),
        "unfiltered network must not open the filesystem"
    );
}

// rivet: verifies REQ-ZW-015
#[test]
fn unfiltered_network_keeps_unix_sockets_confined() {
    // mode = unfiltered opens IP networking, not UNIX sockets: unix_sockets stays confined.
    let sc = Scene::new("network:\n  mode: \"unfiltered\"\n");
    let outside = sc.path("o/s");
    let _lo = UnixListener::bind(&outside).unwrap();
    assert_eq!(
        probe_unconfined("unix_connect", s(&outside)),
        Some(0),
        "control"
    );
    assert_eq!(probe(&sc, "unix_connect", s(&outside)), Some(EPERM));
    assert_eq!(probe(&sc, "unix_bind", s(&sc.path("o/b"))), Some(EPERM));
    // A socket in a write tree may belong to a server outside the session: no connect there.
    let inside = sc.path("w/s");
    let _li = UnixListener::bind(&inside).unwrap();
    assert_eq!(probe(&sc, "unix_connect", s(&inside)), Some(EPERM));
    assert_eq!(probe(&sc, "session_socket", ""), Some(0));
}

// rivet: verifies REQ-ZW-015
#[test]
fn denials_hold_for_another_spelling_of_the_path() {
    // macOS volumes are usually case-insensitive; a denial must not be bypassed by spelling
    // the path in another case.
    let sc = Scene::new("deny_read: [\"@/r/private\"]\n");
    let upper = sc.path("r/PRIVATE/key");
    assert_eq!(
        probe_unconfined("read", s(&upper)),
        Some(0),
        "control: the volume is case-insensitive, so the other spelling reaches the file"
    );
    assert_eq!(
        probe(&sc, "read", s(&upper)),
        Some(EPERM),
        "existing deny_read"
    );
    // A denial stated in another case than the name on disk.
    let sc = Scene::new("deny_read: [\"@/r/PUBLIC\"]\n");
    assert_eq!(probe_unconfined("read", s(&sc.path("r/public"))), Some(0));
    assert_eq!(
        probe(&sc, "read", s(&sc.path("r/public"))),
        Some(EPERM),
        "deny_read stated in upper case"
    );
}

// rivet: verifies REQ-ZW-027
#[test]
fn unix_sockets_connect_only_in_socket_directories() {
    let sc = Scene::new("");
    let outside = sc.path("o/s");
    let _lo = UnixListener::bind(&outside).unwrap();
    assert_eq!(
        probe_unconfined("unix_connect", s(&outside)),
        Some(0),
        "control"
    );
    assert_eq!(probe(&sc, "unix_connect", s(&outside)), Some(EPERM));
    // Write trees: sockets may be created, but not connected to (REQ-ZW-027).
    let inside = sc.path("w/s");
    let _li = UnixListener::bind(&inside).unwrap();
    assert_eq!(
        probe_unconfined("unix_connect", s(&inside)),
        Some(0),
        "control"
    );
    assert_eq!(probe(&sc, "unix_connect", s(&inside)), Some(EPERM));
    assert_eq!(probe(&sc, "unix_bind", s(&sc.path("w/b"))), Some(0));
    // The per-session socket directory: the session's own sockets connect.
    assert_eq!(probe(&sc, "session_socket", ""), Some(0));
    // A directory the profile lists: connect allowed.
    let listed_sc = Scene::new("unix_socket_dirs: [\"@/r\"]\n");
    let listed = listed_sc.path("r/s");
    let _ll = UnixListener::bind(&listed).unwrap();
    assert_eq!(probe(&listed_sc, "unix_connect", s(&listed)), Some(0));
    let w = listed_sc.path("w/s");
    let _lw = UnixListener::bind(&w).unwrap();
    assert_eq!(probe(&listed_sc, "unix_connect", s(&w)), Some(EPERM));
}

// rivet: verifies REQ-ZW-015
#[test]
fn unfiltered_unix_sockets_reach_outside_but_tcp_stays_refused() {
    let sc = Scene::new("network:\n  unix_sockets: \"unfiltered\"\n");
    let outside = sc.path("o/s");
    let _lo = UnixListener::bind(&outside).unwrap();
    assert_eq!(probe(&sc, "unix_connect", s(&outside)), Some(0));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    assert_eq!(probe_unconfined("tcp_connect", &addr), Some(0), "control");
    assert_eq!(probe(&sc, "tcp_connect", &addr), Some(EPERM));
}

// rivet: verifies REQ-ZW-015
#[test]
fn inherited_descriptors_do_not_leak_into_the_session() {
    let sc = Scene::new("");
    let log = sc.path("o/log");
    let control = sc.path("o/control-log");
    let script = |target: &Path, inner: &str| format!("exec 3>>{}; {inner}", s(target));
    // Control: without zwinger the inner shell writes through fd 3.
    let o = unconfined(&bash(&script(&control, "/bin/bash -c 'echo leaked >&3'")));
    assert!(o.status.success());
    assert_eq!(std::fs::read_to_string(&control).unwrap(), "leaked\n");
    let inner = format!(
        "{ZWINGER} run {} -- /bin/bash -c '/usr/bin/touch {}; echo leaked >&3'",
        s(&sc.profile),
        s(&sc.path("w/ran"))
    );
    let o = unconfined(&bash(&script(&log, &inner)));
    // The session ran (a refusal would leave the log empty too).
    assert!(
        sc.path("w/ran").exists(),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&log).unwrap_or_default(),
        "",
        "fd 3 leaked into the session"
    );
}

/// A copy of /usr/bin/true at `rel`, made outside the session.
fn copy_true(sc: &Scene, rel: &str) -> PathBuf {
    let t = sc.path(rel);
    std::fs::create_dir_all(t.parent().unwrap()).unwrap();
    assert!(
        Command::new("/bin/cp")
            .args(["/usr/bin/true", s(&t)])
            .status()
            .unwrap()
            .success()
    );
    t
}

// rivet: verifies REQ-ZW-013
// rivet: verifies REQ-ZW-015
#[test]
fn noexec_on_a_write_tree_refuses_exec_but_not_reading_or_writing() {
    let sc = Scene::new("noexec: [\"@/w\"]\n");
    let t = copy_true(&sc, "w/t");
    let ok = copy_true(&sc, "r/t");
    assert!(
        unconfined(&[s(&t)]).status.success(),
        "control: it runs unconfined"
    );
    let o = sc.run(&[s(&t)]);
    // The exec itself fails, so zwinger reports it as not executable (126).
    assert_eq!(
        o.status.code(),
        Some(126),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // The same file in a read tree runs confined, and the noexec tree stays readable and
    // writable.
    assert!(sc.run(&[s(&ok)]).status.success());
    assert_eq!(probe(&sc, "read", s(&t)), Some(0));
    assert_eq!(probe(&sc, "create", s(&sc.path("w/f"))), Some(0));
}

/// A measurement, not an enforcement claim: Seatbelt's noexec denies file-map-executable, so a
/// file in a noexec tree cannot be mapped executable (a wasm runtime's precompiled code, a
/// library), while the same file in a read tree can. Anonymous memory made executable, as a
/// JIT does, is not a file operation, and noexec does not cover it. The expected values are
/// that prediction; the runner decides it.
#[test]
fn noexec_covers_file_mappings_but_not_anonymous_executable_memory() {
    let sc = Scene::new("noexec: [\"@/w\"]\n");
    let t = copy_true(&sc, "w/t");
    let ok = copy_true(&sc, "r/t");
    assert_eq!(
        probe_unconfined("map_exec", s(&t)),
        Some(0),
        "control: map_exec"
    );
    assert_eq!(
        probe_unconfined("anon_exec", ""),
        Some(0),
        "control: anon_exec"
    );
    assert_eq!(
        probe(&sc, "map_exec", s(&ok)),
        Some(0),
        "mapping a read-tree file"
    );
    let m = probe(&sc, "map_exec", s(&t));
    assert!(
        m.is_some() && m != Some(0),
        "mapping a noexec file executable: {m:?}"
    );
    assert_eq!(
        probe(&sc, "anon_exec", ""),
        Some(0),
        "anonymous executable memory"
    );
}

// rivet: verifies REQ-ZW-015
#[test]
fn exit_status_passes_through_and_a_missing_command_is_127() {
    let sc = Scene::new("");
    let o = sc.run(&bash("exit 7"));
    assert_eq!(o.status.code(), Some(7));
    let o = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .args(["run", s(&sc.profile), "--", "/nonexistent/cmd"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(127));
}

/// A profile the macOS backend cannot enforce is refused before the command runs, by run and
/// by check.
fn refused(extra: &str) {
    let sc = Scene::new(extra);
    let marker = sc.path("w/ran");
    let o = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .arg("run")
        .arg(&sc.profile)
        .arg("--")
        .args(["/usr/bin/touch", s(&marker)])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(78),
        "{extra}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!marker.exists(), "{extra}: the command ran");
    assert_eq!(
        sc.check().status.code(),
        Some(78),
        "check passed what run refuses: {extra}"
    );
}

// rivet: verifies REQ-ZW-015
#[test]
fn unenforceable_profiles_are_refused_end_to_end() {
    refused("network:\n  allow: [\"github.com\"]\n  unix_sockets: \"unfiltered\"\n");
    refused("network:\n  allow_local_binding: true\n");
    // a path the policy cannot quote safely
    refused("deny_read: [\"@/o/q\\\"uote\"]\n");
    refused("read: [\"@/absent\"]\n");
}

// rivet: verifies REQ-ZW-015
#[test]
fn session_sees_the_profile_and_the_startup_line_names_seatbelt() {
    let sc = Scene::new("write_if_present: [\"@/absent\"]\n");
    let o = sc.run(&bash("echo \"$ZWINGER_PROFILE\""));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "e2e\n");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.starts_with("zwinger: e2e confined: seatbelt; 4 read, 2 write grants"),
        "{err}"
    );
    assert!(err.contains("network: none"), "{err}");
    assert!(
        err.contains(&format!("absent, skipped: {}", s(&sc.path("absent")))),
        "{err}"
    );
}

// rivet: verifies REQ-ZW-015
#[test]
fn check_reports_what_run_would_enforce_without_running_anything() {
    let sc = Scene::new("");
    let c = sc.check();
    assert!(c.status.success(), "{}", String::from_utf8_lossy(&c.stderr));
    let out = String::from_utf8_lossy(&c.stdout);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert_eq!(lines[0], "zwinger: profile e2e ok");
    assert!(
        lines[1].starts_with("zwinger: e2e would be confined: seatbelt;"),
        "{out}"
    );
    std::fs::remove_dir(sc.path("w")).unwrap();
    let c = sc.check();
    assert_eq!(c.status.code(), Some(78));
    let err = String::from_utf8_lossy(&c.stderr);
    assert!(err.contains(s(&sc.path("w"))), "{err}");
    assert!(err.contains("No such file or directory"), "{err}");
}

// rivet: verifies REQ-ZW-015
#[test]
fn a_denial_inside_a_read_exception_stays_denied() {
    // deny_read r/private, read the exception r/private/pubdir, deny_read
    // r/private/pubdir/secret inside it: the exception must not re-open the inner secret.
    let sc = Scene::new(
        "deny_read: [\"@/r/private\", \"@/r/private/pubdir/secret\"]\n\
         read_if_present: [\"@/r/private/pubdir\"]\n",
    );
    std::fs::create_dir_all(sc.path("r/private/pubdir")).unwrap();
    std::fs::write(sc.path("r/private/pubdir/ok"), "ok\n").unwrap();
    std::fs::write(sc.path("r/private/pubdir/secret"), "inner-secret\n").unwrap();
    let secret = sc.path("r/private/pubdir/secret");
    assert_eq!(probe_unconfined("read", s(&secret)), Some(0), "control");
    assert_eq!(
        probe(&sc, "read", s(&sc.path("r/private/pubdir/ok"))),
        Some(0)
    );
    assert_eq!(probe(&sc, "read", s(&secret)), Some(EPERM));
}

// rivet: verifies REQ-ZW-015
#[test]
fn hard_links_cannot_give_an_unreadable_file_a_readable_path() {
    // A hard link needs no read access to its source, and the new name lies in a write tree.
    // If Seatbelt did not check the link's source, any unreadable file on the same volume
    // (outside every grant, or under a deny_read inside a read grant) could be linked into a
    // write tree and read there. Linux blocks this with Landlock's REFER right.
    let sc = Scene::new("deny_read: [\"@/r/private\"]\n");
    for (secret, name) in [
        (sc.path("o/secret"), "w/l1"),
        (sc.path("r/private/key"), "w/l2"),
    ] {
        let link = sc.path(name);
        let o = sc.run(&bash(&format!(
            "ln {} {} 2>/dev/null; cat {} 2>/dev/null",
            s(&secret),
            s(&link),
            s(&link)
        )));
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(
            !out.contains("secret-data") && !out.contains("private-key"),
            "read {} through a hard link: {out}",
            secret.display()
        );
        assert!(
            !link.exists(),
            "the hard link to {} was created",
            secret.display()
        );
        // Control: unconfined, the same link works.
        let ok = sc.path(&format!("{name}-control"));
        assert!(
            Command::new("/bin/ln")
                .args([s(&secret), s(&ok)])
                .status()
                .unwrap()
                .success(),
            "control: ln works unconfined"
        );
    }
}

// rivet: verifies REQ-ZW-021
#[test]
fn the_session_receives_its_plan_in_zwinger_grants() {
    let sc = Scene::new("deny_read: [\"@/r/private\"]\nnoexec: [\"@/w\"]\n");
    let o = sc.run(&["/usr/bin/printenv", zwinger::grants::VAR]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).expect("ZWINGER_GRANTS is JSON");
    assert_eq!(v["schema"], zwinger::grants::SCHEMA);
    let has = |key: &str, p: PathBuf| {
        let p = p.canonicalize().unwrap();
        let list = v[key]
            .as_array()
            .unwrap_or_else(|| panic!("{key} is a list"));
        assert!(
            list.iter().any(|e| e.as_str() == p.to_str()),
            "{key} lacks {}: {v}",
            p.display()
        );
    };
    has("read", sc.path("r"));
    has("write", sc.path("w"));
    has("deny_read", sc.path("r/private"));
    has("noexec", sc.path("w"));
    assert_eq!(v["exec"], serde_json::json!([]));
}

// rivet: verifies REQ-ZW-024
#[test]
fn run_refuses_a_profile_inside_its_own_write_grant() {
    let sc = Scene::new("");
    let marker = sc.path("w/ran");
    let inside = sc.path("w/profile.yaml");
    std::fs::copy(&sc.profile, &inside).unwrap();
    let o = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .args(["run", s(&inside), "--", "/usr/bin/touch", s(&marker)])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(78),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("lies inside write grant"));
    assert!(!marker.exists(), "the command must not have run");
    // Control: the same profile outside the grant runs the command.
    let o = sc.run(&["/usr/bin/touch", s(&marker)]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(marker.exists());
}

// rivet: verifies REQ-ZW-022
#[test]
fn code_injecting_variables_are_removed_unless_kept() {
    // Not DYLD_*: SIP strips those from /usr/bin binaries by itself, which would hide a failure.
    let sc = Scene::new("env_keep: [\"GIT_SSH_COMMAND\"]\n");
    let env = [
        ("BASH_ENV", "/nonexistent-zwinger-test/rc"),
        ("RUSTC_WRAPPER", "/nonexistent-zwinger-test/w"),
        ("GIT_SSH_COMMAND", "ssh -v"),
        ("ZWINGER_TEST_ORDINARY", "1"),
    ];
    let o = sc.run_env(&["/usr/bin/env"], &env);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8_lossy(&o.stdout);
    let lines: Vec<&str> = out.lines().collect();
    assert!(!lines.iter().any(|l| l.starts_with("BASH_ENV=")), "{out}");
    assert!(
        !lines.iter().any(|l| l.starts_with("RUSTC_WRAPPER=")),
        "{out}"
    );
    assert!(
        lines.contains(&"GIT_SSH_COMMAND=ssh -v"),
        "kept by env_keep: {out}"
    );
    assert!(
        lines.contains(&"ZWINGER_TEST_ORDINARY=1"),
        "not on the list: {out}"
    );
    let err = String::from_utf8_lossy(&o.stderr);
    // Every planted scrubbed variable is named; cargo sets DYLD_FALLBACK_LIBRARY_PATH for tests
    // on macOS, which is removed too.
    let removed = err.split("; environment removed: ").nth(1).unwrap_or("");
    for v in ["BASH_ENV", "RUSTC_WRAPPER"] {
        assert!(
            removed.split(", ").any(|r| r.trim() == v),
            "{v} not named: {err}"
        );
    }
    assert!(
        !removed.contains("GIT_SSH_COMMAND"),
        "kept by env_keep: {err}"
    );
}

// rivet: verifies REQ-ZW-045
#[test]
fn session_tmp_gives_a_fresh_writable_tmpdir() {
    let script = r#"case "$TMPDIR" in */zwt-*) ;; *) exit 3;; esac
touch "$TMPDIR/f" || exit 4
[ "$(ls -A "$TMPDIR")" = f ] || exit 5
exit 0"#;
    let sc = Scene::new("session_tmp: true\n");
    let o = sc.run(&["/bin/sh", "-c", script]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "3 TMPDIR not the session directory, 4 not writable, 5 not fresh: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    // Control: without session_tmp, TMPDIR is the caller's and the session directory is absent.
    let sc = Scene::new("");
    let o = sc.run(&["/bin/sh", "-c", script]);
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

fn sig(pid: i32) -> std::io::Result<()> {
    // SAFETY: kill with signal 0 only checks permission.
    if unsafe { libc::kill(pid, 0) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The tenant preset rendered through `zwinger init` for this test binary, which is the tenant.
fn tenant_profile(dir: &Path) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let out = dir.join("tenant.yaml");
    let o = Command::new(ZWINGER)
        .args(["init", "--preset", "tenant", "--var"])
        .arg(format!("binary={}", s(&exe)))
        .arg("--output")
        .arg(&out)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    out
}

fn tenant_probe(profile: &Path, what: &str, arg: &str) -> Output {
    let exe = std::env::current_exe().unwrap();
    Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .env("ZWINGER_PROBE", what)
        .env("ZWINGER_PROBE_ARG", arg)
        .arg("run")
        .arg(profile)
        .arg("--")
        .args([
            s(&exe),
            "--exact",
            "probe_entry",
            "--test-threads=1",
            "--nocapture",
        ])
        .output()
        .unwrap()
}

// The paired test a host runtime's protection gate reuses (zwinger#80): each operation succeeds
// unconfined and is refused under the rendered preset, and the tenant can still signal itself.
// rivet: verifies REQ-ZW-048
// rivet: verifies REQ-ZW-049
#[test]
fn the_tenant_preset_refuses_what_the_same_probe_does_unconfined() {
    let dir =
        Dir(PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("tenant-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let secret = dir.0.join("secret");
    std::fs::write(&secret, "secret-data\n").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let mut other = Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let other_pid = other.id().to_string();
    let profile = tenant_profile(&dir.0);

    for (what, arg) in [
        ("read", s(&secret)),
        ("tcp_connect", addr.as_str()),
        ("kill", other_pid.as_str()),
    ] {
        assert_eq!(
            probe_unconfined(what, arg),
            Some(0),
            "unconfined {what} {arg}"
        );
        let c = tenant_probe(&profile, what, arg);
        assert_eq!(
            c.status.code(),
            Some(EPERM),
            "tenant {what} {arg}: {}",
            String::from_utf8_lossy(&c.stderr)
        );
    }
    // Measured on the macOS runner: Seatbelt's (target self) also matches the process's own
    // children, so signal 0 and SIGTERM to a forked child both succeed under signals: self. zwinger
    // declares this as not enforced on macOS (macos::not_enforced); Linux refuses both. A change
    // in Seatbelt that starts refusing them fails here, so the declaration can be dropped.
    for what in ["kill_child", "term_child"] {
        let c = tenant_probe(&profile, what, "");
        assert_eq!(
            c.status.code(),
            Some(0),
            "tenant {what}, declared gap: {}",
            String::from_utf8_lossy(&c.stderr)
        );
    }
    let c = tenant_probe(&profile, "kill_self", "");
    assert_eq!(
        c.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&c.stderr)
    );
    other.kill().unwrap();
    other.wait().unwrap();
}

/// A repository-shaped tree under w/repo: .git with hooks, config and objects.
fn git_tree(sc: &Scene) {
    for d in ["w/repo/.git/hooks", "w/repo/.git/objects"] {
        std::fs::create_dir_all(sc.path(d)).unwrap();
    }
    std::fs::write(sc.path("w/repo/.git/config"), "[core]\n").unwrap();
    std::fs::write(sc.path("w/repo/a.txt"), "one\n").unwrap();
}

const PROTECT_GIT: &str = "protect: [\"@/w/repo/.git/hooks\", \"@/w/repo/.git/config\"]\n";

/// Each operation against the protected tree, run from w; true when it must be refused.
const PROTECT_OPS: [(&str, bool); 9] = [
    ("echo x > repo/.git/hooks/pre-commit", true),
    ("echo x >> repo/.git/config", true),
    ("rm -rf repo/.git/hooks", true),
    ("ln repo/.git/config cfg", true),
    ("mv repo/.git repo/aside", true),
    ("mv repo repo2", true),
    ("rm -rf repo", true),
    // What a commit writes stays writable, and so does the work tree.
    ("echo x > repo/.git/objects/x && echo y > repo/a.txt", false),
    (
        "cat repo/.git/config > /dev/null && ls repo/.git/hooks > /dev/null",
        false,
    ),
];

// rivet: verifies REQ-ZW-039
#[test]
fn protect_keeps_hooks_and_config_read_only_and_pins_the_directories_above() {
    for (op, refused) in PROTECT_OPS {
        // A fresh tree per operation, so one that got through cannot hide the next.
        let sc = Scene::new(PROTECT_GIT);
        git_tree(&sc);
        let o = sc.run(&bash(&format!("cd {} && {op}", s(&sc.path("w")))));
        assert_eq!(
            o.status.success(),
            !refused,
            "confined: {op}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        // Control: unconfined, every operation succeeds, so a refusal above is the rule.
        let c = Scene::new("");
        git_tree(&c);
        let u = unconfined(&bash(&format!("cd {} && {op}", s(&c.path("w")))));
        assert!(
            u.status.success(),
            "unconfined: {op}: {}",
            String::from_utf8_lossy(&u.stderr)
        );
    }
    // The protected files kept their contents.
    let sc = Scene::new(PROTECT_GIT);
    git_tree(&sc);
    let _ = sc.run(&bash(&format!(
        "cd {} && echo '[core] fsmonitor = x' >> repo/.git/config",
        s(&sc.path("w"))
    )));
    assert_eq!(
        std::fs::read_to_string(sc.path("w/repo/.git/config")).unwrap(),
        "[core]\n"
    );
}

// rivet: verifies REQ-ZW-039
#[test]
fn protect_refuses_what_it_cannot_hold() {
    // A path that does not exist yet, and one reached through a symlink in the write tree.
    refused("protect: [\"@/w/absent\"]\n");
    let sc = Scene::new("protect: [\"@/w/link/hooks\"]\n");
    git_tree(&sc);
    std::os::unix::fs::symlink(sc.path("w/repo/.git"), sc.path("w/link")).unwrap();
    let o = sc.check();
    assert_eq!(
        o.status.code(),
        Some(78),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("through a symlink"));
}

// rivet: verifies REQ-ZW-039
#[test]
fn a_protected_directory_stays_read_only_with_a_protected_file_below_it() {
    // The pins for the inner file lie inside the outer protected tree; none may reopen it.
    let sc = Scene::new("protect: [\"@/w/repo/.git\", \"@/w/repo/.git/hooks/pre-commit\"]\n");
    git_tree(&sc);
    std::fs::write(sc.path("w/repo/.git/hooks/pre-commit"), "").unwrap();
    for op in [
        "echo x > repo/.git/hooks/new",
        "echo x >> repo/.git/hooks/pre-commit",
        "echo x > repo/.git/objects/x",
    ] {
        let o = sc.run(&bash(&format!("cd {} && {op}", s(&sc.path("w")))));
        assert!(!o.status.success(), "{op} was allowed");
    }
}

// rivet: verifies REQ-ZW-058
#[test]
fn limits_hold_in_the_session_and_the_command_cannot_raise_them() {
    let sc = Scene::new("limits: {open_files: 37, file_size_mib: 1}\n");
    // The source is in the read tree: the profile grants no device but /dev/null.
    let src = sc.path("r/two-mib");
    std::fs::write(&src, vec![0u8; 2 << 20]).unwrap();
    let script = |f: &Path| {
        format!(
            "ulimit -Sn; ulimit -Hn; ulimit -Hf; \
             if ulimit -Hn 64 2>/dev/null; then echo raised; else echo kept; fi; \
             /bin/dd if='{}' of='{}' bs=1048576 count=2; echo dd=$?",
            s(&src),
            s(f)
        )
    };
    let big = sc.path("w/big");
    let o = sc.run(&["/bin/bash", "-c", &script(&big)]);
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let lines: Vec<&str> = out.lines().collect();
    let why = format!("{out}{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(lines.len(), 5, "{why}");
    // bash counts RLIMIT_FSIZE in 1024-byte blocks.
    assert_eq!(lines[..4], ["37", "37", "1024", "kept"], "{why}");
    assert_ne!(lines[4], "dd=0", "{why}");
    let len = std::fs::metadata(&big).map(|m| m.len()).ok();
    assert_eq!(len, Some(1 << 20), "{why}");
    // Negative control: the same script unconfined is held to neither limit.
    let free = sc.path("o/big");
    let o = Command::new("/bin/bash")
        .args(["-c", &script(&free)])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let lines: Vec<&str> = out.lines().collect();
    assert_ne!(lines[0], "37", "{out}");
    assert_eq!(lines[4], "dd=0", "{out}");
    assert_eq!(std::fs::metadata(&free).unwrap().len(), 2 << 20, "{out}");
}

// rivet: verifies REQ-ZW-058
#[test]
fn process_and_memory_limits_are_refused_until_enforced_per_session() {
    for l in ["processes: 100", "memory_mib: 512"] {
        let sc = Scene::new(&format!("limits: {{{l}}}\n"));
        let o = sc.check();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(78), "{l}: {err}");
        let field = l.split(':').next().unwrap();
        assert!(err.contains(&format!("limits.{field}:")), "{l}: {err}");
    }
}

/// `check --require` against the kernel: one profile, symlinks into and out of granted trees, a
/// `deny_read` with a read exception inside it, writes through symlinks. Every verdict
/// `check --format json` gives must be what a confined shell then gets, and both outcomes occur.
// rivet: verifies REQ-ZW-059
#[test]
fn check_require_answers_as_the_kernel_does() {
    let sc = Scene::new("deny_read: [\"@/o\"]\nread_if_present: [\"@/o/pub\"]\n");
    std::fs::create_dir_all(sc.path("o/pub")).unwrap();
    std::fs::write(sc.path("o/pub/f"), "f\n").unwrap();
    std::fs::create_dir_all(sc.path("x")).unwrap();
    std::fs::write(sc.path("x/data"), "x\n").unwrap();
    std::os::unix::fs::symlink(sc.path("r"), sc.path("w/link")).unwrap();
    std::os::unix::fs::symlink(sc.path("x"), sc.path("r/tox")).unwrap();
    std::os::unix::fs::symlink(sc.path("w"), sc.path("r/tow")).unwrap();
    let cases = [
        ("read", "r/public"),
        ("read", "o/secret"),
        ("read", "o/pub/f"),
        ("read", "w/link/public"),
        ("read", "r/tox/data"),
        ("read", "x/data"),
        ("write", "w/new"),
        ("write", "r/new"),
        ("write", "w/link/new"),
        ("write", "r/tow/new2"),
    ];
    let mut args = vec![
        "check".to_string(),
        s(&sc.profile).to_string(),
        "--format".into(),
        "json".into(),
    ];
    for (a, p) in cases {
        args.push("--require".into());
        args.push(format!("{a}:{}", s(&sc.path(p))));
    }
    let o = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .args(&args)
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "check printed no JSON ({e}): {} {}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    });
    assert_eq!(v["schema"], "zwinger-check/1", "{v}");
    let said: Vec<bool> = v["requires"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["allowed"].as_bool().unwrap())
        .collect();
    let script = cases
        .iter()
        .map(|(a, p)| {
            let p = s(&sc.path(p)).to_string();
            if *a == "read" {
                format!("if cat '{p}' >/dev/null 2>&1; then echo y; else echo n; fi")
            } else {
                format!("if ( : > '{p}' ) 2>/dev/null; then echo y; else echo n; fi")
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let ran = sc.run(&bash(&script));
    let did: Vec<bool> = String::from_utf8_lossy(&ran.stdout)
        .lines()
        .map(|l| l == "y")
        .collect();
    assert_eq!(
        did.len(),
        cases.len(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(said.len(), cases.len(), "{v}");
    for (i, (a, p)) in cases.iter().enumerate() {
        assert_eq!(
            said[i], did[i],
            "{a} {p}: check said {}, the confined shell got {}\n{v}",
            said[i], did[i]
        );
    }
    assert!(did.contains(&true) && did.contains(&false), "{did:?}");
    assert_eq!(o.status.code(), Some(1), "a required access is denied");
}

// rivet: verifies REQ-ZW-060
#[test]
fn a_write_root_cannot_be_moved_or_removed_but_its_contents_can() {
    let sc = Scene::new("write_if_present: [\"@/w2\"]\n");
    std::fs::create_dir_all(sc.path("w2")).unwrap();
    std::fs::create_dir_all(sc.path("o/root")).unwrap();
    let script = |root: &Path, other: &Path| {
        let (r, o) = (s(root), s(other));
        format!(
            "if mv '{r}' '{o}/moved' 2>/dev/null; then echo moved; else echo kept; fi; \
             if rmdir '{r}' 2>/dev/null; then echo removed; else echo kept; fi; \
             : > '{r}/f' && mv '{r}/f' '{r}/g' && mkdir '{r}/d' && mv '{r}/d' '{r}/e' \
             && rmdir '{r}/e' && echo inside"
        )
    };
    let o = sc.run(&["/bin/bash", "-c", &script(&sc.path("w"), &sc.path("w2"))]);
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let why = format!("{out}{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        ["kept", "kept", "inside"],
        "{why}"
    );
    assert!(
        sc.path("w").is_dir() && !sc.path("w2/moved").exists(),
        "{why}"
    );
    // Negative control: unconfined, the same script moves the root.
    let o = Command::new("/bin/bash")
        .args(["-c", &script(&sc.path("o/root"), &sc.path("o"))])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(out.lines().next(), Some("moved"), "{out}");
    assert!(sc.path("o/moved").is_dir(), "{out}");
}

// rivet: verifies REQ-ZW-060
#[test]
fn a_file_write_root_can_be_written_but_not_removed_or_replaced() {
    let sc = Scene::new("write_if_present: [\"@/o/root-file\"]\n");
    std::fs::write(sc.path("o/root-file"), "a\n").unwrap();
    std::fs::write(sc.path("o/free-file"), "a\n").unwrap();
    let script = |f: &Path, w: &Path| {
        let (f, w) = (s(f), s(w));
        format!(
            "echo b >> '{f}' && echo wrote; \
             if rm -f '{f}' 2>/dev/null; then echo removed; else echo kept; fi; \
             : > '{w}/new' && if mv '{w}/new' '{f}' 2>/dev/null; then echo replaced; \
             else echo kept; fi"
        )
    };
    let o = sc.run(&[
        "/bin/bash",
        "-c",
        &script(&sc.path("o/root-file"), &sc.path("w")),
    ]);
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let why = format!("{out}{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        ["wrote", "kept", "kept"],
        "{why}"
    );
    let meta = std::fs::symlink_metadata(sc.path("o/root-file")).unwrap();
    assert!(meta.is_file(), "{why}");
    assert_eq!(
        std::fs::read_to_string(sc.path("o/root-file")).unwrap(),
        "a\nb\n"
    );
    // Negative control: unconfined, the same script removes the file.
    let o = Command::new("/bin/bash")
        .args(["-c", &script(&sc.path("o/free-file"), &sc.path("o"))])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(out.lines().nth(1), Some("removed"), "{out}");
}

// ---- network.allow: run serves the proxy outside the session (owner decision zwinger-embed) ----

const ALLOWED: &str = "api.github.com";
const NOT_ALLOWED: &str = "example.com";
const CURL: &str = "/usr/bin/curl -sS -o /dev/null --max-time 20";

/// A scene whose profile allows `ALLOWED` through the proxy, with the CA bundle curl reads.
fn egress_scene() -> Scene {
    Scene::new(&format!(
        "read_if_present: [\"/private/etc/ssl\", \"/etc/ssl\"]\nnetwork:\n  allow: [\"{ALLOWED}\"]\n"
    ))
}

/// Run `script` under bash in the scene, with events (and so the proxy's audit log) in
/// `o/events`, outside every grant.
fn run_egress(sc: &Scene, script: &str) -> Output {
    let dir = sc.path("o/events");
    std::fs::create_dir_all(&dir).unwrap();
    sc.run_env(&bash(script), &[("ZWINGER_EVENTS_DIR", s(&dir))])
}

/// Every line of every proxy audit log in `o/events`.
fn proxy_lines(sc: &Scene) -> Vec<serde_json::Value> {
    let Ok(rd) = std::fs::read_dir(sc.path("o/events")) else {
        return Vec::new();
    };
    rd.filter_map(|e| {
        let p = e.unwrap().path();
        p.to_str()?.ends_with(".proxy.jsonl").then_some(p)
    })
    .flat_map(|p| {
        std::fs::read_to_string(p)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect::<Vec<_>>()
    })
    .collect()
}

// rivet: verifies REQ-ZW-054
#[test]
fn network_allow_reaches_a_named_host_through_the_proxy_and_nothing_else() {
    // The control every refusal below depends on: this runner reaches the host unconfined.
    let control = format!("{CURL} https://{ALLOWED}/zen");
    assert!(
        unconfined(&bash(&control)).status.success(),
        "control: {ALLOWED} unconfined"
    );
    let sc = egress_scene();
    // The named host, through the proxy the session's environment names.
    let o = run_egress(&sc, &control);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(err.contains("through the proxy on 127.0.0.1:"), "{err}");
    assert!(
        err.contains("proxy serving the session on 127.0.0.1:"),
        "{err}"
    );
    // Another host: the proxy answers 403.
    let o = run_egress(&sc, &format!("{CURL} https://{NOT_ALLOWED}/"));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "{NOT_ALLOWED} was reached");
    assert!(err.contains("403"), "{err}");
    // The allowed name on another port: the proxy answers 403 (exact name and port 443 only).
    let o = run_egress(&sc, &format!("{CURL} https://{ALLOWED}:8443/"));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "{ALLOWED}:8443 was reached");
    assert!(err.contains("403"), "{err}");
    // Around the proxy: Seatbelt refuses a direct connection by name.
    let o = run_egress(&sc, &format!("{CURL} --noproxy '*' https://{ALLOWED}/zen"));
    assert!(
        !o.status.success(),
        "a direct connection bypassed the proxy"
    );
    // Around the proxy by address, the control unconfined first.
    let remote = "1.1.1.1:443";
    assert_eq!(probe_unconfined("tcp_connect", remote), Some(0), "control");
    let dir = sc.path("o/events");
    let exe = std::env::current_exe().unwrap();
    let o = sc.run_env(
        &[
            s(&exe),
            "--exact",
            "probe_entry",
            "--test-threads=1",
            "--nocapture",
        ],
        &[
            ("ZWINGER_PROBE", "tcp_connect"),
            ("ZWINGER_PROBE_ARG", remote),
            ("ZWINGER_EVENTS_DIR", s(&dir)),
        ],
    );
    assert_eq!(o.status.code(), Some(EPERM), "{remote} around the proxy");
    // One line per decision, in the log beside the event, outside the session's reach.
    let lines = proxy_lines(&sc);
    assert!(
        lines
            .iter()
            .any(|l| l["host"] == ALLOWED && l["verdict"] == "allowed"),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l["host"] == NOT_ALLOWED && l["verdict"] == "refused"),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l["host"] == ALLOWED && l["port"] == 8443 && l["verdict"] == "refused"),
        "{lines:?}"
    );
    let evs: Vec<serde_json::Value> = std::fs::read_dir(sc.path("o/events"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .map(|p| rivet_yaml::from_str(&std::fs::read_to_string(p).unwrap()).unwrap())
        .collect();
    assert!(!evs.is_empty());
    assert!(evs.iter().all(|e| e["network"] == "proxy"), "{evs:?}");
}

// rivet: verifies REQ-ZW-063
#[test]
fn the_session_writes_only_into_the_nested_events_dir_its_record_names() {
    // Seatbelt does not nest, so a real inner run cannot be shown here (it is on Linux); this
    // shows the grant: ZWINGER_EVENTS_DIR points at the named directory, the session can write
    // there and not into the outer events directory.
    let sc = Scene::new("");
    let dir = sc.path("o/events");
    std::fs::create_dir_all(&dir).unwrap();
    let script = format!(
        "echo n > \"$ZWINGER_EVENTS_DIR/inner.yaml\" || exit 3; echo forged > {}/forged.yaml; echo \"$ZWINGER_EVENTS_DIR\"",
        s(&dir)
    );
    let o = sc.run_env(&bash(&script), &[("ZWINGER_EVENTS_DIR", s(&dir))]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        !dir.join("forged.yaml").exists(),
        "the session wrote into the outer events dir"
    );
    let evs: Vec<serde_json::Value> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "yaml"))
        .map(|p| rivet_yaml::from_str(&std::fs::read_to_string(p).unwrap()).unwrap())
        .collect();
    assert_eq!(evs.len(), 1, "{evs:?}");
    let name = evs[0]["nested_events"]
        .as_str()
        .expect("the record names the dir");
    let nested = dir.join(name).canonicalize().unwrap();
    assert!(nested.join("inner.yaml").is_file());
    let told = String::from_utf8_lossy(&o.stdout);
    assert_eq!(
        told.trim(),
        s(&nested),
        "ZWINGER_EVENTS_DIR is the named directory"
    );
}

// rivet: verifies REQ-ZW-054
#[test]
fn a_run_without_network_allow_starts_no_proxy() {
    let sc = Scene::new("");
    let dir = sc.path("o/events");
    std::fs::create_dir_all(&dir).unwrap();
    let o = Command::new(ZWINGER)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("ZWINGER_EVENTS_DIR", s(&dir))
        .arg("run")
        .arg(&sc.profile)
        .arg("--")
        .args(["/usr/bin/env"])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(!out.to_ascii_uppercase().contains("_PROXY="), "{out}");
    assert!(!err.contains("proxy"), "{err}");
    assert!(err.contains("network: none"), "{err}");
    assert!(proxy_lines(&sc).is_empty());
    let logs = std::fs::read_dir(&dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".proxy.jsonl")
        })
        .count();
    assert_eq!(logs, 0, "a proxy log was created");
}

// rivet: verifies REQ-ZW-054
#[test]
fn network_allow_without_a_place_for_the_audit_log_is_refused() {
    let sc = egress_scene();
    let marker = sc.path("w/ran");
    // Events off: the proxy would have nowhere outside the session to record its decisions.
    let o = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .args(["run", s(&sc.profile), "--", "/usr/bin/touch", s(&marker)])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(78));
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("the proxy's audit log"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!marker.exists(), "the command ran");
}

/// Whether `pid` runs: it exists and is not a zombie waiting for its parent.
fn live(pid: i32) -> bool {
    // SAFETY: proc_bsdinfo is plain data, valid when zeroed; proc_pidinfo writes at most its
    // size. The argument 1 asks for zombies too.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as i32;
    let n =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 1, (&raw mut info).cast(), size) };
    n == size && info.pbi_status != libc::SZOMB
}

/// A script that leaves a process behind in a session (setsid) of its own, orphaned, with its
/// PID in `pidfile`, and exits 3. macOS has no setsid(1).
fn escape_script(pidfile: &Path) -> String {
    format!(
        "/usr/bin/perl -MPOSIX -e 'exit 0 if fork; POSIX::setsid(); \
         open(F, \">\", $ARGV[0].\".new\"); print F \"$$\\n\"; close F; \
         rename($ARGV[0].\".new\", $ARGV[0]); \
         close STDIN; close STDOUT; close STDERR; exec \"/bin/sleep\", \"300\"' {0}; \
         while [ ! -f {0} ]; do /bin/sleep 0.05; done; exit 3",
        s(pidfile)
    )
}

fn read_pid(pidfile: &Path) -> i32 {
    let text =
        std::fs::read_to_string(pidfile).unwrap_or_else(|e| panic!("{}: {e}", pidfile.display()));
    text.trim().parse().unwrap()
}

/// SIGKILL to a process this test started, so that it outlives no assertion.
struct Ends(i32);
impl Drop for Ends {
    fn drop(&mut self) {
        if live(self.0) {
            // SAFETY: a plain syscall; the PID was just seen running.
            unsafe { libc::kill(self.0, libc::SIGKILL) };
        }
    }
}

// rivet: verifies REQ-ZW-062
#[test]
fn no_process_of_the_session_outlives_run_and_no_other_is_touched() {
    let sc = Scene::new("");
    // Control: unconfined, the same script leaves its process running. It also stands for the
    // user's other processes, which the sweep must not reach.
    let pidfile = sc.path("w/control");
    let o = unconfined(&bash(&escape_script(&pidfile)));
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    let outsider = Ends(read_pid(&pidfile));
    assert!(live(outsider.0), "control: the escaped process must run");

    let pidfile = sc.path("w/pid");
    let o = sc.run(&bash(&escape_script(&pidfile)));
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(3), "{err}");
    let escaped = Ends(read_pid(&pidfile));
    assert!(!live(escaped.0), "{} outlived run: {err}", escaped.0);
    assert!(live(outsider.0), "the sweep killed a process outside");
}

// rivet: verifies REQ-ZW-062
#[test]
fn no_process_of_a_session_with_network_allow_outlives_run() {
    let sc = egress_scene();
    let pidfile = sc.path("w/pid");
    let o = run_egress(&sc, &escape_script(&pidfile));
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(3), "{err}");
    let escaped = Ends(read_pid(&pidfile));
    assert!(!live(escaped.0), "{} outlived run: {err}", escaped.0);
}

// rivet: verifies REQ-ZW-062
#[test]
fn a_session_dies_with_its_supervisor() {
    let sc = Scene::new("");
    let (pidfile, own) = (sc.path("w/pid"), sc.path("w/own"));
    let script = format!(
        "echo $$ > {}; ( {} ); exec /bin/sleep 300",
        s(&own),
        escape_script(&pidfile)
    );
    let mut run = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .arg("run")
        .arg(&sc.profile)
        .arg("--")
        .args(bash(&script))
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let wait_until = |what: &dyn Fn() -> bool| {
        for _ in 0..200 {
            if what() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        false
    };
    let up = wait_until(&|| pidfile.exists());
    let pids = up.then(|| (Ends(read_pid(&own)), Ends(read_pid(&pidfile))));
    let ran = pids.as_ref().is_some_and(|(a, b)| live(a.0) && live(b.0));
    run.kill().unwrap();
    run.wait().unwrap();
    let (command, escaped) = pids.expect("the session started");
    assert!(ran, "the session ran before its supervisor was killed");
    assert!(
        wait_until(&|| !live(command.0) && !live(escaped.0)),
        "the session outlived its supervisor"
    );
}

/// Run a session that leaves a process behind, then runs `attack` on its sweeper's PID (`$p`)
/// and stays. Returns run's exit status, its stderr, the end record if any, and the process
/// left behind.
fn run_against_the_sweeper(attack: &str) -> (Option<i32>, String, Option<String>, Ends) {
    let sc = Scene::new("");
    let dir = sc.path("o/events");
    std::fs::create_dir_all(&dir).unwrap();
    let pidfile = sc.path("w/pid");
    // The sweeper was forked just before the command was execed. Try only the PIDs right
    // before and after the command's, and none at all if the session could signal its
    // supervisor, outside it.
    let script = format!(
        "kill -0 $PPID 2>/dev/null && exit 9; n=0; p=$(($$-20)); \
         while [ $p -le $(($$+20)) ]; do if [ $p != $$ ] && kill -0 $p 2>/dev/null; then \
         t=\"$t $p\"; fi; p=$((p+1)); done; [ -n \"$t\" ] || exit 8; \
         ( {} ); for p in $t; do {attack}; done; exec /bin/sleep 120",
        escape_script(&pidfile)
    );
    let begun = std::time::Instant::now();
    let o = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", s(&dir))
        .arg("run")
        .arg(&sc.profile)
        .arg("--")
        .args(bash(&script))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(begun.elapsed().as_secs() < 30, "{:?}", begun.elapsed());
    assert!(err.contains("ending the session"), "{:?} {err}", o.status);
    let end = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with("-end.yaml"))
        .map(|p| std::fs::read_to_string(p).unwrap());
    (o.status.code(), err, end, Ends(read_pid(&pidfile)))
}

// The session shares a sandbox with its sweeper, so it can end it. It is then killed: without
// the sweeper it would outlive a supervisor that is killed, and must not look finished.
// rivet: verifies REQ-ZW-062
#[test]
fn a_session_that_kills_its_sweeper_is_ended_and_reported() {
    let (code, err, end, _left) = run_against_the_sweeper("kill -9 $p");
    assert_eq!(code, Some(75), "{err}");
    assert!(
        err.contains("could not be ended (pids: not listed)"),
        "{err}"
    );
    let end = end.expect("an end record");
    assert!(end.contains("left_running: true"), "{end}");
    assert!(end.contains("signal: 9"), "{end}");
}

// A stopped sweeper is continued, so nothing is left.
// rivet: verifies REQ-ZW-062
#[test]
fn a_session_that_stops_its_sweeper_is_ended_with_all_it_left() {
    for attack in ["kill -STOP $p", "kill -STOP $p; kill -CONT $p"] {
        let (code, err, _, left) = run_against_the_sweeper(attack);
        assert_eq!(code, Some(128 + 9), "{attack}: {err}");
        assert!(!live(left.0), "{attack}: {} outlived run: {err}", left.0);
    }
}

// A session that stops itself must not stop its supervisor, away from a terminal.
// rivet: verifies REQ-ZW-062
#[test]
fn a_stopped_session_does_not_stop_its_supervisor() {
    let sc = Scene::new("");
    let stopped = sc.path("w/stopped");
    let mut run = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .arg("run")
        .arg(&sc.profile)
        .arg("--")
        .args(bash(&format!("touch {}; kill -STOP $$", s(&stopped))))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if stopped.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    let pid = run.id().to_string();
    let o = unconfined(&["/bin/ps", "-o", "stat=", "-p", &pid]);
    run.kill().unwrap();
    run.wait().unwrap();
    assert!(stopped.exists(), "the session ran");
    let stat = String::from_utf8_lossy(&o.stdout).trim().to_string();
    assert!(!stat.is_empty() && !stat.starts_with('T'), "{stat:?}");
}

// rivet: verifies REQ-ZW-062
#[test]
fn a_root_session_that_changes_its_uid_leaves_nothing() {
    let sudo = |args: &[&str]| {
        Command::new("/usr/bin/sudo")
            .arg("-n")
            .args(args)
            .output()
            .unwrap()
    };
    if !sudo(&["/usr/bin/true"]).status.success() {
        // A developer's Mac asks for a password; the hosted runner does not.
        assert!(std::env::var_os("CI").is_none(), "CI without sudo -n");
        eprintln!("skipped: sudo needs a password here");
        return;
    }
    let sc = Scene::new("");
    let pidfile = sc.path("w/pid");
    // As escape_script, and the escaped process becomes `nobody` (4294967294).
    let script = escape_script(&pidfile).replace(
        "exec \"/bin/sleep\"",
        "POSIX::setuid(4294967294) or exit 1; exec \"/bin/sleep\"",
    );
    assert!(script.contains("setuid"), "{script}");
    let uid = |pid: i32| {
        let o = unconfined(&["/bin/ps", "-o", "uid=", "-p", &pid.to_string()]);
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    // Control: without zwinger the process runs on, and under another UID than root's.
    let control = sc.path("w/control");
    let o = sudo(&bash(&script.replace(s(&pidfile), s(&control))));
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    let pid = read_pid(&control);
    std::thread::sleep(std::time::Duration::from_millis(200));
    let ran_as = uid(pid);
    sudo(&["/bin/kill", "-9", &pid.to_string()]);
    assert!(
        !ran_as.is_empty() && ran_as != "0",
        "control: uid {ran_as:?}"
    );

    let [sh, c, text] = bash(&script);
    let o = sudo(&[
        "/usr/bin/env",
        "ZWINGER_EVENTS_DIR=",
        ZWINGER,
        "run",
        s(&sc.profile),
        "--",
        sh,
        c,
        text,
    ]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(3), "{err}");
    let pid = read_pid(&pidfile);
    // `live` cannot look at another user's process; ps can.
    let o = unconfined(&["/bin/ps", "-o", "stat=", "-p", &pid.to_string()]);
    let stat = String::from_utf8_lossy(&o.stdout).trim().to_string();
    let left = !stat.is_empty() && !stat.starts_with('Z');
    if left {
        sudo(&["/bin/kill", "-9", &pid.to_string()]);
    }
    assert!(!left, "{pid} outlived run: {err}");
}

// The sweeper cannot signal a process of another user, so a session must not get one.
// rivet: verifies REQ-ZW-062
#[test]
fn a_setuid_program_does_not_run_in_a_session() {
    let sc = Scene::new("");
    let ps = ["/bin/ps", "-p", "1"];
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(ps[0]).unwrap().permissions().mode();
    assert_ne!(mode & 0o4000, 0, "control: {} is setuid", ps[0]);
    assert!(unconfined(&ps).status.success(), "control: it runs outside");
    let o = sc.run(&ps);
    assert_eq!(
        o.status.code(),
        Some(126),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// A run with `--join` flags `join`; returns its output, its start event and its end record.
fn joined_run(
    sc: &Scene,
    dir: &Path,
    join: &[&str],
    script: &str,
) -> (Output, Option<String>, Option<String>) {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    let mut c = Command::new(ZWINGER);
    c.env("ZWINGER_EVENTS_DIR", s(dir)).arg("run");
    for j in join {
        c.args(["--join", j]);
    }
    let o = c
        .arg(&sc.profile)
        .args(["--", "/bin/sh", "-c", script])
        .output()
        .unwrap();
    let (mut start, mut end) = (None, None);
    for p in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
        let name = p.file_name().unwrap().to_str().unwrap().to_string();
        if name.ends_with("-end.yaml") {
            end = Some(std::fs::read_to_string(&p).unwrap());
        } else if name.ends_with(".yaml") {
            start = Some((name, std::fs::read_to_string(&p).unwrap()));
        }
    }
    if let (Some((name, _)), Some(end)) = (&start, &end) {
        assert!(
            end.contains(name.trim_end_matches(".yaml")),
            "{name}: {end}"
        );
    }
    (o, start.map(|(_, text)| text), end)
}

// rivet: verifies REQ-ZW-073
#[test]
fn a_run_with_join_keys_carries_them_and_always_writes_its_end_record() {
    const T: &str = "a_run_with_join_keys_carries_them_and_always_writes_its_end_record";
    let keys = ["ci_runner=rack 2/r-7", "ci_run_id=4711"];
    // Default signals, one process only, and with a proxy: each ends the session its own way.
    for extra in [
        "",
        "signals: self\n",
        "network:\n  allow: [\"example.com\"]\n",
    ] {
        let sc = Scene::new(extra);
        let dir = sc.path("o/events");
        for (script, status, how) in [
            ("exit 3", 3, "exit_code: 3"),
            ("kill -9 $$", 137, "signal: 9"),
        ] {
            let (o, start, end) = joined_run(&sc, &dir, &keys, script);
            let err = String::from_utf8_lossy(&o.stderr);
            assert_eq!(o.status.code(), Some(status), "{extra:?} {err}");
            let start = start.expect("a start event");
            assert!(start.contains("rack 2/r-7"), "{start}");
            assert!(start.contains("4711"), "{start}");
            assert!(!start.contains("agent_session_id"), "{start}");
            let end = end.unwrap_or_else(|| panic!("{T}: no end record: {extra:?} {script}"));
            assert!(end.contains(how), "{extra:?} {end}");
            assert!(!end.contains("ci_run"), "{end}");
        }
    }
    let sc = Scene::new("");
    let dir = sc.path("o/events");
    // Control: without a key the event has none, and an unmeasured run has no end record.
    let (o, start, end) = joined_run(&sc, &dir, &[], "exit 0");
    assert_eq!(o.status.code(), Some(0));
    assert!(!start.expect("a start event").contains("ci_run"));
    let measured = String::from_utf8_lossy(&o.stderr).contains("session ended");
    assert_eq!(end.is_some(), measured, "{end:?}");
    // A bad key is a usage error: nothing runs and no event is written.
    let marker = sc.path("w/ran");
    let script = format!("echo x > {}", s(&marker));
    let (o, start, end) = joined_run(&sc, &dir, &["ci_job_id=1"], &script);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(err.contains("unknown key"), "{err}");
    assert!(start.is_none() && end.is_none() && !marker.exists());
}

/// A process that is killed and reaped when the test ends, root's included.
struct Root(std::process::Child);
impl Drop for Root {
    fn drop(&mut self) {
        // Its standard input is the pipe it waits on: closing it ends the root process.
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

// rivet: verifies REQ-ZW-003
/// kill(2) succeeds on a zombie whoever owns it, so another user's zombie must be told from a
/// process of the session: else every run ends with status 75.
#[test]
fn a_zombie_of_root_is_not_a_process_of_the_session() {
    use std::io::BufRead;
    let can_sudo = Command::new("/usr/bin/sudo")
        .args(["-n", "/usr/bin/true"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !can_sudo {
        // CI must not pass without the zombie; a developer's machine may ask for a password.
        assert!(std::env::var_os("CI").is_none(), "CI has no sudo -n");
        eprintln!("SKIPPED: no sudo without a password, so no zombie of root");
        return;
    }
    // Root's perl leaves an exited child unreaped, names it, and stays until stdin closes.
    let mut root = Root(
        Command::new("/usr/bin/sudo")
            .args([
                "-n",
                "/usr/bin/perl",
                "-e",
                "$| = 1; my $p = fork // die; exit 0 if !$p; sleep 1; print \"$p\\n\"; <STDIN>;",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    std::io::BufReader::new(root.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let pid = line.trim().to_string();
    let ps = Command::new("/bin/ps")
        .args(["-o", "user=,stat=", "-p", &pid])
        .output()
        .unwrap();
    let ps = String::from_utf8_lossy(&ps.stdout).into_owned();
    assert!(
        ps.contains("root") && ps.contains('Z'),
        "not a zombie of root: {pid}: {ps:?}"
    );

    let s = Scene::new("");
    let ok = s.run(&["/usr/bin/true"]);
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");
    let failed = s.run(&["/bin/sh", "-c", "exit 7"]);
    assert_eq!(failed.status.code(), Some(7), "{failed:?}");
}
