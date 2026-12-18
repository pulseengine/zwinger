//! End-to-end confinement on a real Linux kernel: `zwinger run` applies Landlock and seccomp and
//! execs the command, and the command meets the kernel's refusals (REQ-ZW-004..006).
//!
//! Every "refused" assertion has a negative control: the same probe run unconfined succeeds, so a
//! red probe means confinement, not a broken probe. These tests need Landlock ABI >= 3; on a
//! kernel without it they fail (zwinger exits 78), which is the point.
#![cfg(target_os = "linux")]

use std::io::Write;
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

const ZWINGER: &str = env!("CARGO_BIN_EXE_zwinger");
// Every spawn sets ZWINGER_EVENTS_DIR to "" (events off) unless a test sets its own: test runs must
// not drop confinement events where a real warte probe collects them.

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
        let root = std::env::temp_dir().join(format!(
            "zwinger-e2e-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        for d in ["w", "r", "o"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("r/public"), "public-data\n").unwrap();
        std::fs::write(root.join("o/secret"), "secret-data\n").unwrap();
        let exe_dir = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let mut read: Vec<PathBuf> = ["/usr", "/bin", "/lib", "/lib64", "/etc"]
            .iter()
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .collect();
        read.push(root.join("r"));
        read.push(exe_dir);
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
        let o = self.command_env(cmd, env).output().unwrap();
        assert_confined(&o);
        o
    }

    fn command_env(&self, cmd: &[&str], env: &[(&str, &str)]) -> Command {
        let mut c = Command::new(ZWINGER);
        c.env("ZWINGER_EVENTS_DIR", "")
            .arg("run")
            .arg(&self.profile)
            .arg("--")
            .args(cmd)
            .envs(env.iter().copied());
        c
    }
}

/// Fail when zwinger refused to confine (exit 78), so a refusal is never read as the command's result.
fn assert_confined(o: &Output) {
    assert_ne!(
        o.status.code(),
        Some(78),
        "zwinger refused to confine: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// Run a probe to completion, or fail after 60 s naming `side` and the stuck process's state.
/// A probe makes one syscall, so it never needs that long; on one runner the x32 probe hung
/// until the job's 30 min timeout with nothing in the log to say which side or where.
fn probe_output(mut cmd: Command, side: &str) -> Output {
    use std::process::Stdio;
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(std::time::Duration::from_secs(60)) {
        Ok(o) => o.unwrap(),
        Err(_) => {
            let proc = |f: &str| {
                std::fs::read_to_string(format!("/proc/{pid}/{f}"))
                    .unwrap_or_else(|e| format!("({e})"))
            };
            let state = format!(
                "{}wchan: {}\nsyscall: {}",
                proc("status")
                    .lines()
                    .filter(|l| l.starts_with("State:") || l.starts_with("Sig"))
                    .map(|l| format!("{l}\n"))
                    .collect::<String>(),
                proc("wchan"),
                proc("syscall").trim(),
            );
            // SAFETY: kill(2) on our own child's pid; it is still unreaped, so the pid is ours.
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            panic!("the {side} probe (pid {pid}) did not finish within 60 s:\n{state}");
        }
    }
}

/// Record that a test did not run its checks on this kernel. CI turns each record into a notice
/// and a job-summary line, so a skip is never read as a pass.
fn skipped(test: &str, reason: &str) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("skipped");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(test), format!("{test}: {reason}\n")).unwrap();
    eprintln!("skipped: {test}: {reason}");
}

/// On a host where this user has a systemd manager, `unix_sockets: unfiltered` is refused
/// (SC-ZW-23). Check that refusal, record the skip, and tell the caller to stop.
fn user_manager_refuses(sc: &Scene, test: &str) -> bool {
    if zwinger::linux::user_manager_unreachable(&zwinger::linux::user_runtime_dir()).is_ok() {
        return false;
    }
    let o = sc.check();
    assert_eq!(
        o.status.code(),
        Some(78),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("systemd-run --user"));
    skipped(
        test,
        "this user has a systemd manager, so unix_sockets: unfiltered is refused (SC-ZW-23)",
    );
    true
}

fn sh(script: &str) -> Vec<String> {
    vec!["/bin/sh".into(), "-c".into(), script.into()]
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

// rivet: verifies REQ-ZW-004
#[test]
fn writes_inside_the_write_tree() {
    let sc = Scene::new("");
    let f = sc.path("w/ok");
    let o = sc.run(&["/usr/bin/touch", s(&f)]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(f.exists());
}

// rivet: verifies REQ-ZW-004
#[test]
fn writes_outside_the_profile_are_refused() {
    let sc = Scene::new("");
    let f = sc.path("o/new");
    assert!(
        unconfined(&["/usr/bin/touch", s(&sc.path("o/control"))])
            .status
            .success()
    );
    let o = sc.run(&["/usr/bin/touch", s(&f)]);
    assert!(!o.status.success());
    assert!(
        !f.exists(),
        "confined session wrote outside its write trees"
    );
}

// rivet: verifies REQ-ZW-004
#[test]
fn read_only_tree_is_readable_not_writable() {
    let sc = Scene::new("");
    let o = sc.run(&["/bin/cat", s(&sc.path("r/public"))]);
    assert_eq!(String::from_utf8_lossy(&o.stdout), "public-data\n");
    let script = format!("echo x >> {}", s(&sc.path("r/public")));
    let o = sc.run(&bash(&script));
    assert!(!o.status.success());
    assert_eq!(
        std::fs::read_to_string(sc.path("r/public")).unwrap(),
        "public-data\n"
    );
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

// rivet: verifies REQ-ZW-004
#[test]
fn reads_outside_the_profile_are_refused() {
    let sc = Scene::new("");
    let secret = sc.path("o/secret");
    assert!(unconfined(&["/bin/cat", s(&secret)]).status.success());
    let o = sc.run(&["/bin/cat", s(&secret)]);
    assert!(!o.status.success());
    assert!(!String::from_utf8_lossy(&o.stdout).contains("secret-data"));
}

// rivet: verifies REQ-ZW-004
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
        "{ZWINGER} run {} -- /bin/bash -c 'echo leaked >&3'",
        s(&sc.profile)
    );
    let o = unconfined(&bash(&script(&log, &inner)));
    assert!(!o.status.success());
    assert_eq!(
        std::fs::read_to_string(&log).unwrap(),
        "",
        "fd 3 leaked into the session"
    );
}

// rivet: verifies REQ-ZW-005
#[test]
fn tcp_egress_is_refused() {
    let sc = Scene::new("");
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let script = format!(
        "echo hi > /dev/tcp/127.0.0.1/{}",
        l.local_addr().unwrap().port()
    );
    assert!(
        unconfined(&bash(&script)).status.success(),
        "control: probe can connect"
    );
    let o = sc.run(&bash(&script));
    assert!(
        !o.status.success(),
        "confined session opened a TCP connection"
    );
}

// rivet: verifies REQ-ZW-005
#[test]
fn udp_egress_is_refused() {
    let sc = Scene::new("");
    let script = "echo hi > /dev/udp/127.0.0.1/9";
    assert!(
        unconfined(&bash(script)).status.success(),
        "control: probe can send"
    );
    let o = sc.run(&bash(script));
    assert!(!o.status.success(), "confined session sent a UDP datagram");
}

/// Probe syscalls from inside a confined process by re-running this test binary.
fn probe(sc: &Scene, what: &str, arg: &str) -> Output {
    let exe = std::env::current_exe().unwrap();
    let o = probe_output(
        sc.command_env(
            &[
                s(&exe),
                "--exact",
                "probe_entry",
                "--test-threads=1",
                "--nocapture",
            ],
            &[("ZWINGER_PROBE", what), ("ZWINGER_PROBE_ARG", arg)],
        ),
        "confined",
    );
    assert_confined(&o);
    o
}

fn probe_unconfined(what: &str, arg: &str) -> Output {
    let exe = std::env::current_exe().unwrap();
    let mut c = Command::new(exe);
    c.args(["--exact", "probe_entry", "--test-threads=1", "--nocapture"])
        .env("ZWINGER_PROBE", what)
        .env("ZWINGER_PROBE_ARG", arg);
    probe_output(c, "unconfined")
}

/// Not a test of its own: when ZWINGER_PROBE is set, perform one syscall and exit with 0 on
/// success or the errno on failure. `socket` uses SOCK_DGRAM, which every probed family
/// (INET, INET6, UNIX, NETLINK) supports; netlink has no SOCK_STREAM.
/// The x32 probe's exit code when its call was killed by SIGSYS (128 + 31, as a shell reports it).
#[cfg(target_arch = "x86_64")]
const X32_KILLED: i32 = 159;

#[test]
fn probe_entry() {
    let Ok(what) = std::env::var("ZWINGER_PROBE") else {
        return;
    };
    let arg = std::env::var("ZWINGER_PROBE_ARG").unwrap_or_default();
    // SAFETY: plain syscalls with valid arguments.
    let rc = unsafe {
        match what.as_str() {
            "socket" => libc::socket(arg.parse().unwrap(), libc::SOCK_DGRAM, 0),
            "socketpair" => {
                let mut fds = [0i32; 2];
                let (family, kind) = arg.split_once(':').unwrap();
                let (family, kind) = (family.parse().unwrap(), kind.parse().unwrap());
                libc::socketpair(family, kind, 0, fds.as_mut_ptr())
            }
            // One datagram from a datagram pair to the socket at the path.
            "pair_dgram_send" => {
                let mut fds = [0i32; 2];
                let rc = libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr());
                if rc < 0 {
                    rc
                } else {
                    let mut to: libc::sockaddr_un = std::mem::zeroed();
                    to.sun_family = libc::AF_UNIX as libc::sa_family_t;
                    assert!(arg.len() < to.sun_path.len());
                    for (d, b) in to.sun_path.iter_mut().zip(arg.bytes()) {
                        *d = b as libc::c_char;
                    }
                    let sent = libc::sendto(
                        fds[0],
                        b"x".as_ptr().cast(),
                        1,
                        0,
                        (&raw const to).cast(),
                        std::mem::size_of_val(&to) as libc::socklen_t,
                    );
                    if sent < 0 { -1 } else { 0 }
                }
            }
            "io_uring" => {
                let mut params = [0u8; 120];
                libc::syscall(libc::SYS_io_uring_setup, 1u32, params.as_mut_ptr()) as i32
            }
            // KEYCTL_GET_KEYRING_ID (0) of the session keyring (-3), creating it if needed.
            "keyctl" => libc::syscall(libc::SYS_keyctl, 0i64, -3i64, 1i64) as i32,
            "session_socket" => {
                let dir = std::env::var("ZWINGER_SOCKET_DIR").expect("ZWINGER_SOCKET_DIR set");
                let p = std::path::Path::new(&dir).join("s");
                let r = std::os::unix::net::UnixListener::bind(&p)
                    .and_then(|_l| std::os::unix::net::UnixStream::connect(&p).map(|_| ()));
                std::process::exit(
                    r.map(|_| 0)
                        .unwrap_or_else(|e| e.raw_os_error().unwrap_or(1)),
                )
            }
            // Bind a UNIX socket at the path and connect to it, as a .NET runtime does for its
            // own IPC in TMPDIR.
            "unix_selfconnect" => {
                let p = std::path::Path::new(&arg);
                let r = std::os::unix::net::UnixListener::bind(p)
                    .and_then(|_l| std::os::unix::net::UnixStream::connect(p).map(|_| ()));
                std::process::exit(
                    r.map(|_| 0)
                        .unwrap_or_else(|e| e.raw_os_error().unwrap_or(1)),
                )
            }
            "unix_connect" => {
                let r = std::os::unix::net::UnixStream::connect(&arg);
                std::process::exit(
                    r.map(|_| 0)
                        .unwrap_or_else(|e| e.raw_os_error().unwrap_or(1)),
                )
            }
            // Map a file executable, as a wasm runtime maps precompiled code or the loader maps
            // a library.
            "map_exec" => {
                let p = std::ffi::CString::new(arg.as_str()).unwrap();
                let fd = libc::open(p.as_ptr(), libc::O_RDONLY);
                if fd < 0 {
                    -1
                } else {
                    let m = libc::mmap(
                        std::ptr::null_mut(),
                        4096,
                        libc::PROT_READ | libc::PROT_EXEC,
                        libc::MAP_PRIVATE,
                        fd,
                        0,
                    );
                    if m == libc::MAP_FAILED { -1 } else { 0 }
                }
            }
            // Make anonymous memory executable, as a JIT does.
            "anon_exec" => {
                let m = libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                if m == libc::MAP_FAILED {
                    -1
                } else {
                    libc::mprotect(m, 4096, libc::PROT_READ | libc::PROT_EXEC)
                }
            }
            "open" => {
                let p = std::ffi::CString::new(arg.as_str()).unwrap();
                libc::open(p.as_ptr(), libc::O_RDONLY)
            }
            "tcp_connect" => {
                let r = std::net::TcpStream::connect(&arg);
                std::process::exit(
                    r.map(|_| 0)
                        .unwrap_or_else(|e| e.raw_os_error().unwrap_or(1)),
                )
            }
            // Signal 0: the permission check without a signal.
            "kill" => libc::kill(arg.parse().unwrap(), 0),
            "kill_self" => libc::kill(libc::getpid(), 0),
            // Make another process the owner of a pipe end, so SIGIO (or the F_SETSIG signal)
            // would go to it.
            "setown" => {
                let mut fds = [0i32; 2];
                assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
                libc::fcntl(fds[0], libc::F_SETOWN, arg.parse::<i32>().unwrap())
            }
            // A forked child of the probe: same sandbox, another PID. It exits by itself, since
            // under signals: self nothing can signal it.
            "kill_child" => {
                let pid = libc::fork();
                if pid == 0 {
                    libc::sleep(2);
                    libc::_exit(0);
                }
                libc::kill(pid, 0)
            }
            // TIOCSTI on a non-terminal: the kernel answers ENOTTY, the seccomp filter EPERM before
            // the kernel looks, so the errno tells which refused it.
            "tiocsti" => {
                let fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                let ch: u8 = b'x';
                libc::ioctl(fd, libc::TIOCSTI, &ch)
            }
            // getpid through the x32 ABI (x86_64): the filter refuses x32 with EPERM, a kernel
            // without x32 answers ENOSYS, one with it returns the PID.
            #[cfg(target_arch = "x86_64")]
            "x32" => {
                // A filter above zwinger (systemd's SystemCallArchitectures=native) may kill the
                // calling thread with SIGSYS. Here that thread is libtest's worker, and its main
                // thread would wait for it forever, so the call is made in a single-threaded
                // child, whose death by SIGSYS is reported as X32_KILLED. Non-dumpable, so the
                // kill writes no core through a piped core_pattern.
                libc::prctl(libc::PR_SET_DUMPABLE, 0);
                let pid = libc::fork();
                assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
                if pid == 0 {
                    let rc = libc::syscall(0x4000_0000 | libc::SYS_getpid);
                    libc::_exit(if rc >= 0 {
                        0
                    } else {
                        *libc::__errno_location()
                    });
                }
                let mut status = 0;
                assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
                if libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS {
                    std::process::exit(X32_KILLED);
                }
                std::process::exit(libc::WEXITSTATUS(status));
            }
            // Read another process's environment, the secrets a token-holding helper carries.
            "read_environ" => {
                let p = std::ffi::CString::new(format!("/proc/{arg}/environ")).unwrap();
                let fd = libc::open(p.as_ptr(), libc::O_RDONLY);
                if fd < 0 {
                    -1
                } else {
                    let mut b = [0u8; 16];
                    libc::read(fd, b.as_mut_ptr().cast(), b.len()) as i32
                }
            }
            other => panic!("unknown probe {other}"),
        }
    };
    let code = if rc >= 0 {
        0
    } else {
        std::io::Error::last_os_error().raw_os_error().unwrap()
    };
    std::io::stdout().flush().unwrap();
    std::process::exit(code);
}

fn kernel_abi() -> i32 {
    // SAFETY: LANDLOCK_CREATE_RULESET_VERSION query.
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<u8>(),
            0usize,
            1u32,
        )
    };
    v as i32
}

// rivet: verifies REQ-ZW-005
#[test]
fn inet_and_packet_sockets_are_refused() {
    let sc = Scene::new("");
    for fam in [libc::AF_INET, libc::AF_INET6, libc::AF_NETLINK] {
        let fam = fam.to_string();
        assert_eq!(
            probe_unconfined("socket", &fam).status.code(),
            Some(0),
            "control {fam}"
        );
        assert_eq!(
            probe(&sc, "socket", &fam).status.code(),
            Some(libc::EACCES),
            "family {fam}"
        );
    }
}

// rivet: verifies REQ-ZW-005
#[test]
fn io_uring_is_refused() {
    let sc = Scene::new("");
    assert_eq!(probe(&sc, "io_uring", "").status.code(), Some(libc::EPERM));
}

// rivet: verifies REQ-ZW-006
#[test]
fn unix_sockets_follow_the_kernel_abi() {
    let sc = Scene::new("");
    for kind in [libc::SOCK_STREAM, libc::SOCK_SEQPACKET] {
        let pair = probe(&sc, "socketpair", &format!("{}:{kind}", libc::AF_UNIX));
        assert_eq!(pair.status.code(), Some(0), "type {kind}");
    }
    let expect = if kernel_abi() >= zwinger::linux::UNIX_SOCKET_ABI {
        0
    } else {
        libc::EACCES
    };
    let fam = libc::AF_UNIX.to_string();
    assert_eq!(probe(&sc, "socket", &fam).status.code(), Some(expect));
    let datagram = format!("{}:{}", libc::AF_UNIX, libc::SOCK_DGRAM);
    assert_eq!(
        probe_unconfined("socketpair", &datagram).status.code(),
        Some(0),
        "control"
    );
    assert_eq!(
        probe(&sc, "socketpair", &datagram).status.code(),
        Some(expect)
    );
    // Another family is refused by the filter. Unconfined the kernel decides: a pair, or
    // EAFNOSUPPORT where it has no TIPC.
    let tipc = format!("{}:{}", libc::AF_TIPC, libc::SOCK_STREAM);
    let control = probe_unconfined("socketpair", &tipc).status.code();
    assert!(
        matches!(control, Some(0 | libc::EAFNOSUPPORT)),
        "control: {control:?}"
    );
    assert_eq!(
        probe(&sc, "socketpair", &tipc).status.code(),
        Some(libc::EACCES)
    );
}

// rivet: verifies REQ-ZW-006
#[test]
fn every_unix_pair_works_where_unix_sockets_are_allowed() {
    let sc = Scene::new("network:\n  unix_sockets: \"unfiltered\"\n");
    if user_manager_refuses(&sc, "every_unix_pair_works_where_unix_sockets_are_allowed") {
        return;
    }
    for kind in [libc::SOCK_STREAM, libc::SOCK_SEQPACKET, libc::SOCK_DGRAM] {
        let pair = probe(&sc, "socketpair", &format!("{}:{kind}", libc::AF_UNIX));
        assert_eq!(pair.status.code(), Some(0), "type {kind}");
    }
}

// rivet: verifies REQ-ZW-006
#[test]
fn a_datagram_pair_sends_nothing_outside_the_profile() {
    let sc = Scene::new("");
    let path = sc.path("o/peer.sock");
    let peer = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
    peer.set_nonblocking(true).unwrap();
    let mut b = [0u8; 4];
    let control = probe_unconfined("pair_dgram_send", s(&path));
    assert_eq!(control.status.code(), Some(0), "control");
    assert_eq!(peer.recv(&mut b).unwrap(), 1, "control");
    let o = probe(&sc, "pair_dgram_send", s(&path));
    assert_eq!(o.status.code(), Some(libc::EACCES));
    assert_eq!(
        peer.recv(&mut b).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "a datagram left the session"
    );
}

// rivet: verifies REQ-ZW-006
#[test]
fn unix_socket_outside_the_profile_is_unreachable() {
    let sc = Scene::new("");
    let path = sc.path("o/agent.sock");
    let _l = UnixListener::bind(&path).unwrap();
    assert_eq!(
        probe_unconfined("unix_connect", s(&path)).status.code(),
        Some(0),
        "control"
    );
    let o = probe(&sc, "unix_connect", s(&path));
    assert_ne!(
        o.status.code(),
        Some(0),
        "confined session reached a socket outside its profile"
    );
}

/// Whether `pid` is a live process: a reaped one has no /proc entry, and a zombie's state is Z.
fn live(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|t| t.rsplit_once(')').map(|(_, r)| r.trim_start().to_string()))
        .is_some_and(|r| !r.starts_with('Z'))
}

/// A process that leaves the session's process group and session with setsid, from a parent
/// that exits first, so it is orphaned: its PID is written to `pidfile`.
fn escape_script(pidfile: &Path) -> String {
    format!(
        "( setsid sleep 300 </dev/null >/dev/null 2>&1 & echo $! > {} ) ; exit 3",
        s(pidfile)
    )
}

// rivet: verifies REQ-ZW-062
#[test]
fn no_process_of_the_session_outlives_run() {
    let sc = Scene::new("");
    // Control: unconfined, the same script leaves its process running.
    let control = sc.path("w/control");
    let o = unconfined(&bash(&escape_script(&control)));
    assert_eq!(o.status.code(), Some(3));
    let pid: i32 = std::fs::read_to_string(&control)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let survived = live(pid);
    // SAFETY: SIGKILL to the control's own process, which this test started.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    assert!(
        survived,
        "control: the escaped process was not running, so this measures nothing"
    );

    let pidfile = sc.path("w/pid");
    let o = sc.run(&bash(&escape_script(&pidfile)));
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let pid: i32 = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        !live(pid),
        "process {pid} of the session still runs after run returned"
    );
}

#[test]
fn exit_status_passes_through() {
    let sc = Scene::new("");
    assert_eq!(sc.run(&bash("exit 7")).status.code(), Some(7));
    let o = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .args(["run", s(&sc.profile), "--", "/nonexistent/cmd"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(127));
}

/// A profile the Linux backend cannot enforce is refused before the command runs.
fn refused(extra: &str) {
    let sc = Scene::new(extra);
    let marker = sc.path("w/ran");
    let o = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .arg("run")
        .arg(&sc.profile)
        .arg("--")
        .args(sh(&format!("touch {}", s(&marker))))
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(78),
        "{extra}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!marker.exists(), "{extra}: the command ran");
    let c = sc.check();
    assert_eq!(
        c.status.code(),
        Some(78),
        "check passed what run refuses: {extra}"
    );
}

// rivet: verifies REQ-ZW-005
#[test]
fn local_binding_is_refused_end_to_end() {
    refused("network:\n  allow_local_binding: true\n");
}

// rivet: verifies REQ-ZW-008
#[test]
fn unenforceable_carve_outs_are_refused_end_to_end() {
    refused("deny_read: [\"@/r/public\"]\n");
    refused("deny_write: [\"@/w/settings.json\"]\n");
}

// rivet: verifies REQ-ZW-009
#[test]
fn unfiltered_network_allows_egress_but_paths_stay_confined() {
    let sc = Scene::new("network:\n  mode: \"unfiltered\"\n");
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let script = format!(
        "echo hi > /dev/tcp/127.0.0.1/{}",
        l.local_addr().unwrap().port()
    );
    let o = sc.run(&bash(&script));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("network: unfiltered"));
    let f = sc.path("o/new");
    assert!(!sc.run(&["/usr/bin/touch", s(&f)]).status.success());
    assert!(
        !f.exists(),
        "unfiltered network must not open the filesystem"
    );
    let expect = if kernel_abi() >= zwinger::linux::UNIX_SOCKET_ABI {
        0
    } else {
        libc::EACCES
    };
    let fam = libc::AF_UNIX.to_string();
    assert_eq!(
        probe(&sc, "socket", &fam).status.code(),
        Some(expect),
        "unix stays confined"
    );
}

// rivet: verifies REQ-ZW-009
#[test]
fn unfiltered_unix_sockets_reach_sockets_outside_the_profile() {
    // The opt-in does what it says: this is the documented hole, not a leak.
    let sc = Scene::new("network:\n  unix_sockets: \"unfiltered\"\n");
    if user_manager_refuses(
        &sc,
        "unfiltered_unix_sockets_reach_sockets_outside_the_profile",
    ) {
        return;
    }
    let path = sc.path("o/agent.sock");
    let _l = UnixListener::bind(&path).unwrap();
    let o = probe(&sc, "unix_connect", s(&path));
    assert_eq!(o.status.code(), Some(0));
    let fam = libc::AF_INET.to_string();
    assert_eq!(probe(&sc, "socket", &fam).status.code(), Some(libc::EACCES));
}

// rivet: verifies REQ-ZW-010
#[test]
fn session_sees_profile_and_abi_and_the_journal_line_names_them() {
    let sc = Scene::new("write_if_present: [\"@/absent\"]\n");
    let o = sc.run(&bash("echo \"$ZWINGER_PROFILE $ZWINGER_ABI\""));
    assert!(o.status.success());
    let abi = kernel_abi().min(zwinger::linux::MAX_KNOWN_ABI);
    assert_eq!(String::from_utf8_lossy(&o.stdout), format!("e2e {abi}\n"));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.starts_with(&format!("zwinger: e2e confined: landlock abi {abi};")),
        "{err}"
    );
    assert!(err.contains("network: none"), "{err}");
    assert!(
        err.contains(&format!("absent, skipped: {}", s(&sc.path("absent")))),
        "{err}"
    );
}

// rivet: verifies REQ-ZW-001
#[test]
fn check_refuses_a_granted_path_that_does_not_exist_yet() {
    // A runner's _work before registration: run refuses it, so check must too.
    let sc = Scene::new("");
    let c = sc.check();
    assert!(c.status.success(), "{}", String::from_utf8_lossy(&c.stderr));
    std::fs::remove_dir(sc.path("w")).unwrap();
    let c = sc.check();
    assert_eq!(c.status.code(), Some(78));
    let err = String::from_utf8_lossy(&c.stderr);
    assert!(
        err.contains(s(&sc.path("w"))),
        "the refusal names the path: {err}"
    );
    assert!(
        err.contains("No such file or directory"),
        "the refusal says why: {err}"
    );
}

// rivet: verifies REQ-ZW-010
#[test]
fn check_reports_what_run_would_enforce_without_running_anything() {
    let sc = Scene::new("");
    let c = sc.check();
    assert!(c.status.success(), "{}", String::from_utf8_lossy(&c.stderr));
    let out = String::from_utf8_lossy(&c.stdout);
    let lines: Vec<&str> = out.lines().collect();
    let abi = kernel_abi().min(zwinger::linux::MAX_KNOWN_ABI);
    assert_eq!(lines.len(), 2, "{out}");
    assert_eq!(lines[0], "zwinger: profile e2e ok");
    assert!(
        lines[1].starts_with(&format!(
            "zwinger: e2e would be confined: landlock abi {abi};"
        )),
        "{out}"
    );
    assert!(lines[1].contains("network: none"), "{out}");
}

/// A copy of /bin/true in the scene's write tree, executable. Copied by a child `cp`, not
/// in this process: a write descriptor held here would be inherited by another test thread's
/// fork, and exec of the file would then fail with ETXTBSY until that child execs.
fn copy_true(sc: &Scene) -> PathBuf {
    let t = sc.path("w/t");
    let src = Path::new("/bin/true").canonicalize().unwrap();
    let ok = Command::new("cp").arg(&src).arg(&t).status().unwrap();
    assert!(ok.success(), "cp {} {}", src.display(), t.display());
    let ok = Command::new("chmod").arg("755").arg(&t).status().unwrap();
    assert!(ok.success());
    t
}

// rivet: verifies REQ-ZW-013
#[test]
fn noexec_refuses_execve_in_a_write_tree_but_not_reading_or_writing_it() {
    let sc = Scene::new("noexec: [\"@/w\"]\n");
    let t = copy_true(&sc);
    assert!(
        unconfined(&[s(&t)]).status.success(),
        "control: it runs unconfined"
    );
    let o = sc.run(&[s(&t)]);
    assert!(!o.status.success(), "execve under noexec succeeded");
    // The exec itself fails, with EACCES, so zwinger reports it as not executable (126).
    assert_eq!(
        o.status.code(),
        Some(126),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let o = sc.run(&bash(&format!(
        "cat {} > /dev/null && echo x > {}",
        s(&t),
        s(&sc.path("w/f"))
    )));
    assert!(
        o.status.success(),
        "read and write still work: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    // Programs from read trees still run (bash itself, from /usr).
    assert!(sc.run(&bash("true")).status.success());
}

// rivet: verifies REQ-ZW-013
#[test]
fn without_noexec_the_same_file_runs_confined() {
    let sc = Scene::new("");
    let t = copy_true(&sc);
    assert!(sc.run(&[s(&t)]).status.success());
}

// rivet: verifies REQ-ZW-013
#[test]
fn noexec_inside_a_write_grant_is_refused_end_to_end() {
    refused("noexec: [\"@/w/sub\"]\n");
}

/// A measurement, not an enforcement claim: noexec refuses execve, but
/// Landlock checks its execute right when a file is opened for exec, not when it is mapped. So
/// a file in a noexec tree can still be mapped executable, as a wasm runtime maps precompiled
/// code, and anonymous memory can still be made executable, as a JIT does. The expected values
/// are that prediction; if a runner refuses either, this test fails and the docs change.
#[test]
fn noexec_does_not_cover_executable_mappings() {
    let sc = Scene::new("noexec: [\"@/w\"]\n");
    let t = copy_true(&sc);
    assert_eq!(
        probe_unconfined("map_exec", s(&t)).status.code(),
        Some(0),
        "control: map_exec unconfined"
    );
    assert_eq!(
        probe_unconfined("anon_exec", "").status.code(),
        Some(0),
        "control: anon_exec unconfined"
    );
    assert_eq!(
        sc.run(&[s(&t)]).status.code(),
        Some(126),
        "execve under noexec"
    );
    assert_eq!(
        probe(&sc, "map_exec", s(&t)).status.code(),
        Some(0),
        "mapping a noexec file executable"
    );
    assert_eq!(
        probe(&sc, "anon_exec", "").status.code(),
        Some(0),
        "making anonymous memory executable"
    );
}

/// Every event file in `dir`, parsed.
fn events_in(dir: &Path) -> Vec<serde_json::Value> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    rd.map(|e| e.unwrap().path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "yaml"))
        .map(|p| rivet_yaml::from_str(&std::fs::read_to_string(p).unwrap()).unwrap())
        .collect()
}

// rivet: verifies REQ-ZW-014
#[test]
fn run_writes_one_confined_event_to_a_dir_the_session_cannot_reach() {
    let sc = Scene::new("");
    // Outside every grant: the event still arrives (opened before confining), the session
    // itself cannot write there.
    let dir = sc.path("o/events");
    let env = [("ZWINGER_EVENTS_DIR", s(&dir))];
    let o = sc.run_env(&bash(&format!("touch {}/x", s(&dir))), &env);
    assert!(!o.status.success(), "the session wrote into the events dir");
    let evs = events_in(&dir);
    assert_eq!(evs.len(), 1, "{evs:?}");
    let e = &evs[0];
    let abi = kernel_abi().min(zwinger::linux::MAX_KNOWN_ABI);
    assert_eq!(e["schema"], "zwinger.event.v1");
    assert_eq!(e["verdict"], "confined");
    assert_eq!(e["profile"], "e2e");
    assert_eq!(e["landlock_abi"], abi);
    assert_eq!(e["network"], "none");
    // w, /dev/null and the nested events directory (REQ-ZW-063).
    assert_eq!(e["write_grants"], 3);
    assert_eq!(
        e["profile_sha256"],
        zwinger::events::sha256_file(&sc.profile).unwrap()
    );
    let text = e.to_string();
    assert!(
        !text.contains(s(&sc.root.0)),
        "a path left the machine: {text}"
    );
}

// rivet: verifies REQ-ZW-063
#[test]
fn a_zwinger_run_inside_a_session_writes_its_event_where_the_outer_record_names_it() {
    // The inner run needs the zwinger binary, /proc (its preflight reads /proc/self/task) and
    // a profile outside every write grant.
    let bin_dir = Path::new(ZWINGER).parent().unwrap();
    let sc = Scene::new(&format!("read_if_present: [{:?}, \"/proc\"]\n", s(bin_dir)));
    let inner = sc.path("r/inner.yaml");
    std::fs::write(
        &inner,
        "name: \"inner\"\nread_if_present: [\"/usr\", \"/bin\", \"/lib\", \"/lib64\", \"/etc\", \"/proc\"]\n",
    )
    .unwrap();
    let dir = sc.path("o/events");
    std::fs::create_dir_all(&dir).unwrap();
    // Planted: the session also tries to forge a record in the outer events directory.
    // The inner run creates its socket directory outside its own write grants (it has none):
    // here a runtime directory inside the outer session's write grant.
    let runtime = sc.path("w/rt");
    std::fs::create_dir_all(&runtime).unwrap();
    let script = format!(
        "XDG_RUNTIME_DIR={} {ZWINGER} run {} -- /bin/true; rc=$?; echo forged > {}/forged.yaml; exit $rc",
        s(&runtime),
        s(&inner),
        s(&dir)
    );
    let o = sc.run_env(&bash(&script), &[("ZWINGER_EVENTS_DIR", s(&dir))]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        !dir.join("forged.yaml").exists(),
        "the session wrote into the outer events dir"
    );
    let outer = events_in(&dir);
    assert_eq!(outer.len(), 1, "{outer:?}");
    let name = outer[0]["nested_events"]
        .as_str()
        .expect("the outer record names the dir");
    assert!(name.ends_with(".nested") && !name.contains('/'), "{name}");
    let nested = events_in(&dir.join(name));
    assert_eq!(nested.len(), 1, "{nested:?}");
    assert_eq!(nested[0]["profile"], "inner");
    assert_eq!(nested[0]["verdict"], "confined");
}

// rivet: verifies REQ-ZW-014
#[test]
fn a_refused_run_writes_its_category_and_no_reason_text() {
    let sc = Scene::new("deny_read: [\"@/r/public\"]\n");
    let dir = sc.path("o/events");
    let o = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .arg("run")
        .arg(&sc.profile)
        .arg("--")
        .arg("/bin/true")
        .env("ZWINGER_EVENTS_DIR", &dir)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(78));
    let evs = events_in(&dir);
    assert_eq!(evs.len(), 1, "{evs:?}");
    assert_eq!(evs[0]["verdict"], "refused");
    assert_eq!(evs[0]["category"], "carve-out");
    assert_eq!(evs[0]["landlock_abi"], serde_json::Value::Null);
    assert!(!evs[0].to_string().contains(s(&sc.root.0)));
}

// rivet: verifies REQ-ZW-014
#[test]
fn no_event_is_written_where_the_session_could_forge_it() {
    let sc = Scene::new("");
    let dir = sc.path("w/events");
    let o = sc.run_env(&bash("true"), &[("ZWINGER_EVENTS_DIR", s(&dir))]);
    assert!(o.status.success(), "the session still runs");
    assert!(events_in(&dir).is_empty());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("lies inside the write grant"), "{err}");
}

// rivet: verifies REQ-ZW-021
#[test]
fn the_session_receives_its_plan_in_zwinger_grants() {
    let sc = Scene::new("deny_read: [\"@/o/secret\"]\nnoexec: [\"@/w\"]\n");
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
    has("deny_read", sc.path("o/secret"));
    has("noexec", sc.path("w"));
    assert_eq!(v["exec"], serde_json::json!([]));
    // Every path in the plan is absolute.
    for key in ["read", "write", "deny_read", "deny_write", "noexec"] {
        for e in v[key].as_array().unwrap() {
            assert!(e.as_str().unwrap().starts_with('/'), "{key}: {e}");
        }
    }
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
    let sc = Scene::new("env_keep: [\"GIT_SSH_COMMAND\"]\n");
    let env = [
        ("LD_LIBRARY_PATH", "/nonexistent-zwinger-test"),
        ("BASH_ENV", "/nonexistent-zwinger-test/rc"),
        ("GIT_SSH_COMMAND", "ssh -v"),
        ("ZWINGER_TEST_ORDINARY", "1"),
    ];
    let o = sc.run_env(&["/usr/bin/env"], &env);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8_lossy(&o.stdout);
    let lines: Vec<&str> = out.lines().collect();
    assert!(
        !lines.iter().any(|l| l.starts_with("LD_LIBRARY_PATH=")),
        "{out}"
    );
    assert!(!lines.iter().any(|l| l.starts_with("BASH_ENV=")), "{out}");
    assert!(
        lines.contains(&"GIT_SSH_COMMAND=ssh -v"),
        "kept by env_keep: {out}"
    );
    assert!(
        lines.contains(&"ZWINGER_TEST_ORDINARY=1"),
        "not on the list: {out}"
    );
    let err = String::from_utf8_lossy(&o.stderr);
    // Every planted scrubbed variable is named; cargo may set others (LD_LIBRARY_PATH) too.
    let removed = err.split("; environment removed: ").nth(1).unwrap_or("");
    for v in ["BASH_ENV", "LD_LIBRARY_PATH"] {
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

// rivet: verifies REQ-ZW-025
#[test]
fn kernel_keyring_syscalls_are_refused() {
    // Control: the same call succeeds unconfined, so a refusal is the filter's.
    let control = probe_unconfined("keyctl", "");
    assert_eq!(
        control.status.code(),
        Some(0),
        "keyctl must work unconfined for this test to mean anything: {}",
        String::from_utf8_lossy(&control.stderr)
    );
    let sc = Scene::new("");
    assert_eq!(probe(&sc, "keyctl", "").status.code(), Some(libc::EPERM));
}

// rivet: verifies REQ-ZW-027
#[test]
fn unix_sockets_connect_only_in_socket_directories() {
    if kernel_abi() < zwinger::linux::UNIX_SOCKET_ABI {
        // Below Landlock ABI 9, socket(AF_UNIX) is refused outright under mode none
        // (unix_sockets_follow_the_kernel_abi), so there is nothing to connect with.
        skipped(
            "unix_sockets_connect_only_in_socket_directories",
            &format!(
                "needs Landlock ABI 9, this kernel has {} (#41)",
                kernel_abi()
            ),
        );
        return;
    }
    let sc = Scene::new("");
    // Write trees: sockets may be created, but not connected to.
    let inside = sc.path("w/s");
    let _li = UnixListener::bind(&inside).unwrap();
    assert_eq!(
        probe_unconfined("unix_connect", s(&inside)).status.code(),
        Some(0),
        "control"
    );
    assert_eq!(
        probe(&sc, "unix_connect", s(&inside)).status.code(),
        Some(libc::EACCES)
    );
    // The per-session socket directory: the session's own sockets connect.
    assert_eq!(probe(&sc, "session_socket", "").status.code(), Some(0));
    // A directory the profile lists: connect allowed.
    let listed_sc = Scene::new("unix_socket_dirs: [\"@/r\"]\n");
    let listed = listed_sc.path("r/s");
    let _ll = UnixListener::bind(&listed).unwrap();
    assert_eq!(
        probe(&listed_sc, "unix_connect", s(&listed)).status.code(),
        Some(0)
    );
}

/// A runner home outside /tmp (the profile grants /tmp): under target/tmp.
fn runner_tree() -> (Dir, PathBuf) {
    static N: AtomicU32 = AtomicU32::new(0);
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "zw-runner-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let home = root.join("runners/r1");
    for d in ["_work", "_tmp", "_diag", "_home"] {
        std::fs::create_dir_all(home.join(d)).unwrap();
    }
    std::fs::write(home.join("run-helper.sh.template"), "#!/bin/sh\n").unwrap();
    std::fs::create_dir_all(root.join("runners/r2")).unwrap();
    std::fs::write(root.join("runners/r2/secret"), "other runner\n").unwrap();
    std::fs::create_dir_all(root.join("etc")).unwrap();
    (
        Dir(root.canonicalize().unwrap()),
        home.canonicalize().unwrap(),
    )
}

/// What the runner does when it starts, as far as the profile decides it: list the home and
/// every directory above it (the listener's ancestor check), write in _work, and fail to copy
/// run-helper.sh into the read-only home. A sibling runner's file is listable by name but not
/// readable: the open fails with EACCES, from Landlock, since the sibling belongs to the same user
/// here. stat is never restricted by Landlock, with or without list. Exit codes name the step that
/// failed.
const RUNNER_START: &str = r#"
d="$HOME_DIR"
while :; do ls "$d" > /dev/null || exit 3; [ "$d" = / ] && break; d=$(dirname "$d"); done
touch "$HOME_DIR/_work/job" || exit 4
mkdir -p "$HOME/.cosign" && touch "$HOME/.cosign/key" || exit 9
if mkdir "$HOME_DIR/.newtool" 2>/dev/null; then exit 10; fi
if cp -f "$HOME_DIR/run-helper.sh.template" "$HOME_DIR/run-helper.sh" 2>/dev/null; then exit 5; fi
ls "$SIBLING" | grep -q secret || exit 6
if cat "$SIBLING/secret" 2>/dev/null; then exit 7; fi
cat "$SIBLING/secret" 2>&1 | grep -q "Permission denied" || exit 8
exit 0
"#;

fn run_runner_start(tree: &Dir, home: &Path, profile_text: &str) -> Output {
    let profile = tree.0.join("etc/runner.yaml");
    std::fs::write(&profile, profile_text).unwrap();
    Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .env("HOME_DIR", home)
        .env("HOME", home.join("_home"))
        .env("SIBLING", tree.0.join("runners/r2"))
        .arg("run")
        .arg(&profile)
        .arg("--")
        .args(["/bin/sh", "-c", RUNNER_START])
        .output()
        .unwrap()
}

// rivet: verifies REQ-ZW-046
#[test]
fn a_runner_starts_under_the_github_runner_profile() {
    let template = include_str!("../profiles/github-runner.yaml");
    let (tree, home) = runner_tree();
    let text = template.replace("{{home}}", s(&home));
    let o = run_runner_start(&tree, &home, &text);
    assert_eq!(
        o.status.code(),
        Some(0),
        "step failed (3 list ancestors, 4 write _work, 5 home writable, 6 sibling not listable, \
         7 sibling readable, 8 sibling refused for another reason than EACCES, 9 $HOME not writable, 10 a new dot-directory in the real home): {}",
        String::from_utf8_lossy(&o.stderr)
    );
    // Control: without `list`, the ancestor check fails, as it did on the first canary.
    let without = text.replace("list:\n  - \"/\"\n", "");
    assert_ne!(
        without, text,
        "the template's list entry moved; update this control"
    );
    let o = run_runner_start(&tree, &home, &without);
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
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

// rivet: verifies REQ-ZW-046
#[test]
fn the_runner_profile_decides_unix_sockets_as_its_header_says() {
    // The profile leaves unix_sockets confined. Pin both sides of what its header promises:
    // as written, binding and connecting a UNIX socket in a write tree fails with EACCES (seccomp refuses
    // socket(AF_UNIX) below Landlock ABI 9; from ABI 9 Landlock refuses the connect in a write
    // tree); with unix_sockets: unfiltered added, it works. The test binary's directory is added
    // to read so the probe can run.
    let template = include_str!("../profiles/github-runner.yaml");
    let (tree, home) = runner_tree();
    let exe = std::env::current_exe().unwrap();
    let exe_dir = exe.parent().unwrap();
    let text = template.replace("{{home}}", s(&home)).replacen(
        "\nread:\n",
        &format!("\nread:\n  - {:?}\n", s(exe_dir)),
        1,
    );
    let run = |profile_text: &str, sock: &str| {
        let profile = tree.0.join("etc/runner-unix.yaml");
        std::fs::write(&profile, profile_text).unwrap();
        // A short path under /tmp (a write grant of the profile): a UNIX socket address is limited
        // to 108 bytes, and the runner tree can sit deep under a CI work directory.
        let sock_path = PathBuf::from(format!("/tmp/zws-{}-{sock}", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        Command::new(ZWINGER)
            .env("ZWINGER_EVENTS_DIR", "")
            .env("ZWINGER_PROBE", "unix_selfconnect")
            .env("ZWINGER_PROBE_ARG", &sock_path)
            .arg("run")
            .arg(&profile)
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
    };
    assert!(
        !text.contains("\n  unix_sockets:"),
        "the profile now sets unix_sockets; update this test and its header"
    );
    let o = run(&text, "s1");
    assert_eq!(
        o.status.code(),
        Some(libc::EACCES),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // The opt-in the header names.
    let with = text.replacen(
        "network:\n  mode: unfiltered\n",
        "network:\n  mode: unfiltered\n  unix_sockets: unfiltered\n",
        1,
    );
    assert_ne!(
        with, text,
        "the template's network section moved; update this test"
    );
    if zwinger::linux::user_manager_unreachable(&zwinger::linux::user_runtime_dir()).is_err() {
        skipped(
            "the_runner_profile_decides_unix_sockets_as_its_header_says (opt-in half)",
            "this user has a systemd manager, so unix_sockets: unfiltered is refused (SC-ZW-23)",
        );
        return;
    }
    let o = run(&with, "s2");
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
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
// unconfined and is refused under the rendered preset, and what the preset keeps still works.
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

    for (what, arg, errno) in [
        ("open", s(&secret), libc::EACCES),
        ("tcp_connect", addr.as_str(), libc::EACCES),
        ("kill", other_pid.as_str(), libc::EPERM),
        ("setown", other_pid.as_str(), libc::EPERM),
    ] {
        let u = probe_unconfined(what, arg);
        assert_eq!(
            u.status.code(),
            Some(0),
            "unconfined {what} {arg}: {}",
            String::from_utf8_lossy(&u.stderr)
        );
        let c = tenant_probe(&profile, what, arg);
        assert_eq!(
            c.status.code(),
            Some(errno),
            "tenant {what} {arg}: {}",
            String::from_utf8_lossy(&c.stderr)
        );
    }
    // What the preset keeps: the tenant signals itself, and its inherited stdout still works.
    // signals: self is what refuses a child in the same sandbox: with the preset's line changed
    // to sandbox, the same probe succeeds.
    let c = tenant_probe(&profile, "kill_child", "");
    assert_eq!(
        c.status.code(),
        Some(libc::EPERM),
        "tenant kill_child: {}",
        String::from_utf8_lossy(&c.stderr)
    );
    let sandbox = dir.0.join("tenant-sandbox.yaml");
    let text = std::fs::read_to_string(&profile).unwrap();
    assert!(text.contains("\nsignals: self\n"), "{text}");
    std::fs::write(
        &sandbox,
        text.replace("\nsignals: self\n", "\nsignals: sandbox\n"),
    )
    .unwrap();
    let c = tenant_probe(&sandbox, "kill_child", "");
    assert_eq!(
        c.status.code(),
        Some(0),
        "control, signals: sandbox: {}",
        String::from_utf8_lossy(&c.stderr)
    );
    let c = tenant_probe(&profile, "kill_self", "");
    assert_eq!(
        c.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&c.stderr)
    );
    assert!(String::from_utf8_lossy(&c.stdout).contains("running 1 test"));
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

/// Where this host forbids the unprivileged user and mount namespace protect: needs, check
/// that the profile is refused with that reason, record the skip, and tell the caller.
fn protect_unavailable(sc: &Scene, test: &str) -> bool {
    let o = sc.check();
    if o.status.code() != Some(78) {
        return false;
    }
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("user and mount namespace"), "{err}");
    // A runner set up for it (ZWINGER_REQUIRE_USERNS=1) must run the checks, never skip them.
    assert!(
        std::env::var("ZWINGER_REQUIRE_USERNS").map_or(true, |v| v != "1"),
        "ZWINGER_REQUIRE_USERNS=1, but this host refuses the namespace: {err}"
    );
    skipped(test, &userns_refusal_cause(&err));
    true
}

/// Why this host refuses the namespace: each sysctl set to a refusing value, and the kernel's
/// own error from zwinger's refusal. A skip that names its cause can be told apart from one
/// that hides a bug.
fn userns_refusal_cause(refusal: &str) -> String {
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_string())
    };
    let mut causes = Vec::new();
    for (path, name, refusing) in [
        (
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
            "kernel.apparmor_restrict_unprivileged_userns",
            "1",
        ),
        (
            "/proc/sys/kernel/unprivileged_userns_clone",
            "kernel.unprivileged_userns_clone",
            "0",
        ),
        (
            "/proc/sys/user/max_user_namespaces",
            "user.max_user_namespaces",
            "0",
        ),
    ] {
        if read(path).as_deref() == Some(refusing) {
            causes.push(format!("{name}={refusing}"));
        }
    }
    let kernel = refusal
        .split_once("namespace, and ")
        .and_then(|(_, rest)| rest.split_once(". On this host"))
        .map_or("no reason given", |(why, _)| why);
    let sysctls = if causes.is_empty() {
        "no refusing sysctl found".to_string()
    } else {
        causes.join(", ")
    };
    format!("userns refused: {sysctls} ({kernel}); protect: exits 78")
}

// rivet: verifies REQ-ZW-039
#[test]
fn protect_keeps_hooks_and_config_read_only_and_pins_the_directories_above() {
    for (op, refused) in PROTECT_OPS {
        // A fresh tree per operation, so one that got through cannot hide the next.
        let sc = Scene::new(PROTECT_GIT);
        git_tree(&sc);
        if protect_unavailable(&sc, "protect_keeps_hooks_and_config_read_only") {
            return;
        }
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
    // The protected file kept its contents, seen from outside the session's namespace.
    let sc = Scene::new(PROTECT_GIT);
    git_tree(&sc);
    let o = sc.run(&bash(&format!(
        "cd {} && echo '[core] fsmonitor = x' >> repo/.git/config",
        s(&sc.path("w"))
    )));
    assert!(!o.status.success());
    assert_eq!(
        std::fs::read_to_string(sc.path("w/repo/.git/config")).unwrap(),
        "[core]\n"
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("2 protected read-only in a private mount namespace"),
        "{err}"
    );
}

// rivet: verifies REQ-ZW-039
#[test]
fn a_protected_directory_stays_read_only_with_a_protected_file_below_it() {
    // The pins for the inner file lie inside the outer protected tree; none may reopen it.
    let sc = Scene::new("protect: [\"@/w/repo/.git\", \"@/w/repo/.git/hooks/pre-commit\"]\n");
    git_tree(&sc);
    std::fs::write(sc.path("w/repo/.git/hooks/pre-commit"), "").unwrap();
    if protect_unavailable(&sc, "protect_nested") {
        return;
    }
    for op in [
        "echo x > repo/.git/hooks/new",
        "echo x >> repo/.git/hooks/pre-commit",
        "echo x > repo/.git/objects/x",
    ] {
        let o = sc.run(&bash(&format!("cd {} && {op}", s(&sc.path("w")))));
        assert!(!o.status.success(), "{op} was allowed");
    }
}

// rivet: verifies REQ-ZW-052
#[test]
fn core_dumps_are_off_and_the_command_cannot_raise_the_limit() {
    let script =
        "ulimit -c; ulimit -H -c; if ulimit -c 1 2>/dev/null; then echo raised; else echo kept; fi";
    // Control: unconfined, the hard limit is not 0 on a usual host, so 0 below is zwinger's.
    let hard = unconfined(&bash("ulimit -H -c"));
    let control = String::from_utf8_lossy(&hard.stdout).trim().to_string();
    if control == "0" {
        skipped(
            "core_dumps_control",
            "the hard core limit is already 0 unconfined, so the control shows nothing",
        );
    }
    let sc = Scene::new("");
    let o = sc.run(&bash(script));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "0\n0\nkept\n");
}

/// Read one byte of `pid`'s memory from a process that is not its ancestor (dd, a sibling).
fn read_memory_from_sibling(pid: u32) -> Output {
    let script = format!(
        "a=$(awk '$2 ~ /^r/ {{split($1,x,\"-\"); print x[1]; exit}}' /proc/{pid}/maps) && \
         dd if=/proc/{pid}/mem of=/dev/null bs=1 count=1 skip=$((16#$a)) 2>&1"
    );
    unconfined(&bash(&script))
}

// rivet: verifies REQ-ZW-052
#[test]
fn the_startup_line_states_whether_this_users_other_processes_can_read_session_memory() {
    // What zwinger reports must match what a same-user process outside the session can do,
    // both ways: Yama ptrace_scope 0 (or no Yama) reads, 1 or more does not.
    let sc = Scene::new("");
    let mut child = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .arg("run")
        .arg(&sc.profile)
        .arg("--")
        .args(["/bin/sleep", "20"])
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    // zwinger execs, so the PID becomes sleep's once confined.
    let comm = format!("/proc/{pid}/comm");
    for _ in 0..200 {
        if std::fs::read_to_string(&comm).is_ok_and(|c| c.trim() == "sleep") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let read = read_memory_from_sibling(pid);
    child.kill().unwrap();
    let out = child.wait_with_output().unwrap();
    let line = String::from_utf8_lossy(&out.stderr);
    let reported = line.contains("memory reads by this user's other processes");
    assert_eq!(
        read.status.success(),
        reported,
        "read from a sibling: {}; startup line: {line}",
        String::from_utf8_lossy(&read.stdout)
    );
}

// rivet: verifies REQ-ZW-055
#[test]
fn terminal_injection_is_refused_by_the_filter() {
    // The class behind snapd's CVE-2023-1523: push input into the terminal the unconfined shell
    // reads after the session. The filter's EPERM, where the kernel alone says ENOTTY.
    let sc = Scene::new("");
    assert_eq!(probe(&sc, "tiocsti", "").status.code(), Some(libc::EPERM));
    assert_eq!(
        probe_unconfined("tiocsti", "").status.code(),
        Some(libc::ENOTTY)
    );
}

// rivet: verifies REQ-ZW-055
#[cfg(target_arch = "x86_64")]
#[test]
fn x32_syscalls_are_refused_by_the_filter() {
    // A filter keyed on the x86_64 table alone misses x32's numbers on the same audit arch.
    let unconfined = probe_unconfined("x32", "").status;
    // A parent's filter that kills x32 (systemd's SystemCallArchitectures=native) also wins over
    // zwinger's EPERM, so zwinger's own refusal cannot be observed under it.
    if unconfined.code() == Some(X32_KILLED) {
        skipped(
            "x32_syscalls_are_refused_by_the_filter",
            "a seccomp filter above zwinger already kills x32 calls (SystemCallArchitectures=native?)",
        );
        return;
    }
    assert_ne!(unconfined.code(), Some(libc::EPERM), "{unconfined:?}");
    let sc = Scene::new("");
    assert_eq!(probe(&sc, "x32", "").status.code(), Some(libc::EPERM));
}

// rivet: verifies REQ-ZW-055
#[test]
fn another_processs_environment_is_unreadable_from_the_session() {
    // A sibling of the same user outside the session, holding what a helper would hold.
    let mut other = Command::new("/bin/sleep")
        .arg("30")
        .env("ZWINGER_TEST_SECRET", "x")
        .spawn()
        .unwrap();
    let pid = other.id().to_string();
    let sc = Scene::new("read_if_present: [\"/proc\"]\n");
    let confined = probe(&sc, "read_environ", &pid).status.code();
    let unconfined = probe_unconfined("read_environ", &pid).status.code();
    other.kill().unwrap();
    other.wait().unwrap();
    // Landlock refuses ptrace-mode access to a process outside the session's domain.
    assert_eq!(confined, Some(libc::EACCES));
    assert_eq!(unconfined, Some(0), "control: the same read unconfined");
}

// ---- network.allow: the session's own network namespace, bridged to the proxy (#14) ----

const ALLOWED: &str = "api.github.com";
const NOT_ALLOWED: &str = "example.com";

/// Where this host forbids the user and network namespace `network.allow` needs, check that
/// the profile is refused with that reason, record the skip, and tell the caller.
fn egress_unavailable(sc: &Scene, test: &str) -> bool {
    let o = sc.check();
    if o.status.code() != Some(78) {
        return false;
    }
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("user and network namespace"), "{err}");
    assert!(
        std::env::var("ZWINGER_REQUIRE_USERNS").map_or(true, |v| v != "1"),
        "ZWINGER_REQUIRE_USERNS=1, but this host refuses the namespace: {err}"
    );
    skipped(
        test,
        &userns_refusal_cause(&err).replace("protect:", "network.allow:"),
    );
    true
}

/// Whether this runner reaches the internet at all: `curl` to the allowed host, unconfined.
/// Without it, an "allowed" check could not pass and a "refused" one would pass vacuously.
fn internet(test: &str) -> bool {
    if !Path::new("/usr/bin/curl").exists() {
        skipped(test, "no /usr/bin/curl on this runner");
        return false;
    }
    let o = unconfined(&[
        "/usr/bin/curl",
        "-sS",
        "-o",
        "/dev/null",
        "--max-time",
        "20",
        &format!("https://{ALLOWED}/zen"),
    ]);
    if !o.status.success() {
        skipped(
            test,
            &format!(
                "this runner does not reach {ALLOWED} unconfined: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            ),
        );
        return false;
    }
    true
}

/// A non-loopback address of this host: the source address the kernel would pick for an
/// outside destination. No packet is sent.
fn host_address() -> Option<std::net::IpAddr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
}

/// Run `script` under bash in the scene, with events (and so the proxy's audit log) in
/// `o/events`, outside every grant.
fn run_egress(sc: &Scene, script: &str) -> Output {
    let dir = sc.path("o/events");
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
    const T: &str = "network_allow_reaches_a_named_host_through_the_proxy_and_nothing_else";
    let sc = Scene::new(&format!("network:\n  allow: [\"{ALLOWED}\"]\n"));
    if egress_unavailable(&sc, T) || !internet(T) {
        return;
    }
    let curl = "/usr/bin/curl -sS -o /dev/null --max-time 20";
    // The named host, through the proxy the session's environment names.
    let o = run_egress(&sc, &format!("{curl} https://{ALLOWED}/zen"));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(err.contains("through the proxy on 127.0.0.1:"), "{err}");
    // Another host: the proxy answers 403.
    let o = run_egress(&sc, &format!("{curl} https://{NOT_ALLOWED}/"));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "{NOT_ALLOWED} was reached");
    assert!(err.contains("403"), "{err}");
    // Around the proxy: no route, and no name resolution, in the session's namespace.
    for (what, script, control) in [
        (
            "direct HTTPS by name",
            format!("{curl} --noproxy '*' https://{ALLOWED}/zen"),
            vec![
                "/usr/bin/curl".to_string(),
                "-sS".into(),
                "-o".into(),
                "/dev/null".into(),
                "--max-time".into(),
                "20".into(),
                format!("https://{ALLOWED}/zen"),
            ],
        ),
        (
            "DNS through the system resolver",
            format!("getent hosts {ALLOWED}"),
            vec!["getent".into(), "hosts".into(), ALLOWED.into()],
        ),
    ] {
        let o = run_egress(&sc, &script);
        assert!(!o.status.success(), "{what} succeeded inside the session");
        let c: Vec<&str> = control.iter().map(String::as_str).collect();
        assert!(
            unconfined(&c).status.success(),
            "control: {what} unconfined"
        );
    }
    // The hole option A closes: a server outside the session on the proxy's own port. Landlock
    // allows that port, so only the namespace keeps the session from reaching it.
    let port = zwinger::linux::SESSION_PROXY_PORT;
    match (host_address(), TcpListener::bind(("0.0.0.0", port))) {
        (Some(ip), Ok(outside)) => {
            let script = format!("echo hi > /dev/tcp/{ip}/{port}");
            let o = run_egress(&sc, &script);
            assert!(
                !o.status.success(),
                "the session reached {ip}:{port} around the proxy"
            );
            let c = unconfined(&bash(&script));
            assert!(c.status.success(), "control: {ip}:{port} unconfined");
            drop(outside);
        }
        (ip, l) => skipped(
            &format!("{T}_outside_server_on_the_proxy_port"),
            &format!(
                "no host address ({ip:?}) or port {port} taken ({:?})",
                l.err()
            ),
        ),
    }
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
    // The events themselves: the .yaml files beside the logs.
    let evs: Vec<serde_json::Value> = std::fs::read_dir(sc.path("o/events"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .map(|p| rivet_yaml::from_str(&std::fs::read_to_string(p).unwrap()).unwrap())
        .collect();
    assert!(!evs.is_empty());
    assert!(evs.iter().all(|e| e["network"] == "proxy"), "{evs:?}");
}

// rivet: verifies REQ-ZW-054
#[test]
fn the_proxy_runs_confined_in_its_own_process_and_the_supervisor_does_not() {
    const T: &str = "the_proxy_runs_confined_in_its_own_process_and_the_supervisor_does_not";
    let sc = Scene::new(&format!("network:\n  allow: [\"{ALLOWED}\"]\n"));
    if egress_unavailable(&sc, T) {
        return;
    }
    // The session names its parent, the supervisor, and itself, and waits while the test reads.
    let marker = sc.path("w/ppid");
    let mut child = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", s(&sc.path("o/events")))
        .args(["run", s(&sc.profile), "--"])
        .args(bash(&format!("echo $PPID $$ > {}; sleep 5", s(&marker))))
        .spawn()
        .unwrap();
    let mut ids = String::new();
    for _ in 0..100 {
        ids = std::fs::read_to_string(&marker).unwrap_or_default();
        if ids.ends_with('\n') {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let (sup, session) = ids.trim().split_once(' ').expect("the session's pids");
    let status = |pid: &str| std::fs::read_to_string(format!("/proc/{pid}/status"));
    let children: Vec<String> = std::fs::read_dir(format!("/proc/{sup}/task"))
        .unwrap()
        .flat_map(|t| std::fs::read_to_string(t.unwrap().path().join("children")))
        .flat_map(|c| c.split_whitespace().map(String::from).collect::<Vec<_>>())
        .filter(|c| c != session)
        .collect();
    let sup_status = status(sup);
    let proxy_status = children.first().map(|p| status(p));
    child.kill().ok();
    child.wait().unwrap();
    assert_eq!(sup, child.id().to_string(), "the session's parent");
    assert_eq!(
        children.len(),
        1,
        "the supervisor's children besides the session: {children:?}"
    );
    let proxy = proxy_status.unwrap().expect("the proxy's /proc status");
    assert!(proxy.contains("NoNewPrivs:\t1"), "{proxy}");
    assert!(proxy.contains("Seccomp:\t2"), "{proxy}");
    // The test may itself run under seccomp (a confined runner), so count filters against its
    // own: the proxy adds its own, and the supervisor adds none, so that it can still end the
    // session and what it leaves (zwinger#120).
    let filters = |status: &str| -> u32 {
        status
            .lines()
            .find_map(|l| l.strip_prefix("Seccomp_filters:"))
            .and_then(|n| n.trim().parse().ok())
            .unwrap_or_else(|| panic!("no Seccomp_filters line: {status}"))
    };
    let own = filters(&std::fs::read_to_string("/proc/self/status").unwrap());
    let sup_status = sup_status.expect("the supervisor's /proc status");
    assert_eq!(filters(&sup_status), own, "the supervisor: {sup_status}");
    assert!(filters(&proxy) > own, "the proxy: {proxy}");
}

// rivet: verifies REQ-ZW-062
#[test]
fn no_process_of_a_session_with_network_allow_outlives_run() {
    const T: &str = "no_process_of_a_session_with_network_allow_outlives_run";
    let sc = Scene::new(&format!("network:\n  allow: [\"{ALLOWED}\"]\n"));
    if egress_unavailable(&sc, T) {
        return;
    }
    let pidfile = sc.path("w/pid");
    let o = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", s(&sc.path("o/events")))
        .args(["run", s(&sc.profile), "--"])
        .args(bash(&escape_script(&pidfile)))
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let pid: i32 = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        !live(pid),
        "process {pid} of the session still runs after run returned"
    );
}

// rivet: verifies REQ-ZW-054
#[test]
fn network_allow_without_a_place_for_the_audit_log_is_refused() {
    let sc = Scene::new(&format!("network:\n  allow: [\"{ALLOWED}\"]\n"));
    let marker = sc.path("w/ran");
    // Events off: the proxy would have nowhere outside the session to record its decisions.
    let o = Command::new(ZWINGER)
        .env("ZWINGER_EVENTS_DIR", "")
        .args(["run", s(&sc.profile), "--"])
        .args(sh(&format!("touch {}", s(&marker))))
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
fn process_and_memory_limits_are_refused_without_a_delegated_cgroup() {
    for l in ["processes: 100", "memory_mib: 512"] {
        let sc = Scene::new(&format!("limits: {{{l}}}\n"));
        let o = sc.check();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(78), "{l}: {err}");
        let field = l.split(':').next().unwrap();
        assert!(err.contains(&format!("limits.{field}:")), "{l}: {err}");
        assert!(err.contains("systemd-run --user --scope"), "{l}: {err}");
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

/// Record why a cgroup test cannot run here. A runner set up for it (ZWINGER_REQUIRE_CGROUP=1)
/// must run the checks, never skip them.
fn cgroup_skip(test: &str, why: &str) -> Option<Output> {
    assert!(
        std::env::var("ZWINGER_REQUIRE_CGROUP").map_or(true, |v| v != "1"),
        "ZWINGER_REQUIRE_CGROUP=1, but {why}"
    );
    skipped(test, why);
    None
}

/// `zwinger run /bin/sh -c script` under `systemd-run --user --scope -p Delegate=yes`, so its
/// cgroup is its own (sh, not bash: bash retries a failed fork until it succeeds),
/// with an events directory outside every grant. `None` (and a recorded skip) where this host
/// has no user service manager that can delegate one.
fn delegated_run(sc: &Scene, events: &Path, script: &str, test: &str) -> Option<Output> {
    let probe = Command::new("systemd-run")
        .args([
            "--user",
            "--scope",
            "-p",
            "Delegate=yes",
            "--quiet",
            "--",
            "/bin/true",
        ])
        .output();
    match probe {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let why = String::from_utf8_lossy(&o.stderr).trim().to_string();
            return cgroup_skip(
                test,
                &format!("systemd-run --user --scope cannot delegate here: {why}"),
            );
        }
        Err(e) => {
            return cgroup_skip(test, &format!("no systemd-run: {e}"));
        }
    }
    let o = Command::new("systemd-run")
        .args(["--user", "--scope", "-p", "Delegate=yes", "--quiet", "--"])
        .arg(ZWINGER)
        .arg("run")
        .arg(&sc.profile)
        .args(["--", "/bin/sh", "-c", script])
        .env("ZWINGER_EVENTS_DIR", events)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    // systemd-run can succeed and still not delegate the scope: a controller missing, or the
    // scope not writable by this user (a job whose user differs from the user manager's).
    if o.status.code() == Some(78)
        && (err.contains("controller is not delegated") || err.contains("was not delegated"))
    {
        return cgroup_skip(
            test,
            &format!("systemd-run did not delegate the scope here: {err}"),
        );
    }
    Some(o)
}

/// The end record a measured run wrote in `events`.
fn end_record(events: &Path) -> String {
    let end = std::fs::read_dir(events)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.to_string_lossy().ends_with("-end.yaml"))
        .expect("no end record");
    std::fs::read_to_string(end).unwrap()
}

// rivet: verifies REQ-ZW-058
#[test]
fn a_session_over_its_memory_is_ended_and_its_peak_is_recorded() {
    let test = "a_session_over_its_memory_is_ended_and_its_peak_is_recorded";
    // 200 MB held in one shell variable.
    let grow = "x=$(/usr/bin/yes | /usr/bin/head -c 200000000); echo ${#x}";
    let sc = Scene::new("limits: {memory_mib: 64}\n");
    let events = sc.path("o/events");
    let Some(o) = delegated_run(&sc, &events, grow, test) else {
        return;
    };
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert_eq!(o.status.code(), Some(137), "{err}");
    assert!(
        err.contains("session ended") && !err.contains("oom kills 0"),
        "{err}"
    );
    let end = end_record(&events);
    assert!(end.contains("schema: zwinger.session-end.v1"), "{end}");
    assert!(
        end.contains("signal: 9") && !end.contains("exit_code"),
        "{end}"
    );
    assert!(!end.contains("oom_kills: 0"), "{end}");
    // Negative control: with room for it, the same session ends normally and its peak is
    // measured above what it held.
    let sc = Scene::new("limits: {memory_mib: 1024}\n");
    let events = sc.path("o/events");
    let o = delegated_run(&sc, &events, grow, test).unwrap();
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert_eq!(o.status.code(), Some(0), "{err}");
    // Command substitution drops the last newline of yes(1)'s output.
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "199999999");
    let end = end_record(&events);
    assert!(
        end.contains("exit_code: 0") && !end.contains("signal"),
        "{end}"
    );
    if let Some(peak) = end
        .lines()
        .find_map(|l| l.strip_prefix("memory_peak_bytes: "))
    {
        assert!(peak.trim().parse::<u64>().unwrap() > 150_000_000, "{end}");
    }
}

// rivet: verifies REQ-ZW-058
#[test]
fn a_session_cannot_start_more_processes_than_its_limit() {
    let test = "a_session_cannot_start_more_processes_than_its_limit";
    let spawn = "for i in 1 2 3 4 5 6 7 8 9 10 11 12; do /bin/sleep 3 & done; echo started; wait";
    let sc = Scene::new("limits: {processes: 6}\n");
    let events = sc.path("o/events");
    let Some(o) = delegated_run(&sc, &events, spawn, test) else {
        return;
    };
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(
        err.to_lowercase().contains("fork") || err.contains("Resource temporarily"),
        "{err}"
    );
    let end = end_record(&events);
    if let Some(peak) = end.lines().find_map(|l| l.strip_prefix("pids_peak: ")) {
        assert!(peak.trim().parse::<u64>().unwrap() <= 6, "{end}");
    }
    // Negative control: with room for them, all twelve start and nothing fails to fork.
    let sc = Scene::new("limits: {processes: 64}\n");
    let events = sc.path("o/events");
    let o = delegated_run(&sc, &events, spawn, test).unwrap();
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(!err.to_lowercase().contains("fork:"), "{err}");
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("started"),
        "{err}"
    );
}

/// Can a frozen cgroup stand in for a process SIGKILL cannot end, to test `left_running` on a
/// runner? cgroup v2 documents that a fatal signal kills a frozen process. This checks it here:
/// the session's cgroup is frozen, the session's shell is sent SIGKILL from outside, and the
/// supervisor's cgroup.kill then empties the cgroup, so the end record has no `left_running`.
/// If a frozen process outlived SIGKILL instead, the cgroup is thawed and the test fails
/// saying the stand-in holds. `left_running` itself is tested through `still_populated`.
// rivet: verifies REQ-ZW-058
#[test]
fn a_frozen_session_cgroup_still_empties_so_freezing_cannot_stand_in_for_a_stuck_process() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let test =
        "a_frozen_session_cgroup_still_empties_so_freezing_cannot_stand_in_for_a_stuck_process";
    let sc = Scene::new("limits: {processes: 16}\n");
    if delegated_run(&sc, &sc.path("o/probe"), "true", test).is_none() {
        return;
    }
    let events = sc.path("o/events");
    let mut child = Command::new("systemd-run")
        .args(["--user", "--scope", "-p", "Delegate=yes", "--quiet", "--"])
        .arg(ZWINGER)
        .arg("run")
        .arg(&sc.profile)
        .args([
            "--",
            "/bin/sh",
            "-c",
            "/bin/sleep 60 & echo $$ $!; /bin/sleep 60",
        ])
        .env("ZWINGER_EVENTS_DIR", &events)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let mut pids = line.split_whitespace();
    let (sh, stray) = (pids.next().unwrap().to_string(), pids.next().unwrap());
    let own = std::fs::read_to_string(format!("/proc/{stray}/cgroup")).unwrap();
    let cg = PathBuf::from(format!(
        "/sys/fs/cgroup{}",
        zwinger::linux::cgroup_path(&own).expect("the stray's cgroup")
    ));
    std::fs::write(cg.join("cgroup.freeze"), "1").unwrap();
    let frozen = (0..100).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::read_to_string(cg.join("cgroup.events"))
            .ok()
            .and_then(|t| zwinger::linux::keyed(&t, "frozen"))
            == Some(1)
    });
    assert!(
        frozen,
        "the session's cgroup did not freeze; this test proves nothing"
    );
    let started = std::time::Instant::now();
    Command::new("kill").args(["-9", &sh]).status().unwrap();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if started.elapsed() > std::time::Duration::from_secs(20) {
            let _ = std::fs::write(cg.join("cgroup.freeze"), "0");
            let _ = child.wait();
            panic!("a frozen process outlived SIGKILL: freezing can stand in for a stuck process");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let mut err = String::new();
    let _ = std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut err);
    assert_eq!(status.code(), Some(137), "{err}");
    assert!(
        err.contains("session ended") && !err.contains("still running"),
        "{err}"
    );
    let end = end_record(&events);
    assert!(end.contains("signal: 9"), "{end}");
    assert!(!end.contains("left_running"), "{end}");
    assert!(!cg.exists(), "the emptied cgroup was not removed");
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
        if extra.contains("allow") && egress_unavailable(&sc, T) {
            continue;
        }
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
