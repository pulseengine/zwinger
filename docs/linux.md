# Linux

`zwinger run` restricts itself with Landlock and seccomp, marks inherited descriptors close-on-exec, then execs the command, so every descendant inherits the confinement. It forks first and stays outside the session as its supervisor; with `network.allow` the proxy runs in a third process (below). The supervisor adopts every process the session orphans (`PR_SET_CHILD_SUBREAPER`, which `setsid` and `setpgid` do not escape). When the session exits, it kills and reaps them all before `run` returns, and exits 75 when one does not die within five seconds (zwinger#120). This holds while the session cannot signal the supervisor: Landlock's signal scoping (ABI 6) or `signals: self` stops it. On an older kernel with `signals: sandbox`, `check` and the start record list "signal scoping (abi 6)" as not enforced, and the session can kill the supervisor. A caller then sees `run` end by a signal, which `waitpid` reports as such, not as an exit status, and must not trust that the session is over. It refuses (exit 78) when:

- the kernel's Landlock ABI is below 3 (Linux 6.2), which cannot restrict `truncate(2)`;
- a granted path does not exist, or resolves through a symlink into a denied tree, or no longer names the object the plan checked when its rule is installed;
- a `deny_read` lies inside a granted tree, or a `deny_write` inside a write tree, because Landlock is an allow list and cannot carve a subtree out of a granted one;
- a `noexec` tree lies inside a wider grant, whose execute right would still cover it;
- `allow_local_binding` or `allow_loopback_ports` is set, because Landlock filters ports, not addresses;
- `network.allow` names hosts and this host refuses unprivileged user and network namespaces, the kernel's Landlock ABI is below 4, events are off (the proxy's audit log goes beside the event), or `unix_sockets` is `unfiltered`, whose sockets would reach a resolver outside the namespace.

No egress is enforced by seccomp (every socket family except `AF_UNIX`, and io_uring) and by Landlock's TCP (ABI 4) and UDP (ABI 10) rules where the kernel has them. `AF_UNIX` sockets are allowed only when Landlock confines them (ABI 9); on older kernels `socket(AF_UNIX)` is refused and `socketpair(2)` works for stream and seqpacket pairs only. `ioctl` with `TIOCSTI` or `TIOCLINUX` is refused, so the session cannot push input into the caller's terminal for the unconfined shell to run. `add_key`, `request_key` and `keyctl` are refused, so the session cannot use the kernel keyrings, which hold secrets no path rule covers.

`network.mode = "unfiltered"` and `unix_sockets = "unfiltered"` turn those off explicitly; the startup line then lists them as not enforced.

The core-file limit is set to 0, soft and hard, so a crash writes no core file and the command cannot raise the limit again. Whether this user's processes outside the session can read the session's memory (`/proc/<pid>/mem`, ptrace) is up to Yama, not zwinger. `prctl(PR_SET_DUMPABLE, 0)` before exec would not help, because `execve` resets that flag for an ordinary binary. With `kernel.yama.ptrace_scope` at 1 or more, only a process that started the command can attach. At 0, or without Yama, the startup line lists "memory reads by this user's other processes" as not enforced. Processes inside the session cannot reach any process outside it at any setting, because Landlock forbids it. `/proc/<pid>/environ` stays readable to the same user even under Yama, so hand a secret to a confined command on its standard input, never in its environment.

## Host names: `network.allow`

A profile that names hosts (`network.allow: [api.github.com]`) runs in three processes (zwinger#14, option A; zwinger#120):

- **The session.** Before confining, it moves into its own user and network namespace. The namespace has only `lo`, so no address outside it is routable. It listens on 127.0.0.1:3128 there and passes that socket to the supervisor. Landlock then allows TCP connect to port 3128 only, and no bind; seccomp allows `AF_INET` and `AF_INET6` and still refuses every other family, `AF_VSOCK` among them, which a network namespace does not confine. The command gets `HTTPS_PROXY` and `HTTP_PROXY` set to `http://127.0.0.1:3128`, and `NO_PROXY=localhost,127.0.0.1,::1`.
- **The proxy.** The supervisor forks it once it has the socket. It confines itself to what the proxy needs (see docs/trusted-base.md), serves the proxy of docs/proxy.md on that socket, and connects out from the host's network. The session execs only after the proxy says it is serving; if the proxy cannot start, the session reads end-of-file instead and refuses (exit 78) without exec.
- **The supervisor.** It stays outside the session and unconfined, so that it can still signal the session; it only waits, kills and reaps. When the session exits, it stops the proxy, which flushes its audit log, then ends every process the session left, as without `network.allow`, and exits with the session's exit status or 75. The session and the proxy are killed if the supervisor dies.

So a session reaches an allowed name on port 443 through the proxy, and nothing else: a server listening outside on port 3128 is not routable from the namespace, and names do not resolve inside it. A program that ignores `HTTPS_PROXY` gets no network, which is the fail-closed outcome. Each decision is one JSON line in `<event>.proxy.jsonl`, beside the run's event and outside every write grant; events must be on.

It needs unprivileged user namespaces. Ubuntu 24.04 restricts them through AppArmor (`kernel.apparmor_restrict_unprivileged_userns=1`), so a host there needs an AppArmor profile for zwinger, or the setting off. Without them `network.allow` is refused, as `protect:` is.

## What a denial looks like

zwinger writes one line to stderr (the journal under systemd) before it execs, e.g.

```
zwinger: runner19 confined: landlock abi 4; 7 read, 9 write grants (absent, skipped: /lib32, /libx32); network: unfiltered; unix sockets: refused; denial audit log: off (abi 7); not enforced: network (mode = unfiltered), device ioctls (abi 5), signal scoping (abi 6)
```

The session gets `ZWINGER_PROFILE` and `ZWINGER_ABI` in its environment. Below Landlock ABI 7 (Linux 6.15) the kernel logs nothing, so a denial is only its errno: `EACCES` from open, creat, mkdir, unlink or truncate on a path; `EXDEV` from a rename or link across directories; `EACCES` from `socket(2)` for a refused family; `EPERM` for io_uring, the keyring syscalls, `TIOCSTI` and `TIOCLINUX`. From ABI 7 on, Landlock writes denials to the audit log. `zwinger explain PROFILE PATH` names the grant that decides a path.

## Self-hosted CI runners

[`profiles/github-runner.yaml`](../profiles/github-runner.yaml) confines one runner: substitute `{{home}}`, configure the runner with `--disableupdate`, and prefix the unit's command with `zwinger run PROFILE --`. Paths are confined; the network is not, because loopback build servers on ephemeral ports cannot be told from remote ports by Landlock (DD-ZW-004). The runner's own credentials stay readable to jobs.

Not covered, by Landlock's design: `chmod`, `chown`, `utime` and xattr changes outside the granted trees; signals to other processes below ABI 6; device ioctls below ABI 5.
