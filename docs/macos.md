# macOS (Seatbelt prototype)

`zwinger run` writes the profile as a Seatbelt (SBPL) policy, forks, applies it to the child with `sandbox_init`, marks inherited descriptors close-on-exec, then execs the command there; every descendant inherits the policy (DD-ZW-007). `sandbox_init` is deprecated and its profile language is not API. It is a stepping stone to the Endpoint Security client (REQ-ZW-003), not the end state.

The policy starts from `(deny default)` and a small base, every entry documented in `src/macos.rs` (`BASE`): fork, signals and process info within the session, reading sysctls, file metadata (stat, readlink: Landlock does not restrict it either), listing `/` (dyld opens it and aborts the process without it), the system libraries and dyld shared cache, `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`, `/dev/fd`, `/dev/tty`, terminal ioctls on the inherited terminal, the time zone database, and three Mach services (user and group lookup, notifications). `read` trees are readable and executable, `write` trees writable too. Seatbelt applies the last matching rule, so unlike Landlock it enforces a `deny_read` or `deny_write` inside a granted tree. `ioctl(TIOCSTI)` is denied. A `noexec` tree denies exec and executable mapping after every grant, so unlike Linux it is enforced inside a wider grant too. `network.mode: none` allows only UNIX sockets, and those connect and bind only inside write trees unless `unix_sockets: unfiltered`. `network.mode: unfiltered` allows IP sockets (connect, accept, bind) and the DNS resolver's Mach services; it does not open UNIX sockets, which `unix_sockets` alone decides. It refuses (exit 78) when:

- a granted path does not exist, or resolves through a symlink into a denied tree (a `read` stated inside a `deny_read` is the one exception);
- a `deny_read`, `deny_write` or `noexec` lies strictly inside a write grant: Seatbelt matches paths, and the session could rename a directory above it or hard-link a file out of it (inside a read-only grant they are enforced);
- `network.allow` names hosts or `allow_local_binding` is set, because Seatbelt filters by address and port, not host name;
- a resolved path or Mach name contains `"`, `\` or a control character, which the backend does not write into a policy;
- `sandbox_init` fails, for example inside another sandbox, where it cannot be nested.

## Ending what a session leaves

`run` returns only after every process the session started has exited (zwinger#120). macOS has no child subreaper, so a process that left the session with `setsid` cannot be found from outside. Three processes take part:

- **The supervisor** is `zwinger run` itself. It stays outside the sandbox and waits for the command. It passes SIGTERM on to the command, and on a terminal stops and continues with it, so job control works. With `network.allow` it also serves the proxy, and then ignores Ctrl-Z.
- **The session** is a fork of it, which applies the policy and execs the command.
- **The sweeper** is forked inside the sandbox before the command is execed. Seatbelt lets a process signal its own sandbox and nothing else, and two sessions are two sandboxes even with the same profile. So only the session's processes accept its signal.

When the command exits, the supervisor lists every process and the sweeper sends each SIGKILL. The supervisor repeats this until every process in the list refuses the signal. A process that vanished in between may have forked first, so that round does not count. After five seconds `run` gives up and exits 75, with the PIDs on stderr and in the end record. If the supervisor itself is killed, the sweeper ends the session.

Limits:

- The session can signal the sweeper, since they share a sandbox. The kernel reports every such signal to the supervisor, which kills the command at once. If the sweeper still runs, or was only stopped, it ends the rest of the session as usual. If it was killed, `run` exits 75 ("not listed"), and processes the session left may still run.
- If the supervisor is itself killed (SIGKILL) between such a signal and its reaction, or while the user has suspended it on a terminal, a session without its sweeper runs on.
- With `signals: self` the sweeper could signal nothing, so none is started and the command is execed in place. A run with `--join` still forks, so that a supervisor can write its end record; it ends nothing the session leaves. `check` and the start record list "ending processes the session leaves running" as not enforced.
- The sweeper cannot signal another user's process. Seatbelt refuses to exec setuid programs, so the session cannot start one (tests/macos.rs).
- zwinger refuses (exit 78) when the sandboxed process can still signal the supervisor, since a sweeper there would reach the user's other processes.

## Errors

A denied operation fails with `EPERM` (measured on the macOS 15 runner for open, create, connect and bind). On a case-insensitive volume a denial also holds for the path spelled in another case, including a denied path that does not exist yet (measured end to end; tests/macos.rs). The startup line says `seatbelt` where Linux names the Landlock ABI; the session gets `ZWINGER_PROFILE`. `zwinger explain` still answers with the Linux backend's rules.

Not covered: reading sysctls; the hard-link and policy-syntax caveats in DD-ZW-007; the network test runs on loopback only.
