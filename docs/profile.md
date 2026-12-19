# Profiles and commands

## Commands

```sh
zwinger init --list                  # the built-in presets and their variables
zwinger init --preset agent-macos --var repo=~/git/demo --var state=~/.agent \
  --var proxy_port=3128 --output ~/.config/zwinger/agent.yaml   # writes once, never overwrites
```

```sh
zwinger check profile.yaml           # everything run checks, without running; 78 with the reason
zwinger check profile.yaml --require read:~/.cargo --require write:~/git/demo
                                     # and these accesses are granted (1 if one is not)
zwinger explain profile.yaml PATH    # which grant allows PATH (or tcp:PORT), and why not
zwinger run profile.yaml -- AGENT    # Linux, macOS: confined exec; elsewhere: refused (exit 78)
```

```sh
zwinger run --preset tenant --var binary=/opt/t/bin/t -- /opt/t/bin/t   # a preset, no file
zwinger run diagnose.yaml --var workspace=~/git/demo -- AGENT          # a template file
zwinger check --preset agent-macos --var repo=~/git/demo --var state=~/.agent --var proxy_port=3128
```

A refusal exits 78 and never runs the command. The command can exit 78 itself, so a caller that must tell the two apart reads the `zwinger.event.v1` record (`confined` or `refused`, [telemetry](telemetry.md)), not the exit status. `run` returns only after every process the session started has exited (on macOS not with `signals: self`, [macOS](macos.md)); when one is still running five seconds after zwinger killed it, `run` exits 75 instead of the command's status (zwinger#120).

### Asserting what a session needs: `check --require`

`--require read:PATH` and `--require write:PATH` (repeatable, PATH absolute or `~/...`) answer from the plan `run` would enforce: PATH is resolved as the kernel resolves it, symlinks included, and the innermost rule covering it decides. Each answer names the rule, or that no grant covers it, and the resolved path when it differs, so a cache moved behind a symlink shows up as `read /home/me/.cargo (resolves to /data/me/.cargo): denied (no read or write grant covers it)`. Paths every session gets from the backend's base policy (system libraries, `/dev/null`) are not rules here and count as denied. A deployment gates on the exit status:

| exit | meaning |
|---|---|
| 0 | `run` would confine, and every `--require` is granted |
| 1 | `run` would confine, and a `--require` is not granted |
| 2 | usage error |
| 78 | `run` would refuse; the reason is on stderr, or in `refusal` |

`--format json` prints one JSON object on stdout whatever the outcome, schema `zwinger-check/1`: `schema`, `zwinger` (version), `profile` (path as given), `name`, `result` (`ok`, `unmet` or `refused`), `exit`, `refusal` (text or null), `summary` (the startup line `run` would print), `plan` (`read` and `write` grants with `field`, `stated` and `resolved`, and the `skipped` optional paths), `requires` (one object per `--require`: `access`, `path`, `resolved`, `allowed`, `reason`) and `notes` (warnings, such as sockets found in write trees). Fields are only added, never renamed, within one schema version.

### Variables: `--var`

A profile file or a preset may name `{{key}}` placeholders, and `run`, `check` and `init` fill them from `--var key=value`. A tool that embeds zwinger keeps one template and passes the workspace of each call. Every placeholder must be given, once, and a `--var` the profile does not name is refused. A placeholder may stand only:

- at the start of a path entry in `read`, `write`, `list`, `read_if_present`, `write_if_present`, `unix_socket_dirs`, `deny_read`, `deny_write`, `noexec` or `protect` (`"{{repo}}"`, `"{{repo}}/.cache"`);
- as a whole `network.allow` host (`"{{host}}"`);
- as a whole `network.allow_loopback_ports` port (`[{{port}}]`).

Anywhere else, keys included, the profile is refused. Placeholders in comments are ignored. The profile is parsed before the values go in, and each value becomes one string or number, so a value cannot add an entry or a key; values are also limited to letters, digits, space and `. _ - / ~ + @ :`. A path value is absolute or `~/...` with no `.` or `..` segment, a host is an exact name, and a port is 1 to 65535.

A variable fills a slot; it does not widen the profile. A granting entry that becomes `/` is refused. So is a `write`, `write_if_present`, `list` or `unix_socket_dirs` entry that is or holds the home directory, or holds a path the profile denies or protects without a placeholder (`~/.ssh`, say). Each entry is judged as written and as resolved through the symlinks that exist, so a link to `/` or to the home directory does not pass. Every refusal exits 78 before anything is confined. The event record carries the sha256 of the filled profile, so the record names what ran.

A preset given with `--preset NAME` is compiled into zwinger, so it is not checked as a file; the zwinger executable is checked as before.

## Profile

```yaml
name: demo
read: [/usr, /etc, /lib, /lib64]        # read + execute
read_if_present: [/opt]                # skipped when absent
list: [/]                              # list directory names only (see below)
write: [/home/me/git/demo, /tmp/demo, /dev/null]
deny_read: [/home/me/.ssh]             # carve-outs
deny_write: []
noexec: [/tmp/demo]                 # nothing executes from here
protect: [/home/me/git/demo/.git/hooks, /home/me/git/demo/.git/config]  # read-only inside a write tree
mach_lookup: [com.apple.server.bluetooth]  # macOS only
signals: sandbox            # or self: signals only to the session's own process

network:
  mode: none                 # none (default) or unfiltered (paths confined, network not)
  allow: []                  # exact host names, port 443, through a proxy run serves; empty = no egress
  allow_local_binding: false
  allow_loopback_ports: []   # macOS: TCP ports on this host to connect to under mode none
  unix_sockets: confined     # or unfiltered: AF_UNIX allowed and not confined

limits:                      # each optional; absent leaves the inherited limit
  open_files: 256            # RLIMIT_NOFILE, soft and hard
  file_size_mib: 1024        # RLIMIT_FSIZE, soft and hard
  processes: 512             # Linux, under a delegated cgroup (see Limits)
  memory_mib: 8192           # Linux: memory.max, no swap
```

Profiles are read by [rivet-yaml](https://github.com/pulseengine/rivet/tree/main/rivet-yaml), the YAML parser rivet uses for every artifact file. It refuses duplicate keys, tags and multi-document files, and reads `yes`/`on` as strings, so a YAML 1.1 boolean is refused rather than guessed. Before parsing, zwinger refuses a profile over 256 KiB, or one nested deeper than 64 levels, counting indentation, `- ` indicators and open brackets (exit 78), so no profile text can overflow the parser's stack. Real profiles nest three levels.

Nothing outside `read` and `write` is accessible. A `read` entry inside a `deny_read` tree is a stated exception (one public key in a secrets directory). A path may start with `~/`, the home directory of the user running zwinger, taken from the password database, not from `$HOME`. No other expansion happens: `$HOME`, `~user` and a bare `~`, which is YAML's null, are refused as not absolute. A `write` inside a denied tree, the same path both allowed and denied, a relative or `..` path, an unknown or duplicate key, a null name or a wildcard host is refused when the profile loads. A stated path that goes through a symlink inside a write tree is refused (exit 78), because the session could have made or replaced that link before this run resolved it; name the target instead. Links above every write tree are followed. A write grant to a file or device must name it directly, not through a symlink. On macOS a file write root can be written in place but not removed or replaced, so a program that saves it by renaming a new copy over it fails there. On macOS the node of each write root directory cannot be written, renamed or removed, so a root stays where the profile names it; on Linux that already holds, because no grant covers a root's parent. A `unix_socket_dirs` entry that overlaps a `deny_read` tree is refused.

## protect

`protect:` lists existing paths inside a write tree that the session may read but not write, rename, remove or hard-link out of. The typical entries are a repository's `.git/hooks` and `.git/config`, which your own unconfined `git` runs and reads after the session. Every directory between the write root and a protected path is pinned too: it cannot be renamed or removed, so the session cannot move `.git` aside and put its own in its place. Protect `.git/hooks` and `.git/config`, not the whole `.git`, or commits fail: a commit writes objects, refs and the index. Submodules have their own `.git/modules/*/hooks` and `config`; list those as well.

A path must exist, lie strictly inside a write tree, and not be reached through a symlink inside that tree; otherwise the profile is refused (exit 78). A profile is refused too when a protected tree already holds a way around the rule: a regular file with a second hard link, which stays writable through the other name, or a symlink that resolves into the write tree outside every protected path. Both backends protect paths, not inodes.

On macOS, Seatbelt enforces it. On Linux, zwinger creates a private user and mount namespace before it confines, with your uid and gid mapped to themselves. It bind-mounts each pinned directory onto itself, which makes renaming or removing it fail with `EBUSY`, and remounts each protected path read-only, so writes fail with `EROFS` and links out of it with `EXDEV`. Landlock then forbids the session any change to mounts. The mounts exist only in the session's namespace; files on disk are unchanged. Inside the namespace, files owned by other users show as owned by `nobody`. A host that forbids unprivileged user namespaces (`user.max_user_namespaces` = 0, `kernel.unprivileged_userns_clone` = 0, or Ubuntu's `kernel.apparmor_restrict_unprivileged_userns` = 1) refuses a profile with `protect:` (exit 78); `zwinger check` tries the namespace in a child process to tell.

## Host names (Linux)

`network.allow` lists exact host names the session may reach on port 443. On Linux, `zwinger run` starts a proxy outside the session that allows those names alone, and runs the session in its own network namespace whose only route is that proxy. docs/linux.md ("Host names") says how, and docs/proxy.md what the proxy refuses. It needs unprivileged user namespaces and events turned on, and is refused with `unix_sockets: unfiltered`. At most 64 hosts, 8192 bytes of names in total. On macOS, `zwinger run` starts the same proxy outside the session on an unused 127.0.0.1 port, and Seatbelt lets the session connect to that port and nothing else (docs/proxy.md). It needs events turned on, for the proxy's audit log, and is refused with `unix_sockets: unfiltered`. Seatbelt matches the port on any of this host's addresses, not only 127.0.0.1; the proxy listens on 127.0.0.1 only. The proxy itself is not confined on macOS (on Linux it is).

## Loopback ports (macOS)

Under `mode: none`, `allow_loopback_ports` lets the session connect to the listed TCP ports on this host and nowhere else. Seatbelt matches this host by its own addresses, not only 127.0.0.1 and ::1, so a service that listens on all interfaces is reachable on its port. Bind such a proxy to 127.0.0.1. Other hosts are refused on every port, listed or not. A typical use is a network proxy that runs outside the session, listens on a fixed port and allows only the domains you name. The session reaches it through `HTTPS_PROXY` and `HTTP_PROXY` (with `NO_PROXY=127.0.0.1,localhost`). A program that ignores those variables gets no network, which is the fail-closed outcome.

On Linux a profile with `allow_loopback_ports` is refused (exit 78): Landlock filters ports, not addresses, so it would allow the port on every host.

## Listing without reading

`list` names directories the session may list, with no file in them becoming readable. It is for programs that check, before they start, that they can list their root and every directory above it, as the GitHub Actions runner does. On Linux, Landlock's listing right covers a directory and every directory beneath it, and on macOS the rule matches the same tree. So `list: [/]` lets the session list directory names anywhere its Unix permissions allow. Each entry must be a directory, and an entry that overlaps a `deny_read` tree, containing it or lying inside it, is refused, because a listing would show the names `deny_read` hides.

## Presets

`zwinger init` writes a profile from a preset compiled into zwinger: `agent-macos`, `agent-linux`, `github-runner` and `tenant`. It fills each `{{name}}` from `--var name=value` under the rules of "Variables" above, so a value cannot add a grant or widen one. The written text keeps the preset's comments, and it must parse to the same profile as the checked rendering. The result must parse as a profile before anything is written, and `--output` never overwrites a file. Each preset's header says what it confines and what it does not.

## Signals

`signals: sandbox` (the default) leaves signals to the backend: Seatbelt allows them within the same sandbox, and Landlock scopes them to the session from ABI 6 (Linux 6.12) and not at all below it. `signals: self` allows signals only to the session's own process, on every ABI. On Linux a seccomp rule compares the target of `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo` and `rt_tgsigqueueinfo` with the PID zwinger had when it confined, which the command keeps across exec, and refuses `pidfd_send_signal`. It also refuses the calls that make the kernel signal another process later: `fcntl` with `F_SETOWN`, `F_SETOWN_EX` or `F_SETSIG` (the owner of SIGIO and SIGURG, and which signal that is), and `ioctl` with `FIOSETOWN`, `SIOCSPGRP` or `TIOCSIG`. Each fails with EPERM. A process the session forks keeps the filter with the session's PID, so it can signal nothing, itself included. If the session exits first and the kernel reuses its PID, below ABI 6 that process can signal the PID's new holder; from ABI 6 Landlock's scoping refuses it. A host runtime closes that by ending the session's descendants with it (a process group or a cgroup). On macOS Seatbelt allows signals whose target is the signalling process, and measured on the macOS runner that also matches its own children: signal 0 and SIGTERM to a forked child both succeed. zwinger reports this in the startup line and the event record as not enforced ("signals to the process's own children"); signals to any other process are refused. Whether Seatbelt applies that rule to SIGIO from an `F_SETOWN` owner is not measured. The `tenant` preset sets it: one process a host runtime starts per tenant, with its own binary, the shared libraries, no network and its own signals.

## Limits

`limits.open_files` and `limits.file_size_mib` set RLIMIT_NOFILE and RLIMIT_FSIZE, soft and hard, before exec, so the command cannot raise them again. Where the inherited hard limit is already lower, it is kept. A write past `file_size_mib` fails with EFBIG or ends the writer with SIGXFSZ. A value of 0 is refused when the profile loads.

`limits.processes` and `limits.memory_mib` need a cgroup v2 subtree of the session's own, so on Linux zwinger must run in a cgroup delegated to it: writable by the user, holding no other process, with the memory and pids controllers. `systemd-run --user --scope -p Delegate=yes zwinger run PROFILE -- CMD` makes one. zwinger then moves into a `supervisor` leaf, puts the session in a `session` cgroup with `memory.max` (and `memory.swap.max` 0, so a session over its memory is killed rather than swapped) and `pids.max`, and waits outside it. When the session exits, zwinger prints its memory peak, OOM kills and process peak, ends whatever the session left running, and writes an end record beside the start event (docs/telemetry.md). Under a delegated scope this happens for every session, with or without limits. Without one, a profile that sets either limit is refused (exit 78), and one that sets neither runs as before, unmeasured. Limits together with `network.allow` are refused for now. A write grant that reaches `/sys/fs/cgroup` is refused, because the session could raise its own limits there. On macOS both stay refused: setrlimit refuses RLIMIT_AS and RLIMIT_DATA with EINVAL (measured with `ulimit -v` and `ulimit -d`), and RLIMIT_NPROC counts every process of the user.

## Per-session temporary directory

`session_tmp: true` makes `run` create a fresh private directory outside every write grant, in the same place as the socket directory, grant it, and set `TMPDIR` to it. Files the session puts in temp are then not in `/tmp` or the user's `$TMPDIR`, where unconfined processes of the same user would read them. The agent presets set it.

## Links in stated paths

Every run resolves the profile's paths again. zwinger always refuses a path that goes through a symlink inside one of the session's own write trees. `trusted_links: true` goes further: it refuses a path through any symlink that somebody other than root could have made, that is, one whose directory, or a directory above it, is not owned by root or is writable by group or others. Links such as `/tmp` and `/etc` on macOS or `/bin` on Linux are root's and are followed.

An access control list that allows anything counts as writable too. The paths are checked once more when the plan is complete, against the paths the sandbox will use, so state each path with the upper and lower case it has on disk.

It is on by default when root owns the profile file, and off otherwise. A root-owned profile that names, say, a home directory through a user's link is refused (exit 78) with the link named: state the target, or set `trusted_links: false`. The agent presets take `cargo_home` and `rustup_home` for toolchains that live elsewhere.

## What the session receives

The command zwinger runs gets three environment variables:

- `ZWINGER_PROFILE`: the profile's name;
- `ZWINGER_ABI`: the Landlock ABI in use (Linux only);
- `ZWINGER_GRANTS`: the plan zwinger enforces, as JSON with schema `zwinger.grants.v1`. It holds the resolved `read` and `write` grants, `deny_read`, `deny_write` and `noexec`, and `exec`, which stays empty until profiles get an exec allowlist. Every path is absolute.

```json
{"schema":"zwinger.grants.v1","read":["/usr","/home/me/repo"],"write":["/home/me/repo/target"],
 "deny_read":["/home/me/repo/.env"],"deny_write":[],"noexec":[],"exec":[]}
```

`ZWINGER_GRANTS` is information for the command. A capability shell such as kapsel maps it to its preopened directories, and an agent can use it to explain a denial. The kernel sandbox enforces the same plan whether or not the command reads it. If a resolved path is not valid UTF-8, JSON can't carry it, so zwinger refuses to run (exit 78).

## Where the profile and zwinger may live

`check` and `run` refuse (exit 78) when the profile file or the zwinger executable lies inside a write grant, whether by its path or through a symlink. They also refuse zwinger started through a symlink or a PATH directory inside a write grant, and a profile file with more than one hard link. The profile is read once, so the file checked is the file parsed. The next run reads both again with your full authority, so the session must not be able to change them. Keep profiles in a directory the session can only read, for example `/etc/zwinger`, and install zwinger outside every write grant, for example `/usr/local/bin`. A runner's `.cargo/bin` is not such a place if the runner grants write on its `.cargo`.

## Environment variables zwinger removes

Before it execs the command, zwinger removes variables that make a program load or run code it wasn't asked to. A profile keeps any of them by naming it:

```yaml
env_keep: [GIT_SSH_COMMAND]
```

- Dynamic loader: `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, and every `DYLD_*` variable.
- Shell startup files and hooks: `BASH_ENV`, `ENV`, `ZDOTDIR`, `PROMPT_COMMAND`.
- Build and VCS wrappers: `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER`, `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_EXEC_PATH`, `GIT_ASKPASS`, `SSH_ASKPASS`.

The startup line names what was removed (`; environment removed: BASH_ENV, LD_PRELOAD`). An `env_keep` entry that isn't on the list keeps nothing, so it's refused as a likely typo.

This keeps the session from inheriting these settings from the shell that started zwinger. It does not stop the agent from setting them for the processes it starts. Those processes stay confined by the kernel sandbox, and a capability shell such as kapsel applies its own allowlist to the native tools it runs.

## UNIX sockets

On Linux this needs Landlock ABI 9. Below it, `confined` refuses `socket(AF_UNIX)` and datagram socketpairs with EACCES, and the startup line says so: `unix sockets: refused (path rules need Landlock ABI 9; this kernel: 4)`. `unix_sockets: unfiltered` allows every UNIX socket the user can reach, and the startup line says `unrestricted`. On Linux zwinger refuses `unfiltered` when the user has a runtime directory (`/run/user/<uid>` exists), where a systemd manager runs or can start, because `systemd-run --user` would start a process outside the sandbox. The check runs once before confining; a manager that starts later (a login, or lingering enabled by an administrator) is not seen until a mount namespace can hide the directory (#61). Everything else the user can reach (docker, an ssh-agent, the system bus) is the host's to keep out of reach.

While `unix_sockets` is `confined`, the session may create sockets in its write trees but connect only to sockets in two places:
- the per-session socket directory zwinger creates before confining, passed as `ZWINGER_SOCKET_DIR`, where the session's own processes can meet;
- the directories the profile lists:

  ```yaml
  unix_socket_dirs: [/home/me/.cache/bazel]   # e.g. a build server's own socket directory
  ```

A socket elsewhere, including one inside a write tree, may belong to a server outside the session, so connecting to it fails. On Linux this uses Landlock's UNIX-connect right (ABI 9); below ABI 9, `socket(AF_UNIX)` and datagram socketpairs are refused. On macOS it uses Seatbelt's outbound rules. `zwinger check` lists sockets that already exist in write trees, searching three levels deep.

Verification status: the macOS end-to-end tests cover this rule fully. On Linux it needs Landlock ABI 9, and no CI kernel is at ABI 9 yet, so the Linux connect restriction is verified only on macOS until a CI job on an ABI 9 kernel runs its test (#41). On a kernel at ABI 9 or later the restriction is enforced; below ABI 9, `socket(AF_UNIX)` and datagram socketpairs are refused.

The per-session directory is created outside every write grant, the first of `$XDG_RUNTIME_DIR`, the temp directory, `/tmp` and `/var/tmp` that no write grant covers, and nothing can be hard-linked into it. On Linux nothing can be renamed into it either, so the only sockets in it are ones the session bound there, not a foreign socket moved in from a write tree. On macOS the session can create only sockets there, but Seatbelt treats renaming a socket in like creating one, so a socket already in a write tree can be moved in and connected to. On macOS, keep other servers' sockets out of write trees; `zwinger check` lists the ones it finds. A directory you list in `unix_socket_dirs` that lies inside a write tree doesn't have that protection: the session could move another socket into it. List only directories that hold the sockets you mean, and prefer ones outside write trees.
