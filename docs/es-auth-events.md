# Endpoint Security AUTH events: one disposition each

The v0.3 macOS backend (REQ-ZW-064 to REQ-ZW-071) confines a session through an Endpoint Security
descendants client. Seatbelt starts from `(deny default)`; an Endpoint Security client decides only
the events it subscribes to, and everything else is allowed. So every AUTH event the SDK defines
gets exactly one disposition here, and `tests/es_events.rs` fails when an event in the macOS SDK's
`EndpointSecurity/ESTypes.h` has no row, or a row names an event the header does not define. On
an SDK older than the descendants client (macOS 27), rows for events newer than that SDK are not
checked; every event it does define still needs a row.

Dispositions:

- `subscribed`: the client answers it from the plan, by the rule given.
- `always-deny`: the client answers it, and always with deny.
- `not-subscribed`: the client does not see it. The reason says why. `regression: yes` means
  Seatbelt denies something here that the Endpoint Security backend allows; each such row is
  listed in the run's `not_enforced`.

Read rules: allowed under read or write grants and the base (macos::BASE), denied in deny_read.
Metadata rules: allowed everywhere except inside deny_read, as Seatbelt's
`file-read-metadata`. Write rules: allowed under write grants, denied in deny_write and deny_read
and on protect paths. A relocating event (rename, link, clone, copyfile, exchangedata) also
follows the ancestor rule of REQ-ZW-064. Tree rule: allowed only when the target process is in
the session's tree, as Seatbelt's `(target same-sandbox)`.

Results that allow are answered with cache false (REQ-ZW-064).

| Event | Disposition | Rule or reason | Planted violation (control) |
|---|---|---|---|
| AUTH_BOOTSTRAP_CHECK_IN | always-deny | a session registers no Mach service; Seatbelt has no `mach-register` allow | register a service (look up a base service) |
| AUTH_BOOTSTRAP_LOOK_UP | subscribed | REQ-ZW-067 allowlist | look up a service off the list (a listed one) |
| AUTH_CHDIR | subscribed | metadata rules | chdir into deny_read (chdir into a granted dir) |
| AUTH_CHROOT | always-deny | not needed by a session; root-only | chroot (none: always denied) |
| AUTH_CLONE | subscribed | read rules on the source, write rules on the target, ancestor rule | clone a deny_read file into a write grant (clone a granted file) |
| AUTH_COPYFILE | subscribed | as clone | copyfile out of deny_read (a granted file) |
| AUTH_CREATE | subscribed | write rules | create in deny_write (create in a write grant) |
| AUTH_DELETEEXTATTR | subscribed | write rules | remove an xattr in deny_write (in a write grant) |
| AUTH_EXCHANGEDATA | subscribed | write rules on both files, ancestor rule | exchangedata with a deny_write file (two granted files) |
| AUTH_EXEC | subscribed | exec rules: deny_read and noexec trees refused; a set-id target is killed by the kernel with no exec event (REQ-ZW-068) | exec from noexec (exec from a granted dir) |
| AUTH_FCNTL | not-subscribed | acts on a descriptor the process already holds; Seatbelt does not restrict fcntl. regression: no | - |
| AUTH_FILE_PROVIDER_MATERIALIZE | subscribed | write rules on the target | materialize into deny_write (into a write grant) |
| AUTH_FILE_PROVIDER_UPDATE | subscribed | write rules on the target | update in deny_write (in a write grant) |
| AUTH_FSGETPATH | subscribed | metadata rules | fsgetpath of a file in deny_read (of a granted file) |
| AUTH_GETATTRLIST | not-subscribed | metadata; stat has no event at all, so subscribing getattrlist alone would not hide metadata inside deny_read. regression: yes, Seatbelt hides metadata inside deny_read | - |
| AUTH_GETEXTATTR | subscribed | read rules | read an xattr in deny_read (in a read grant) |
| AUTH_GET_TASK | subscribed | tree rule | task_for_pid of a process outside the tree (of a session child) |
| AUTH_GET_TASK_READ | subscribed | tree rule | task_read_for_pid outside the tree (of a session child) |
| AUTH_IOKIT_OPEN | always-deny | Seatbelt has no `iokit-open` allow | IOServiceOpen (none: always denied) |
| AUTH_KEXTLOAD | always-deny | never part of a session | kextload (none: always denied) |
| AUTH_LINK | subscribed | read rules on the source, write rules on the target, ancestor rule | link a deny_read file into a write grant (link a granted file) |
| AUTH_LISTEXTATTR | subscribed | read rules | list xattrs in deny_read (in a read grant) |
| AUTH_MMAP | subscribed | a mapping with PROT_EXEC follows the exec rules (Seatbelt's `file-map-executable`); any mapping of a file in deny_read is refused, which covers descriptors passed in | dlopen of a readable library in noexec (one in a read grant) |
| AUTH_MOUNT | always-deny | never part of a session | mount (none: always denied) |
| AUTH_MPROTECT | not-subscribed | the event carries no file, so there is nothing to decide by, and refusing every executable mprotect breaks JIT runtimes. Seatbelt does not restrict mprotect either. A process that can read a library's bytes can map them executable this way under both backends, so noexec is not a boundary against code the session can read. regression: no | - |
| AUTH_OPEN | subscribed | read rules for FREAD, write rules for FWRITE | open in deny_read (open in a read grant) |
| AUTH_PROC_CHECK | subscribed | tree rule | proc_pidinfo of a process outside the tree (of a session child) |
| AUTH_PROC_SUSPEND_RESUME | subscribed | tree rule; the supervisor is outside the tree (REQ-ZW-065) | suspend the supervisor (suspend a session child) |
| AUTH_READDIR | subscribed | read rules | list deny_read (list a read grant) |
| AUTH_READLINK | subscribed | metadata rules | readlink in deny_read (readlink in a grant) |
| AUTH_REMOUNT | always-deny | never part of a session | remount (none: always denied) |
| AUTH_RENAME | subscribed | write rules on source and target, ancestor rule | rename an ancestor of deny_read (rename a granted file) |
| AUTH_SEARCHFS | always-deny | searches a whole volume's catalog, past every path rule | searchfs (none: always denied) |
| AUTH_SETACL | subscribed | write rules | set an ACL in deny_write (in a write grant) |
| AUTH_SETATTRLIST | subscribed | write rules | setattrlist in deny_write (in a write grant) |
| AUTH_SETEXTATTR | subscribed | write rules | set an xattr in deny_write (in a write grant) |
| AUTH_SETFLAGS | subscribed | write rules | chflags in deny_write (in a write grant) |
| AUTH_SETMODE | subscribed | write rules | chmod in deny_write (in a write grant) |
| AUTH_SETOWNER | subscribed | write rules | chown in deny_write (in a write grant) |
| AUTH_SETTIME | always-deny | never part of a session; root-only | settimeofday (none: always denied) |
| AUTH_SIGNAL | subscribed | tree rule; the supervisor is outside the tree (REQ-ZW-065) | kill a process outside the tree (kill a session child) |
| AUTH_TRUNCATE | subscribed | write rules | truncate in deny_write (in a write grant) |
| AUTH_UIPC_BIND | subscribed | REQ-ZW-066 | bind outside the socket dirs (bind in the session socket dir) |
| AUTH_UIPC_CONNECT | subscribed | REQ-ZW-066 | connect outside the socket dirs (connect in the session socket dir) |
| AUTH_UNLINK | subscribed | write rules | unlink in deny_write (in a write grant) |
| AUTH_UTIMES | subscribed | write rules | utimes in deny_write (in a write grant) |
| AUTH_XPC_CONNECT | subscribed | service_name from the REQ-ZW-067 allowlist; service_domain_type is logged with it | connect to a service off the list (a listed one) |

## Seatbelt controls with no Endpoint Security event

These have no AUTH event, so the Endpoint Security backend cannot enforce them. Each is a
regression against Seatbelt and is listed in the run's `not_enforced`.

| Control | What Seatbelt denies today |
|---|---|
| ioctl | every ioctl but terminal ones, and TIOCSTI on the terminal: under Endpoint Security the session can push input into the caller's terminal unless it runs on a pseudo-terminal the supervisor owns |
| POSIX shared memory | every name but `apple.shm.notification_center` |
| System V IPC | all of it |
| sysctl writes | all of them |
| socket creation | every domain the profile does not need (AF_SYSTEM, AF_ROUTE, kernel control) |
| IP sockets | network.mode none and network.allow (REQ-ZW-070) |
| metadata inside deny_read | stat and getattrlist (see AUTH_GETATTRLIST) |
| descriptors passed in | a descriptor inherited, received over a UNIX socket or from an allowed XPC service was opened outside the client's view; only its executable mapping and reads through mmap are decided |
