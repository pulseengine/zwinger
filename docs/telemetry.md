# Reporting to warte

Every `zwinger run` writes one YAML event (schema `zwinger.event.v1`, file `<nanos>-<pid>.yaml`) for warte's probe to collect and ship (pulseengine/warte#223). zwinger writes it with rivet-yaml, which quotes any string that would read as another type; readers should parse YAML 1.2. The event holds:
- the profile name and sha256;
- `confined` or `refused`, and for a refusal its category (`profile`, `path`, `carve-out`, `noexec`, `network`, `kernel`, `backend`);
- the Landlock ABI, network mode and not-enforced list;
- grant counts;
- `nested_events`, the name of the directory where zwinger runs inside the session write their events (below), when there is one.

Paths, arguments and command lines are not written. zwinger opens the file before confining, so the session needs no grant for the events directory. When a write grant covers the events directory, zwinger writes no event and says so on stderr, because the session could forge or delete events there. A failure to write an event is reported on stderr and changes nothing else.

The directory is `ZWINGER_EVENTS_DIR` if set (empty turns events off), else `$XDG_STATE_HOME/warte/zwinger`, else `~/.local/state/warte/zwinger`. A systemd unit that runs as a service user sets `ZWINGER_EVENTS_DIR` to the directory the probe reads.

## Runs inside a session

A `zwinger run` inside a session cannot reach the outer events directory, by design. So before confining, the outer run creates `<nanos>-<pid>.nested/` beside its start record (mode 0700), grants the session write to that directory alone, and sets `ZWINGER_EVENTS_DIR` to it for the session. The inner run writes its events there unchanged, and the outer record names the directory in `nested_events` (zwinger#128). Records in it are written from inside the session: they show what the session left there, and the session can forge or remove them. The outer records stay out of its reach. A probe that ships nested records should mark them as reported from inside the session.

## The end record

On Linux without `network.allow`, zwinger's supervisor waits for the session, kills and reaps every process it left (zwinger#120), and, for a session with a cgroup or one that left a process running, writes `<nanos>-<pid>-end.yaml` beside the start event: schema `zwinger.session-end.v1` (warte#223, option A for the end record). It is created new, mode 0600, in one write, by the supervisor outside the session's cgroup and outside every write grant. Fields:

| Field | Meaning |
|---|---|
| `start` | the start event's file stem, `<nanos>-<pid>`, to join on |
| `profile` | the profile's name |
| `duration_s` | whole seconds from fork to the session's exit |
| `exit_code` | when the session exited |
| `signal` | when a signal ended it; an out-of-memory kill is 9 with `oom_kills` of 1 or more |
| `memory_peak_bytes` | memory.peak (Linux 5.19 and later); left out without a cgroup, as are the other counters |
| `oom_kills` | `oom_kill` from memory.events |
| `pids_peak` | pids.peak (Linux 6.1 and later) |
| `left_running` | `true` when a process of the session was still live as the record was written: cgroup.kill had not emptied the cgroup within one second, or a process the supervisor adopted (on macOS: one the sweeper signalled) had not died within five (a process in uninterruptible sleep dies only when it wakes). The process stays confined, a cgroup is kept, and `run` exits 75. Left out otherwise |
| `left_pids` | The PIDs still running when the record was written, as far as zwinger could list them (the kept cgroup's `cgroup.procs`, or the supervisor's children), so an operator can find them before trusting what the session wrote. Left out when empty |

A counter the kernel does not offer is left out, never written as 0. A run with a start event and no end record ended without a supervisor that could write one: unmeasured, refused, or the supervisor was killed.
