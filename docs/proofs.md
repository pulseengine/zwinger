# Proofs

`cargo kani` checks the seccomp filter and the backend's decisions on the shipped code (`src/linux.rs`, `mod proofs`, CI jobs "Kani proofs" and "Kani proofs (path ancestors)", the second for `ancestors_of_a_path_are_nested` alone):

- for x86_64, aarch64 and riscv64 in every socket mode, the filter's verdict equals its specification for every syscall number and argument, and the program is well formed;
- from any kernel ABI and network mode, `socket(2)` is allowed exactly as REQ-ZW-005, REQ-ZW-006 and REQ-ZW-009 state;
- for every ABI, the backend never opens a channel the profile did not state and never asks Landlock for a right the kernel lacks.
- if the carve-out rules accept a profile, every path beneath a `deny_read` or `deny_write` stays uncovered by the grants Landlock receives, except a read exception stated inside that `deny_read` (stated and resolved paths vary independently, so symlink aliasing is included).
- if the noexec rule accepts a profile, no grant covering a path beneath a `noexec` tree keeps the execute right.

Twelve planted bugs must each be rejected, so a proof that stopped looking fails the job. The trusted base is the classic-BPF model in `bpf_run`, the shared syscall constants, `within` (checked exhaustively against `Path::starts_with` by unit test) and Kani/CBMC; `tests/linux.rs` runs the same filter in real kernels.

`cargo verus verify` proves the path rules for paths of **any length** (`src/pathrules.rs`, CI job "Verus proofs"). Kani's carve-out and noexec harnesses cover paths of up to 4 bytes. The code inside `verus!` is the shipped code: a normal build erases the proofs, and `within` and the linux checkers call it. Verus proves:

- `within` computes its specification for all byte strings;
- two ancestors of a path are nested, and `within` is transitive;
- if the carve-out checker accepts a profile, every path beneath a `deny_read` or `deny_write` stays uncovered except by a stated read exception;
- if the noexec checker accepts, every grant covering a path beneath a `noexec` tree has lost execute.

Three planted bugs must each fail verification. Kani (CBMC) and Verus (Z3) check the same functions, so a gap in one solver is not shared by the other.

## The supervised session's lifecycle

`tests/session_model.rs` checks a model of a measured session (DD-ZW-038) with [Stateright](https://github.com/stateright/stateright), in every interleaving of the supervisor, the session, the kernel killing the session at any point, a process the command leaves behind (in the cgroup, or out of the process group with `setsid`), sessions with and without a cgroup, runs with and without join keys, and the supervisor killed with SIGKILL. In each reachable state (467 without join keys, 465 with them):

- at most one end record is written;
- the end record is written only after the counters are read;
- no end record exists without its start record;
- the command runs only confined, and inside its cgroup when it has one;
- nothing of the session is live once its end record is written, unless the record says `left_running`;
- a dead supervisor writes no end record;
- a run with join keys has its end record when its supervisor leaves;
- the supervisor leaves only when nothing of the session runs, or exits 75 to say it could not end it (zwinger#120).

Eight planted bugs must each be found: the end record before the counters, a second write, exec before the cgroup join, an end record from the session, `left_running` left out, a fork without `PR_SET_CHILD_SUBREAPER` (an orphan goes to init), a supervisor that leaves without reaping, and a run with join keys that gets no end record. Three cases must be reachable; the third is a process left by a session without a cgroup, ended by the reaper alone. A session killed before it writes its start record leaves that file empty, and its end record still names it. `end_cgroup` waits one second for the cgroup to empty, so a process in uninterruptible sleep can outlive the end record; the record then says `left_running: true`, and the cgroup is kept.

`left_running` is tested through `linux::still_populated`, the wait `end_cgroup` uses, with a cgroup that never empties. A frozen cgroup cannot stand in for a stuck process on a runner: cgroup v2 lets a fatal signal kill a frozen process, and `a_frozen_session_cgroup_still_empties_so_freezing_cannot_stand_in_for_a_stuck_process` checks that on the CI kernels.

The model is written by hand, so it can drift from the code. `linux::SESSION_STEPS` names the lifecycle steps in the order `main.rs` takes them; the model has one action per step, and `the_model_takes_every_step_main_rs_takes` fails when `main.rs` calls a lifecycle function that is neither a step nor listed as a non-step, or when the model never takes a step. Where the code decides with a pure function, the model calls it (`events::end_path`, `linux::keyed`, `linux::still_populated`, `Outcome::code`). Each step's effect on the state is still hand-written and must be reviewed with any change to that step.

Cost: Stateright is a dev-dependency only. It adds 42 crates to `Cargo.lock`, 5.9 s of the 28.9 s cold debug compile of the test, and the check runs in 0.02 s.
