//! A model of the measured session's lifecycle (DD-ZW-038, REQ-ZW-058), checked exhaustively
//! with Stateright.
//!
//! Two processes take the steps in `zwinger::linux::SESSION_STEPS`: the supervisor (before the
//! fork, the only process) and the session it forks. The kernel and the world act too: the
//! session can be killed at any point (OOM, or a signal), the command can leave a process
//! behind in the cgroup, and the supervisor can be killed with SIGKILL, which it cannot
//! ignore. Every interleaving of these is explored, and each property below must hold in every
//! reachable state.
//!
//! The model is written by hand from src/main.rs and src/linux.rs, so it can drift from them.
//! Two things limit that. `the_model_takes_every_step_main_rs_takes` fails when main.rs calls a
//! lifecycle function that neither `SESSION_STEPS` nor the list of non-steps here names, or
//! when the model never takes a listed step. And where the code decides something with a pure
//! function, the model calls that function: `events::end_path` names the end record,
//! `linux::keyed` reads `populated` from cgroup.events, and `Outcome::code` is the exit status.
//! What remains hand-written is each step's effect on the state; review it against the code
//! whenever a step changes.
//!
//! Each property has a planted bug that breaks it (`Bug`), and a test that the checker finds
//! the bug. A property no plant can break would pass without checking anything.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::path::Path;

use stateright::{Checker, Model, Property};
use zwinger::linux::{Outcome, SESSION_STEPS, keyed};

/// The start record's file name; any name `Pending::create` makes has this shape.
const START: &str = "1700000000000000000-4242.yaml";
/// The exit status of a refused session (`EXIT_REFUSED`).
const REFUSED: Outcome = Outcome::Exited(78);
/// SIGKILL: the OOM killer, PR_SET_PDEATHSIG, cgroup.kill, or anyone with the right.
const KILLED: Outcome = Outcome::Signalled(9);

/// A planted bug, for the controls. `None` is the code as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bug {
    None,
    /// The supervisor writes the end record before it reads the counters.
    EndBeforeCounters,
    /// The end record is written twice and opened without `create_new`, so both land.
    DoubleWrite,
    /// The session confines and execs without joining its cgroup.
    ExecBeforeJoin,
    /// The session writes the end record itself when its supervisor dies.
    EndFromSession,
}

struct Lifecycle {
    bug: Bug,
    /// Whether cgroup.kill can fail to empty the cgroup within `end_cgroup`'s wait (a process
    /// in uninterruptible sleep does not die until it wakes).
    slow_kill: bool,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Start {
    /// `events::begin` failed, or events are off: no start record, and so no end record path.
    Absent,
    /// Created by the supervisor, not yet written.
    Empty,
    Written,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Session {
    NotForked,
    Forked,
    Joined,
    Confined,
    /// The command runs.
    Running,
    /// Exited or killed, not yet reaped.
    Gone(Outcome),
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum Supervisor {
    /// Before the fork.
    Main,
    Watching,
    /// `wait_outcome` returned; `None` is its error.
    Waited(Option<Outcome>),
    /// `end_cgroup` returned.
    Measured(Option<Outcome>),
    /// Left with this status.
    Exited(i32),
    /// Killed with SIGKILL.
    Dead,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct State {
    begun: bool,
    start: Start,
    /// The cgroup directory exists.
    cgroup: bool,
    session: Session,
    in_cgroup: bool,
    confined: bool,
    /// A process the command left behind, in the session's cgroup.
    stray: bool,
    supervisor: Supervisor,
    counters_read: bool,
    /// End records written, and what held when the first was.
    ends: u8,
    end_name: Option<String>,
    end_before_counters: bool,
    end_with_live: bool,
    end_without_supervisor: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Action {
    Begin(bool),
    SessionCgroup(bool),
    ForkSession(bool),
    JoinCgroup(bool),
    Confine(bool),
    WriteStart,
    Exec,
    WaitOutcome(bool),
    EndCgroup { emptied: bool },
    WriteEnd,
    // Not steps: what the kernel and the world do.
    CommandExits,
    CommandLeavesAProcess,
    StrayExits,
    SessionKilled,
    SupervisorKilled,
}

impl Action {
    /// The `SESSION_STEPS` entry this action models, or `None` for the world's actions.
    fn step(&self) -> Option<&'static str> {
        match self {
            Action::Begin(_) => Some("events::begin"),
            Action::SessionCgroup(_) => Some("zwinger::linux::session_cgroup"),
            Action::ForkSession(_) => Some("zwinger::linux::fork_session"),
            Action::JoinCgroup(_) => Some("zwinger::linux::join_cgroup"),
            Action::Confine(_) => Some("zwinger::linux::confine"),
            Action::WriteStart => Some("events::end"),
            Action::Exec => Some(".exec"),
            Action::WaitOutcome(_) => Some("zwinger::linux::wait_outcome"),
            Action::EndCgroup { .. } => Some("zwinger::linux::end_cgroup"),
            Action::WriteEnd => Some("events::write_end"),
            Action::CommandExits
            | Action::CommandLeavesAProcess
            | Action::StrayExits
            | Action::SessionKilled
            | Action::SupervisorKilled => None,
        }
    }
}

fn alive(s: Session) -> bool {
    matches!(
        s,
        Session::Forked | Session::Joined | Session::Confined | Session::Running
    )
}

/// The supervisor leaves (or dies): PR_SET_PDEATHSIG kills the session, not what it left
/// behind.
fn supervisor_gone(s: &mut State, now: Supervisor) {
    s.supervisor = now;
    if alive(s.session) {
        s.session = Session::Gone(KILLED);
    }
}

/// The session refuses: it writes the start record as refused and exits 78.
fn refuse(s: &mut State) {
    if s.start == Start::Empty {
        s.start = Start::Written;
    }
    s.session = Session::Gone(REFUSED);
}

impl Lifecycle {
    fn write_end(&self, s: &mut State) {
        // main.rs names the end record from the start record's path, before the fork.
        let Some(name) = (s.start != Start::Absent)
            .then(|| zwinger::events::end_path(Path::new(START)))
            .flatten()
        else {
            return;
        };
        if s.ends > 0 && self.bug != Bug::DoubleWrite {
            return; // create_new: the second open fails and is reported
        }
        if s.ends == 0 {
            s.end_name = name.file_name().and_then(|n| n.to_str()).map(String::from);
            s.end_before_counters = !s.counters_read;
            s.end_with_live = alive(s.session) || s.stray;
            s.end_without_supervisor = matches!(s.supervisor, Supervisor::Dead);
        }
        s.ends += 1;
    }
}

impl Model for Lifecycle {
    type State = State;
    type Action = Action;

    fn init_states(&self) -> Vec<State> {
        vec![State {
            begun: false,
            start: Start::Absent,
            cgroup: false,
            session: Session::NotForked,
            in_cgroup: false,
            confined: false,
            stray: false,
            supervisor: Supervisor::Main,
            counters_read: false,
            ends: 0,
            end_name: None,
            end_before_counters: false,
            end_with_live: false,
            end_without_supervisor: false,
        }]
    }

    fn actions(&self, s: &State, out: &mut Vec<Action>) {
        use Action::*;
        let main = s.supervisor == Supervisor::Main;
        // The supervisor before the fork: one step after another, each can fail.
        if main && !s.begun {
            out.extend([Begin(true), Begin(false)]);
        }
        if main && s.begun && !s.cgroup {
            out.extend([SessionCgroup(true), SessionCgroup(false)]);
        }
        if main && s.cgroup && s.session == Session::NotForked {
            out.extend([ForkSession(true), ForkSession(false)]);
        }
        // The session.
        match s.session {
            Session::Forked => {
                out.extend([JoinCgroup(true), JoinCgroup(false)]);
                if self.bug == Bug::ExecBeforeJoin {
                    out.push(Confine(true));
                }
            }
            Session::Joined => out.extend([Confine(true), Confine(false)]),
            Session::Confined if s.start == Start::Empty => out.push(WriteStart),
            Session::Confined => out.push(Exec),
            Session::Running => out.extend([CommandExits, CommandLeavesAProcess]),
            _ => {}
        }
        if alive(s.session) {
            out.push(SessionKilled);
        }
        if s.stray {
            out.push(StrayExits);
        }
        // The supervisor after the fork.
        match s.supervisor {
            Supervisor::Watching => {
                if let Session::Gone(_) = s.session {
                    out.push(WaitOutcome(true));
                }
                out.push(WaitOutcome(false));
            }
            Supervisor::Waited(_) => {
                out.push(EndCgroup { emptied: true });
                if self.slow_kill {
                    out.push(EndCgroup { emptied: false });
                }
                if self.bug == Bug::EndBeforeCounters && s.ends == 0 {
                    out.push(WriteEnd);
                }
            }
            Supervisor::Measured(_) => out.push(WriteEnd),
            _ => {}
        }
        if self.bug == Bug::DoubleWrite
            && s.ends == 1
            && matches!(s.supervisor, Supervisor::Exited(_))
        {
            // A second write after the first, e.g. a retry after a reported error.
            out.push(WriteEnd);
        }
        if self.bug == Bug::EndFromSession && s.supervisor == Supervisor::Dead && s.ends == 0 {
            out.push(WriteEnd);
        }
        if matches!(
            s.supervisor,
            Supervisor::Watching | Supervisor::Waited(_) | Supervisor::Measured(_)
        ) {
            out.push(SupervisorKilled);
        }
    }

    fn next_state(&self, last: &State, action: Action) -> Option<State> {
        let mut s = last.clone();
        match action {
            Action::Begin(ok) => {
                // Failing, events are off or the directory unusable: the run goes on without
                // a start record, and so without an end record path.
                s.begun = true;
                if ok {
                    s.start = Start::Empty;
                }
            }
            Action::SessionCgroup(ok) => {
                if ok {
                    s.cgroup = true;
                } else {
                    // The supervisor refuses: the start record says so; no session, no end.
                    if s.start == Start::Empty {
                        s.start = Start::Written;
                    }
                    s.supervisor = Supervisor::Exited(78);
                }
            }
            Action::ForkSession(ok) => {
                if ok {
                    s.session = Session::Forked;
                    s.supervisor = Supervisor::Watching;
                } else {
                    s.cgroup = false; // removed before refusing
                    if s.start == Start::Empty {
                        s.start = Start::Written;
                    }
                    s.supervisor = Supervisor::Exited(78);
                }
            }
            Action::JoinCgroup(ok) => {
                if ok && s.cgroup {
                    s.in_cgroup = true;
                    s.session = Session::Joined;
                } else {
                    refuse(&mut s);
                }
            }
            Action::Confine(ok) => {
                if ok {
                    s.confined = true;
                    s.session = Session::Confined;
                } else {
                    refuse(&mut s);
                }
            }
            Action::WriteStart => s.start = Start::Written,
            Action::Exec => s.session = Session::Running,
            Action::CommandExits => s.session = Session::Gone(Outcome::Exited(0)),
            Action::CommandLeavesAProcess => s.stray = true,
            Action::StrayExits => s.stray = false,
            Action::SessionKilled => s.session = Session::Gone(KILLED),
            Action::WaitOutcome(ok) => {
                s.supervisor = Supervisor::Waited(match (ok, s.session) {
                    (true, Session::Gone(o)) => Some(o),
                    _ => None,
                });
            }
            Action::EndCgroup { emptied } => {
                let Supervisor::Waited(outcome) = s.supervisor else {
                    return None;
                };
                s.counters_read = true;
                // cgroup.kill, then wait for `populated 0`, read as end_cgroup reads it.
                if s.in_cgroup && alive(s.session) {
                    s.session = Session::Gone(KILLED);
                }
                if emptied {
                    s.stray = false;
                }
                let populated = u8::from(s.stray || (s.in_cgroup && alive(s.session)));
                let events = format!("populated {populated}\nfrozen 0\n");
                if keyed(&events, "populated") == Some(0) {
                    s.cgroup = false;
                }
                s.supervisor = Supervisor::Measured(outcome);
            }
            Action::WriteEnd => match s.supervisor {
                // watch: a wait_outcome error refuses before the end record.
                Supervisor::Measured(None) => supervisor_gone(&mut s, Supervisor::Exited(78)),
                Supervisor::Measured(Some(outcome)) => {
                    self.write_end(&mut s);
                    supervisor_gone(&mut s, Supervisor::Exited(outcome.code()));
                }
                // Only a planted bug writes from anywhere else.
                _ => self.write_end(&mut s),
            },
            Action::SupervisorKilled => supervisor_gone(&mut s, Supervisor::Dead),
        }
        Some(s)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always("at most one end record", |_, s: &State| s.ends <= 1),
            Property::always(
                "the end record comes after the counters are read",
                |_, s: &State| s.ends == 0 || !s.end_before_counters,
            ),
            Property::always("no end record without its start record", |_, s: &State| {
                s.ends == 0
                    || (s.start != Start::Absent
                        && s.end_name
                            .as_deref()
                            .and_then(|n| n.strip_suffix("-end.yaml"))
                            == START.strip_suffix(".yaml"))
            }),
            Property::always(
                "the command runs only confined and in its cgroup",
                |_, s: &State| s.session != Session::Running || (s.confined && s.in_cgroup),
            ),
            Property::always(
                "nothing of the session is live after its end record",
                |_, s: &State| s.ends == 0 || !s.end_with_live,
            ),
            Property::always("a dead supervisor writes no end record", |_, s: &State| {
                s.ends == 0 || !s.end_without_supervisor
            }),
            // Reachable, and not a violation: a session killed before it wrote its start
            // record leaves that file empty, and its end record still names it.
            Property::sometimes("an end record joins an empty start file", |_, s: &State| {
                s.ends == 1 && s.start == Start::Empty
            }),
        ]
    }
}

fn check(bug: Bug, slow_kill: bool) -> impl Checker<Lifecycle> {
    Lifecycle { bug, slow_kill }.checker().spawn_bfs().join()
}

// rivet: verifies REQ-ZW-058
#[test]
fn every_interleaving_of_a_measured_session_keeps_its_properties() {
    let c = check(Bug::None, false);
    c.assert_properties();
    // The state count is printed so a change in the model's size shows in the test log.
    eprintln!(
        "session model: {} states ({} unique), depth {}",
        c.state_count(),
        c.unique_state_count(),
        c.max_depth()
    );
    assert!(
        c.unique_state_count() > 50,
        "the model explored almost nothing"
    );
}

/// cgroup.kill does not end a process in uninterruptible sleep until it wakes, and end_cgroup
/// waits one second for `populated 0`. Past that, the end record is written while a process of
/// the session is still live; it is still confined and in its cgroup, which stays. This test
/// keeps that known gap visible: it fails once the gap is closed, and then becomes a property.
#[test]
fn a_process_slow_to_die_can_outlive_the_end_record() {
    let c = check(Bug::None, true);
    c.assert_any_discovery("nothing of the session is live after its end record");
    for p in [
        "at most one end record",
        "the end record comes after the counters are read",
        "no end record without its start record",
        "the command runs only confined and in its cgroup",
        "a dead supervisor writes no end record",
    ] {
        c.assert_no_discovery(p);
    }
}

#[test]
fn each_planted_bug_is_found() {
    for (bug, property) in [
        (
            Bug::EndBeforeCounters,
            "the end record comes after the counters are read",
        ),
        (Bug::DoubleWrite, "at most one end record"),
        (
            Bug::ExecBeforeJoin,
            "the command runs only confined and in its cgroup",
        ),
        (
            Bug::EndFromSession,
            "a dead supervisor writes no end record",
        ),
    ] {
        let c = check(bug, false);
        let path = c.assert_any_discovery(property);
        eprintln!("{bug:?}: {property}: {:?}", path.into_actions());
    }
}

/// Function names that main.rs's measured-session code calls but that are not lifecycle steps,
/// each with why the model leaves it out.
const NOT_STEPS: &[(&str, &str)] = &[
    (
        "zwinger::linux::fork_supervisor",
        "network.allow's supervisor; limits refuse network.allow",
    ),
    (
        "zwinger::linux::await_proxy",
        "network.allow only, as fork_supervisor",
    ),
    (
        "events::end_path",
        "names the end record; the model calls it",
    ),
    ("events::category", "classifies a refusal's text"),
    (
        "zwinger::linux::session_grants",
        "computes ZWINGER_GRANTS; no state",
    ),
    (
        "zwinger::linux::ignore_terminal_signals",
        "the model's only supervisor death is SIGKILL",
    ),
];

// rivet: verifies REQ-ZW-058
#[test]
fn the_model_takes_every_step_main_rs_takes() {
    let main = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs"))
        .expect("read src/main.rs");
    // Linux's `run` and `watch`: from the first `fn run(` to `fn supervise(`.
    let from = main.find("\nfn run(").expect("fn run in main.rs");
    let to = main
        .find("\nfn supervise(")
        .expect("fn supervise in main.rs");
    let body = &main[from..to];
    let mut calls: Vec<(usize, String)> = Vec::new();
    for (i, _) in body.match_indices("::") {
        let head = body[..i]
            .rsplit(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
            .next()
            .unwrap_or("");
        if !(head == "events" || head == "zwinger::linux") {
            continue;
        }
        let name: String = body[i + 2..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if name.chars().next().is_some_and(char::is_lowercase) {
            calls.push((i, format!("{head}::{name}")));
        }
    }
    calls.extend(
        body.match_indices(".exec()")
            .map(|(i, _)| (i, ".exec".to_string())),
    );
    calls.sort();
    let calls: Vec<String> = calls.into_iter().map(|(_, c)| c).collect();
    assert!(calls.len() >= SESSION_STEPS.len(), "found only {calls:?}");
    // main.rs takes the steps in SESSION_STEPS's order.
    let mut rest = calls.iter();
    for step in SESSION_STEPS {
        assert!(
            rest.any(|c| c == step),
            "{step} is not called after the step before it in main.rs: {calls:?}"
        );
    }
    let listed: BTreeSet<&str> = SESSION_STEPS
        .iter()
        .copied()
        .chain(NOT_STEPS.iter().map(|(n, _)| *n))
        .collect();
    let unlisted: BTreeSet<&str> = calls
        .iter()
        .map(String::as_str)
        .filter(|c| !listed.contains(c))
        .collect();
    assert!(
        unlisted.is_empty(),
        "main.rs calls {unlisted:?}: add each to SESSION_STEPS and the model, or to NOT_STEPS"
    );
    let called: BTreeSet<&str> = calls.iter().map(String::as_str).collect();
    let missing: Vec<&str> = listed
        .iter()
        .copied()
        .filter(|s| !called.contains(s))
        .collect();
    assert!(
        missing.is_empty(),
        "listed but not called in main.rs: {missing:?}"
    );

    // Every step is an action the model takes from a reachable state, and every step action is
    // a listed step.
    let model = Lifecycle {
        bug: Bug::None,
        slow_kill: true,
    };
    let mut seen = HashSet::new();
    let mut taken = BTreeSet::new();
    let mut queue: VecDeque<State> = model.init_states().into();
    while let Some(s) = queue.pop_front() {
        if !seen.insert(s.clone()) {
            continue;
        }
        let mut actions = Vec::new();
        model.actions(&s, &mut actions);
        for a in actions {
            if let Some(step) = a.step() {
                taken.insert(step);
            }
            if let Some(n) = model.next_state(&s, a) {
                queue.push_back(n);
            }
        }
    }
    let steps: BTreeSet<&str> = SESSION_STEPS.iter().copied().collect();
    assert_eq!(taken, steps, "the model's steps and SESSION_STEPS differ");
}
