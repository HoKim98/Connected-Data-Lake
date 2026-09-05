//! Every ceiling a run can meet, asserted where a check is assembled.
//!
//! A ceiling on a run is a check, and a check is a
//! [`::polytime_core::plugin::Guard`]'s. So the assertions about one belong
//! wherever a chain can be assembled, which is this crate: the facade is what
//! names a check, and `plugin-fuel` is the feature that links the one that
//! answers these two questions. Nothing here compiles without it, which is
//! the point. A build that assembles no check has no ceiling to assert.
//!
//! These stood in `polytime-backend-interpret`'s own tests once, against
//! fields that crate carried. It carries none now, and neither does any
//! machine: a backend states how it runs and a machine states what it can do,
//! and how long a run runs belongs to neither. These assert that the answer
//! moved to the check that owns it.
//!
//! Never assembled into a benchmark. A measurement passes `()`, which admits
//! every step and every depth, so the comparison this file is about does not
//! exist in the binary a measurement runs.
#![cfg(all(feature = "plugin-fuel", feature = "runtime-interpreter"))]

/// The fixture is the one the crate that owns the stepping backend built, and
/// it is included rather than copied so that a body asserted here and a body
/// asserted there are the same body. It serves more than these three
/// assertions ask of it, and what this file leaves unused is dead only from
/// here: the allowance is on the inclusion, so it says exactly that and never
/// covers a name of this file's own.
#[allow(dead_code, reason = "one shared fixture, read by more than one test")]
#[path = "../../polytime-backend-interpret/tests/fixture/mod.rs"]
mod fixture;

use ::polyasm_format::operands::{self, OpCode};
use ::polytime_backend_interpret::{
    Environment, InterpretBackend, InterpretOptions, Reach, Result, analysis,
    analysis::Bodies,
};
use ::polytime_core::{
    capability::{Capabilities, Windows},
    environment::Calling,
    machine::Emitter,
};
use ::polytime_plugin_fuel::FuelPlugin;

use crate::fixture::{
    Body, Guest, LINEAR_BYTES as LINEAR, MAX_ACCESS_BYTES, OPERAND_OFFSET,
    STACK_BASE, STACK_BYTES,
};

/// The guest register file every fixture runs against.
///
/// The format's own width, and not a smaller file that would still hold every
/// register these bodies name. A run seeds the stack pointer with the top of
/// the window the environment declares before it steps once, and the contract
/// fixes which slot of this file that pointer is, so a file narrower than that
/// slot hosts no run at all: every fixture here was refused for its file's
/// width and none of them reached the ceiling they assert about.
const REGISTERS: usize = ::polyasm_format::executable::REGISTER_SET_WIDTH;

/// How many frames the chain a depth fixture calls through stands open.
///
/// Eight, which is deeper than the bound the fixture names and shallower than
/// anything an allocation would refuse, so the two answers it asserts differ
/// in the bound alone.
const CHAIN: usize = 8;

/// The depth the bounded half of the chain fixture is given.
///
/// Four, which the chain of eight passes and no shorter run reaches.
const CHAIN_DEPTH: u32 = 4;

/// A step bound the fixtures stay comfortably under.
///
/// Four thousand and ninety-six, and the half of each fixture that is meant
/// to finish names it, so that half is a run under a bound it stays well
/// inside. That is what says a stated bound stops a run at its own number and
/// never before it.
const CHAIN_STEPS: u64 = 1 << 12;

/// The state one run is handed, and the whole of what it is handed.
#[derive(Clone, Debug)]
struct Lent {
    linear: [u8; LINEAR],
    registers: [u64; REGISTERS],
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            linear: [0; LINEAR],
            registers: [0; REGISTERS],
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: u64::try_from(LINEAR)
                    .expect("the window is that wide"),
                stack_base: STACK_BASE,
                stack_bytes: STACK_BYTES,
                read_only_bytes: 0,
                max_access_bytes: MAX_ACCESS_BYTES,
            },
            ..Capabilities::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        let Calling {
            arguments, answers, ..
        } = calling;
        let Some(slot) = answers.first_mut() else {
            return Ok(0);
        };
        *slot = arguments.first().copied().unwrap_or_default() + 1;
        Ok(1)
    }
}

/// Answers the container bytes of a guest holding `body` alone.
fn guest(body: Body) -> Vec<u8> {
    let mut guest = Guest::default();
    let record = guest.record("ceiling/one", body);
    guest.enter(record);
    guest.build().expect("a guest that will not be written")
}

/// Answers the entry record of a program that names exactly one.
fn only(program: &[u8]) -> u32 {
    Bodies::open(program)
        .expect("a program that will not open")
        .entry()
        .expect("a program with an entry record")
}

/// Answers whether `body` ran to its end under `turn`.
fn ran(body: Body, turn: FuelPlugin) -> bool {
    let program = guest(body);
    let mut lent = Lent::default();
    InterpretBackend::new(stepped())
        .perform_under::<Lent, FuelPlugin>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
            &turn,
        )
        .is_ok()
}

/// Answers the policy that steps a body exactly as it is written.
///
/// The inert shape, because a pass that opens a callee into its caller turns
/// a chain of calls into one body, and a depth this asserts about is a depth
/// that body never reaches. What is under test is the ceiling and never the
/// passes, so the passes are held still.
fn stepped() -> InterpretOptions {
    InterpretOptions {
        shape: analysis::ShapeOptions::inert(),
        ..InterpretOptions::default()
    }
}

/// Answers a body that reaches its own end and asks nothing of the run.
fn returns() -> Body {
    let mut body = Body::new(OPERAND_OFFSET);
    Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
        .expect("a return is written");
    body
}

/// A run that will not end is refused rather than running forever.
///
/// The bound is named on both halves and is the same bound, so what tells
/// them apart is the body and never the turn: a body that reaches its end
/// under this ceiling reaches it, and one that never leaves its own jump is
/// stopped at the ceiling instead of running forever.
#[test]
fn a_run_that_will_not_end_is_refused() {
    let turn = FuelPlugin {
        turn_step_limit: Some(CHAIN_STEPS),
        ..FuelPlugin::default()
    };
    assert!(
        ran(returns(), turn),
        "a body that only returns is refused under this bound, so what \
         follows says nothing about the bound",
    );
    let mut body = Body::new(OPERAND_OFFSET);
    let top = body.label();
    body.bind(top).expect("the loop label is bound");
    Emitter::emit(
        &mut body,
        &OpCode::Jump(operands::Jump {
            target: u32::try_from(top).expect("the label fits a target"),
        }),
    )
    .expect("a jump is written");
    assert!(!ran(body, turn), "a run that will not end is not stopped");
}

/// A run under no turn steps until the body leaves, and pays no comparison.
///
/// The other half of the same claim, and the one a ceiling written as a very
/// large number could not have made: absence and a large bound are different
/// runs, and this is the first of them.
#[test]
fn a_run_under_no_turn_reaches_its_own_end() {
    assert!(
        ran(returns(), FuelPlugin::default()),
        "the identity turn admits every step, so a body that returns returns",
    );
}

/// Answers the chain of `CHAIN` records that call one another to the end.
fn chain() -> Vec<u8> {
    let mut guest = Guest::default();
    for frame in 0..CHAIN {
        let mut body = Body::new(OPERAND_OFFSET);
        if let Some(deeper) = frame.checked_add(1).filter(|at| *at < CHAIN) {
            Emitter::emit(
                &mut body,
                &OpCode::Call(operands::Call {
                    record: u32::try_from(deeper)
                        .expect("the callee ordinal fits"),
                }),
            )
            .expect("a call is written");
        }
        Emitter::emit(&mut body, &OpCode::Ret(operands::Ret {}))
            .expect("a return is written");
        let at = guest.record(&format!("ceiling/chain-{frame}"), body);
        assert_eq!(at, frame, "records are added in the order they call");
    }
    guest.enter(0);
    guest.build().expect("a guest that will not be written")
}

/// A run that calls deep is held to the depth it is given and to no other.
///
/// The frames are a `Vec` the interpreter's own loop pushes onto and never
/// this process's stack, so nothing about that backend fixes a depth:
/// entering a record is an assignment in one loop and not a call. That is why
/// the bound is an `Option` and starts absent, and it is why both answers are
/// asserted here. The unbounded half is what a ceiling nothing reaches could
/// not have told apart from no ceiling at all: it runs the same chain to its
/// end.
#[test]
fn a_deep_run_is_held_to_the_depth_it_was_given_and_to_no_other() {
    let program = chain();
    let bodies = Bodies::open(&program).expect("a program opened");
    let entry = bodies.entry().expect("a program with an entry record");

    let bounded = FuelPlugin {
        turn_depth_limit: Some(CHAIN_DEPTH),
        ..FuelPlugin::default()
    };
    let mut lent = Lent::default();
    assert!(
        InterpretBackend::new(stepped())
            .perform_under::<Lent, FuelPlugin>(
                &bodies,
                Reach::Entered(entry),
                &mut lent,
                &bounded,
            )
            .is_err(),
        "a chain {CHAIN} frames deep is one a bound of {CHAIN_DEPTH} refuses",
    );

    let unbounded = FuelPlugin {
        turn_step_limit: Some(CHAIN_STEPS),
        ..FuelPlugin::default()
    };
    let mut lent = Lent::default();
    InterpretBackend::new(stepped())
        .perform_under::<Lent, FuelPlugin>(
            &bodies,
            Reach::Entered(entry),
            &mut lent,
            &unbounded,
        )
        .expect(
            "with no depth named the depth is never compared, and a step \
             bound this chain stays under is a bound it reaches the end \
             under",
        );
}
