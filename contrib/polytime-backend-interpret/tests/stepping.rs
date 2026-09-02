//! What a run does, checked against the state it is handed.
//!
//! Every fixture here is named for the shape it steps, and every one is handed
//! the same thing: an environment and no machine. That is the point being
//! tested. The environment below implements
//! [`::polytime_core::environment::Environment`] and nothing else (it has no
//! `emit_*` to call and is not a machine), so a fixture that runs at all is
//! proof that stepping a body asks for no emission.

use ::wasm_direct_core::primitive::BigPrimitive;

use ::polyasm_format::ir::Program;
use ::polytime_backend_interpret::{
    Environment, InterpretBackend, Reach, Reacher,
};
use ::polytime_backend_jit::analysis::{
    Bodies,
    scenarios::{Body, Guest, Reach as Lands},
};
use ::polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    plugin::Plugin,
};

/// The guest register file every fixture runs against.
const REGISTERS: usize = 8;

/// How many bytes of linear memory the environment lends.
const LINEAR: usize = 4096;

/// Where the guest stack sits inside that memory.
const STACK_BASE: u64 = 2048;

/// How many bytes of stack sit above that base.
const STACK_BYTES: u64 = 1024;

/// The state one run is handed, and the whole of what it is handed.
#[derive(Clone, Debug)]
struct Lent {
    linear: [u8; LINEAR],
    registers: [u64; REGISTERS],
    ordinals: Vec<u32>,
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            linear: [0; LINEAR],
            registers: [0; REGISTERS],
            ordinals: Vec::new(),
        }
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: u64::from_usize(LINEAR),
                stack_base: STACK_BASE,
                stack_bytes: STACK_BYTES,
                read_only_bytes: 0,
                max_access_bytes: 8,
                call_depth_limit: None,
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

    fn call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize> {
        self.ordinals.push(ordinal);
        answers[0] = arguments.first().copied().unwrap_or_default() + 1;
        Ok(1)
    }
}

/// Answers one guest built from one body, as the bytes a backend reads.
fn guest(body: Body) -> Vec<u8> {
    let mut guest = Guest::default();
    let record = guest.record("stepping/one", body);
    guest.enter(record);
    guest.build().expect("a guest that will not be written")
}

/// Answers the record a guest of one body is given.
fn only(program: &[u8]) -> u32 {
    Bodies::open(program)
        .expect("a program that will not open")
        .entry()
        .expect("a program with an entry record")
}

/// How many frames the chain a depth fixture calls through stands open.
///
/// Eight, which is deeper than the bound the fixture names and shallower than
/// anything an allocation would refuse, so the two answers it asserts differ
/// in the bound alone.
const CHAIN: usize = 8;

/// A step bound the chain fixture stays comfortably under.
///
/// Four thousand and ninety-six, and the unbounded half of the fixture names
/// it so that half is a run under a bound it stays well inside. That is what
/// says a stated bound stops a run at its own number and never before it.
const CHAIN_STEPS: u64 = 1 << 12;

/// A run that calls deep is held to the depth it is given and to no other.
///
/// The frames are a `Vec` this loop pushes onto and never this process's own
/// stack, so nothing about the interpreter fixes a depth: entering a record is
/// an assignment in one loop and not a call. That is why the bound is an
/// `Option` and starts absent, and it is why both answers are asserted here.
/// The unbounded half is what a ceiling nothing reaches could not have told
/// apart from no ceiling at all: it runs the same chain to its end.
#[test]
fn a_deep_run_is_held_to_the_depth_it_was_given_and_to_no_other() {
    let mut guest = Guest::default();
    for frame in 0..CHAIN {
        let mut body = Body::default();
        if let Some(deeper) = frame.checked_add(1).filter(|at| *at < CHAIN) {
            body.call(deeper);
        }
        body.ret();
        let at = guest.record(&format!("stepping/chain-{frame}"), body);
        assert_eq!(at, frame, "records are added in the order they call");
    }
    guest.enter(0);
    let program = guest.build().expect("a guest that will not be written");
    let bodies = Bodies::open(&program).expect("a program opened");
    let entry = bodies.entry().expect("a program with an entry record");

    let bounded = ::polytime_backend_interpret::InterpretOptions {
        call_depth_limit: Some(4),
        shape: ::polytime_backend_jit::analysis::ShapeOptions::inert(),
        ..Default::default()
    };
    let mut lent = Lent::default();
    assert!(
        InterpretBackend::new(bounded)
            .perform::<Lent>(&bodies, Reach::Entered(entry), &mut lent)
            .is_err(),
        "a chain {CHAIN} frames deep is one a bound of four refuses",
    );

    let unbounded = ::polytime_backend_interpret::InterpretOptions {
        call_depth_limit: None,
        step_limit: Some(CHAIN_STEPS),
        shape: ::polytime_backend_jit::analysis::ShapeOptions::inert(),
        ..Default::default()
    };
    let mut lent = Lent::default();
    InterpretBackend::new(unbounded)
        .perform::<Lent>(&bodies, Reach::Entered(entry), &mut lent)
        .expect(
            "with no depth named the depth is never compared, and a step \
             bound this chain stays under is a bound it reaches the end \
             under",
        );
}

/// Arithmetic is performed where it stands, and the answer is in the file.
#[test]
fn a_body_of_arithmetic_leaves_its_answer_in_the_file() {
    let mut body = Body::default();
    body.constant(1, 100);
    body.add(2, 1, 5);
    body.mov(3, 2);
    body.ret();
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    let ran = backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");
    assert!(ran.steps >= 4);
    assert_eq!(lent.registers[1], 100);
    assert_eq!(lent.registers[2], 105);
    assert_eq!(lent.registers[3], 105);
}

/// The value the caller below puts in the register it names first.
const FIRST: u32 = 7;

/// The value it leaves standing in the register the first argument lands in.
///
/// Different from [`FIRST`], and it has to be: the second argument names
/// register zero, which is where the first argument is written. A run that
/// moved the arguments one at a time would pass this call `FIRST` twice and a
/// sum of fourteen, which is why the two numbers and the sum they make are
/// all distinct.
const SECOND: u32 = 9;

/// A call that carries its arguments places them before the callee reads them.
///
/// `Call1` through `Call4` are a call *and* the moves before it: the format
/// spells `call2 arg1, arg2` as "the first argument is in `arg1`, the second
/// in `arg2`, now enter". A run that entered without moving them hands the
/// callee whatever the argument registers last held, which is what a caller
/// that placed its own arguments would have left there and what one of these
/// calls deliberately did not.
///
/// The second argument names register zero on purpose. That is the case a
/// sequential move gets wrong: the first argument is written into register
/// zero, so reading the second afterwards reads the first again. Both sources
/// have to be read before either destination is written, and the sum is what
/// says whether they were.
#[test]
fn a_call_that_carries_its_arguments_places_them_before_it_enters() {
    let mut callee = Body::default();
    callee.mov(2, 0);
    callee.mov(3, 1);
    callee.ret();

    let mut caller = Body::default();
    caller.constant(5, i64::from(FIRST));
    caller.constant(0, i64::from(SECOND));
    caller.call_two(5, 0, 1);
    caller.ret();

    let mut guest = Guest::default();
    let entry = guest.record("stepping/caller", caller);
    let entered = guest.record("stepping/z-callee", callee);
    assert_eq!(entered, 1, "the callee is the record the call names");
    guest.enter(entry);
    let program = guest.build().expect("a guest that will not be written");

    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");

    assert_eq!(
        lent.registers[0],
        u64::from(FIRST),
        "the first argument never reached the register the callee reads it \
         from, so the callee was handed whatever the caller left there",
    );
    assert_eq!(
        lent.registers[1],
        u64::from(SECOND),
        "the second argument never reached its register, or it read the \
         first argument's destination after that destination was written",
    );
    assert_eq!(
        (lent.registers[2], lent.registers[3]),
        (u64::from(FIRST), u64::from(SECOND)),
        "the callee read something other than the two values the call \
         carried; the two assertions above say what the registers hold when \
         the run ends and this one says what the callee saw while it ran",
    );
}

/// A body that stores and loads reaches the memory it is lent.
#[test]
fn a_body_that_stores_reaches_the_memory_it_was_lent() {
    let mut body = Body::default();
    body.constant(1, 0);
    body.constant(2, 0x0102_0304);
    body.store(1, 64, 2);
    body.load(3, 1, 64);
    body.load_byte(4, 1, 64);
    body.ret();
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");
    assert_eq!(lent.linear[64], 0x04);
    assert_eq!(lent.registers[3], 0x0102_0304);
    assert_eq!(lent.registers[4], 0x04);
}

/// A loop runs until its branch stops taking, and no further.
#[test]
fn a_loop_runs_until_its_branch_stops_taking() {
    let mut body = Body::default();
    body.constant(1, 0);
    let top = body.here();
    body.add(1, 1, 1);
    body.branch_if_below_constant(1, 10, Lands::Step(top));
    body.ret();
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    let ran = backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");
    assert_eq!(lent.registers[1], 10);
    assert!(ran.steps > 10);
}

/// A host call is handed the registers the convention passes in.
#[test]
fn a_host_call_is_handed_the_registers_the_convention_passes_in() {
    let mut body = Body::default();
    body.constant(0, 41);
    body.host_call(17);
    body.ret();
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");
    assert_eq!(lent.ordinals, vec![17]);
    assert_eq!(lent.registers[0], 42);
}

/// A frame opens, is read, and closes, without leaving the stack moved.
#[test]
fn a_frame_leaves_the_stack_where_it_found_it() {
    let mut body = Body::default();
    body.push_frame();
    body.stack_alloc(64);
    body.read_frame(1);
    body.stack_free(64);
    body.pop_frame();
    body.read_frame(2);
    body.ret();
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    backend
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .expect("a run that will not fail");
    assert_eq!(lent.registers[2], STACK_BASE + STACK_BYTES);
    assert!(lent.registers[1] < lent.registers[2]);
}

/// A refusal the guest placed is a refusal the run answers.
#[test]
fn a_refusal_the_guest_placed_stops_the_run() {
    let mut body = Body::default();
    body.trap();
    let program = guest(body);
    let mut lent = Lent::default();
    let backend = InterpretBackend::default();
    assert!(
        backend
            .perform::<Lent>(
                &Bodies::open(&program).expect("a program opened"),
                Reach::Entered(only(&program)),
                &mut lent,
            )
            .is_err()
    );
}

/// A run that will not end is refused rather than running forever.
#[test]
fn a_run_that_will_not_end_is_refused() {
    let mut body = Body::default();
    let top = body.here();
    body.jump(Lands::Step(top));
    let program = guest(body);
    let mut lent = Lent::default();
    let mut options = ::polytime_backend_interpret::InterpretOptions::default();
    options.step_limit = Some(4096);
    let backend = InterpretBackend::new(options);
    assert!(
        backend
            .perform::<Lent>(
                &Bodies::open(&program).expect("a program opened"),
                Reach::Entered(only(&program)),
                &mut lent,
            )
            .is_err()
    );
}

/// This backend asks a machine for nothing at all.
///
/// The extent is what a caller sizes an arena by, and this one answers zero
/// records and zero directives for a program that has both. That is the
/// asymmetry stated as a number the test reads.
#[test]
fn this_backend_asks_a_machine_for_nothing() {
    let mut body = Body::default();
    body.constant(1, 100);
    body.add(2, 1, 5);
    body.ret();
    let program = guest(body);
    let backend = InterpretBackend::default();
    let extent = Reacher::extent(
        &backend,
        &program,
        Reach::Loaded,
        &() as &dyn Plugin<dyn Program>,
        &Capabilities::default(),
    )
    .expect("an extent that will not fail");
    assert_eq!(extent.records, 0);
    assert_eq!(extent.directives, 0);
    assert_eq!(extent.widest, 0);
}
