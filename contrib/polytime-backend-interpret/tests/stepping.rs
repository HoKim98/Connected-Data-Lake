//! What a run does, checked against the state it is handed.
//!
//! Every fixture here is named for the shape it steps, and every one is handed
//! the same thing: an environment and no machine. That is the point being
//! tested. The environment below implements
//! [`::polytime_core::environment::Environment`] and nothing else (it has no
//! `emit_*` to call and is not a machine), so a fixture that runs at all is
//! proof that stepping a body asks for no emission.
//!
//! Every body run here comes off disk. [`fixture`] takes the instructions a
//! fixture names, lays them out, encodes them into a `.poly` envelope, writes
//! it, reads it back and decodes it, and only what comes back is opened. A
//! hand-written table of guest bodies stood here once, inside the crate the
//! passes live in, and a mirror of the guest is a second truth; what is run
//! now is an image the format carries.

mod fixture;

use ::wasm_direct_core::primitive::BigPrimitive;

use ::polyasm_format::ir::Program;
use ::polytime_backend_interpret::{
    Environment, InterpretBackend, Reach, Reacher,
};
use ::polytime_backend_jit::analysis::Bodies;
use ::polytime_core::{
    Result,
    capability::{Capabilities, Windows},
    plugin::Plugin,
};

use crate::fixture::{
    Body, Guest, LINEAR_BYTES as LINEAR, MAX_ACCESS_BYTES, Reach as Lands,
    STACK_BASE, STACK_BYTES, WOKEN,
};

/// The guest register file every fixture runs against.
///
/// The format's own width, and not a smaller file that would still hold every
/// register these fixtures name. The stack pointer is a slot of this file and
/// the contract fixes which slot, so a file narrower than that slot is a file
/// no PolyASM body can be stepped against, whatever else it holds.
const REGISTERS: usize = ::polyasm_format::executable::REGISTER_SET_WIDTH;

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

/// A run that calls deep reaches the end of the chain it entered.
///
/// The frames are a `Vec` this loop pushes onto and never this process's own
/// stack: entering a record is an assignment in one loop and not a call, so
/// no depth of guest recursion reaches this process's stack at all. That is
/// what this asserts, and it is why no depth is named anywhere in it. A
/// ceiling on depth is a check, so it is a plugin's and never this backend's.
#[test]
fn a_deep_run_reaches_the_end_of_the_chain_it_entered() {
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

    let policy = ::polytime_backend_interpret::InterpretOptions {
        shape: ::polytime_backend_jit::analysis::ShapeOptions::inert(),
        ..Default::default()
    };
    let mut lent = Lent::default();
    InterpretBackend::new(policy)
        .perform::<Lent>(&bodies, Reach::Entered(entry), &mut lent)
        .expect(
            "a chain of frames is walked in one loop, so a chain this deep \
             reaches its end",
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
/// says whether they are.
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
         from, so the callee takes whatever the caller leaves there",
    );
    assert_eq!(
        lent.registers[1],
        u64::from(SECOND),
        "the second argument never reached its register, or it read the \
         first argument's destination after a write landed there",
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
    body.host_call(WOKEN);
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
    assert_eq!(lent.ordinals, vec![u32::from(WOKEN.to_byte())]);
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

/// Which slot of the integer file the guest stack pointer is.
const POINTER: usize = ::polyasm_format::executable::STACK_POINTER;

/// Answers that slot as the operand byte a step names it with.
fn pointer() -> u8 {
    u8::try_from(POINTER).expect("a stack pointer an operand byte carries")
}

/// The pointer a reservation moves is the register the contract names.
///
/// A run that kept the stack pointer beside the file instead of in it would
/// pass every fixture that reads the frame through `XmovFp` and fail nothing,
/// because `XmovFp` would be reading the same private word the reservation
/// moved. What separates the two readings is naming the slot directly, which
/// is what a lowering that addresses a local does, so that is what is asked
/// here.
#[test]
fn the_stack_pointer_a_reservation_moves_is_the_slot_the_contract_names() {
    let mut body = Body::default();
    body.push_frame();
    body.stack_alloc(64);
    body.read_frame(1);
    body.mov(2, pointer());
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
    let reserved = STACK_BASE + STACK_BYTES - 64;
    assert_eq!(lent.registers[POINTER], reserved);
    assert_eq!(lent.registers[1], reserved);
    assert_eq!(lent.registers[2], reserved);
}

/// A local addressed off the stack pointer lands in the frame reserved for it.
///
/// This is how a body takes the address of one of its own locals: the
/// selection adds the slot's offset to the register the contract fixes the
/// stack in, and stores through the sum. A run holding the pointer anywhere
/// but that slot reads whatever the slot happens to carry, which is zero in a
/// file nothing wrote, and the store then lands at the bottom of linear memory
/// with nothing refusing it and the run still answering success.
#[test]
fn a_local_addressed_off_the_stack_pointer_lands_in_the_frame() {
    let written = 0x5a5a_5a5a_i64;
    let mut body = Body::default();
    body.push_frame();
    body.stack_alloc(64);
    body.add(1, pointer(), 8);
    body.constant(2, written);
    body.store(1, 0, 2);
    body.stack_free(64);
    body.pop_frame();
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
    let reached = STACK_BASE + STACK_BYTES - 64 + 8;
    assert_eq!(lent.registers[1], reached);
    let at = usize::try_from(reached).expect("an address inside the memory");
    let word = u64::try_from(written).expect("a word the guest wrote");
    assert_eq!(
        lent.linear.get(at..at + 8),
        Some(word.to_le_bytes().as_slice()),
        "the local is written where the frame reserved it",
    );
    assert_eq!(
        lent.linear.get(8..16),
        Some([0_u8; 8].as_slice()),
        "and nothing is written at the bottom of linear memory, which is \
         where a stack pointer read out of an unwritten slot would put it",
    );
}

/// Answers whether one body runs to its end under one policy.
///
/// Every refusal below asks this twice, once of a body that must run and once
/// of the body it is about, and asserts on both answers. Asserting only that
/// the second is refused is an assertion any refusal at all satisfies: a body
/// this backend could not have run for some reason of its own would answer
/// the same `Err`, and the fixture would be green while measuring nothing.
fn ran(
    body: Body,
    options: ::polytime_backend_interpret::InterpretOptions,
) -> bool {
    let program = guest(body);
    let mut lent = Lent::default();
    InterpretBackend::new(options)
        .perform::<Lent>(
            &Bodies::open(&program).expect("a program opened"),
            Reach::Entered(only(&program)),
            &mut lent,
        )
        .is_ok()
}

/// Answers a body that reaches its own end and asks nothing of the run.
fn returns() -> Body {
    let mut body = Body::default();
    body.ret();
    body
}

/// A refusal the guest placed is a refusal the run answers.
#[test]
fn a_refusal_the_guest_placed_stops_the_run() {
    let policy = ::polytime_backend_interpret::InterpretOptions::default();
    assert!(
        ran(returns(), policy.clone()),
        "a body that only returns is refused, so what follows holds over \
         nothing",
    );
    let mut body = Body::default();
    body.trap();
    assert!(
        !ran(body, policy),
        "a refusal the guest placed is stepped past",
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
