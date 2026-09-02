//! What a run does, checked against the state it was handed.
//!
//! Every fixture here is named for the shape it steps, and every one is
//! handed the same thing: an environment and no machine. That is the point
//! being tested. The environment below implements
//! [`::polytime_core::environment::Environment`] and nothing else -- it has no
//! `emit_*` to call and is not a machine -- so a fixture that runs at all is
//! proof that stepping a body asks for no emission.

use ::polyasm_format::ir::Program;
use ::polytime_analysis::{
    Bodies,
    scenarios::{Body, Guest, Reach as Lands},
};
use ::polytime_backend_interpret::{
    Backend, Environment, InterpretBackend, Reach,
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

impl Environment<REGISTERS> for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: LINEAR as u64,
                stack_base: STACK_BASE,
                stack_bytes: STACK_BYTES,
                read_only_bytes: 0,
                max_access_bytes: 8,
                call_depth_limit: 0,
            },
            ..Capabilities::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    fn registers(&mut self) -> &mut [u64; REGISTERS] {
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

/// Answers the record a guest of one body was given.
fn only(program: &[u8]) -> u32 {
    Bodies::open(program)
        .expect("a program that will not open")
        .entry()
        .expect("a program with an entry record")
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
        .perform::<REGISTERS, Lent>(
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

/// A body that stores and loads reaches the memory it was lent.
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
        .perform::<REGISTERS, Lent>(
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
        .perform::<REGISTERS, Lent>(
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
        .perform::<REGISTERS, Lent>(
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
        .perform::<REGISTERS, Lent>(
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
            .perform::<REGISTERS, Lent>(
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
    options.step_limit = 4096;
    let backend = InterpretBackend::new(options);
    assert!(
        backend
            .perform::<REGISTERS, Lent>(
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
/// asymmetry stated as a number rather than as a claim.
#[test]
fn this_backend_asks_a_machine_for_nothing() {
    let mut body = Body::default();
    body.constant(1, 100);
    body.add(2, 1, 5);
    body.ret();
    let program = guest(body);
    let backend = InterpretBackend::default();
    let extent = Backend::<REGISTERS>::extent(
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
