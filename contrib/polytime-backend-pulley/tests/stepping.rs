//! What stepping did, asserted on the run and never on a clock.
//!
//! Nothing here times anything and nothing here may. This environment is not
//! fast and is not meant to be: what it is for is showing that a body can be
//! reached by stepping through the same boundary a body is reached by compiling
//! through. So every assertion below names a register, a cell of memory, a
//! landing, or a count of steps taken, never a duration.
//!
//! Every body stepped here comes off disk. [`fixture`] assembles the records
//! as PolyASM frames, encodes them into a `.poly` container, writes it out,
//! reads it back and decodes it, and only what comes back is handed to a
//! backend. A hand-written table of guest bodies stood here once and was a
//! second statement of a program nothing measured; what is stepped now is an
//! image the format carries.

mod fixture;

use ::wasm_direct_core::primitive::{BigPrimitive, Primitive, ShortPrimitive};

use ::polyasm_format::ir::Program;
use ::polytime_backend_jit::analysis::recording::RecordingMachine;
use ::polytime_backend_pulley::{
    Host, Interpreter, PulleyBackend, PulleyOptions, Reacher, SilentHost,
    Status,
};
use ::polytime_core::{
    backend::{Extent, Reach},
    capability::Capabilities,
    plugin::{Guard, Plugin},
};

use crate::fixture::{
    ANSWER, ANSWER_REGISTER, COUNTER_REGISTER, DESTINATION, FRAME_BYTES,
    FRAME_SLOT, LINEAR_BYTES, SCANNED, SET_BYTE_STRIDE, SOURCE, TOTAL_REGISTER,
    TURNS, WOKEN, WORD,
};

/// How wide a register file every run below holds.
const FILE: usize = 32;

/// How deep a call may go in every run below.
const DEEP: usize = 16;

type Stepper<'a> = Interpreter<'a, FILE, DEEP>;

/// A host that writes down what it is asked for.
#[derive(Debug, Default)]
struct Heard {
    ordinals: Vec<u32>,
}

impl Host for Heard {
    fn call(
        &mut self,
        ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> ::polytime_core::Result<usize> {
        self.ordinals.push(ordinal);
        Ok(0)
    }
}

/// A check that refuses whatever it is built to refuse.
#[derive(Debug, Default)]
struct Refuses {
    record: Option<u32>,
    opcode: Option<u32>,
}

impl Guard for Refuses {
    fn name(&self) -> ::polyasm_format::plugin::Role {
        ::polyasm_format::plugin::Role::Bounds
    }

    fn admits_record(&self, record: u32) -> bool {
        self.record != Some(record)
    }

    fn admits_opcode(&self, opcode: u32) -> bool {
        self.opcode != Some(opcode)
    }
}

impl<P: Program + ?Sized> Plugin<P> for Refuses {}

/// Answers the image one record is reached in, and that record's ordinal.
fn program(name: &str) -> (Vec<u8>, u32) {
    let program = fixture::program();
    let record = program
        .record(name)
        .expect("the image carries no record of that name");
    (program.bytes().to_vec(), record)
}

fn run(
    name: &str,
    options: PulleyOptions,
    linear: &mut [u8],
    host: &mut impl Host,
) -> (Status, u64, [u64; FILE]) {
    let (bytes, record) = program(name);
    let backend = PulleyBackend::new(options);
    let (bodies, _metrics) =
        backend.open(&bytes).expect("a program refused to open");
    let mut stepper = Stepper::new(&bodies, linear, backend.options());
    let status = stepper.enter(record, host).expect("a body refused to step");
    (status, stepper.taken(), *stepper.registers())
}

fn memory() -> Vec<u8> {
    vec![0; LINEAR_BYTES]
}

/// Answers the register file slot one named register stands at.
fn slot(registers: &[u64; FILE], register: usize) -> u64 {
    *registers
        .get(register)
        .expect("a fixture named a register the file has not")
}

#[test]
fn names_how_a_body_is_reached_and_not_what_it_is_reached_on() {
    let backend = PulleyBackend::default();
    assert_eq!(backend.name(), "stepping");
}

#[test]
fn asks_a_machine_for_nothing_at_all() {
    let (bytes, record) = program("copies-one-word-in-loop");
    let backend = PulleyBackend::default();
    for moment in [Reach::Loaded, Reach::Entered(record)] {
        let extent = Reacher::extent::<_>(
            &backend,
            &bytes,
            moment,
            &(),
            &Capabilities::NATIVE,
        )
        .expect("an extent is refused");
        assert_eq!(
            extent,
            Extent::default(),
            "an interpreter claimed it would open something",
        );
    }
}

#[test]
fn never_touches_the_machine_it_is_handed() {
    let (bytes, _record) = program("copies-one-word-in-loop");
    let backend = PulleyBackend::default();
    let mut machine: RecordingMachine<FILE> = RecordingMachine::default();
    let opened = Reacher::reach::<_, _>(
        &backend,
        &bytes,
        Reach::Loaded,
        &(),
        &mut machine,
    )
    .expect("a program is refused");
    assert_eq!(opened, 0, "an interpreter opened a record");
    assert!(
        machine.directives().is_empty(),
        "an interpreter directed a machine",
    );
    assert!(
        machine.opened().is_empty(),
        "an interpreter opened a record on a machine",
    );
}

/// Reaches one image under one check and answers whether it is admitted.
///
/// Every refusal fixture asks this twice, once under a check that refuses
/// nothing and once under the check it is about, and asserts on both answers.
/// Asserting only that the second refuses is an assertion an image that will
/// not open at all satisfies, and this file has already been green that way
/// once: every refusal below passed while the fixture wrote a container the
/// opener would not read.
fn admitted(bytes: &[u8], check: &Refuses) -> bool {
    let backend = PulleyBackend::default();
    let mut machine: RecordingMachine<FILE> = RecordingMachine::default();
    Reacher::reach::<_, _>(&backend, bytes, Reach::Loaded, check, &mut machine)
        .is_ok()
}

#[test]
fn refuses_a_body_the_check_refuses() {
    let (bytes, record) = program("returns-at-once");
    assert!(
        admitted(&bytes, &Refuses::default()),
        "a check that refuses nothing refused the image, so what follows \
         holds over nothing",
    );
    let refuses = Refuses {
        record: Some(record),
        opcode: None,
    };
    assert!(!admitted(&bytes, &refuses), "a refused record is admitted");
}

#[test]
fn refuses_an_opcode_the_check_refuses() {
    let (bytes, _record) = program("wakes-the-host");
    assert!(
        admitted(&bytes, &Refuses::default()),
        "a check that refuses nothing refused the image, so what follows \
         holds over nothing",
    );
    let refuses = Refuses {
        record: None,
        opcode: Some(u32::from(
            ::polyasm_format::executable::Opcode::CallIndirectHost.tag(),
        )),
    };
    assert!(!admitted(&bytes, &refuses), "a refused opcode is admitted");
}

#[test]
fn steps_a_body_that_only_returns() {
    let mut linear = memory();
    let (status, taken, _registers) = run(
        "returns-at-once",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(taken, 1, "a body of one step took another number of them");
}

#[test]
fn steps_the_frame_a_body_opens_and_closes() {
    let mut linear = memory();
    let (status, taken, _registers) = run(
        "opens-and-closes-a-frame",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(
        taken, 5,
        "a push, a reservation, a release, a pop and a return is five steps",
    );
}

#[test]
fn steps_fewer_steps_once_the_passes_have_had_the_body() {
    let mut plain = memory();
    let (_status, unshaped, _registers) = run(
        "opens-and-closes-a-frame",
        PulleyOptions::unshaped(),
        &mut plain,
        &mut SilentHost,
    );
    let mut shaped_memory = memory();
    let (status, shaped, _registers) = run(
        "opens-and-closes-a-frame",
        PulleyOptions::default(),
        &mut shaped_memory,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    assert!(
        shaped < unshaped,
        "shaping left {shaped} steps against {unshaped} unshaped",
    );
}

#[test]
fn reaches_the_host_call_a_body_names() {
    let mut linear = memory();
    let mut heard = Heard::default();
    let (status, _taken, _registers) = run(
        "wakes-the-host",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut heard,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(heard.ordinals, [u32::from(WOKEN.to_byte())]);
}

#[test]
fn copies_the_bytes_a_copy_body_names() {
    let mut linear = memory();
    let source = SOURCE.to_usize();
    for (offset, cell) in linear[source..source + WORD].iter_mut().enumerate() {
        *cell = offset.try_to_u8().expect("the offset fits a byte") + 1;
    }
    let (bytes, record) = program("copies-one-word");
    let backend = PulleyBackend::new(PulleyOptions::unshaped());
    let (bodies, _metrics) =
        backend.open(&bytes).expect("a program refused to open");
    let mut stepper = Stepper::new(&bodies, &mut linear, backend.options());
    let status = stepper
        .enter(record, &mut SilentHost)
        .expect("a body refused to step");
    assert_eq!(status, Status::Returned);
    let destination = DESTINATION.to_usize();
    assert_eq!(
        &stepper.linear()[destination..destination + WORD],
        [1, 2, 3, 4, 5, 6, 7, 8],
    );
}

#[test]
fn steps_a_loop_until_its_counter_reaches_the_bound() {
    let mut linear = memory();
    let (status, taken, registers) = run(
        "copies-one-word-in-loop",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(
        slot(&registers, COUNTER_REGISTER),
        u64::from(TURNS),
        "a loop left its counter somewhere other than its bound",
    );
    assert!(
        taken > u64::from(TURNS),
        "a thousandfold loop took {taken} steps",
    );
}

#[test]
fn enters_and_leaves_a_call_three_bodies_deep() {
    let mut linear = memory();
    let (status, _taken, registers) = run(
        "answers-through-two-calls",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(
        slot(&registers, ANSWER_REGISTER),
        ANSWER,
        "a call through two trampolines lost what the deepest body answered",
    );
}

#[test]
fn leaves_the_stack_where_it_found_it() {
    let (bytes, record) = program("answers-through-two-calls");
    let backend = PulleyBackend::new(PulleyOptions::unshaped());
    let (bodies, _metrics) =
        backend.open(&bytes).expect("a program refused to open");
    let mut linear = memory();
    let mut stepper = Stepper::new(&bodies, &mut linear, backend.options());
    let before = stepper.stack();
    stepper
        .enter(record, &mut SilentHost)
        .expect("a body refused to step");
    assert_eq!(stepper.stack(), before, "a run left the stack moved");
    assert_eq!(stepper.depth(), 0, "a run left a call open");
    assert_eq!(stepper.frames(), 0, "a run left a frame open");
}

#[test]
fn writes_through_the_frame_pointer_a_body_reads() {
    let (bytes, record) = program("answers-through-two-calls");
    let backend = PulleyBackend::new(PulleyOptions::unshaped());
    let (bodies, _metrics) =
        backend.open(&bytes).expect("a program refused to open");
    let mut linear = memory();
    let mut stepper = Stepper::new(&bodies, &mut linear, backend.options());
    stepper
        .enter(record, &mut SilentHost)
        .expect("a body refused to step");
    let at = LINEAR_BYTES - FRAME_BYTES.to_usize() + FRAME_SLOT.to_usize();
    assert_eq!(
        u64::from_le_bytes(
            stepper.linear()[at..at + WORD]
                .try_into()
                .expect("a frame slot is eight bytes"),
        ),
        ANSWER,
        "a store through the frame pointer reached nowhere",
    );
}

#[test]
fn counts_what_a_byte_loop_found_in_the_memory_it_was_lent() {
    let mut linear = memory();
    let source = SOURCE.to_usize();
    let scanned = SCANNED.to_usize();
    for (offset, cell) in
        linear[source..source + scanned].iter_mut().enumerate()
    {
        *cell = u8::from(offset % SET_BYTE_STRIDE == 0);
    }
    let (bytes, record) = program("counts-set-bytes");
    let backend = PulleyBackend::new(PulleyOptions::unshaped());
    let (bodies, _metrics) =
        backend.open(&bytes).expect("a program refused to open");
    let mut stepper = Stepper::new(&bodies, &mut linear, backend.options());
    let status = stepper
        .enter(record, &mut SilentHost)
        .expect("a body refused to step");
    assert_eq!(status, Status::Returned);
    let expected = u64::from_usize(scanned / SET_BYTE_STRIDE);
    assert_eq!(
        slot(stepper.registers(), TOTAL_REGISTER),
        expected,
        "a byte loop counted the wrong number of set bytes",
    );
}
