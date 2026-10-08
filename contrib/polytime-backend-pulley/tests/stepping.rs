//! What stepping did, asserted on the run.
//!
//! Every assertion below names a register, a cell of memory, a landing, or a
//! count of steps taken. This environment exists to show that stepping reaches
//! a body through the same boundary compiling reaches it through, so each run
//! here reads the state stepping leaves behind.
//!
//! Every body stepped here comes out of a `.poly` container: the shared image
//! module assembles the records as PolyASM frames, encodes them into the
//! container and decodes it again, and the backend receives what comes back.
//! The image the format carries is the one statement of each program.

mod fixture;

use ::wasm_direct_core::{
    error::ErrorKind,
    primitive::{BigPrimitive, Primitive, ShortPrimitive, UnsignedPrimitive},
};

use ::polyasm_format::{
    executable::{Opcode, OperandLayout},
    ir::Program,
    plugin::Role,
    register::Register,
};
use ::polytime_backend_jit::analysis::recording::RecordingMachine;
use ::polytime_backend_pulley::{
    Interpreter, InterpreterConfiguration, PulleyBackend, PulleyOptions,
    Reacher, Status,
};
use ::polytime_core::{
    Result,
    backend::{Directing, Extending, Extent, Reach},
    capability::Capabilities,
    environment::{Calling, Environment},
    plugin::{Guard, Plugin},
};

use crate::fixture::consts::{
    ANSWER, ANSWER_REGISTER, COUNTER_REGISTER, DEEP, DESTINATION, FILE,
    FRAME_BYTES, FRAME_SLOT, GENERIC_HOST_CALL, LINEAR_BYTES, SCANNED,
    SET_BYTE_STRIDE, SOURCE, TOTAL_REGISTER, TURNS, WORD,
};

type Stepper<'a> = Interpreter<'a, FILE, DEEP>;

/// A host that writes down what it is asked for.
#[derive(Debug, Default)]
struct Heard {
    ordinals: Vec<u32>,
}

impl Environment for Heard {
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut []
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut []
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        self.ordinals.push(calling.ordinal);
        Ok(0)
    }
}

/// A check that stops whatever it is built to stop.
#[derive(Debug, Default)]
struct Stops {
    record: Option<u32>,
    opcode: Option<Opcode>,
}

impl Guard for Stops {
    fn name(&self) -> Role {
        Role::Bounds
    }

    fn admits_record(&self, record: u32) -> bool {
        self.record != Some(record)
    }

    fn admits_opcode(&self, opcode: Opcode) -> bool {
        self.opcode != Some(opcode)
    }
}

impl<P: Program + ?Sized> Plugin<P> for Stops {}

/// Answers the image one record is reached in, and that record's ordinal.
fn program(name: &str) -> (Vec<u8>, u32) {
    let program = fixture::program();
    let record = program
        .record(name)
        .expect("the image carries a record of that name");
    (program.bytes().to_vec(), record)
}

/// Opens the image one record is reached in and hands `body` a stepper over
/// `linear`, with that record's ordinal.
fn stepping<T>(
    name: &str,
    options: PulleyOptions,
    linear: &mut [u8],
    body: impl FnOnce(&mut Stepper<'_>, u32) -> T,
) -> T {
    let (bytes, record) = program(name);
    let backend = PulleyBackend::new(options);
    let (bodies, _metrics) = backend.open(&bytes).expect("a program opens");
    let mut stepper = Stepper::new(InterpreterConfiguration {
        bodies: &bodies,
        linear,
        options: backend.options(),
    });
    body(&mut stepper, record)
}

/// Steps one record to its end and answers how it ended, the steps it took
/// and the register file it left.
fn run(
    name: &str,
    options: PulleyOptions,
    linear: &mut [u8],
    host: &mut impl Environment,
) -> (Status, u64, [u64; FILE]) {
    stepping(name, options, linear, |stepper, record| {
        let status = stepper.enter(record, host).expect("a body steps");
        (status, stepper.taken(), *stepper.registers())
    })
}

/// Answers a linear memory of the size the image asks for, zeroed.
fn memory() -> Vec<u8> {
    vec![0; LINEAR_BYTES]
}

/// Answers the register file slot one named register stands at.
fn slot(registers: &[u64; FILE], register: Register) -> u64 {
    *registers
        .get(usize::from(register.number()))
        .expect("a run names a register the file holds")
}

/// Answers a linear memory whose first word holds the bytes one to eight.
fn counted_word() -> Vec<u8> {
    let mut linear = memory();
    let source = SOURCE.to_usize();
    linear[source..source + WORD].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    linear
}

#[test]
fn names_how_a_body_is_reached() {
    let backend = PulleyBackend::default();
    assert_eq!(backend.name(), "stepping");
}

#[test]
fn asks_a_machine_for_an_empty_extent() {
    let (bytes, record) = program("copies-one-word-in-loop");
    let backend = PulleyBackend::default();
    for moment in [Reach::Loaded, Reach::Entered(record)] {
        let extent = Reacher::extent::<_>(
            &backend,
            Extending {
                program: &bytes,
                reach: moment,
                plugin: &(),
                capabilities: &Capabilities::NATIVE,
            },
        )
        .expect("an extent is answered");
        assert_eq!(
            extent,
            Extent::default(),
            "an interpreter claimed it would open something",
        );
    }
}

#[test]
fn leaves_the_machine_it_is_handed_untouched() {
    let (bytes, _record) = program("copies-one-word-in-loop");
    let backend = PulleyBackend::default();
    let mut machine: RecordingMachine<FILE> = RecordingMachine::default();
    let opened = Reacher::reach::<_, _>(
        &backend,
        Directing {
            program: &bytes,
            reach: Reach::Loaded,
            plugin: &(),
            machine: &mut machine,
        },
    )
    .expect("a program is reached");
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
fn admitted(bytes: &[u8], check: &Stops) -> bool {
    let backend = PulleyBackend::default();
    let mut machine: RecordingMachine<FILE> = RecordingMachine::default();
    Reacher::reach::<_, _>(
        &backend,
        Directing {
            program: bytes,
            reach: Reach::Loaded,
            plugin: check,
            machine: &mut machine,
        },
    )
    .is_ok()
}

/// Asserts that the image one record is reached in opens under a check that
/// stops nothing and stays closed under the check `stops` builds.
///
/// The first answer establishes that the image opens, so the second answer
/// reflects the check alone.
fn closes_under(name: &str, stops: impl FnOnce(u32) -> Stops) {
    let (bytes, record) = program(name);
    assert!(
        admitted(&bytes, &Stops::default()),
        "a check that stops nothing stopped the image",
    );
    assert!(
        !admitted(&bytes, &stops(record)),
        "a stopped image is admitted",
    );
}

#[test]
fn stops_a_body_the_check_stops() {
    closes_under("returns-at-once", |record| Stops {
        record: Some(record),
        opcode: None,
    });
}

#[test]
fn stops_an_opcode_the_check_stops() {
    closes_under("generic-host-call", |_record| Stops {
        record: None,
        opcode: Some(Opcode::CallIndirectHost),
    });
}

#[test]
fn steps_a_body_that_only_returns() {
    let mut linear = memory();
    let (status, taken, _registers) = run(
        "returns-at-once",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut (),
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
        &mut (),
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
        &mut (),
    );
    let mut shaped_memory = memory();
    let (status, shaped, _registers) = run(
        "opens-and-closes-a-frame",
        PulleyOptions::default(),
        &mut shaped_memory,
        &mut (),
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
        "generic-host-call",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut heard,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(heard.ordinals, [u32::from(GENERIC_HOST_CALL.to_byte())]);
}

#[test]
fn stops_an_unnamed_host_operation_at_its_first_step() {
    for (opcode, layout, name) in [
        (
            Opcode::EpipeRunHost,
            OperandLayout::EpipeRunHost,
            "epipe-run-host",
        ),
        (
            Opcode::RuntimeWorkRead,
            OperandLayout::RuntimeWorkRead,
            "runtime-work-read",
        ),
        (
            Opcode::RuntimeWorkAbort,
            OperandLayout::RuntimeWorkAbort,
            "runtime-work-abort",
        ),
        (
            Opcode::RuntimeWorkWake,
            OperandLayout::RuntimeWorkWake,
            "runtime-work-wake",
        ),
        (
            Opcode::RuntimeWorkWakeCurrent,
            OperandLayout::RuntimeWorkWakeCurrent,
            "runtime-work-wake-current",
        ),
    ] {
        assert_eq!(opcode.operand_layout(), layout);
        let mut linear = memory();
        let mut heard = Heard::default();
        stepping(
            name,
            PulleyOptions::unshaped(),
            &mut linear,
            |stepper, record| {
                let error = stepper
                    .enter(record, &mut heard)
                    .expect_err("an unnamed host operation stops the run");
                assert_eq!(error.kind(), &ErrorKind::Unsupported, "{opcode:?}");
                assert_eq!(stepper.taken(), 1, "{opcode:?}");
            },
        );
        assert!(heard.ordinals.is_empty(), "{opcode:?}");
    }
}

#[test]
fn copies_the_word_each_copy_body_names() {
    for name in ["copies-one-word", "memory-copy", "memory-copy-eight"] {
        let mut linear = counted_word();
        let (status, _taken, _registers) =
            run(name, PulleyOptions::unshaped(), &mut linear, &mut ());
        assert_eq!(status, Status::Returned, "{name}");
        let destination = DESTINATION.to_usize();
        assert_eq!(
            &linear[destination..destination + WORD],
            [1, 2, 3, 4, 5, 6, 7, 8],
            "{name}",
        );
    }
}

#[test]
fn memory_move_executes_its_overlapping_run() {
    let mut linear = counted_word();
    let source = SOURCE.to_usize();
    let (status, _taken, _registers) = run(
        "memory-move",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut (),
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(
        &linear[source + 4..source + 4 + WORD],
        [1, 2, 3, 4, 5, 6, 7, 8],
    );
}

#[test]
fn memory_set_executes_its_counted_fill() {
    let mut linear = memory();
    let (status, _taken, _registers) = run(
        "memory-set",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut (),
    );
    assert_eq!(status, Status::Returned);
    let destination = DESTINATION.to_usize();
    assert_eq!(&linear[destination..destination + WORD], [0xab; WORD]);
}

#[test]
fn memory_compare_executes_and_writes_its_ordering() {
    let mut linear = counted_word();
    let destination = DESTINATION.to_usize();
    linear[destination..destination + WORD]
        .copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 9]);
    let (status, _taken, registers) = run(
        "memory-compare",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut (),
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(slot(&registers, Register::R12).to_signed(), 1);
}

#[test]
fn memory_copy64_executes_its_fixed_run() {
    let mut linear = memory();
    let source = SOURCE.to_usize();
    for (offset, byte) in linear[source..source + 64].iter_mut().enumerate() {
        *byte = offset
            .try_to_u8()
            .expect("a sixty-four-byte copy offset fits a byte");
    }
    let expected = linear[source..source + 64].to_vec();
    let (status, _taken, _registers) = run(
        "memory-copy-sixty-four",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut (),
    );
    assert_eq!(status, Status::Returned);
    let destination = DESTINATION.to_usize();
    assert_eq!(&linear[destination..destination + 64], expected);
}

#[test]
fn steps_a_loop_until_its_counter_reaches_the_bound() {
    let mut linear = memory();
    let (status, taken, registers) = run(
        "copies-one-word-in-loop",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut (),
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
        &mut (),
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
    let mut linear = memory();
    stepping(
        "answers-through-two-calls",
        PulleyOptions::unshaped(),
        &mut linear,
        |stepper, record| {
            let before = stepper.stack();
            stepper.enter(record, &mut ()).expect("a body steps");
            assert_eq!(stepper.stack(), before, "a run left the stack moved");
        },
    );
}

#[test]
fn writes_through_the_frame_pointer_a_body_reads() {
    let mut linear = memory();
    let _ran = run(
        "answers-through-two-calls",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut (),
    );
    let at = LINEAR_BYTES - FRAME_BYTES.to_usize() + FRAME_SLOT.to_usize();
    assert_eq!(
        u64::from_le_bytes(
            linear[at..at + WORD]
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
    let (status, _taken, registers) = run(
        "counts-set-bytes",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut (),
    );
    assert_eq!(status, Status::Returned);
    let expected = u64::from_usize(scanned / SET_BYTE_STRIDE);
    assert_eq!(
        slot(&registers, TOTAL_REGISTER),
        expected,
        "a byte loop counted the wrong number of set bytes",
    );
}
