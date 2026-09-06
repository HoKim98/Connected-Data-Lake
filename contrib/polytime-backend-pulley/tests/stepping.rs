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
//! backend. A hand-written table of guest bodies belongs nowhere here: it is a
//! second statement of a program nothing measures, and what this steps is an
//! image the format carries.

mod fixture;

use ::wasm_direct_core::primitive::{
    BigPrimitive, Primitive, ShortPrimitive, UnsignedPrimitive,
};

use ::polyasm_format::{
    executable::{Opcode, OperandLayout},
    ir::Program,
    register::Register,
};
use ::polytime_backend_jit::analysis::recording::RecordingMachine;
use ::polytime_backend_pulley::{
    Host, Interpreter, InterpreterConfiguration, PulleyBackend, PulleyOptions,
    Reacher, SilentHost, Status,
};
use ::polytime_core::{
    backend::{Directing, Extending, Extent, Reach},
    capability::Capabilities,
    plugin::{Guard, Plugin},
};

use crate::fixture::{
    ANSWER, ANSWER_REGISTER, COUNTER_REGISTER, DESTINATION, FRAME_BYTES,
    FRAME_SLOT, GENERIC_HOST_CALL, LINEAR_BYTES, SCANNED, SET_BYTE_STRIDE,
    SOURCE, TOTAL_REGISTER, TURNS, WORD,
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
    opcode: Option<Opcode>,
}

impl Guard for Refuses {
    fn name(&self) -> ::polyasm_format::plugin::Role {
        ::polyasm_format::plugin::Role::Bounds
    }

    fn admits_record(&self, record: u32) -> bool {
        self.record != Some(record)
    }

    fn admits_opcode(&self, opcode: Opcode) -> bool {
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
    let mut stepper = Stepper::new(InterpreterConfiguration {
        bodies: &bodies,
        linear,
        options: backend.options(),
    });
    let status = stepper.enter(record, host).expect("a body refused to step");
    (status, stepper.taken(), *stepper.registers())
}

fn memory() -> Vec<u8> {
    vec![0; LINEAR_BYTES]
}

/// Answers the register file slot one named register stands at.
fn slot(registers: &[u64; FILE], register: Register) -> u64 {
    *registers
        .get(usize::from(register.number()))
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
            Extending {
                program: &bytes,
                reach: moment,
                plugin: &(),
                capabilities: &Capabilities::NATIVE,
            },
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
        Directing {
            program: &bytes,
            reach: Reach::Loaded,
            plugin: &(),
            machine: &mut machine,
        },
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
/// not open at all satisfies, so a fixture writing a container the opener
/// declines turns every refusal below green while checking none of them.
fn admitted(bytes: &[u8], check: &Refuses) -> bool {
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
    let (bytes, _record) = program("generic-host-call");
    assert!(
        admitted(&bytes, &Refuses::default()),
        "a check that refuses nothing refused the image, so what follows \
         holds over nothing",
    );
    let refuses = Refuses {
        record: None,
        opcode: Some(Opcode::CallIndirectHost),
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
        "generic-host-call",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut heard,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(heard.ordinals, [u32::from(GENERIC_HOST_CALL.to_byte())]);
}

#[test]
fn epipe_run_host_is_refused_without_a_named_pulley_contract() {
    assert_eq!(
        Opcode::EpipeRunHost.operand_layout(),
        OperandLayout::EpipeRunHost
    );
    let (bytes, record) = program("epipe-run-host");
    let backend = PulleyBackend::new(PulleyOptions::unshaped());
    let (bodies, _metrics) = backend
        .open(&bytes)
        .expect("the ePipe fixture refused to open");
    let mut linear = memory();
    let mut stepper = Stepper::new(InterpreterConfiguration {
        bodies: &bodies,
        linear: &mut linear,
        options: backend.options(),
    });
    let mut heard = Heard::default();
    let error = stepper
        .enter(record, &mut heard)
        .expect_err("EpipeRunHost borrowed an unnamed host operation");
    assert_eq!(
        error.kind(),
        &::wasm_direct_core::error::ErrorKind::Unsupported
    );
    assert_eq!(stepper.taken(), 1);
    assert!(heard.ordinals.is_empty());
}

#[test]
fn runtime_work_read_is_refused_without_a_named_pulley_contract() {
    assert_eq!(
        Opcode::RuntimeWorkRead.operand_layout(),
        OperandLayout::RuntimeWorkRead
    );
    let (bytes, record) = program("runtime-work-read");
    let backend = PulleyBackend::new(PulleyOptions::unshaped());
    let (bodies, _metrics) = backend
        .open(&bytes)
        .expect("the runtime-work read fixture refused to open");
    let mut linear = memory();
    let mut stepper = Stepper::new(InterpreterConfiguration {
        bodies: &bodies,
        linear: &mut linear,
        options: backend.options(),
    });
    let mut heard = Heard::default();
    let error = stepper
        .enter(record, &mut heard)
        .expect_err("RuntimeWorkRead borrowed an unnamed host operation");
    assert_eq!(
        error.kind(),
        &::wasm_direct_core::error::ErrorKind::Unsupported
    );
    assert_eq!(stepper.taken(), 1);
    assert!(heard.ordinals.is_empty());
}

#[test]
fn runtime_work_abort_is_refused_without_a_named_pulley_contract() {
    assert_eq!(
        Opcode::RuntimeWorkAbort.operand_layout(),
        OperandLayout::RuntimeWorkAbort
    );
    let (bytes, record) = program("runtime-work-abort");
    let backend = PulleyBackend::new(PulleyOptions::unshaped());
    let (bodies, _metrics) = backend
        .open(&bytes)
        .expect("the runtime-work abort fixture refused to open");
    let mut linear = memory();
    let mut stepper = Stepper::new(InterpreterConfiguration {
        bodies: &bodies,
        linear: &mut linear,
        options: backend.options(),
    });
    let mut heard = Heard::default();
    let error = stepper
        .enter(record, &mut heard)
        .expect_err("RuntimeWorkAbort borrowed an unnamed host operation");
    assert_eq!(
        error.kind(),
        &::wasm_direct_core::error::ErrorKind::Unsupported
    );
    assert_eq!(stepper.taken(), 1);
    assert!(heard.ordinals.is_empty());
}

#[test]
fn runtime_work_wake_is_refused_without_a_named_pulley_contract() {
    assert_eq!(
        Opcode::RuntimeWorkWake.operand_layout(),
        OperandLayout::RuntimeWorkWake
    );
    let (bytes, record) = program("runtime-work-wake");
    let backend = PulleyBackend::new(PulleyOptions::unshaped());
    let (bodies, _metrics) = backend
        .open(&bytes)
        .expect("the runtime-work wake fixture refused to open");
    let mut linear = memory();
    let mut stepper = Stepper::new(InterpreterConfiguration {
        bodies: &bodies,
        linear: &mut linear,
        options: backend.options(),
    });
    let mut heard = Heard::default();
    let error = stepper
        .enter(record, &mut heard)
        .expect_err("RuntimeWorkWake borrowed an unnamed host operation");
    assert_eq!(
        error.kind(),
        &::wasm_direct_core::error::ErrorKind::Unsupported
    );
    assert_eq!(stepper.taken(), 1);
    assert!(heard.ordinals.is_empty());
}

#[test]
fn runtime_work_wake_current_is_refused_without_a_named_pulley_contract() {
    assert_eq!(
        Opcode::RuntimeWorkWakeCurrent.operand_layout(),
        OperandLayout::RuntimeWorkWakeCurrent
    );
    let (bytes, record) = program("runtime-work-wake-current");
    let backend = PulleyBackend::new(PulleyOptions::unshaped());
    let (bodies, _metrics) = backend
        .open(&bytes)
        .expect("the current-work wake fixture refused to open");
    let mut linear = memory();
    let mut stepper = Stepper::new(InterpreterConfiguration {
        bodies: &bodies,
        linear: &mut linear,
        options: backend.options(),
    });
    let mut heard = Heard::default();
    let error = stepper.enter(record, &mut heard).expect_err(
        "RuntimeWorkWakeCurrent borrowed an unnamed host operation",
    );
    assert_eq!(
        error.kind(),
        &::wasm_direct_core::error::ErrorKind::Unsupported
    );
    assert_eq!(stepper.taken(), 1);
    assert!(heard.ordinals.is_empty());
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
    let mut stepper = Stepper::new(InterpreterConfiguration {
        bodies: &bodies,
        linear: &mut linear,
        options: backend.options(),
    });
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
fn memory_copy_executes_its_counted_run() {
    let mut linear = memory();
    let source = SOURCE.to_usize();
    linear[source..source + WORD].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let (status, _taken, _registers) = run(
        "memory-copy",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    let destination = DESTINATION.to_usize();
    assert_eq!(
        &linear[destination..destination + WORD],
        [1, 2, 3, 4, 5, 6, 7, 8],
    );
}

#[test]
fn memory_move_executes_its_overlapping_run() {
    let mut linear = memory();
    let source = SOURCE.to_usize();
    linear[source..source + WORD].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let expected = linear[source..source + WORD].to_vec();
    let (status, _taken, _registers) = run(
        "memory-move",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(&linear[source + 4..source + 4 + WORD], expected);
}

#[test]
fn memory_set_executes_its_counted_fill() {
    let mut linear = memory();
    let (status, _taken, _registers) = run(
        "memory-set",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    let destination = DESTINATION.to_usize();
    assert_eq!(&linear[destination..destination + WORD], [0xab; WORD]);
}

#[test]
fn memory_compare_executes_and_writes_its_ordering() {
    let mut linear = memory();
    let source = SOURCE.to_usize();
    let destination = DESTINATION.to_usize();
    linear[source..source + WORD].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    linear[destination..destination + WORD]
        .copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 9]);
    let (status, _taken, registers) = run(
        "memory-compare",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    assert_eq!(slot(&registers, Register::R12).to_signed(), 1);
}

#[test]
fn memory_copy8_executes_its_fixed_run() {
    let mut linear = memory();
    let source = SOURCE.to_usize();
    linear[source..source + WORD].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let (status, _taken, _registers) = run(
        "memory-copy-eight",
        PulleyOptions::unshaped(),
        &mut linear,
        &mut SilentHost,
    );
    assert_eq!(status, Status::Returned);
    let destination = DESTINATION.to_usize();
    assert_eq!(
        &linear[destination..destination + WORD],
        [1, 2, 3, 4, 5, 6, 7, 8],
    );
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
        &mut SilentHost,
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
    let mut stepper = Stepper::new(InterpreterConfiguration {
        bodies: &bodies,
        linear: &mut linear,
        options: backend.options(),
    });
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
    let mut stepper = Stepper::new(InterpreterConfiguration {
        bodies: &bodies,
        linear: &mut linear,
        options: backend.options(),
    });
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
    let mut stepper = Stepper::new(InterpreterConfiguration {
        bodies: &bodies,
        linear: &mut linear,
        options: backend.options(),
    });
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
