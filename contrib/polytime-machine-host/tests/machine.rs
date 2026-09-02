//! What the host machine promises, checked on every body shape it writes.
//!
//! Nothing here times anything. Every assertion is about what the machine
//! decided: what a record answered, what it left in memory, where the stack
//! pointer stood afterwards, and which refusals it made.

use polyasm_format::{executable::Opcode, syscall::Id};
use polytime_core::capability::{Arch, Ground};
use polytime_machine_host::{
    Emitter, Environment, HostMachine, HostMachineOptions, Machine, Step,
    StepKind,
    native::SAVES_NOTHING,
    scenario::{Named, Program, Scenario},
    step::STEP_BYTES,
};
use wasm_direct_core::primitive::{BigPrimitive, Primitive, ShortPrimitive};

/// How much room an emitted record is given.
const OBJECT_BYTES: usize = 1 << 20;

/// How wide a register file the machine under test carries.
const REGISTERS: usize = 8;

/// The byte a copying record's source is filled with.
const FILLER: u8 = 42;

/// The byte an allocation is poisoned with before a record takes it.
const POISON: u8 = 0xaa;

fn options() -> HostMachineOptions {
    HostMachineOptions {
        identity: 7,
        stack_bytes: 8 * 1024 * 1024,
    }
}

fn program() -> Program {
    Program::all().expect("every body shape builds")
}

#[test]
fn every_declared_body_shape_is_written() {
    let names: Vec<&str> =
        program().named().iter().map(|named| named.name).collect();
    for expected in [
        "constant-return",
        "copy-one-word",
        "copy-one-word-in-loop",
        "copy-one-cache-line",
        "copy-one-cache-line-in-loop",
        "copy-one-page",
        "copy-one-page-in-loop",
        "allocate-zero-bytes-uninitialized",
        "allocate-zero-bytes-uninitialized-in-loop",
        "allocate-zero-bytes-zeroed",
        "allocate-zero-bytes-zeroed-in-loop",
        "allocate-one-word-uninitialized",
        "allocate-one-word-uninitialized-in-loop",
        "allocate-one-word-zeroed",
        "allocate-one-word-zeroed-in-loop",
        "allocate-one-cache-line-uninitialized",
        "allocate-one-cache-line-uninitialized-in-loop",
        "allocate-one-cache-line-zeroed",
        "allocate-one-cache-line-zeroed-in-loop",
        "allocate-one-page-uninitialized",
        "allocate-one-page-uninitialized-in-loop",
        "allocate-one-page-zeroed",
        "allocate-one-page-zeroed-in-loop",
    ] {
        assert!(names.contains(&expected), "{expected} is missing");
    }
}

#[test]
fn a_program_carries_one_body_and_one_record_for_each_name() {
    let program = program();
    assert_eq!(program.bodies().len(), program.named().len());
    assert_eq!(&program.container()[..4], b"POLY");
    assert!(
        program
            .named()
            .windows(2)
            .all(|pair| pair[0].name < pair[1].name),
        "the record names ascend, as the format requires"
    );
    assert!(program.record("no-such-body").is_err());
}

#[test]
fn every_record_answers_the_count_its_body_names() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    machine.linear()[..4096].fill(FILLER);
    for (record, named) in program.named().iter().enumerate() {
        let status = machine
            .enter(
                u32::try_from_usize(record)
                    .expect("the count fits a record number"),
            )
            .unwrap_or_else(|_| panic!("{} runs", named.name));
        assert_eq!(status, named.scenario.status(), "{}", named.name);
    }
}

#[test]
fn a_copying_record_moves_exactly_the_bytes_it_names() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    for name in ["copy-one-word", "copy-one-cache-line", "copy-one-page"] {
        let record = program.record(name).expect("the record is there");
        let scenario = program.scenario(record).expect("the body is there");
        let Scenario::Copy { bytes, .. } = scenario else {
            panic!("{name} is a copying body")
        };
        let bytes = bytes.to_usize();
        let destination = scenario.destination().to_usize();
        machine.linear()[..bytes].fill(FILLER);
        machine.linear()[destination..destination + bytes + 1].fill(0);
        machine.enter(record).expect("the record runs");
        assert_eq!(
            &machine.linear()[destination..destination + bytes],
            &vec![FILLER; bytes][..],
            "{name} copied its bytes"
        );
        assert_eq!(
            machine.linear()[destination + bytes],
            0,
            "{name} wrote past its destination"
        );
    }
}

#[test]
fn a_thousand_copies_leave_what_one_copy_leaves() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    machine.linear()[..4096].fill(FILLER);
    for (once, repeatedly) in [
        ("copy-one-word", "copy-one-word-in-loop"),
        ("copy-one-cache-line", "copy-one-cache-line-in-loop"),
        ("copy-one-page", "copy-one-page-in-loop"),
    ] {
        let single = program.record(once).expect("the record is there");
        machine.enter(single).expect("the record runs");
        let after_one = machine.linear().to_vec();
        let many = program.record(repeatedly).expect("the record is there");
        machine.enter(many).expect("the record runs");
        assert_eq!(machine.linear(), &after_one[..], "{repeatedly}");
    }
}

#[test]
fn a_zeroed_allocation_is_zero_and_an_untouched_one_is_not() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    let top = machine.linear().len();
    for (name, zeroed) in [
        ("allocate-one-page-zeroed", true),
        ("allocate-one-page-uninitialized", false),
        ("allocate-one-cache-line-zeroed", true),
        ("allocate-one-cache-line-uninitialized", false),
        ("allocate-one-word-zeroed", true),
        ("allocate-one-word-uninitialized", false),
    ] {
        let record = program.record(name).expect("the record is there");
        let scenario = program.scenario(record).expect("the body is there");
        let Scenario::Malloc { bytes, .. } = scenario else {
            panic!("{name} is an allocating body")
        };
        let bytes = bytes.to_usize();
        machine.linear()[top - bytes..].fill(POISON);
        machine.enter(record).expect("the record runs");
        let taken = &machine.linear()[top - bytes..];
        if zeroed {
            assert!(taken.iter().all(|byte| *byte == 0), "{name}");
        } else {
            assert!(taken.iter().all(|byte| *byte == POISON), "{name}");
        }
    }
}

#[test]
fn an_allocation_is_given_back_when_the_record_answers() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    let top = u64::from_usize(program.linear_bytes());
    for (record, named) in program.named().iter().enumerate() {
        machine
            .enter(
                u32::try_from_usize(record)
                    .expect("the count fits a record number"),
            )
            .expect("the record runs");
        assert_eq!(machine.stack(), top, "{}", named.name);
    }
}

#[test]
fn entering_a_record_twice_answers_twice_the_same() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    machine.linear()[..4096].fill(FILLER);
    for (record, named) in program.named().iter().enumerate() {
        let record = u32::try_from_usize(record)
            .expect("the count fits a record number");
        let first = machine.enter(record).expect("the record runs");
        let retired = machine.retired();
        let second = machine.enter(record).expect("the record runs again");
        assert_eq!(first, second, "{}", named.name);
        assert_eq!(retired, machine.retired(), "{}", named.name);
    }
}

#[test]
fn a_record_begins_from_a_file_of_zeroes() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    machine.registers().fill(u64::MAX);
    let record = program
        .record("constant-return")
        .expect("the record is there");
    assert_eq!(machine.enter(record).expect("the record runs"), 0);
    assert_eq!(machine.registers(), &[0; REGISTERS]);
    assert_eq!(machine.retired(), 2);
}

#[test]
fn a_record_this_machine_has_not_is_refused() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    assert!(
        machine
            .enter(
                u32::try_from_usize(program.named().len())
                    .expect("the count fits a record number")
            )
            .is_err()
    );
}

#[test]
fn a_stack_that_may_not_grow_refuses_an_allocation() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        HostMachineOptions {
            stack_bytes: 8,
            ..options()
        },
    )
    .expect("the machine takes the program");
    let record = program
        .record("allocate-one-page-uninitialized")
        .expect("it is there");
    assert!(machine.enter(record).is_err());
    let record = program
        .record("allocate-zero-bytes-uninitialized")
        .expect("it is there");
    assert!(machine.enter(record).is_ok());
}

#[test]
fn a_memory_too_small_for_a_record_is_refused_rather_than_faulted() {
    let program = program();
    let mut linear = vec![0; 16];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    let record = program.record("copy-one-page").expect("it is there");
    assert!(machine.enter(record).is_err());
}

#[test]
fn a_body_that_runs_past_the_program_is_refused() {
    let program = program();
    let bodies = [[
        0,
        u32::try_from_usize(program.code().len())
            .expect("the count fits a record number")
            + 1,
        1,
    ]];
    let mut linear = vec![0; 16];
    let mut object = vec![0; OBJECT_BYTES];
    assert!(
        HostMachine::<REGISTERS>::new(
            program.code(),
            &bodies,
            &mut linear,
            &mut object,
            options(),
        )
        .is_err()
    );
}

#[test]
fn a_host_call_writes_its_answer_into_the_slice_it_was_given() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    let mut answers = [u64::MAX; 4];
    let answered = machine
        .call(u32::from(Id::RuntimeCurrentId.to_byte()), &[], &mut answers)
        .expect("the machine knows which one it is");
    assert_eq!(answered, 1);
    assert_eq!(answers[0], u64::from(options().identity));
    assert_eq!(answers[1], u64::MAX);
}

#[test]
fn a_host_call_refuses_a_slice_it_cannot_answer_into() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    assert!(
        machine
            .call(u32::from(Id::RuntimeCurrentId.to_byte()), &[], &mut [])
            .is_err()
    );
    assert!(
        machine
            .call(u32::from(Id::TimeSleepRaw.to_byte()), &[], &mut [0; 4])
            .is_err()
    );
    assert!(machine.call(u32::MAX, &[], &mut [0; 4]).is_err());
    assert!(
        machine
            .call(u32::from(Id::EdmaRead.to_byte()), &[0; 4], &mut [0; 4])
            .is_err()
    );
    assert!(
        machine
            .call(u32::from(Id::RuntimeAbort.to_byte()), &[0], &mut [0; 4])
            .is_err()
    );
}

#[test]
fn the_record_that_asks_the_host_to_sleep_answers_through_the_host() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    let record = program.record("host-timed-op-call").expect("it is there");
    assert_eq!(machine.enter(record).expect("the record runs"), 0);
    assert_eq!(machine.retired(), 3);
}

#[test]
fn one_body_alone_builds_the_same_record_it_does_in_company() {
    let named = Named {
        name: "copy-one-word",
        scenario: Scenario::Copy {
            bytes: 8,
            repeats: 1,
        },
    };
    let one = Program::build(&[named]).expect("one body builds");
    let whole = program();
    let record = whole.record("copy-one-word").expect("it is there");
    let body = whole.bodies()[record.to_usize()];
    let start = body[0].to_usize();
    let end = start + body[1].to_usize();
    assert_eq!(one.code(), &whole.code()[start..end]);
}

/// Answers what any machine answers for one record, naming no machine.
fn through_the_boundary(machine: &mut impl Machine, record: u32) -> u32 {
    machine.registers().fill(u64::MAX);
    machine.enter(record).expect("the record runs")
}

#[test]
fn the_no_op_machine_and_this_one_are_reached_the_same_way() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    let record = program.record("copy-one-word").expect("it is there");
    assert_eq!(through_the_boundary(&mut machine, record), 1);

    let mut nothing = ();
    assert_eq!(through_the_boundary(&mut nothing, record), 0);
    assert!(nothing.linear().is_empty());
}

/// Issues one directive of every kind this machine has a lane for.
///
/// This is the part a backend plays: it walks PolyASM and directs the
/// lowering one step at a time, and what each step becomes is the machine's
/// to decide. Nothing here spells a step for the machine.
fn direct(machine: &mut impl Machine, record: u32) -> usize {
    machine.open(record).expect("the record opens");
    machine
        .emit_const(u32::from(Opcode::Xconst64.tag()), 1, 42)
        .expect("a constant");
    machine
        .emit_move(u32::from(Opcode::Xmov.tag()), 2, 1)
        .expect("a move");
    machine
        .emit_binary(u32::from(Opcode::Xadd64.tag()), 3, 1, 2)
        .expect("a sum");
    machine
        .emit_unary(u32::from(Opcode::Zext8.tag()), 4, 3)
        .expect("an extension");
    machine
        .emit_load(u32::from(Opcode::XLoad64LeO32.tag()), 5, 1, 0)
        .expect("a load");
    machine
        .emit_store(u32::from(Opcode::XStore64LeO32.tag()), 5, 2, 8)
        .expect("a store");
    machine
        .emit_binary(u32::from(Opcode::Xult64.tag()), 6, 1, 2)
        .expect("a comparison");
    machine
        .emit_branch(u32::from(Opcode::BrIf.tag()), 6, 0, 0, 0)
        .expect("a branch");
    machine.emit_jump(9).expect("a jump");
    machine
        .emit_frame_open(64, SAVES_NOTHING)
        .expect("a frame opening");
    machine
        .emit_frame_close(64, SAVES_NOTHING)
        .expect("a frame closing");
    machine
        .emit_host_call(u32::from(Id::TimeSleepRaw.to_byte()))
        .expect("a host call");
    machine.emit_trap(3, 7).expect("a guard");
    machine.emit_return().expect("a return");
    14
}

#[test]
fn one_directive_becomes_one_step_of_the_table() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    let record = program.record("constant-return").expect("it is there");
    let directed = direct(&mut machine, record);
    assert_eq!(
        machine.close().expect("the record closes"),
        directed * STEP_BYTES
    );

    let table = machine.emitted().to_vec();
    assert_eq!(table.len(), directed * STEP_BYTES);
    let kinds: Vec<StepKind> = (0..directed)
        .map(|index| Step::at(&table, index).expect("the step reads").kind)
        .collect();
    assert_eq!(
        kinds,
        [
            StepKind::Const,
            StepKind::Move,
            StepKind::Binary,
            StepKind::Unary,
            StepKind::Load,
            StepKind::Store,
            StepKind::Binary,
            StepKind::Branch,
            StepKind::Jump,
            StepKind::FrameOpen,
            StepKind::FrameClose,
            StepKind::HostCall,
            StepKind::Trap,
            StepKind::Return,
        ]
    );

    let constant = Step::at(&table, 0).expect("the step reads");
    assert_eq!(constant.into, 1);
    assert_eq!(constant.immediate, 42);
    let sum = Step::at(&table, 2).expect("the step reads");
    assert_eq!(sum.aux, u32::from(Opcode::Xadd64.tag()));
    assert_eq!((sum.into, sum.left, sum.right), (3, 1, 2));
    let load = Step::at(&table, 4).expect("the step reads");
    assert_eq!(
        (load.into, load.left, load.aux),
        (5, 1, u32::from(Opcode::XLoad64LeO32.tag())),
        "a load carries the tag it came from, which names its width, its \
         signedness and its addressing family together",
    );
    let host = Step::at(&table, 11).expect("the step reads");
    assert_eq!(host.aux, u32::from(Id::TimeSleepRaw.to_byte()));
}

#[test]
fn a_step_this_machine_has_no_lane_for_is_refused() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    machine.open(0).expect("the record opens");
    assert!(machine.emit_vector(0, 1, 2, 3).is_err());
    assert!(machine.emit_atomic(0, 1, 2, 3).is_err());
    assert!(machine.emit_binary(u32::MAX, 1, 2, 3).is_err());
    assert!(machine.emit_unary(u32::MAX, 1, 2).is_err());
    assert!(machine.emit_host_call(u32::MAX).is_err());
    assert!(machine.emit_call(u32::MAX).is_err());
    assert!(
        !machine
            .emit_memory_constant(0, 1, 2, 8)
            .expect("the constant form is answered")
    );
    assert_eq!(machine.close().expect("the record closes"), 0);
    assert!(machine.emitted().is_empty());
}

#[test]
fn a_directive_needs_a_record_to_have_been_opened() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    assert!(machine.emit_return().is_err());
    assert!(machine.close().is_err());
    assert!(
        machine
            .open(
                u32::try_from_usize(program.named().len())
                    .expect("the count fits a record number")
            )
            .is_err()
    );
    machine.open(0).expect("the record opens");
    assert!(machine.open(1).is_err());
    machine.emit_return().expect("a return");
    assert_eq!(machine.close().expect("the record closes"), STEP_BYTES);
}

#[test]
fn a_buffer_that_cannot_hold_a_step_is_refused() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; STEP_BYTES];
    let mut machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    machine.open(0).expect("the record opens");
    machine
        .emit_const(u32::from(Opcode::Xconst64.tag()), 0, 1)
        .expect("the first step fits");
    assert!(
        machine
            .emit_const(u32::from(Opcode::Xconst64.tag()), 0, 2)
            .is_err()
    );
    assert_eq!(machine.emitted().len(), STEP_BYTES);
}

#[test]
fn what_this_machine_can_be_asked_for_is_polyasm_and_not_the_host() {
    let program = program();
    let mut linear = vec![0; program.linear_bytes()];
    let mut object = vec![0; OBJECT_BYTES];
    let machine = HostMachine::<REGISTERS>::new(
        program.code(),
        program.bodies(),
        &mut linear,
        &mut object,
        options(),
    )
    .expect("the machine takes the program");
    let capabilities = machine.capabilities();
    assert_eq!(capabilities.arch, Arch::Polyasm64);
    assert!(capabilities.arch.is_poly());
    assert_eq!(capabilities.ground, Ground::Hosted);
    assert!(capabilities.hosted());
    assert!(!capabilities.needs_atomics());
    assert!(!capabilities.needs_fences());
    assert_eq!(capabilities.vector_bytes(), 0);
    assert!(!capabilities.expands_copy(1));
    assert_eq!(
        capabilities.held_registers,
        u32::try_from_usize(REGISTERS).expect("the count fits a record number")
    );
    assert_eq!(capabilities.word_bytes, 8);
    assert_eq!(capabilities.timing, None);
    assert!(capabilities.design.is_none());
    assert!(capabilities.checked().is_ok());
}
