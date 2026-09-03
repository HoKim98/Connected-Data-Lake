//! What the emitting half writes, asserted byte for byte.
//!
//! These are the assertions the loader cannot make. `tests/emission.rs` ends
//! by loading a container and asserting on what the loader saw, which is the
//! standard for a file; this one is about the bytes that go into it, where a
//! spelling choice, an operand order or a program counter is the whole of
//! what is under test and a decoder would only agree that both spellings
//! decode.
//!
//! Nothing here reads a clock, and nothing here may. An encoder is right or
//! wrong about the bytes, and how long it took to be right about them says
//! nothing about either this machine or the target.

use ::wasm_direct_core::primitive::ShortPrimitive;

use ::polyasm_format::executable::{
    Instruction, InstructionRecord, InstructionStream, Opcode,
};
use ::polyasm_format::ir::{STEP_REGISTERS, Step};
use ::polyasm_format::register::Register;
use ::polytime_core::{
    capability::{Arch, Instructions},
    environment::Environment,
    machine::Emitter,
};
use ::polytime_machine_polyasm::{
    Frame, PolyasmMachine, PolyasmMachineOptions, select::Selected,
};

/// The callee-saved set a fixture frame preserves.
///
/// Empty: these bodies open a frame for their locals and save no
/// register, which is the plain `PushFrame` PolyASM spells.
const SAVES_NOTHING: u32 = 0;

/// A machine wide enough for every body these tests write.
type Written = PolyasmMachine<32, 4096, 256>;

fn emitter() -> Box<Written> {
    Box::new(Written::default())
}

fn plain() -> Box<Written> {
    Box::new(Written::new(PolyasmMachineOptions::plain()))
}

/// Answers every opcode one machine wrote.
fn opcodes(machine: &Written) -> Vec<Opcode> {
    machine.frames().iter().map(|frame| frame.opcode).collect()
}

/// Answers one machine's whole operand arena.
fn operands(machine: &Written, frame: &Frame) -> Vec<u8> {
    machine.operands(frame).to_vec()
}

/// Frames one machine's record the way the format itself frames one.
///
/// This is the bridge the machine deliberately does not carry: the canonical
/// frame header is `polyasm-format`'s and its writer owns a `Vec`, so a caller
/// that may allocate builds it. That the frames survive the round trip is the
/// assertion, what this machine answers is exactly what the format's own
/// encoder accepts.
fn framed(machine: &Written, record: u32) -> InstructionStream {
    let records: Vec<InstructionRecord> = machine
        .record(record)
        .expect("the machine opened no such record")
        .iter()
        .map(|frame| {
            InstructionRecord::new(
                frame.opcode,
                frame.advance,
                frame.operand_offset,
                machine.operands(frame).to_vec(),
            )
            .expect("the machine wrote a frame the format refuses")
        })
        .collect();
    InstructionStream::new(&records)
        .expect("the machine wrote a body the format cannot frame")
}

fn read_back(stream: &InstructionStream) -> Vec<Instruction<'_>> {
    ::polyasm_format::executable::instructions(
        stream.bytes(),
        stream.code_size(),
    )
    .expect("the format framed a body it cannot read")
    .collect()
}

#[test]
fn writes_one_record_as_the_instructions_its_directives_named() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 7).expect("a record refused to open");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 0, 5)
        .expect("a constant is refused");
    Emitter::emit_move(&mut machine, u32::from(Opcode::Xmov.tag()), 1, 0)
        .expect("a move is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    let bytes =
        Emitter::close(&mut machine).expect("a record refused to close");

    assert_eq!(
        opcodes(&machine),
        [Opcode::Xconst8, Opcode::Xmov, Opcode::Ret]
    );
    assert_eq!(machine.bytes(), [0, 5, 1, 0]);
    assert_eq!(bytes, 4);
    let opened = machine.opened();
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].record, 7);
    assert_eq!(opened[0].count, 3);
    assert_eq!(opened[0].code_size, 4 + 4 + 2);
}

#[test]
fn gives_every_instruction_the_program_counter_it_is_fetched_at() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 0, 5)
        .expect("a constant is refused");
    Emitter::emit_move(&mut machine, u32::from(Opcode::Xmov.tag()), 1, 0)
        .expect("a move is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let pcs: Vec<u32> = machine.frames().iter().map(|frame| frame.pc).collect();
    assert_eq!(pcs, [0, 4, 8]);
    let advances: Vec<u16> =
        machine.frames().iter().map(|frame| frame.advance).collect();
    assert_eq!(advances, [4, 4, 2]);
}

#[test]
fn writes_a_constant_in_the_narrowest_instruction_that_holds_it() {
    let cases: [(u64, Opcode, &[u8]); 6] = [
        (0, Opcode::Xzero, &[3]),
        (1, Opcode::Xone, &[3]),
        (5, Opcode::Xconst8, &[3, 5]),
        (0x1234, Opcode::Xconst16, &[3, 0x34, 0x12]),
        (0x0012_3456, Opcode::Xconst32, &[3, 0x56, 0x34, 0x12, 0x00]),
        (
            0x0012_3456_789a_bcde,
            Opcode::Xconst64,
            &[3, 0xde, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12, 0x00],
        ),
    ];
    for (value, opcode, expected) in cases {
        let mut machine = emitter();
        Emitter::open(&mut machine, 0).expect("a record refused to open");
        Emitter::emit_const(
            &mut machine,
            u32::from(Opcode::Xconst64.tag()),
            3,
            u128::from(value),
        )
        .expect("a constant is refused");
        Emitter::close(&mut machine).expect("a record refused to close");
        assert_eq!(opcodes(&machine), [opcode], "constant {value:#x}");
        assert_eq!(machine.bytes(), expected, "constant {value:#x}");
    }
}

#[test]
fn writes_a_negative_constant_narrow_because_the_narrow_form_sign_extends() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_const(
        &mut machine,
        u32::from(Opcode::Xconst64.tag()),
        1,
        u128::from(u64::MAX),
    )
    .expect("a constant is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::Xconst8]);
    assert_eq!(machine.bytes(), [1, 0xff]);
}

#[test]
fn writes_every_constant_wide_when_no_narrowing_was_asked_for() {
    let mut machine = plain();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 3, 0)
        .expect("a constant is refused");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 3, 5)
        .expect("a constant is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::Xconst64, Opcode::Xconst64]);
    assert_eq!(
        machine.bytes(),
        [3, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 0, 0, 0, 0, 0, 0, 0],
    );
}

#[test]
fn packs_three_registers_into_the_halfword_polyasm_reads_them_as() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_binary(
        &mut machine,
        u32::from(Opcode::Xadd64.tag()),
        1,
        2,
        3,
    )
    .expect("a two-operand step is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    let packed: u16 = 1 | (2 << 5) | (3 << 10);
    assert_eq!(opcodes(&machine), [Opcode::Xadd64]);
    assert_eq!(machine.bytes(), packed.to_le_bytes());
}

#[test]
fn refuses_a_packed_step_naming_a_register_the_halfword_cannot_hold() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_binary(
            &mut machine,
            u32::from(Opcode::Xadd64.tag()),
            32,
            0,
            0
        )
        .is_err(),
        "a register outside the packed field is accepted",
    );
}

#[test]
fn refuses_a_two_operand_step_whose_opcode_carries_no_such_schema() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_binary(
            &mut machine,
            u32::from(Opcode::Ret.tag()),
            0,
            1,
            2
        )
        .is_err(),
        "a step with no register schema is accepted",
    );
}

#[test]
fn folds_an_immediate_into_the_instruction_that_carries_one() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_binary_constant(
        &mut machine,
        u32::from(Opcode::Xadd64U32.tag()),
        1,
        2,
        4096,
    )
    .expect("a folded step is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert!(
        machine
            .capabilities()
            .instructions
            .contains(Instructions::FOLD_IMMEDIATE),
        "a machine that folds an immediate said it does not",
    );
    assert_eq!(opcodes(&machine), [Opcode::Xadd64U32]);
    assert_eq!(machine.bytes(), [1, 2, 0x00, 0x10, 0x00, 0x00]);
}

#[test]
fn refuses_an_immediate_the_named_opcode_cannot_carry() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_binary_constant(
            &mut machine,
            u32::from(Opcode::Xadd64.tag()),
            1,
            2,
            4
        )
        .is_err(),
        "an opcode with no immediate accepted one",
    );
    assert!(
        Emitter::emit_binary_constant(
            &mut machine,
            u32::from(Opcode::Xadd64U8.tag()),
            1,
            2,
            300
        )
        .is_err(),
        "a one-byte immediate accepted three hundred",
    );
    assert_eq!(machine.frames().len(), 0, "a refused step is still written");
}

#[test]
fn writes_a_store_in_its_own_operand_order_and_not_a_load_reversed() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_load(
        &mut machine,
        u32::from(Opcode::XLoad64LeO32.tag()),
        2,
        3,
        16,
    )
    .expect("a load is refused");
    Emitter::emit_store(
        &mut machine,
        u32::from(Opcode::XStore64LeO32.tag()),
        2,
        3,
        16,
    )
    .expect("a store is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(operands(&machine, &frames[0]), [2, 3, 16, 0, 0, 0]);
    assert_eq!(operands(&machine, &frames[1]), [3, 16, 0, 0, 0, 2]);
}

#[test]
fn refuses_a_displacement_wider_than_polyasm_spells() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_load(
            &mut machine,
            u32::from(Opcode::XLoad64LeO32.tag()),
            0,
            1,
            i64::from(i32::MAX) + 1,
        )
        .is_err(),
        "a displacement no operand holds is accepted",
    );
}

#[test]
fn writes_a_forward_transfer_once_the_landing_it_names_is_known() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_branch(
        &mut machine,
        u32::from(Opcode::BrIfNot.tag()),
        3,
        0,
        0,
        2,
    )
    .expect("a branch is refused");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 1, 0)
        .expect("a constant is refused");
    Emitter::emit_label(&mut machine, 2).expect("a landing is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(frames[0].pc, 0);
    assert_eq!(frames[2].pc, 10);
    assert_eq!(operands(&machine, &frames[0]), [3, 10, 0, 0, 0]);
}

#[test]
fn writes_a_backward_transfer_as_a_negative_distance() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_label(&mut machine, 0).expect("a landing is refused");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 0, 1)
        .expect("a constant is refused");
    Emitter::emit_jump(&mut machine, 0).expect("a jump is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(frames[1].pc, 3);
    assert_eq!(operands(&machine, &frames[1]), (-3_i32).to_le_bytes());
}

#[test]
fn writes_a_two_register_branch_in_the_schema_its_tag_names() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_branch(
        &mut machine,
        u32::from(Opcode::BrIfXulteq64.tag()),
        4,
        5,
        0,
        1,
    )
    .expect("a branch is refused");
    Emitter::emit_label(&mut machine, 1).expect("a landing is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(operands(&machine, &frames[0]), [4, 5, 8, 0, 0, 0]);
}

#[test]
fn writes_an_immediate_branch_without_materialising_the_constant() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_branch(
        &mut machine,
        u32::from(Opcode::BrIfXeq64I8.tag()),
        4,
        0,
        -1,
        1,
    )
    .expect("a branch is refused");
    Emitter::emit_label(&mut machine, 1).expect("a landing is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    assert_eq!(opcodes(&machine), [Opcode::BrIfXeq64I8, Opcode::Ret]);
    let frames = machine.frames().to_vec();
    assert_eq!(operands(&machine, &frames[0]), [4, 0xff, 8, 0, 0, 0]);
}

#[test]
fn refuses_an_immediate_the_named_branch_cannot_compare_against() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_branch(
            &mut machine,
            u32::from(Opcode::BrIfXeq64I8.tag()),
            4,
            0,
            300,
            1
        )
        .is_err(),
        "a one-byte comparison accepted three hundred",
    );
}

#[test]
fn refuses_a_label_that_names_a_step_other_than_the_one_it_stands_before() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    assert!(
        Emitter::emit_label(&mut machine, 0).is_err(),
        "a label naming an already directed step is accepted",
    );
}

#[test]
fn refuses_a_transfer_that_names_a_landing_no_label_marked() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_jump(&mut machine, 4).expect("a jump is refused");
    assert!(
        Emitter::close(&mut machine).is_err(),
        "a record closed with a transfer reaching nothing",
    );
}

#[test]
fn refuses_a_directive_that_arrives_with_no_record_open() {
    let mut machine = emitter();
    assert!(
        Emitter::emit_return(&mut machine).is_err(),
        "a directive is written outside a record",
    );
    assert!(
        Emitter::close(&mut machine).is_err(),
        "a record closed with none open"
    );
}

#[test]
fn refuses_a_record_that_opens_while_one_is_already_open() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::open(&mut machine, 1).is_err(),
        "two records are open at once"
    );
}

#[test]
fn writes_a_frame_as_the_pair_polyasm_spells_it_in() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_frame_open(&mut machine, 16, SAVES_NOTHING)
        .expect("a frame is refused");
    Emitter::emit_frame_close(&mut machine, 16, SAVES_NOTHING)
        .expect("a frame is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(
        opcodes(&machine),
        [
            Opcode::PushFrame,
            Opcode::StackAlloc32,
            Opcode::StackFree32,
            Opcode::PopFrame,
        ],
    );
    assert_eq!(machine.bytes(), [16, 0, 0, 0, 16, 0, 0, 0]);
}

#[test]
fn writes_no_reservation_where_a_frame_reserves_nothing() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_frame_open(&mut machine, 0, SAVES_NOTHING)
        .expect("a frame is refused");
    Emitter::emit_frame_close(&mut machine, 0, SAVES_NOTHING)
        .expect("a frame is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::PushFrame, Opcode::PopFrame]);

    let mut kept = plain();
    Emitter::open(&mut kept, 0).expect("a record refused to open");
    Emitter::emit_frame_open(&mut kept, 0, SAVES_NOTHING)
        .expect("a frame is refused");
    Emitter::emit_frame_close(&mut kept, 0, SAVES_NOTHING)
        .expect("a frame is refused");
    Emitter::close(&mut kept).expect("a record refused to close");
    assert_eq!(
        opcodes(&kept),
        [
            Opcode::PushFrame,
            Opcode::StackAlloc32,
            Opcode::StackFree32,
            Opcode::PopFrame,
        ],
    );
}

#[test]
fn counts_a_directive_that_decomposes_as_one_step_and_not_as_two() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_frame_open(&mut machine, 16, SAVES_NOTHING)
        .expect("a frame is refused");
    Emitter::emit_label(&mut machine, 1).expect("a landing is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(machine.frames().len(), 3, "a frame wrote the wrong pair");
}

#[test]
fn leaves_a_call_for_a_linker_because_one_record_cannot_place_another() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 4).expect("a record refused to open");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 0, 1)
        .expect("a constant is refused");
    Emitter::emit_call(&mut machine, 9, &[]).expect("a call is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let relocations = machine.relocations();
    assert_eq!(relocations.len(), 1);
    assert_eq!(relocations[0].record, 9);
    assert_eq!(relocations[0].within, 4);
    assert_eq!(relocations[0].origin, 3);
    assert_eq!(
        machine.bytes()[relocations[0].at.to_usize()..],
        [0, 0, 0, 0]
    );
}

#[test]
fn writes_a_host_call_by_the_one_byte_polyasm_names_it_in() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_host_call(&mut machine, 3).expect("a host call is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::CallIndirectHost]);
    assert_eq!(machine.bytes(), [3]);

    let mut wide = emitter();
    Emitter::open(&mut wide, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_host_call(&mut wide, 300).is_err(),
        "a host ordinal no byte holds is accepted",
    );
}

#[test]
fn writes_a_refusal_as_the_instruction_that_carries_nothing() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_trap(&mut machine, 7, 12).expect("a refusal is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::Trap]);
    assert_eq!(machine.bytes(), [] as [u8; 0]);
}

#[test]
fn says_it_spells_no_bulk_step_and_then_refuses_one() {
    let mut machine = emitter();
    let capabilities = machine.capabilities();
    assert_eq!(capabilities.arch, Arch::Polyasm64);
    assert!(
        !capabilities
            .instructions
            .contains(Instructions::BULK_MEMORY),
        "a machine with no bulk instruction claimed one",
    );
    assert_eq!(capabilities.inline_copy_bytes, 0);

    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_memory(&mut machine, 0, 1, 2, 3).is_err(),
        "a bulk step is written where the ISA has none",
    );
    assert!(
        !Emitter::emit_memory_constant(&mut machine, 0, 1, 2, 64)
            .expect("a declined copy raised instead of declining"),
        "a bytecode target expanded a copy in place",
    );
}

#[test]
fn refuses_to_run_what_it_wrote() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert!(
        machine.enter(0).is_err(),
        "an emitting machine agreed to step a body",
    );
    assert!(
        machine.call(0, &[], &mut []).is_err(),
        "an emitting machine agreed to serve a host call",
    );
}

#[test]
fn writes_frames_the_formats_own_encoder_accepts_and_reads_back() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 2).expect("a record refused to open");
    Emitter::emit_frame_open(&mut machine, 32, SAVES_NOTHING)
        .expect("a frame is refused");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 0, 5)
        .expect("a constant is refused");
    Emitter::emit_load(
        &mut machine,
        u32::from(Opcode::XLoad64LeO32.tag()),
        1,
        0,
        8,
    )
    .expect("a load is refused");
    Emitter::emit_binary(
        &mut machine,
        u32::from(Opcode::Xadd64.tag()),
        2,
        1,
        0,
    )
    .expect("a two-operand step is refused");
    Emitter::emit_store(
        &mut machine,
        u32::from(Opcode::XStore64LeO32.tag()),
        2,
        0,
        8,
    )
    .expect("a store is refused");
    Emitter::emit_branch(
        &mut machine,
        u32::from(Opcode::BrIfNot.tag()),
        2,
        0,
        0,
        6,
    )
    .expect("a branch is refused");
    Emitter::emit_label(&mut machine, 6).expect("a landing is refused");
    Emitter::emit_frame_close(&mut machine, 32, SAVES_NOTHING)
        .expect("a frame is refused");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let stream = framed(&machine, 2);
    let read = read_back(&stream);
    let written = machine.record(2).expect("the machine opened no record");
    assert_eq!(read.len(), written.len());
    for (instruction, frame) in read.iter().zip(written) {
        assert_eq!(instruction.opcode(), frame.opcode);
        assert_eq!(instruction.advance(), frame.advance);
        assert_eq!(instruction.operands(), machine.operands(frame));
    }
    assert_eq!(stream.code_size(), machine.opened()[0].code_size);
}

#[test]
fn forgets_what_it_wrote_and_keeps_the_policy_it_was_built_with() {
    let mut machine = plain();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_return(&mut machine).expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    machine.forget();
    assert_eq!(machine.frames().len(), 0);
    assert_eq!(machine.bytes(), [] as [u8; 0]);
    assert!(!machine.options().narrow_constants);

    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_const(&mut machine, u32::from(Opcode::Xconst64.tag()), 0, 0)
        .expect("a constant is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::Xconst64]);
}

/// A selection becomes the bytes its schemas name, transfers resolved.
///
/// The one test that goes through the pair the design names (`select` then
/// `finish`) rather than through the directives. It pins three things at once:
/// that an instruction is its opcode tag followed by its operands, that a
/// transfer's tail is the signed distance from its own first byte to the first
/// byte of the step it reaches, and that `finish` resolves that distance from
/// the selection alone, with no map handed to it beside the emits.
#[test]
fn a_selection_becomes_bytes_with_its_transfers_resolved() {
    let machine = Written::default();
    let returned = Step {
        opcode: Opcode::Ret,
        registers: [Register::ZERO; STEP_REGISTERS],
        immediate: 0,
        auxiliary: 0,
        mask: 0,
        target: None,
        callee: None,
        pc: 0,
    };
    let jumped = Step {
        opcode: Opcode::Jump,
        registers: [Register::ZERO; STEP_REGISTERS],
        immediate: 0,
        auxiliary: 0,
        mask: 0,
        target: Some(0),
        callee: None,
        pc: 2,
    };

    let mut emits = [Selected::default(); 2];
    let first = Emitter::select(&machine, returned, &mut emits)
        .expect("a return is selected");
    assert_eq!(first, 1);
    let second = Emitter::select(&machine, jumped, &mut emits[first..])
        .expect("a jump is selected");
    assert_eq!(second, 1);

    let mut bytes = [0_u8; 16];
    let written =
        Emitter::finish(&machine, &emits[..first + second], &mut bytes)
            .expect("a selection is written");

    let ret = Opcode::Ret.tag().to_le_bytes();
    let jump = Opcode::Jump.tag().to_le_bytes();
    let back = (-2_i32).to_le_bytes();
    assert_eq!(written, ret.len() + jump.len() + back.len());
    assert_eq!(&bytes[..2], &ret);
    assert_eq!(&bytes[2..4], &jump);
    assert_eq!(&bytes[4..8], &back, "the jump reaches back over the return");
}
