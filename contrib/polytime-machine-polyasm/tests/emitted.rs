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

use ::polyasm_format::executable::{
    Instruction, InstructionRecord, InstructionStream, Opcode,
};
use ::polytime_core::{
    capability::Arch, environment::Environment, machine::Machine,
};
use ::polytime_machine_polyasm::{
    Frame, PolyasmMachine, PolyasmMachineOptions,
};

/// A machine wide enough for every body these tests write.
type Emitter = PolyasmMachine<32, 4096, 256>;

fn emitter() -> Box<Emitter> {
    Box::new(Emitter::default())
}

fn plain() -> Box<Emitter> {
    Box::new(Emitter::new(PolyasmMachineOptions::plain()))
}

/// Answers every opcode one machine wrote.
fn opcodes(machine: &Emitter) -> Vec<Opcode> {
    machine.frames().iter().map(|frame| frame.opcode).collect()
}

/// Answers one machine's whole operand arena.
fn operands(machine: &Emitter, frame: &Frame) -> Vec<u8> {
    machine.operands(frame).to_vec()
}

/// Frames one machine's record the way the format itself frames one.
///
/// This is the bridge the machine deliberately does not carry: the canonical
/// frame header is `polyasm-format`'s and its writer owns a `Vec`, so a
/// caller that may allocate builds it. That the frames survive the round trip
/// is the assertion -- what this machine answers is exactly what the format's
/// own encoder accepts.
fn framed(machine: &Emitter, record: u32) -> InstructionStream {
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
    machine.open(7).expect("a record refused to open");
    machine.emit_const(0, 5).expect("a constant was refused");
    machine.emit_move(1, 0).expect("a move was refused");
    machine.emit_return().expect("a return was refused");
    let bytes = machine.close().expect("a record refused to close");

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
    machine.open(0).expect("a record refused to open");
    machine.emit_const(0, 5).expect("a constant was refused");
    machine.emit_move(1, 0).expect("a move was refused");
    machine.emit_return().expect("a return was refused");
    machine.close().expect("a record refused to close");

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
        machine.open(0).expect("a record refused to open");
        machine
            .emit_const(3, value)
            .expect("a constant was refused");
        machine.close().expect("a record refused to close");
        assert_eq!(opcodes(&machine), [opcode], "constant {value:#x}");
        assert_eq!(machine.bytes(), expected, "constant {value:#x}");
    }
}

#[test]
fn writes_a_negative_constant_narrow_because_the_narrow_form_sign_extends() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_const(1, u64::MAX)
        .expect("a constant was refused");
    machine.close().expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::Xconst8]);
    assert_eq!(machine.bytes(), [1, 0xff]);
}

#[test]
fn writes_every_constant_wide_when_no_narrowing_was_asked_for() {
    let mut machine = plain();
    machine.open(0).expect("a record refused to open");
    machine.emit_const(3, 0).expect("a constant was refused");
    machine.emit_const(3, 5).expect("a constant was refused");
    machine.close().expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::Xconst64, Opcode::Xconst64]);
    assert_eq!(
        machine.bytes(),
        [3, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 0, 0, 0, 0, 0, 0, 0],
    );
}

#[test]
fn packs_three_registers_into_the_halfword_polyasm_reads_them_as() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_binary(u32::from(Opcode::Xadd64.tag()), 1, 2, 3)
        .expect("a two-operand step was refused");
    machine.close().expect("a record refused to close");
    let packed: u16 = 1 | (2 << 5) | (3 << 10);
    assert_eq!(opcodes(&machine), [Opcode::Xadd64]);
    assert_eq!(machine.bytes(), packed.to_le_bytes());
}

#[test]
fn refuses_a_packed_step_naming_a_register_the_halfword_cannot_hold() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    assert!(
        machine
            .emit_binary(u32::from(Opcode::Xadd64.tag()), 32, 0, 0)
            .is_err(),
        "a register outside the packed field was accepted",
    );
}

#[test]
fn refuses_a_two_operand_step_whose_opcode_carries_no_such_schema() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    assert!(
        machine
            .emit_binary(u32::from(Opcode::Ret.tag()), 0, 1, 2)
            .is_err(),
        "a step with no register schema was accepted",
    );
}

#[test]
fn folds_an_immediate_into_the_instruction_that_carries_one() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_binary_constant(u32::from(Opcode::Xadd64U32.tag()), 1, 2, 4096)
        .expect("a folded step was refused");
    machine.close().expect("a record refused to close");
    assert!(
        machine.capabilities().instructions.fold_immediate,
        "a machine that folds an immediate said it does not",
    );
    assert_eq!(opcodes(&machine), [Opcode::Xadd64U32]);
    assert_eq!(machine.bytes(), [1, 2, 0x00, 0x10, 0x00, 0x00]);
}

#[test]
fn refuses_an_immediate_the_named_opcode_cannot_carry() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    assert!(
        machine
            .emit_binary_constant(u32::from(Opcode::Xadd64.tag()), 1, 2, 4)
            .is_err(),
        "an opcode with no immediate accepted one",
    );
    assert!(
        machine
            .emit_binary_constant(u32::from(Opcode::Xadd64U8.tag()), 1, 2, 300)
            .is_err(),
        "a one-byte immediate accepted three hundred",
    );
    assert_eq!(
        machine.frames().len(),
        0,
        "a refused step was still written"
    );
}

#[test]
fn writes_a_store_in_its_own_operand_order_and_not_a_load_reversed() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_load(u32::from(Opcode::XLoad64LeO32.tag()), 2, 3, 16)
        .expect("a load was refused");
    machine
        .emit_store(u32::from(Opcode::XStore64LeO32.tag()), 2, 3, 16)
        .expect("a store was refused");
    machine.close().expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(operands(&machine, &frames[0]), [2, 3, 16, 0, 0, 0]);
    assert_eq!(operands(&machine, &frames[1]), [3, 16, 0, 0, 0, 2]);
}

#[test]
fn refuses_a_displacement_wider_than_polyasm_spells() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    assert!(
        machine
            .emit_load(
                u32::from(Opcode::XLoad64LeO32.tag()),
                0,
                1,
                i64::from(i32::MAX) + 1,
            )
            .is_err(),
        "a displacement no operand holds was accepted",
    );
}

#[test]
fn writes_a_forward_transfer_once_the_landing_it_names_is_known() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_branch(u32::from(Opcode::BrIfNot.tag()), 3, 0, 0, 2)
        .expect("a branch was refused");
    machine.emit_const(1, 0).expect("a constant was refused");
    machine.emit_label(2).expect("a landing was refused");
    machine.emit_return().expect("a return was refused");
    machine.close().expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(frames[0].pc, 0);
    assert_eq!(frames[2].pc, 10);
    assert_eq!(operands(&machine, &frames[0]), [3, 10, 0, 0, 0]);
}

#[test]
fn writes_a_backward_transfer_as_a_negative_distance() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine.emit_label(0).expect("a landing was refused");
    machine.emit_const(0, 1).expect("a constant was refused");
    machine.emit_jump(0).expect("a jump was refused");
    machine.emit_return().expect("a return was refused");
    machine.close().expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(frames[1].pc, 3);
    assert_eq!(operands(&machine, &frames[1]), (-3_i32).to_le_bytes());
}

#[test]
fn writes_a_two_register_branch_in_the_schema_its_tag_names() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_branch(u32::from(Opcode::BrIfXulteq64.tag()), 4, 5, 0, 1)
        .expect("a branch was refused");
    machine.emit_label(1).expect("a landing was refused");
    machine.emit_return().expect("a return was refused");
    machine.close().expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(operands(&machine, &frames[0]), [4, 5, 8, 0, 0, 0]);
}

#[test]
fn writes_an_immediate_branch_without_materialising_the_constant() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine
        .emit_branch(u32::from(Opcode::BrIfXeq64I8.tag()), 4, 0, -1, 1)
        .expect("a branch was refused");
    machine.emit_label(1).expect("a landing was refused");
    machine.emit_return().expect("a return was refused");
    machine.close().expect("a record refused to close");

    assert_eq!(opcodes(&machine), [Opcode::BrIfXeq64I8, Opcode::Ret]);
    let frames = machine.frames().to_vec();
    assert_eq!(operands(&machine, &frames[0]), [4, 0xff, 8, 0, 0, 0]);
}

#[test]
fn refuses_an_immediate_the_named_branch_cannot_compare_against() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    assert!(
        machine
            .emit_branch(u32::from(Opcode::BrIfXeq64I8.tag()), 4, 0, 300, 1)
            .is_err(),
        "a one-byte comparison accepted three hundred",
    );
}

#[test]
fn refuses_a_label_that_names_a_step_other_than_the_one_it_stands_before() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine.emit_return().expect("a return was refused");
    assert!(
        machine.emit_label(0).is_err(),
        "a label naming an already directed step was accepted",
    );
}

#[test]
fn refuses_a_transfer_that_names_a_landing_no_label_marked() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine.emit_jump(4).expect("a jump was refused");
    assert!(
        machine.close().is_err(),
        "a record closed with a transfer reaching nothing",
    );
}

#[test]
fn refuses_a_directive_that_arrives_with_no_record_open() {
    let mut machine = emitter();
    assert!(
        machine.emit_return().is_err(),
        "a directive was written outside a record",
    );
    assert!(machine.close().is_err(), "a record closed with none open");
}

#[test]
fn refuses_a_record_that_opens_while_one_is_already_open() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    assert!(machine.open(1).is_err(), "two records were open at once");
}

#[test]
fn writes_a_frame_as_the_pair_polyasm_spells_it_in() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine.emit_frame_open(16).expect("a frame was refused");
    machine.emit_frame_close(16).expect("a frame was refused");
    machine.close().expect("a record refused to close");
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
    machine.open(0).expect("a record refused to open");
    machine.emit_frame_open(0).expect("a frame was refused");
    machine.emit_frame_close(0).expect("a frame was refused");
    machine.close().expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::PushFrame, Opcode::PopFrame]);

    let mut kept = plain();
    kept.open(0).expect("a record refused to open");
    kept.emit_frame_open(0).expect("a frame was refused");
    kept.emit_frame_close(0).expect("a frame was refused");
    kept.close().expect("a record refused to close");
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
    machine.open(0).expect("a record refused to open");
    machine.emit_frame_open(16).expect("a frame was refused");
    machine.emit_label(1).expect("a landing was refused");
    machine.emit_return().expect("a return was refused");
    machine.close().expect("a record refused to close");
    assert_eq!(machine.frames().len(), 3, "a frame wrote the wrong pair");
}

#[test]
fn leaves_a_call_for_a_linker_because_one_record_cannot_place_another() {
    let mut machine = emitter();
    machine.open(4).expect("a record refused to open");
    machine.emit_const(0, 1).expect("a constant was refused");
    machine.emit_call(9).expect("a call was refused");
    machine.emit_return().expect("a return was refused");
    machine.close().expect("a record refused to close");

    let relocations = machine.relocations();
    assert_eq!(relocations.len(), 1);
    assert_eq!(relocations[0].record, 9);
    assert_eq!(relocations[0].within, 4);
    assert_eq!(relocations[0].origin, 3);
    assert_eq!(machine.bytes()[relocations[0].at as usize..], [0, 0, 0, 0]);
}

#[test]
fn writes_a_host_call_by_the_one_byte_polyasm_names_it_in() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine.emit_host_call(3).expect("a host call was refused");
    machine.close().expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::CallIndirectHost]);
    assert_eq!(machine.bytes(), [3]);

    let mut wide = emitter();
    wide.open(0).expect("a record refused to open");
    assert!(
        wide.emit_host_call(300).is_err(),
        "a host ordinal no byte holds was accepted",
    );
}

#[test]
fn writes_a_refusal_as_the_instruction_that_carries_nothing() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine.emit_trap(7, 12).expect("a refusal was refused");
    machine.close().expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::Trap]);
    assert_eq!(machine.bytes(), [] as [u8; 0]);
}

#[test]
fn says_it_spells_no_bulk_step_and_then_refuses_one() {
    let mut machine = emitter();
    let capabilities = machine.capabilities();
    assert_eq!(capabilities.arch, Arch::Polyasm64);
    assert!(
        !capabilities.instructions.bulk_memory,
        "a machine with no bulk instruction claimed one",
    );
    assert_eq!(capabilities.inline_copy_bytes, 0);

    machine.open(0).expect("a record refused to open");
    assert!(
        machine.emit_memory(0, 1, 2, 3).is_err(),
        "a bulk step was written where the ISA has none",
    );
    assert!(
        !machine
            .emit_memory_constant(0, 1, 2, 64)
            .expect("a declined copy raised instead of declining"),
        "a bytecode target expanded a copy in place",
    );
}

#[test]
fn refuses_to_run_what_it_wrote() {
    let mut machine = emitter();
    machine.open(0).expect("a record refused to open");
    machine.emit_return().expect("a return was refused");
    machine.close().expect("a record refused to close");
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
    machine.open(2).expect("a record refused to open");
    machine.emit_frame_open(32).expect("a frame was refused");
    machine.emit_const(0, 5).expect("a constant was refused");
    machine
        .emit_load(u32::from(Opcode::XLoad64LeO32.tag()), 1, 0, 8)
        .expect("a load was refused");
    machine
        .emit_binary(u32::from(Opcode::Xadd64.tag()), 2, 1, 0)
        .expect("a two-operand step was refused");
    machine
        .emit_store(u32::from(Opcode::XStore64LeO32.tag()), 2, 0, 8)
        .expect("a store was refused");
    machine
        .emit_branch(u32::from(Opcode::BrIfNot.tag()), 2, 0, 0, 6)
        .expect("a branch was refused");
    machine.emit_label(6).expect("a landing was refused");
    machine.emit_frame_close(32).expect("a frame was refused");
    machine.emit_return().expect("a return was refused");
    machine.close().expect("a record refused to close");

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
    machine.open(0).expect("a record refused to open");
    machine.emit_return().expect("a return was refused");
    machine.close().expect("a record refused to close");
    machine.forget();
    assert_eq!(machine.frames().len(), 0);
    assert_eq!(machine.bytes(), [] as [u8; 0]);
    assert!(!machine.options().narrow_constants);

    machine.open(0).expect("a record refused to open");
    machine.emit_const(0, 0).expect("a constant was refused");
    machine.close().expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::Xconst64]);
}
