//! What the emitting half writes, asserted byte for byte.
//!
//! These are the assertions the loader cannot make. `tests/emission.rs` ends
//! by loading a container and asserting on what the loader saw, which is the
//! standard for a file; this one is about the bytes that go into it, where a
//! spelling choice, an operand order or a program counter is the whole of
//! what is under test and a decoder would only agree that both spellings
//! decode.
//!
//! Every directive here is one registry row's own method, and every operand
//! arrives under its own field name. A tag never crosses into the machine, so
//! a fixture naming an instruction names it by calling the instruction, and a
//! row this machine has not answered is a failure to compile rather than a
//! refusal at run time.
//!
//! Nothing here reads a clock, and nothing here may. An encoder is right or
//! wrong about the bytes, and how long it took to be right about them says
//! nothing about either this machine or the target.

use ::wasm_direct_core::primitive::ShortPrimitive;

use ::polyasm_format::access::GuardedRegisters;
use ::polyasm_format::executable::{
    Instruction, InstructionRecord, InstructionStream, Opcode,
};
use ::polyasm_format::fault::Refusal;
use ::polyasm_format::operands::{self, OpCode};
use ::polyasm_format::register::Register;
use ::polyasm_format::saved;
use ::polytime_core::{
    capability::{Arch, Instructions},
    environment::Environment,
    machine::{Emitter, Trapped},
};
use ::polytime_machine_polyasm::{
    Frame, PolyasmMachine, PolyasmMachineOptions, select::Selected,
};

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
        .map(|frame| InstructionRecord {
            advance: frame.advance,
            opcode: frame.opcode,
            operand_offset: frame.operand_offset,
            operands: machine.operands(frame).to_vec(),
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
    Emitter::emit_Xconst64(
        &mut machine,
        &operands::Xconst64 {
            into: 0,
            immediate: 5,
        },
    )
    .expect("a constant is refused");
    Emitter::emit_Xmov(&mut machine, &operands::Xmov { into: 1, from: 0 })
        .expect("a move is refused");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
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
    Emitter::emit_Xconst64(
        &mut machine,
        &operands::Xconst64 {
            into: 0,
            immediate: 5,
        },
    )
    .expect("a constant is refused");
    Emitter::emit_Xmov(&mut machine, &operands::Xmov { into: 1, from: 0 })
        .expect("a move is refused");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let pcs: Vec<u32> = machine.frames().iter().map(|frame| frame.pc).collect();
    assert_eq!(pcs, [0, 4, 8]);
    let advances: Vec<u16> =
        machine.frames().iter().map(|frame| frame.advance).collect();
    assert_eq!(advances, [4, 4, 2]);
}

#[test]
fn writes_a_constant_in_the_narrowest_instruction_that_holds_it() {
    let cases: [(i64, Opcode, &[u8]); 6] = [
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
        Emitter::emit_Xconst64(
            &mut machine,
            &operands::Xconst64 {
                into: 3,
                immediate: value,
            },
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
    Emitter::emit_Xconst64(
        &mut machine,
        &operands::Xconst64 {
            into: 1,
            immediate: -1,
        },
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
    Emitter::emit_Xconst64(
        &mut machine,
        &operands::Xconst64 {
            into: 3,
            immediate: 0,
        },
    )
    .expect("a constant is refused");
    Emitter::emit_Xconst64(
        &mut machine,
        &operands::Xconst64 {
            into: 3,
            immediate: 5,
        },
    )
    .expect("a constant is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::Xconst64, Opcode::Xconst64]);
    assert_eq!(
        machine.bytes(),
        [3, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 0, 0, 0, 0, 0, 0, 0],
    );
}

/// A narrow constant row is written narrow, whatever the policy says.
///
/// The policy only ever shortens a spelling. `Xconst8` directed under the
/// plain policy is one byte of immediate and never the widest spelling of the
/// same number, because widening a directed row would be this machine
/// answering one row of a family with another, which is the one thing the
/// identity case may not do.
#[test]
fn writes_the_narrow_constant_row_it_was_directed_and_never_a_wider_one() {
    let mut machine = plain();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_Xconst8(
        &mut machine,
        &operands::Xconst8 {
            into: 3,
            immediate: 5,
        },
    )
    .expect("a constant is refused");
    Emitter::emit_Xconst16(
        &mut machine,
        &operands::Xconst16 {
            into: 4,
            immediate: 0x1234,
        },
    )
    .expect("a constant is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::Xconst8, Opcode::Xconst16]);
    assert_eq!(machine.bytes(), [3, 5, 4, 0x34, 0x12]);
}

/// A float constant keeps its own row and its own width.
///
/// `FConst32` carries a register and one word and `FConst64` a register and
/// eight bytes, and neither is narrowed: they place their bits in the
/// floating file, so a shorter integer spelling of the same number would move
/// the wrong bytes and leave the emitted instruction looking well formed.
#[test]
fn writes_a_float_constant_at_the_width_its_own_row_carries() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_FConst32(
        &mut machine,
        &operands::FConst32 {
            into: 1,
            value: 0x4048_f5c3,
        },
    )
    .expect("a constant is refused");
    Emitter::emit_FConst64(
        &mut machine,
        &operands::FConst64 {
            into: 2,
            immediate: 1,
        },
    )
    .expect("a constant is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::FConst32, Opcode::FConst64]);
    let frames = machine.frames().to_vec();
    assert_eq!(operands(&machine, &frames[0]), [1, 0xc3, 0xf5, 0x48, 0x40]);
    assert_eq!(operands(&machine, &frames[1]), [2, 1, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn packs_three_registers_into_the_halfword_polyasm_reads_them_as() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_Xadd64(
        &mut machine,
        &operands::Xadd64 {
            into: 1,
            lhs: 2,
            rhs: 3,
        },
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
        Emitter::emit_Xadd64(
            &mut machine,
            &operands::Xadd64 {
                into: 32,
                lhs: 0,
                rhs: 0,
            },
        )
        .is_err(),
        "a register outside the packed field is accepted",
    );
}

/// A shift's amount reaches sixty-three, and its field is six bits wide.
///
/// The registers of a shift take five bits each and the amount takes six,
/// because a shift of a sixty-four bit word names sixty-four positions where
/// the file names thirty-two registers. Masking the amount as a register
/// would have written every shift past thirty-one as some other shift.
#[test]
fn packs_a_shift_amount_in_the_wider_field_its_own_schema_names() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_Xshl64U6(
        &mut machine,
        &operands::Xshl64U6 {
            into: 1,
            from: 2,
            by: 63,
        },
    )
    .expect("a shift is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    let packed: u16 = 1 | (2 << 5) | (63 << 10);
    assert_eq!(opcodes(&machine), [Opcode::Xshl64U6]);
    assert_eq!(machine.bytes(), packed.to_le_bytes());
}

#[test]
fn refuses_a_shift_by_more_than_its_own_field_holds() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_Xshl64U6(
            &mut machine,
            &operands::Xshl64U6 {
                into: 1,
                from: 2,
                by: 64,
            },
        )
        .is_err(),
        "a shift amount outside the packed field is accepted",
    );
}

#[test]
fn folds_an_immediate_into_the_instruction_that_carries_one() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_Xadd64U32(
        &mut machine,
        &operands::Xadd64U32 {
            into: 1,
            from: 2,
            immediate: 4096,
        },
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
fn writes_a_store_in_its_own_operand_order_and_not_a_load_reversed() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_XLoad64LeO32(
        &mut machine,
        &operands::XLoad64LeO32 {
            value: 2,
            base: 3,
            displacement: 16,
        },
    )
    .expect("a load is refused");
    Emitter::emit_XStore64LeO32(
        &mut machine,
        &operands::XStore64LeO32 {
            value: 2,
            base: 3,
            displacement: 16,
        },
    )
    .expect("a store is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(operands(&machine, &frames[0]), [2, 3, 16, 0, 0, 0]);
    assert_eq!(operands(&machine, &frames[1]), [3, 16, 0, 0, 0, 2]);
}

/// A guarded access packs three of its registers into the word beside it.
///
/// The value register is one operand byte and the memory base, the bound and
/// the guest address ride inside the word. The packing is the format's, so the
/// expectation is built with the format's own packer rather than spelled here:
/// a test that wrote the shifts itself would be a second reading of the wire.
#[test]
fn packs_a_guarded_address_into_the_word_the_format_spells_it_in() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_XLoad32LeG32(
        &mut machine,
        &operands::XLoad32LeG32 {
            value: 1,
            memory: 2,
            bound: 3,
            address: 4,
            displacement: 8,
        },
    )
    .expect("a guarded load is refused");
    Emitter::emit_XStore32LeG32(
        &mut machine,
        &operands::XStore32LeG32 {
            value: 1,
            memory: 2,
            bound: 3,
            address: 4,
            displacement: 8,
        },
    )
    .expect("a guarded store is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let word = GuardedRegisters {
        address: Register::new(4),
        base: Register::new(2),
        bound: Register::new(3),
    }
    .into_word(8)
    .expect("the format refused a word it packs");
    let frames = machine.frames().to_vec();
    let mut loaded = vec![1_u8];
    loaded.extend_from_slice(&word.to_le_bytes());
    let mut stored = word.to_le_bytes().to_vec();
    stored.push(1);
    assert_eq!(operands(&machine, &frames[0]), loaded);
    assert_eq!(operands(&machine, &frames[1]), stored);
}

#[test]
fn refuses_a_guarded_displacement_wider_than_its_own_half_of_the_word() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_XLoad32LeG32(
            &mut machine,
            &operands::XLoad32LeG32 {
                value: 1,
                memory: 2,
                bound: 3,
                address: 4,
                displacement: 0x1_0000,
            },
        )
        .is_err(),
        "a displacement no half word holds is accepted",
    );
}

/// An indivisible step writes its displacement where the encoding puts it.
///
/// Between the base register and the source, and never dropped: a zero there
/// re-spells every atomic of a guest as one addressing its base, so a
/// re-emitted image would name a different location than the one it was read
/// from.
#[test]
fn writes_an_indivisible_step_in_the_schema_its_operation_names() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_AtomicAddI32Little(
        &mut machine,
        &operands::AtomicAddI32Little {
            into: 1,
            base: 2,
            displacement: 8,
            operand: 3,
        },
    )
    .expect("an indivisible step is refused");
    Emitter::emit_AtomicLoadI32Little(
        &mut machine,
        &operands::AtomicLoadI32Little {
            into: 4,
            base: 2,
            displacement: 8,
        },
    )
    .expect("an indivisible load is refused");
    Emitter::emit_AtomicStoreI32Little(
        &mut machine,
        &operands::AtomicStoreI32Little {
            base: 2,
            displacement: 8,
            operand: 5,
        },
    )
    .expect("an indivisible store is refused");
    Emitter::emit_AtomicFence(&mut machine, &operands::AtomicFence {})
        .expect("a fence is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(operands(&machine, &frames[0]), [1, 2, 8, 0, 0, 0, 3]);
    assert_eq!(operands(&machine, &frames[1]), [4, 2, 8, 0, 0, 0]);
    assert_eq!(operands(&machine, &frames[2]), [2, 8, 0, 0, 0, 5]);
    assert_eq!(operands(&machine, &frames[3]), [] as [u8; 0]);
}

/// The four counted runs are written as themselves.
///
/// This machine's target *is* the instruction set, so a run is written back
/// out unchanged. No capability bit claims the four between them: each row
/// has a method, and a machine spelling three of them and not the fourth
/// would say so at the three it wrote.
#[test]
fn writes_each_counted_run_as_the_row_it_is() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_MemoryCopy(
        &mut machine,
        &operands::MemoryCopy {
            destination: 1,
            source: 2,
            count: 3,
        },
    )
    .expect("a copy is refused");
    Emitter::emit_MemoryMove(
        &mut machine,
        &operands::MemoryMove {
            destination: 1,
            source: 2,
            count: 3,
        },
    )
    .expect("a move is refused");
    Emitter::emit_MemorySet(
        &mut machine,
        &operands::MemorySet {
            destination: 1,
            fill: 2,
            count: 3,
        },
    )
    .expect("a fill is refused");
    Emitter::emit_MemoryCompare(
        &mut machine,
        &operands::MemoryCompare {
            answer: 0,
            lhs: 1,
            rhs: 2,
            count: 3,
        },
    )
    .expect("a comparison is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    assert_eq!(
        opcodes(&machine),
        [
            Opcode::MemoryCopy,
            Opcode::MemoryMove,
            Opcode::MemorySet,
            Opcode::MemoryCompare,
        ],
    );
    assert_eq!(machine.bytes(), [1, 2, 3, 1, 2, 3, 1, 2, 3, 0, 1, 2, 3]);
}

#[test]
fn writes_a_forward_transfer_once_the_landing_it_names_is_known() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_BrIfNot(
        &mut machine,
        &operands::BrIfNot {
            condition: 3,
            target: 2,
        },
    )
    .expect("a branch is refused");
    Emitter::emit_Xconst64(
        &mut machine,
        &operands::Xconst64 {
            into: 1,
            immediate: 0,
        },
    )
    .expect("a constant is refused");
    Emitter::emit_label(&mut machine, 2).expect("a landing is refused");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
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
    Emitter::emit_Xconst64(
        &mut machine,
        &operands::Xconst64 {
            into: 0,
            immediate: 1,
        },
    )
    .expect("a constant is refused");
    Emitter::emit_Jump(&mut machine, &operands::Jump { target: 0 })
        .expect("a jump is refused");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(frames[1].pc, 3);
    assert_eq!(operands(&machine, &frames[1]), (-3_i32).to_le_bytes());
}

#[test]
fn writes_a_two_register_branch_in_the_schema_its_row_names() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_BrIfXulteq64(
        &mut machine,
        &operands::BrIfXulteq64 {
            lhs: 4,
            rhs: 5,
            target: 1,
        },
    )
    .expect("a branch is refused");
    Emitter::emit_label(&mut machine, 1).expect("a landing is refused");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(operands(&machine, &frames[0]), [4, 5, 8, 0, 0, 0]);
}

#[test]
fn writes_an_immediate_branch_without_materialising_the_constant() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_BrIfXeq64I8(
        &mut machine,
        &operands::BrIfXeq64I8 {
            lhs: 4,
            rhs: 0xff,
            target: 1,
        },
    )
    .expect("a branch is refused");
    Emitter::emit_label(&mut machine, 1).expect("a landing is refused");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    assert_eq!(opcodes(&machine), [Opcode::BrIfXeq64I8, Opcode::Ret]);
    let frames = machine.frames().to_vec();
    assert_eq!(operands(&machine, &frames[0]), [4, 0xff, 8, 0, 0, 0]);
}

/// A table's arms are each measured from their own four bytes.
///
/// Not from the instruction. The decoder reads each arm at the position it
/// stands in and adds the distance to *that*, so a table whose arms were all
/// measured from the instruction would land every one of them short by where
/// it sits in the table.
#[test]
fn measures_each_arm_of_a_table_from_where_that_arm_stands() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_BrTable32(
        &mut machine,
        &operands::BrTable32 {
            index: 0,
            arms: &[Some(1), Some(2)],
        },
    )
    .expect("a table is refused");
    Emitter::emit_label(&mut machine, 1).expect("a landing is refused");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
    Emitter::emit_label(&mut machine, 2).expect("a landing is refused");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(frames[1].pc, 15);
    assert_eq!(frames[2].pc, 17);
    assert_eq!(
        operands(&machine, &frames[0]),
        [0, 2, 0, 0, 0, 8, 0, 0, 0, 6, 0, 0, 0],
    );
}

#[test]
fn refuses_a_table_that_names_no_arm_at_all() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_BrTable32(
            &mut machine,
            &operands::BrTable32 {
                index: 0,
                arms: &[],
            },
        )
        .is_err(),
        "a table with no arm is accepted",
    );
}

#[test]
fn refuses_a_label_that_names_a_step_other_than_the_one_it_stands_before() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
    assert!(
        Emitter::emit_label(&mut machine, 0).is_err(),
        "a label naming an already directed step is accepted",
    );
}

#[test]
fn refuses_a_transfer_that_names_a_landing_no_label_marked() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_Jump(&mut machine, &operands::Jump { target: 4 })
        .expect("a jump is refused");
    assert!(
        Emitter::close(&mut machine).is_err(),
        "a record closed with a transfer reaching nothing",
    );
}

#[test]
fn refuses_a_directive_that_arrives_with_no_record_open() {
    let mut machine = emitter();
    assert!(
        Emitter::emit_Ret(&mut machine, &operands::Ret {}).is_err(),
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
    Emitter::emit_PushFrame(&mut machine, &operands::PushFrame {})
        .expect("a frame is refused");
    Emitter::emit_StackAlloc32(&mut machine, &operands::StackAlloc32 {
        word: 16,
    })
    .expect("a reservation is refused");
    Emitter::emit_StackFree32(&mut machine, &operands::StackFree32 {
        word: 16,
    })
    .expect("a release is refused");
    Emitter::emit_PopFrame(&mut machine, &operands::PopFrame {})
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

/// A frame-save row's one word is its extent and the bank it preserves.
///
/// Two numbers and one operand, and which half is which is the format's
/// answer: this asks [`::polyasm_format::saved::carried`] for the word rather
/// than shifting one here, because a test that packed it itself would be the
/// seventh reading of that word in this tree.
#[test]
fn writes_a_frame_save_word_as_the_two_halves_the_format_packs() {
    let preserved = saved::every();
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_PushFrameSave(&mut machine, &operands::PushFrameSave {
        extent: 32,
        preserved,
    })
    .expect("a saved frame is refused");
    Emitter::emit_PopFrameRestore(&mut machine, &operands::PopFrameRestore {
        extent: 32,
        preserved,
    })
    .expect("a restored frame is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let word = saved::carried(saved::FrameSave {
        extent_bytes: 32,
        preserved_mask: preserved,
    })
    .expect("the format refused a word it packs");
    let frames = machine.frames().to_vec();
    assert_eq!(operands(&machine, &frames[0]), word.to_le_bytes());
    assert_eq!(operands(&machine, &frames[1]), word.to_le_bytes());
}

#[test]
fn refuses_a_frame_save_word_naming_a_bank_no_body_may_preserve() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_PushFrameSave(&mut machine, &operands::PushFrameSave {
            extent: 32,
            preserved: u32::MAX,
        })
        .is_err(),
        "a bank outside the preservable set is accepted",
    );
}

#[test]
fn writes_no_reservation_where_a_frame_reserves_nothing() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_PushFrame(&mut machine, &operands::PushFrame {})
        .expect("a frame is refused");
    Emitter::emit_StackAlloc32(&mut machine, &operands::StackAlloc32 {
        word: 0,
    })
    .expect("a reservation is refused");
    Emitter::emit_StackFree32(&mut machine, &operands::StackFree32 {
        word: 0,
    })
    .expect("a release is refused");
    Emitter::emit_PopFrame(&mut machine, &operands::PopFrame {})
        .expect("a frame is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::PushFrame, Opcode::PopFrame]);

    let mut kept = plain();
    Emitter::open(&mut kept, 0).expect("a record refused to open");
    Emitter::emit_PushFrame(&mut kept, &operands::PushFrame {})
        .expect("a frame is refused");
    Emitter::emit_StackAlloc32(&mut kept, &operands::StackAlloc32 { word: 0 })
        .expect("a reservation is refused");
    Emitter::emit_StackFree32(&mut kept, &operands::StackFree32 { word: 0 })
        .expect("a release is refused");
    Emitter::emit_PopFrame(&mut kept, &operands::PopFrame {})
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

/// A row that writes no instruction is still a step that was directed.
///
/// An elided reservation writes nothing and advances no counter, and the
/// landing after it names the step it stands before all the same. A machine
/// that stopped counting there would refuse every label from that point on.
#[test]
fn counts_a_row_that_writes_nothing_as_the_step_it_was_directed_as() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_PushFrame(&mut machine, &operands::PushFrame {})
        .expect("a frame is refused");
    Emitter::emit_StackAlloc32(&mut machine, &operands::StackAlloc32 {
        word: 0,
    })
    .expect("a reservation is refused");
    Emitter::emit_label(&mut machine, 2).expect("a landing is refused");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(
        machine.frames().len(),
        2,
        "an elided reservation wrote an instruction",
    );
    assert_eq!(opcodes(&machine), [Opcode::PushFrame, Opcode::Ret]);
}

#[test]
fn leaves_a_call_for_a_linker_because_one_record_cannot_place_another() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 4).expect("a record refused to open");
    Emitter::emit_Xconst64(
        &mut machine,
        &operands::Xconst64 {
            into: 0,
            immediate: 1,
        },
    )
    .expect("a constant is refused");
    Emitter::emit_Call(&mut machine, &operands::Call { record: 9 })
        .expect("a call is refused");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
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

/// A call that passes registers names them before the distance.
///
/// The argument bytes come first and the four a linker fills come last, so a
/// machine that noted the distance at the instruction's first operand would
/// have the linker overwrite the argument register.
#[test]
fn writes_a_calls_arguments_before_the_distance_a_linker_owes() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_Call2(
        &mut machine,
        &operands::Call2 {
            argument0: 6,
            argument1: 7,
            record: 9,
        },
    )
    .expect("a call is refused");
    Emitter::close(&mut machine).expect("a record refused to close");

    let frames = machine.frames().to_vec();
    assert_eq!(operands(&machine, &frames[0]), [6, 7, 0, 0, 0, 0]);
    let relocations = machine.relocations();
    assert_eq!(relocations.len(), 1);
    assert_eq!(relocations[0].record, 9);
    assert_eq!(relocations[0].at, frames[0].operands);
}

#[test]
fn writes_a_host_call_by_the_one_byte_polyasm_names_it_in() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_CallIndirectHost(&mut machine, &operands::CallIndirectHost {
        syscall: 3,
    })
    .expect("a host call is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::CallIndirectHost]);
    assert_eq!(machine.bytes(), [3]);
}

/// A refusal is written as the instruction that carries nothing.
///
/// Two directives reach it: the row the guest itself spelled, whose one
/// operand is the counter it stood at, and the guard's refusal, which carries
/// a kind beside that counter. PolyASM's `Trap` has no operand for either, so
/// both write the same two bytes and the site stays the image's to record.
#[test]
fn writes_a_refusal_as_the_instruction_that_carries_nothing() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_trap(&mut machine, Trapped {
        refusal: Refusal::Zero,
        site: 12,
    })
    .expect("a refusal is refused");
    Emitter::emit_Trap(&mut machine, &operands::Trap { site: 12 })
        .expect("a refusal row is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::Trap, Opcode::Trap]);
    assert_eq!(machine.bytes(), [] as [u8; 0]);
}

/// A record placed elsewhere is refused rather than called locally.
///
/// One `.poly` container is one image, and every call this machine writes
/// leaves a relocation against a record defined in it. Writing the same
/// `Call` for a record on another machine would leave a distance the linker
/// resolves against the wrong body.
#[test]
fn refuses_to_call_a_record_this_container_does_not_hold() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    assert!(
        Emitter::emit_call_foreign(
            &mut machine,
            9,
            ::polytime_core::placement::Placed::Machine(1),
        )
        .is_err(),
        "a call of a record on another machine is written locally",
    );
}

#[test]
fn refuses_to_run_what_it_wrote() {
    let mut machine = emitter();
    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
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
    Emitter::emit_PushFrame(&mut machine, &operands::PushFrame {})
        .expect("a frame is refused");
    Emitter::emit_StackAlloc32(&mut machine, &operands::StackAlloc32 {
        word: 32,
    })
    .expect("a reservation is refused");
    Emitter::emit_Xconst64(
        &mut machine,
        &operands::Xconst64 {
            into: 0,
            immediate: 5,
        },
    )
    .expect("a constant is refused");
    Emitter::emit_XLoad64LeO32(
        &mut machine,
        &operands::XLoad64LeO32 {
            value: 1,
            base: 0,
            displacement: 8,
        },
    )
    .expect("a load is refused");
    Emitter::emit_Xadd64(
        &mut machine,
        &operands::Xadd64 {
            into: 2,
            lhs: 1,
            rhs: 0,
        },
    )
    .expect("a two-operand step is refused");
    Emitter::emit_XStore64LeO32(
        &mut machine,
        &operands::XStore64LeO32 {
            value: 2,
            base: 0,
            displacement: 8,
        },
    )
    .expect("a store is refused");
    Emitter::emit_BrIfNot(
        &mut machine,
        &operands::BrIfNot {
            condition: 2,
            target: 7,
        },
    )
    .expect("a branch is refused");
    Emitter::emit_label(&mut machine, 7).expect("a landing is refused");
    Emitter::emit_StackFree32(&mut machine, &operands::StackFree32 {
        word: 32,
    })
    .expect("a release is refused");
    Emitter::emit_PopFrame(&mut machine, &operands::PopFrame {})
        .expect("a frame is refused");
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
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
    Emitter::emit_Ret(&mut machine, &operands::Ret {})
        .expect("a return is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    machine.forget();
    assert_eq!(machine.frames().len(), 0);
    assert_eq!(machine.bytes(), [] as [u8; 0]);
    assert!(!machine.options().narrow_constants);

    Emitter::open(&mut machine, 0).expect("a record refused to open");
    Emitter::emit_Xconst64(
        &mut machine,
        &operands::Xconst64 {
            into: 0,
            immediate: 0,
        },
    )
    .expect("a constant is refused");
    Emitter::close(&mut machine).expect("a record refused to close");
    assert_eq!(opcodes(&machine), [Opcode::Xconst64]);
}

/// The machine names the target it writes and never a host's.
#[test]
fn names_polyasm_as_the_architecture_it_writes() {
    let machine = Written::default();
    assert_eq!(machine.capabilities().arch, Arch::Polyasm64);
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
    let returned = OpCode::Ret(operands::Ret {});
    let jumped = OpCode::Jump(operands::Jump { target: 0 });

    let mut emits = [Selected::default(); 2];
    let first = Emitter::select(&machine, &returned, &mut emits)
        .expect("a return is selected");
    assert_eq!(first, 1);
    let second = Emitter::select(&machine, &jumped, &mut emits[first..])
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
