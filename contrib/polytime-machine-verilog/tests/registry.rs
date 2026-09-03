//! Every registry row this design writes, put to the evaluation beside it.
//!
//! This crate is both halves of one design, and the halves are two separate
//! readings of the instruction set. [`polytime_machine_verilog::select`] and
//! [`polytime_machine_verilog::emit`] decide what a row becomes in the
//! emitted `case (pc)`; [`polytime_machine_verilog::machine`] decides what a
//! row does on one clock edge of that same block. Nothing held them together,
//! and the fixtures beside this file cannot: a fixture names one shape, and a
//! row emitted as hardware that the software evaluation refuses is a row no
//! fixture was ever written for.
//!
//! A row in that state is a declaration nothing judged. The emitted module
//! computes it, the cycle counter beside it does not, and every claim this
//! crate makes about cost, about agreement with the host machine and about
//! what a body retires stops at the rows a fixture happened to reach.
//!
//! # What is counted, and how the count is read
//!
//! One walk over the whole wire-tag space, and two answers for each row.
//!
//! * **Written** is [`Emitter::select`] followed by [`Emitter::finish`], which
//!   is exactly the road a backend drives, ending in the design's own text.
//! * **Walked** is one record of two instructions, the row under test and a
//!   `Ret`, run through [`Environment::enter`]. That is the software evaluation
//!   of the emitted always-block, so what refuses here is the design's second
//!   half and nothing above it.
//!
//! The operand bytes of that record are not written here. They come from
//! [`::polytime_machine_polyasm::select::encode`], which is the format's own
//! encoder, so a row this file builds is the row the registry declares and
//! never the row this file guessed at. Where the landing displacement sits is
//! [`::polyasm_format::transfer::trailing_landing_bytes`] and is not guessed
//! at either.
//!
//! # Refusal read by kind and not by message
//!
//! Both halves spell "this target has no such thing" as
//! [`ErrorKind::Unsupported`], and everything else they raise is about the
//! operands this walk chose. So a gap is a row that is written and answers
//! `Unsupported` when it is walked, and a row refused for a register out of
//! range or an address off the end of memory is not a gap and is not counted
//! as one.

use ::polyasm_format::{
    executable::{
        InstructionRecord, InstructionStream, Opcode, OperandLayout,
    },
    ir::{STEP_REGISTERS, Step},
    register::named,
    transfer::trailing_landing_bytes,
};
use ::polytime_machine_polyasm::{
    SCRATCH, select::Selected as Encoded, select::encode,
};
use ::polytime_machine_verilog::{
    Emitter, Environment, Selected, VerilogMachine, VerilogMachineOptions,
};
use ::wasm_direct_core::{
    error::ErrorKind,
    primitive::Primitive,
};

/// How wide a register file the design under test carries.
///
/// Eight, which is wider than any slot this walk fills, so a refusal seen
/// here is the design's and never a file that ran out of room.
const REGISTERS: usize = 8;

/// How much room an emitted design is given.
const OBJECT_BYTES: usize = 1 << 20;

/// How many bytes one selection may write.
const SELECTION_BYTES: usize = 1 << 16;

/// How much linear memory the walked record is given.
const LINEAR_BYTES: usize = 1 << 20;

/// The byte a frame's operands begin at, counted from the frame's own start.
///
/// Two, which is the tag the frame opens with, the same distance
/// [`::polytime_machine_polyasm::OPERAND_OFFSET`] names.
const OPERAND_OFFSET: u16 = 2;

/// The registers every slot of a walked step is filled with.
///
/// Distinct, non-zero and all inside the file, so a row is not refused for a
/// destination that happens to equal an operand and a division does not read
/// a register this walk left at zero. Slot zero is the destination in every
/// schema that writes one.
const SLOTS: [u8; STEP_REGISTERS] = [1, 2, 3, 4, 5, 6];

/// The signed immediate every walked step carries.
///
/// Small and positive, so it fits every field the registry names and a row
/// refused here is refused for the design and not for a value that did not
/// fit.
const IMMEDIATE: i64 = 1;

/// The unsigned immediate every walked step carries.
const AUXILIARY: u32 = 1;

fn options() -> VerilogMachineOptions {
    VerilogMachineOptions {
        address_bits: 32,
        branch_cycles: 0,
        host_call_cycles: 0,
        identity: 7,
        instruction_cycles: 1,
        memory_cycles: 0,
        module_prefix: "polytime".into(),
        register_bits: 64,
        reset_active_high: true,
        stack_bytes: 1 << 16,
    }
}

/// Answers every opcode `polyasm-format` holds, in wire order.
///
/// Walked over the whole tag space rather than read from a list this file
/// keeps, because a list would be a second statement of the registry and
/// would be short by exactly the rows added since anybody last looked.
fn registry() -> Vec<Opcode> {
    (u16::MIN..=u16::MAX).filter_map(Opcode::from_tag).collect()
}

/// Answers one step naming this opcode, filled so nothing is refused for the
/// shape of its operands.
fn step_of(opcode: Opcode) -> Step {
    Step {
        opcode,
        registers: named(SLOTS),
        immediate: IMMEDIATE,
        auxiliary: AUXILIARY,
        mask: 0,
        target: Some(1),
        callee: None,
        pc: 0,
    }
}

/// The design every walk directs, over the code and bodies it is lent.
fn walked<'a>(
    code: &'a [u8],
    bodies: &'a [[u32; 3]],
    linear: &'a mut [u8],
    object: &'a mut [u8],
) -> VerilogMachine<'a, REGISTERS> {
    VerilogMachine::new(code, bodies, linear, object, options())
        .expect("the design takes an image of one record")
}

/// Answers whether this design writes the arm one row becomes.
///
/// Selection weighs the opcode and emission weighs the operands, so both are
/// asked: a row that passes the first and is refused by the second is not
/// written, and the census is about what reaches the module's text.
fn writes(opcode: Opcode) -> bool {
    let mut linear = vec![0_u8; LINEAR_BYTES];
    let mut object = vec![0_u8; OBJECT_BYTES];
    let bodies = [[0_u32, 0, 0]];
    let machine = walked(&[], &bodies, &mut linear, &mut object);
    let mut emits = [Selected::default(); 8];
    let Ok(taken) = Emitter::select(&machine, step_of(opcode), &mut emits)
    else {
        return false;
    };
    let mut bytes = vec![0_u8; SELECTION_BYTES];
    Emitter::finish(&machine, &emits[..taken], &mut bytes).is_ok()
}

/// Answers the frames of one record that runs this row and then returns.
///
/// Two instructions, and the second is what makes the first walkable: a row
/// that falls through needs somewhere to fall to, and a row that transfers
/// needs a landing that is a real frame. The landing is the next instruction
/// in both cases, so a taken branch and an untaken one both reach the `Ret`
/// and neither loops.
///
/// `None` where the format's own encoder has no spelling for the row's
/// schema. That is not a fact about this design and is not counted as one:
/// the census below asks what this design does with the rows an image can
/// carry at all.
fn record_of(opcode: Opcode) -> Option<InstructionStream> {
    if matches!(opcode.operand_layout(), OperandLayout::Unsupported) {
        return None;
    }
    let landing = trailing_landing_bytes(opcode);
    let selected = Encoded {
        operation: u32::from(opcode.tag()),
        registers: SLOTS,
        immediate: IMMEDIATE,
        auxiliary: AUXILIARY,
        mask: 0,
        target: landing.map(|_| 1),
        pc: 0,
    };
    let mut operands = [0_u8; SCRATCH];
    let length =
        ::polytime_machine_polyasm::select::operand_bytes(opcode)?;
    let advance = u16::try_from_usize(length)?
        .checked_add(OPERAND_OFFSET)?;
    let distance = landing.map(|_| i32::from(advance));
    let written = encode(&selected, distance, &mut operands).ok()?;
    let carried = operands.get(..written)?.to_vec();
    let head = InstructionRecord::new(opcode, advance, OPERAND_OFFSET, carried)
        .ok()?;
    let tail = InstructionRecord::new(
        Opcode::Ret,
        OPERAND_OFFSET,
        OPERAND_OFFSET,
        Vec::new(),
    )
    .ok()?;
    InstructionStream::new(&[head, tail]).ok()
}

/// Answers whether the software evaluation of this design refuses one row for
/// being a row the design has not got.
///
/// `Unsupported` and nothing else. A row that runs, a row that traps and a
/// row that is refused for an operand this walk chose all answer `false`,
/// because none of them is the claim: the claim is that the emitted hardware
/// computes something the evaluation beside it cannot name.
fn refuses_to_walk(opcode: Opcode) -> bool {
    let Some(stream) = record_of(opcode) else {
        return false;
    };
    let code = stream.bytes().to_vec();
    let Some(length) = u32::try_from_usize(code.len()) else {
        return false;
    };
    let bodies = [[0_u32, length, stream.code_size()]];
    let mut linear = vec![0_u8; LINEAR_BYTES];
    let mut object = vec![0_u8; OBJECT_BYTES];
    let mut machine = walked(&code, &bodies, &mut linear, &mut object);
    matches!(
        machine.enter(0),
        Err(error) if matches!(error.kind(), ErrorKind::Unsupported)
    )
}

/// The rows this design emits and then cannot walk.
///
/// Empty is the claim. A row here is one the emitted module computes and the
/// evaluation beside it refuses, which means every cycle count, every
/// agreement with the host machine and every retirement figure this crate
/// reports is silent about it.
#[test]
fn every_row_this_design_writes_is_one_its_own_evaluation_walks() {
    let unwalked: Vec<Opcode> = registry()
        .into_iter()
        .filter(|opcode| writes(*opcode))
        .filter(|opcode| refuses_to_walk(*opcode))
        .collect();
    assert!(
        unwalked.is_empty(),
        "this design emits {} rows its own evaluation refuses as rows it has \
         not got, so the module computes them and the cycle counter beside it \
         says nothing: {unwalked:?}",
        unwalked.len()
    );
}

/// The census the test above is read against, so neither road may shrink
/// quietly.
///
/// Two floors and not one number. A row that stops being written and a row
/// that stops being walked are different losses, and a single count of the
/// agreement between them would stay put while both fell together.
#[test]
fn the_rows_this_design_writes_and_walks_are_counted() {
    /// The rows that reach the module's text, when this floor last stood
    /// measured.
    const WRITES_AT_LEAST: usize = 155;

    /// The rows the software evaluation runs, when this floor last stood
    /// measured.
    const WALKS_AT_LEAST: usize = 155;

    let written = registry().into_iter().filter(|opcode| writes(*opcode));
    let writes_count = written.count();
    let walks_count = registry()
        .into_iter()
        .filter(|opcode| writes(*opcode))
        .filter(|opcode| !refuses_to_walk(*opcode))
        .count();
    assert!(
        writes_count >= WRITES_AT_LEAST,
        "this design writes {writes_count} rows and the floor is \
         {WRITES_AT_LEAST}"
    );
    assert!(
        walks_count >= WALKS_AT_LEAST,
        "this design walks {walks_count} of the rows it writes and the floor \
         is {WALKS_AT_LEAST}"
    );
}
