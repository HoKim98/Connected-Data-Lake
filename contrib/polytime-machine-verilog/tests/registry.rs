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
//! crate makes about cost, behaviour and what a body retires stops at the
//! rows a fixture happened to reach.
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
    access::{RunExtent, access, run},
    bank::SCHEMA_SLOTS,
    decode::{Fields as OperandFields, decoded},
    executable::{InstructionRecord, InstructionStream, Opcode},
    operands::OpCode,
    register::Register,
    syscall::Id,
    transfer::trailing_landing_bytes,
};
use ::polytime_core::machine::{Finishing, Selecting};
use ::polytime_machine_polyasm::{
    SCRATCH, select::Selected as Encoded, select::encode,
};
use ::polytime_machine_verilog::{
    Emitter, Environment, Selected, VerilogMachine, VerilogMachineOptions,
    decode::{fields, frames},
    select::{banked, reached},
};
use ::wasm_direct_core::{error::ErrorKind, primitive::Primitive};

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
const SLOTS: [Option<Register>; SCHEMA_SLOTS] = [
    Some(Register::R1),
    Some(Register::R2),
    Some(Register::R3),
    Some(Register::R4),
    Some(Register::R5),
    Some(Register::R6),
];

/// The one landing a generic jump-table row names in this census.
const ARMS: [Option<u32>; 1] = [Some(1)];

/// The signed immediate every walked step carries.
///
/// Small and positive, so it fits every field the registry names and a row
/// refused here is refused for the design and not for a value that did not
/// fit.
const IMMEDIATE: i64 = 1;

/// The unsigned immediate every walked step carries.
///
/// One row reads this field as a host-call ordinal rather than as a count, so
/// the number is one the host table names: a walk that put an ordinal no host
/// serves would be measuring the ordinal it chose and reporting it as a row
/// this design has not got. Every other reader takes it as a small count,
/// which this is.
fn auxiliary() -> u32 {
    u32::from(Id::TimeSleepRaw.to_byte())
}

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

/// Answers one row-specific instruction, filled so nothing is refused for
/// the shape of its named operands.
fn instruction_of(opcode: Opcode) -> Option<OpCode<'static>> {
    decoded(&OperandFields {
        opcode,
        registers: SLOTS,
        immediate: IMMEDIATE,
        auxiliary: auxiliary(),
        step: 1,
        mask: 0,
        landing: Some(1),
        address: 0,
        target_index: 0,
        target_offset: 0,
        arms: &ARMS,
        site: 0,
    })
    .ok()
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
    let Some(instruction) = instruction_of(opcode) else {
        return false;
    };
    let Ok(taken) = Emitter::select(
        &machine,
        Selecting {
            into: &mut emits,
            opcode: &instruction,
        },
    ) else {
        return false;
    };
    let mut bytes = vec![0_u8; SELECTION_BYTES];
    Emitter::finish(
        &machine,
        Finishing {
            emits: &emits[..taken],
            into: &mut bytes,
        },
    )
    .is_ok()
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
    let landing = trailing_landing_bytes(opcode);
    let selected = Encoded {
        operation: opcode,
        registers: SLOTS,
        immediate: IMMEDIATE,
        auxiliary: auxiliary(),
        step: Some(1),
        extent: ::core::num::NonZeroU32::new(1),
        mask: 0,
        target: landing.map(|_| 1),
        address: Some(0),
        target_index: 0,
        target_offset: 0,
        entered: Some(1),
        pc: 0,
    };
    let mut operands = [0_u8; SCRATCH];
    let length = ::polytime_machine_polyasm::select::operand_bytes(opcode)?;
    let advance = u16::try_from_usize(length)?.checked_add(OPERAND_OFFSET)?;
    let distance = landing.map(|_| i32::from(advance));
    let written = encode(&selected, distance, &mut operands).ok()?;
    let carried = operands.get(..written)?.to_vec();
    let head = InstructionRecord {
        advance,
        opcode,
        operand_offset: OPERAND_OFFSET,
        operands: carried,
    };
    let tail = InstructionRecord {
        advance: OPERAND_OFFSET,
        opcode: Opcode::Ret,
        operand_offset: OPERAND_OFFSET,
        operands: Vec::new(),
    };
    InstructionStream::try_encoded(&[head, tail]).ok()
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

/// Answers whether the evaluation's operand reader reads one row's operands.
///
/// The reading is asked on its own, before any question about the operator,
/// because the two are separate failures and a single walk that only asked
/// "does it run" reported them as one. A row an image cannot carry at all
/// answers `true`: this is about the reader and not about the encoder.
fn reads_the_operands(opcode: Opcode) -> bool {
    let Some(stream) = record_of(opcode) else {
        return true;
    };
    let code = stream.bytes().to_vec();
    let Ok(mut cursor) = frames(&code, stream.code_size()) else {
        return false;
    };
    let Some(frame) = cursor.next() else {
        return false;
    };
    fields(frame, 0).is_ok()
}

/// Every row this design writes has its operands read by the evaluation.
///
/// # What this replaced
///
/// Fourteen rows sat on the list below for a reason that was never their
/// operator. [`polytime_machine_verilog::decode::fields`] reads the operand
/// list of every schema the evaluation walks, and it had no arm for
/// `RegisterI8`, `RegisterI16`, `TwoRegistersI8` or `TwoRegistersU8`, so
/// `Xconst8` and the byte-wide folded arithmetic were refused before their
/// operator was ever looked at, while the emitter wrote each of them a
/// literal into an `always` block. The list below could not say that: it
/// counted them as rows the evaluation does not compute, which they never
/// were.
///
/// Four arms closed it, and this is what keeps it closed. A schema the
/// emission road spells and the reading road cannot read reddens here, on its
/// own, rather than arriving on a list of rows whose arithmetic is missing.
#[test]
fn every_row_this_design_writes_has_its_operands_read() {
    let unread: Vec<Opcode> = registry()
        .into_iter()
        .filter(|opcode| writes(*opcode))
        .filter(|opcode| !reads_the_operands(*opcode))
        .collect();

    assert_eq!(
        unread,
        [],
        "these rows reach the module's text and the evaluation beside it \
         cannot read their operand list",
    );
}

/// The rows this design emits and its own evaluation refuses.
///
/// The list **is** the claim, in the shape `polytime-machine-wasm`'s own
/// census writes its gaps: a gap written down is one somebody can close, and
/// a gap found by a fixture failing is one nobody knew about. A row that
/// leaves this list turns the file red, and so does a row that joins it.
///
/// Every entry is one half of this crate disagreeing with the other half, and
/// that is the whole finding. The emitted module computes each of them: an
/// `always` block with an arm that adds, multiplies, extends or moves the
/// stack pointer. The software evaluation beside it, which the crate's own
/// documentation calls "that design evaluated in software", refuses each one
/// as a row the design has not got. So every cycle count, every retirement
/// figure and every agreement with the host machine this crate reports is
/// silent about all of them, and no fixture can say otherwise, because a
/// fixture is written for a shape somebody thought of.
///
/// One reason now, where there were two. The other was four operand schemas
/// the evaluation's operand reader had no arm for, and
/// [`every_row_this_design_writes_has_its_operands_read`] is where that lives
/// since the arms were written: it is a different failure and it belongs in a
/// different walk.
///
/// The list is empty where it once held fifty, then twenty-four, then ten,
/// then four. It shrank because the two halves stopped being two readings of
/// the instruction set: the emitter's spelling table is what the evaluation
/// performs as well, so a row spelled is a row performed, and the arithmetic
/// reaches the hardware and the software beside it together.
///
/// An empty list is not the end of this walk and does not make it vacuous.
/// It is a floor of its own: every row this design writes is now a row its
/// evaluation performs, and the first row that stops being one appears here
/// by name.
///
/// The six extensions left it the day the registry stated how much of its
/// operand each one reads. They were the sharpest entry on this list: the
/// design spells all six and the evaluation refused all six, and neither half
/// could be held to the other, because how many low bits a `Sext16` reads was
/// said in no call the format had — only in the spelling of the name, which
/// six machines in this tree each parsed for themselves. `width::extension`
/// says it now, both halves ask it, and `tests/simulate.rs` judges all six
/// through `iverilog` at thirteen operand pairs each.
///
/// The four frame rows left it the same way, and they were the one family on
/// it that is not arithmetic at all. The emitted arm for every one of the six
/// frame rows is `sp <= sp ± bytes` and nothing else, and how many bytes that
/// is was read out of the operand word by [`select::framed`] on the emission
/// road and by nobody at all on the walking road: the evaluation named
/// `StackAlloc32` and `StackFree32` and refused the four rows that pack a
/// callee-saved bank into the same word or carry no bank at all. Both halves
/// call `framed` now, so the pointer moves by one number and not by two, and
/// the bank stays read by neither, which is this design's own stated position
/// on it: a record here is a module with no call stack, so there is no callee
/// to preserve a register from.
///
/// The four division rows sit on that list for a reason that is no gap. This
/// walk drives every row over registers holding zero, so a division meets a
/// divisor of zero, and an evaluation that refuses it as `Unsupported` says
/// what reads everywhere as a row the target has not got. It has the row.
/// `Width::divisor` is the format's statement that the operands have no
/// answer there, and the refusal carries a kind that says so.
#[test]
fn the_rows_this_design_writes_and_does_not_walk_are_these() {
    let unwalked: Vec<Opcode> = registry()
        .into_iter()
        .filter(|opcode| writes(*opcode))
        .filter(|opcode| refuses_to_walk(*opcode))
        .collect();

    assert_eq!(
        unwalked,
        [],
        "the rows this design writes an operator for and whose arithmetic its \
         evaluation does not perform are not the ones written down",
    );
}

/// The rows this design never writes at all, counted by what stops each one.
///
/// The third population, and the one no walk in this file reached. The two
/// censuses above are both bounded by [`writes`]: they ask what happens to a
/// row that reaches the module's text, and are silent about every row that
/// does not. That silence is most of the registry. A reader told "this design
/// writes a hundred and eighty-seven rows and walks all of them" learns
/// nothing about how much of the instruction set that is, and a design that
/// stopped writing a whole family would keep both censuses green while the
/// share it covers fell.
///
/// So the rows are counted here against the registry itself, and each one is
/// put to the refusals this design states by name. Three of the four are
/// calls and not lists, so a row added to the registry falls into one of them
/// without this file being edited.
///
/// [`banked`] is the file: a row naming the floating or the vector bank is
/// refused because this module is generated at one data width. It is by far
/// the largest share, and it is one sentence about this design rather than
/// hundreds of gaps.
///
/// [`reached`] is the control flow: a record here is a module with no call
/// stack, so a row that enters another record is refused, and so is the
/// transfer whose landing is a register rather than an arm number.
///
/// [`::polyasm_format::access::access`] is the memory, and it separates two
/// answers this design gives for different reasons. A row whose access is
/// indivisible is refused because there is no atomic lane on the port, and a
/// row whose access is ordinary and still unwritten is one whose address
/// family or byte order the emitted port does not drive.
///
/// [`::polyasm_format::access::run`] is the other half of the memory column
/// and states two answers. Four rows receive a byte count from their own
/// register operand, while two dedicated copy rows fix their own extent.
/// Either kind needs an engine behind the port. This design has one port and
/// no such engine, so both groups are refused under separate registry-owned
/// extents rather than a shared memory-only operand convention.
///
/// What is left over is the finding. Those rows name the integer file only,
/// address no memory, reach nothing this design has not got, and are still
/// not written, so the reason each one stops is inside
/// [`::polytime_machine_verilog::emit`] and is stated nowhere a reader can
/// count. They are named here rather than counted, in the shape the list
/// above is written in: a row that starts being written leaves this list and
/// turns the file red.
///
/// Six families and a fence. A jump table, whose landings are a table of arm
/// numbers inside a `case` whose arms are already the landings; the counting
/// networks (`ctz`, `clz`, `popcnt`); the conditional move; the two rows that
/// read the program counter and the link register, neither of which is a
/// value in this design; the byte swaps; the two adds that trap on overflow;
/// the bit mask; and the multi-word arithmetic (`madd`, the high multiply,
/// the doubled-width sum and difference, the widening multiply), every one of
/// which answers more bits than one `XLEN` register holds or needs a second
/// destination the arm has no port for. `AtomicFence` is here rather than
/// with the atomics because it addresses nothing, so
/// [`::polyasm_format::access::access`] answers nothing for it: it is an
/// ordering barrier, and a single-issue `case (pc)` with one memory port
/// reorders nothing to bar.
#[test]
fn the_rows_this_design_does_not_write_are_counted_by_what_stops_them() {
    let rows = registry();
    let unwritten: Vec<Opcode> = rows
        .iter()
        .copied()
        .filter(|opcode| !writes(*opcode))
        .collect();
    let file: Vec<Opcode> = unwritten
        .iter()
        .copied()
        .filter(|opcode| banked(*opcode).is_err())
        .collect();
    let flow: Vec<Opcode> = unwritten
        .iter()
        .copied()
        .filter(|opcode| banked(*opcode).is_ok() && reached(*opcode).is_err())
        .collect();
    let held =
        |opcode: Opcode| banked(opcode).is_ok() && reached(opcode).is_ok();
    let indivisible: Vec<Opcode> = unwritten
        .iter()
        .copied()
        .filter(|opcode| held(*opcode))
        .filter(|opcode| {
            access(*opcode).and_then(|shape| shape.atomic).is_some()
        })
        .collect();
    let addressed: Vec<Opcode> = unwritten
        .iter()
        .copied()
        .filter(|opcode| held(*opcode))
        .filter(|opcode| {
            access(*opcode).is_some_and(|shape| shape.atomic.is_none())
        })
        .collect();
    let counted: Vec<Opcode> = unwritten
        .iter()
        .copied()
        .filter(|opcode| held(*opcode))
        .filter(|opcode| {
            run(*opcode)
                .is_some_and(|run| matches!(run.extent, RunExtent::Counted))
        })
        .collect();
    let fixed: Vec<Opcode> = unwritten
        .iter()
        .copied()
        .filter(|opcode| held(*opcode))
        .filter(|opcode| {
            run(*opcode)
                .is_some_and(|run| matches!(run.extent, RunExtent::Fixed(_)))
        })
        .collect();
    let rest: Vec<Opcode> = unwritten
        .iter()
        .copied()
        .filter(|opcode| held(*opcode))
        .filter(|opcode| access(*opcode).is_none() && run(*opcode).is_none())
        .collect();

    assert_eq!(
        file.len()
            + flow.len()
            + indivisible.len()
            + addressed.len()
            + counted.len()
            + fixed.len()
            + rest.len(),
        unwritten.len(),
        "a row this design does not write fell between the seven reasons: the \
         registry holds {} rows, {} go unwritten, and the seven reasons hold \
         file {}, flow {}, atomic {}, access {}, counted {}, fixed {}, rest {}",
        rows.len(),
        unwritten.len(),
        file.len(),
        flow.len(),
        indivisible.len(),
        addressed.len(),
        counted.len(),
        fixed.len(),
        rest.len(),
    );
    assert_eq!(
        counted,
        [
            Opcode::MemoryCopy,
            Opcode::MemoryMove,
            Opcode::MemorySet,
            Opcode::MemoryCompare,
        ],
        "these rows move a counted run of bytes, which this design has no \
         engine behind its one memory port to walk",
    );
    assert_eq!(
        fixed,
        [Opcode::MemoryCopy8, Opcode::MemoryCopy64],
        "these dedicated rows move their own fixed byte extent, which this \
         design has no engine behind its one memory port to walk",
    );
    assert_eq!(
        rest,
        [
            Opcode::BrTable32,
            Opcode::Xmadd32,
            Opcode::Xmadd64,
            Opcode::Xctz32,
            Opcode::Xctz64,
            Opcode::Xclz32,
            Opcode::Xclz64,
            Opcode::Xpopcnt32,
            Opcode::Xpopcnt64,
            Opcode::XSelect32,
            Opcode::XSelect64,
            Opcode::Xpcadd,
            Opcode::XmovLr,
            Opcode::Bswap32,
            Opcode::Bswap64,
            Opcode::Xadd32UoverflowTrap,
            Opcode::Xadd64UoverflowTrap,
            Opcode::XMulHi64S,
            Opcode::XMulHi64U,
            Opcode::Xbmask32,
            Opcode::Xbmask64,
            Opcode::Xadd128,
            Opcode::Xsub128,
            Opcode::Xwidemul64S,
            Opcode::Xwidemul64U,
            Opcode::AtomicFence,
            Opcode::Xsgt32,
            Opcode::Xsgteq32,
            Opcode::Xugt32,
            Opcode::Xugteq32,
            Opcode::Xsgt64,
            Opcode::Xsgteq64,
            Opcode::Xugt64,
            Opcode::Xugteq64,
            Opcode::BrIfXsgt32,
            Opcode::BrIfXsgteq32,
            Opcode::BrIfXugt32,
            Opcode::BrIfXugteq32,
            Opcode::BrIfXsgt64,
            Opcode::BrIfXsgteq64,
            Opcode::BrIfXugt64,
            Opcode::BrIfXugteq64,
            Opcode::DataAddress,
            Opcode::FunctionAddress,
            Opcode::Xlowbits32U6,
            Opcode::Xlowbits64U6,
            Opcode::XaddBrIfXneq32I32,
            Opcode::XaddBrIfXneq64I32,
            Opcode::Xacc32U32,
            Opcode::Xacc64U32,
            Opcode::Xand32U32,
            Opcode::Xand64U32,
        ],
        "these rows name the integer file alone, address no memory, reach \
         nothing this design has not got, and are still not written",
    );
}

/// The census the list above is read against, so neither road may shrink
/// quietly.
///
/// Two floors and not one number. A row that stops being written and a row
/// that stops being walked are different losses, and a single count of the
/// agreement between them would stay put while both fell together.
#[test]
fn the_rows_this_design_writes_and_walks_are_counted() {
    /// The rows that reach the module's text, when this floor last stood
    /// measured.
    const WRITES_AT_LEAST: usize = 176;

    /// The rows the software evaluation runs, when this floor last stood
    /// measured.
    ///
    /// Below the one above, and the difference is the list beside this. It is
    /// a floor and not a target: a row the evaluation learns to walk raises
    /// it and leaves that list, and both are red until somebody moves them
    /// together.
    const WALKS_AT_LEAST: usize = 176;

    let writes_count = registry()
        .into_iter()
        .filter(|opcode| writes(*opcode))
        .count();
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
         is {WALKS_AT_LEAST}, leaving {} unwalked",
        writes_count.saturating_sub(walks_count)
    );
}
