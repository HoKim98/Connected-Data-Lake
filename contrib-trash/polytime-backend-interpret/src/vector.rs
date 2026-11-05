//! The steps that name the third register file.
//!
//! PolyASM names three register files. This is the third one's steps, and a
//! stop by name stands in place of every one of them wherever it is absent,
//! because a judge that leaves an operation unreached reports nothing about it,
//! which is the shape four wrong answers hid behind.
//!
//! # Which steps stand here
//!
//! Fifty-five, and the registry says which. A vector row whose operand schema
//! the registry leaves unsettled carries zero statements of its operands, and a
//! decoder stops one before a walk sees it, so those stand outside this module.
//! Thirty-six of the rest are twelve operations at each of three widths;
//! thirteen are the vector file's own move and the twelve rows that carry one
//! lane between a vector register and a scalar file; five are declared at the
//! narrowest width alone (the four byte-lane order comparisons and the
//! whole-vector exclusive or); one places the constant its row carries, and
//! [`named`] is the whole list.
//!
//! Each of those five is a declared row this walk answers: the registry carries
//! their operands, their banks and their schema, three machines write them, and
//! this interpreter computes each one in turn. A census over the whole registry
//! is what names them, because a census reaches every row the registry
//! declares.
//!
//! # What the thirteen cost when a walk leaves them out
//!
//! A lane read or written through the frame window in place of its own row is a
//! store of the whole register, a scalar access, and a load of the whole
//! register back. Teddy's sixteen-lane swizzle reaches its answer that way,
//! which is on the order of a hundred and twenty-eight memory steps where an
//! extraction and an insertion are one step each. The rows carry an operand
//! schema and a bank list, and this walk is what turns them into one step each.
//!
//! # Where each answer comes from
//!
//! From the machine that emits it. Every one of the twelve is written down by a
//! machine in this tree that emits it, and this reads that machine's reading:
//! the comparison is a byte-wise equality answering a whole lane or zero of it,
//! the bitmask gathers each lane's high bit with the lowest lane in the lowest
//! bit, the swizzle answers zero for a lane whose order byte carries its high
//! bit, and the shuffle counts its lanes across the two sources it names and
//! zeroes an index reaching past both.
//!
//! The two that a wider register would change are stopped at the wider two
//! widths. A shuffle's lane order is a hundred and twenty-eight bits whatever
//! the register is, so above that width it names a fraction of the lanes and
//! leaves the rest unstated; a swizzle over a wider register is one function on
//! silicon that reads the whole register and a different one on silicon that
//! reads each half. Answering either would be this interpreter deciding a
//! question the format leaves open.
//!
//! # How wide a register is
//!
//! Twice over, and the two agree. The step's width is the registry's, read off
//! the access its own family's load declares, and the file's width is the
//! environment's, carried beside its bytes by
//! [`::polytime_core::environment::Vectors`]. A step naming a register wider
//! than the file carries is stopped, apart from being served the low half of
//! one, because a machine that answered half a register and called it whole
//! would hide every error in the high half.

extern crate alloc;

use alloc::vec::Vec;

use ::polyasm_format::{
    access::access,
    bank::Bank,
    executable::{Opcode, OperandLayout},
    packed::packed,
};
use ::polytime_backend_jit::analysis::{Bodies, steps::Step};
use ::polytime_core::{Result, environment::Environment};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, SignedPrimitive, UnsignedPrimitive},
};

use crate::{
    consts::{ADDRESS_SLOT, VALUE_SLOT},
    step::{read_slot, write_slot},
};

/// What one settled vector step does to the registers it names.
///
/// A closed set of twelve, apart from any tag read off the opcode, because
/// three opcodes share each row and the width is carried apart. Naming the
/// operations here is what lets [`performed`] answer each one once in place of
/// thirty-six times.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    /// Every lane takes the lowest byte of an integer register.
    Splat,

    /// The whole register is read out of linear memory.
    Load,

    /// The whole register is written into linear memory.
    Store,

    /// Every lane answers all of its bits or none, as two lanes agree.
    CompareEqualBytes,

    /// Every lane answers all of its bits or none, as its own byte read as
    /// signed is below the other's.
    CompareLessSignedBytes,

    /// Every lane answers all of its bits or none, as its own byte read as
    /// signed is at or below the other's.
    CompareLessOrEqualSignedBytes,

    /// Every lane answers all of its bits or none, as its own byte read as
    /// unsigned is below the other's.
    CompareLessUnsignedBytes,

    /// Every lane answers all of its bits or none, as its own byte read as
    /// unsigned is at or below the other's.
    CompareLessOrEqualUnsignedBytes,

    /// Every bit is the conjunction of the two bits above it.
    And,

    /// Every bit is the disjunction of the two bits above it.
    Or,

    /// Every bit is the exclusive disjunction of the two bits above it.
    Xor,

    /// Each lane's high bit is gathered into an integer register.
    Bitmask,

    /// Every lane takes the lane a second vector's own byte names.
    Swizzle,

    /// Every lane takes the lane a constant order names, across two sources.
    Shuffle,

    /// Every lane's bits move towards its high end, zeroes behind them.
    ShiftLeft,

    /// Every lane's bits move towards its low end, zeroes above them.
    ShiftRightUnsigned,

    /// Every lane's bits move towards its low end, its own sign above them.
    ShiftRightSigned,

    /// One vector register takes another's bytes, whatever a register holds.
    Move,

    /// One lane is read out into a register of a scalar file.
    ExtractLane,

    /// One lane takes a register of a scalar file, the rest unchanged.
    InsertLane,

    /// The whole register takes the constant its own row carries.
    Constant,
}

/// One vector step: what it does, and how wide the register it names is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    /// What the step does.
    operation: Operation,

    /// How many bytes the register it names carries, where the registry says.
    ///
    /// Absent at the vector file's own move, which is the one settled row that
    /// names zero widths: `Vmov` copies whatever a register holds, its
    /// spelling carries zero widths and it declares zero lanes, so this
    /// field stays empty. A width written in anyway would be this walk
    /// deciding that a file of another width keeps its own registers
    /// still.
    bytes: Option<usize>,
}

/// Answers the vector step one opcode names, or nothing where it names none.
///
/// The width comes from the access the family's own load declares, so the three
/// numbers this walk works in are the registry's and are written once, there.
/// An opcode outside the settled thirty-six answers `None`, and `None` is the
/// statement "this opcode names a step outside the vector file", apart from a
/// stop: a vector row with an unsettled operand schema meets the decoder's stop
/// first and stays outside every walk.
pub fn named(opcode: Opcode) -> Option<Shape> {
    if let Some(operation) = lanewise(opcode) {
        return Some(Shape {
            operation,
            bytes: crossed(opcode),
        });
    }
    let (operation, load) = match opcode {
        Opcode::VectorSplat8X128 => (Operation::Splat, Opcode::VectorLoadX128),
        Opcode::VectorLoadX128 => (Operation::Load, Opcode::VectorLoadX128),
        Opcode::VectorStoreX128 => (Operation::Store, Opcode::VectorLoadX128),
        Opcode::VectorLoadX128O64 => (Operation::Load, Opcode::VectorLoadX128),
        Opcode::VectorStoreX128O64 => {
            (Operation::Store, Opcode::VectorLoadX128)
        }
        Opcode::VectorCompareEq8X128 => {
            (Operation::CompareEqualBytes, Opcode::VectorLoadX128)
        }
        Opcode::VectorCompareSlt8X128 => {
            (Operation::CompareLessSignedBytes, Opcode::VectorLoadX128)
        }
        Opcode::VectorCompareSlteq8X128 => (
            Operation::CompareLessOrEqualSignedBytes,
            Opcode::VectorLoadX128,
        ),
        Opcode::VectorCompareUlt8X128 => {
            (Operation::CompareLessUnsignedBytes, Opcode::VectorLoadX128)
        }
        Opcode::VectorCompareUlteq8X128 => (
            Operation::CompareLessOrEqualUnsignedBytes,
            Opcode::VectorLoadX128,
        ),
        Opcode::VectorAndX128 => (Operation::And, Opcode::VectorLoadX128),
        Opcode::VectorOrX128 => (Operation::Or, Opcode::VectorLoadX128),
        Opcode::VectorXorX128 => (Operation::Xor, Opcode::VectorLoadX128),
        Opcode::VectorBitmask8X128 => {
            (Operation::Bitmask, Opcode::VectorLoadX128)
        }
        Opcode::VectorSwizzle8X128 => {
            (Operation::Swizzle, Opcode::VectorLoadX128)
        }
        Opcode::VectorShuffle8X128 => {
            (Operation::Shuffle, Opcode::VectorLoadX128)
        }
        Opcode::VectorShiftLeft8X128 => {
            (Operation::ShiftLeft, Opcode::VectorLoadX128)
        }
        Opcode::VectorShiftRightUnsigned8X128 => {
            (Operation::ShiftRightUnsigned, Opcode::VectorLoadX128)
        }
        Opcode::VectorShiftRightSigned8X128 => {
            (Operation::ShiftRightSigned, Opcode::VectorLoadX128)
        }
        Opcode::VectorSplat8X256 => (Operation::Splat, Opcode::VectorLoadX256),
        Opcode::VectorLoadX256 => (Operation::Load, Opcode::VectorLoadX256),
        Opcode::VectorStoreX256 => (Operation::Store, Opcode::VectorLoadX256),
        Opcode::VectorLoadX256O64 => (Operation::Load, Opcode::VectorLoadX256),
        Opcode::VectorStoreX256O64 => {
            (Operation::Store, Opcode::VectorLoadX256)
        }
        Opcode::VectorCompareEq8X256 => {
            (Operation::CompareEqualBytes, Opcode::VectorLoadX256)
        }
        Opcode::VectorAndX256 => (Operation::And, Opcode::VectorLoadX256),
        Opcode::VectorOrX256 => (Operation::Or, Opcode::VectorLoadX256),
        Opcode::VectorBitmask8X256 => {
            (Operation::Bitmask, Opcode::VectorLoadX256)
        }
        Opcode::VectorSwizzle8X256 => {
            (Operation::Swizzle, Opcode::VectorLoadX256)
        }
        Opcode::VectorShuffle8X256 => {
            (Operation::Shuffle, Opcode::VectorLoadX256)
        }
        Opcode::VectorShiftLeft8X256 => {
            (Operation::ShiftLeft, Opcode::VectorLoadX256)
        }
        Opcode::VectorShiftRightUnsigned8X256 => {
            (Operation::ShiftRightUnsigned, Opcode::VectorLoadX256)
        }
        Opcode::VectorShiftRightSigned8X256 => {
            (Operation::ShiftRightSigned, Opcode::VectorLoadX256)
        }
        Opcode::VectorSplat8X512 => (Operation::Splat, Opcode::VectorLoadX512),
        Opcode::VectorLoadX512 => (Operation::Load, Opcode::VectorLoadX512),
        Opcode::VectorStoreX512 => (Operation::Store, Opcode::VectorLoadX512),
        Opcode::VectorLoadX512O64 => (Operation::Load, Opcode::VectorLoadX512),
        Opcode::VectorStoreX512O64 => {
            (Operation::Store, Opcode::VectorLoadX512)
        }
        Opcode::VectorCompareEq8X512 => {
            (Operation::CompareEqualBytes, Opcode::VectorLoadX512)
        }
        Opcode::VectorAndX512 => (Operation::And, Opcode::VectorLoadX512),
        Opcode::VectorOrX512 => (Operation::Or, Opcode::VectorLoadX512),
        Opcode::VectorBitmask8X512 => {
            (Operation::Bitmask, Opcode::VectorLoadX512)
        }
        Opcode::VectorSwizzle8X512 => {
            (Operation::Swizzle, Opcode::VectorLoadX512)
        }
        Opcode::VectorShuffle8X512 => {
            (Operation::Shuffle, Opcode::VectorLoadX512)
        }
        Opcode::VectorShiftLeft8X512 => {
            (Operation::ShiftLeft, Opcode::VectorLoadX512)
        }
        Opcode::VectorShiftRightUnsigned8X512 => {
            (Operation::ShiftRightUnsigned, Opcode::VectorLoadX512)
        }
        Opcode::VectorShiftRightSigned8X512 => {
            (Operation::ShiftRightSigned, Opcode::VectorLoadX512)
        }
        Opcode::Vconst128 => (Operation::Constant, Opcode::VectorLoadX128),
        _ => return None,
    };
    Some(Shape {
        operation,
        bytes: Some(usize::from(access(load)?.width.bytes())),
    })
}

/// Answers the step one row that names a lane or the whole file performs.
///
/// The thirteen rows whose answer is a register's own bytes, apart from any
/// arithmetic over them: the vector file's move, the six that read one lane
/// into a scalar file and the six that write one scalar into one lane. Which
/// scalar file each of those reaches is the registry's bank list to say, slot
/// by slot, and [`crate::step::read_slot`] and [`crate::step::write_slot`] are
/// what ask it.
fn lanewise(opcode: Opcode) -> Option<Operation> {
    Some(match opcode {
        Opcode::Vmov => Operation::Move,
        Opcode::XExtractV8x16
        | Opcode::XExtractV16x8
        | Opcode::XExtractV32x4
        | Opcode::XExtractV64x2
        | Opcode::FExtractV32x4
        | Opcode::FExtractV64x2 => Operation::ExtractLane,
        Opcode::VInsertX8
        | Opcode::VInsertX16
        | Opcode::VInsertX32
        | Opcode::VInsertX64
        | Opcode::VInsertF32
        | Opcode::VInsertF64 => Operation::InsertLane,
        _ => return None,
    })
}

/// Answers how many bytes of register one lane-indexing row crosses.
///
/// The lane count times the lane width, both read off
/// [`::polyasm_format::packed::packed`], because that declaration is where
/// the registry states a lane's geometry and this crate holds no vector width
/// of its own. A row declaring no lane crosses no stated number of bytes and
/// answers nothing, which is what the vector file's own move is.
fn crossed(opcode: Opcode) -> Option<usize> {
    let lane = packed(opcode)?;
    usize::from(lane.lanes).checked_mul(usize::from(lane.bytes))
}

/// Answers the lane one step's immediate indexes.
///
/// Which field of a decoded step carries it is the schema's answer, apart from
/// the opcode's: an extraction spells `TwoRegistersU8` and its byte lands in
/// the signed immediate, an insertion spells `ThreeRegistersU8` and its byte
/// lands in the unsigned one. A reader that took one field for both would write
/// lane zero for half of them.
///
/// # Why the count is asked here, ahead of the slice
///
/// An index past the count runs off the register, so the borrow that reads the
/// lane's bytes would answer `None` for it anyway, and the two stops look
/// interchangeable. They differ, and a judge that read them as one would stay
/// quiet about a widened bound: the image naming a lane its own
/// row lacks is `InvalidData`, and a register the state lent too few bytes of
/// is `InvalidInput`. Two facts, two kinds, and the one that answers is the one
/// that is true.
fn lane_of(step: &Step) -> Result<usize> {
    let named = match step.opcode.operand_layout() {
        OperandLayout::TwoRegistersU8 => step.immediate.to_unsigned(),
        OperandLayout::ThreeRegistersU8 => u64::from(step.aux),
        OperandLayout::EpipeRunHost => {
            bail!(InvalidData, "`EpipeRunHost` names no vector lane index")
        }
        OperandLayout::RuntimeWorkRead => {
            bail!(InvalidData, "`RuntimeWorkRead` names no vector lane index")
        }
        OperandLayout::RuntimeWorkAbort => {
            bail!(InvalidData, "`RuntimeWorkAbort` names no vector lane index")
        }
        OperandLayout::RuntimeWorkWake => {
            bail!(InvalidData, "`RuntimeWorkWake` names no vector lane index")
        }
        OperandLayout::RuntimeWorkWakeCurrent => bail!(
            InvalidData,
            "`RuntimeWorkWakeCurrent` names no vector lane index"
        ),
        OperandLayout::IntegerSpill
        | OperandLayout::IntegerRestore
        | OperandLayout::PacketAbsolute
        | OperandLayout::PacketIndirect
        | OperandLayout::PacketBoundary
        | OperandLayout::PacketRange
        | OperandLayout::None
        | OperandLayout::Site
        | OperandLayout::Target
        | OperandLayout::Record
        | OperandLayout::OneRegisterRecord
        | OperandLayout::TwoRegistersRecord
        | OperandLayout::ThreeRegistersRecord
        | OperandLayout::FourRegistersRecord
        | OperandLayout::Register
        | OperandLayout::RegisterIndirect
        | OperandLayout::RegisterTarget
        | OperandLayout::RegisterDisplacement
        | OperandLayout::RegisterRelocation
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target
        | OperandLayout::JumpTable
        | OperandLayout::TwoRegisters
        | OperandLayout::RegisterI8
        | OperandLayout::RegisterI16
        | OperandLayout::RegisterI32
        | OperandLayout::RegisterI64
        | OperandLayout::RegisterF64
        | OperandLayout::PackedRegisters
        | OperandLayout::PackedU6
        | OperandLayout::TwoRegistersI8
        | OperandLayout::TwoRegistersU32
        | OperandLayout::AccumulateRegisters
        | OperandLayout::SelectRegisters
        | OperandLayout::WideMultiply
        | OperandLayout::CountedCopy
        | OperandLayout::CountedFill
        | OperandLayout::CountedCompare
        | OperandLayout::AddressOffsetLoad
        | OperandLayout::AddressOffsetStore
        | OperandLayout::AddressGuardedLoad
        | OperandLayout::AddressGuardedStore
        | OperandLayout::AddressIndexedLoad
        | OperandLayout::AddressIndexedStore
        | OperandLayout::U32
        | OperandLayout::TwoU16
        | OperandLayout::SyscallId
        | OperandLayout::RegisterU32
        | OperandLayout::RegisterU128
        | OperandLayout::ThreeRegisters
        | OperandLayout::ThreeRegistersU128
        | OperandLayout::SixRegisters
        | OperandLayout::AtomicLoad
        | OperandLayout::AtomicStore
        | OperandLayout::Atomic
        | OperandLayout::SteppedTarget
        | OperandLayout::AccumulateU32 => bail!(
            InvalidData,
            "{:?} indexes a lane and carries a schema that states no field \
             for the index",
            step.opcode
        ),
    };
    let Some(named) = named.try_to_usize() else {
        bail!(
            InvalidData,
            "a lane index outgrew what this host names an element by"
        )
    };
    let Some(lane) = packed(step.opcode) else {
        bail!(
            InvalidData,
            "{:?} indexes a lane the registry declares no geometry for",
            step.opcode
        )
    };
    if named >= usize::from(lane.lanes) {
        bail!(
            InvalidData,
            "{:?} names lane {named} of a register that holds {}",
            step.opcode,
            lane.lanes
        )
    }
    Ok(named)
}

/// Answers where one lane's bytes begin and end inside a register.
fn lane_span(step: &Step, lane: usize) -> Result<::core::ops::Range<usize>> {
    let Some(shape) = packed(step.opcode) else {
        bail!(
            InvalidData,
            "{:?} indexes a lane the registry declares no geometry for",
            step.opcode
        )
    };
    let bytes = usize::from(shape.bytes);
    let Some(start) = lane.checked_mul(bytes) else {
        bail!(InvalidData, "a lane begins past what this host names")
    };
    let Some(end) = start.checked_add(bytes) else {
        bail!(InvalidData, "a lane ends past what this host names")
    };
    Ok(start..end)
}

/// Answers one lane's bytes widened into the word a scalar register holds.
///
/// The widening is the registry's answer, apart from the lane's width: a lane
/// as wide as the register it lands in widens zero bits and declares zero
/// signs, and the two narrow extractions declare theirs. A reader that chose
/// the unsigned reading for all of them would answer two hundred and fifty-five
/// where the row said minus one.
fn widened(lane: &[u8], signed: Option<bool>) -> Option<u64> {
    let mut whole = [u8::ZERO; size_of::<u64>()];
    let cells = whole.get_mut(..lane.len())?;
    cells.copy_from_slice(lane);
    let value = u64::from_le_bytes(whole);
    if !signed.unwrap_or(false) {
        return Some(value);
    }
    let bits = u32::try_from_usize(lane.len())?.checked_mul(u8::BITS)?;
    let above = u64::BITS.checked_sub(bits)?;
    Some(
        value
            .to_signed()
            .checked_shl(above)?
            .checked_shr(above)?
            .to_unsigned(),
    )
}

/// How many lanes one lane order carries, whatever the register is.
///
/// A shuffle spells its order as a `ThreeRegistersU128` immediate, which is
/// sixteen bytes of one lane index each, so this is what the order names, apart
/// from what the register holds. The two agree at one width and part at the
/// other two, where the order leaves most lanes unnamed and the step is stopped
/// by name for exactly that.
fn ordered_lanes() -> usize {
    size_of::<u128>()
}

/// The slot one vector step's first source stands in.
///
/// One past the answer, which is where every register schema in the format
/// puts it, so the number is derived from the answer's own slot rather than
/// written down a second time.
fn first_source() -> usize {
    VALUE_SLOT.saturating_add(1)
}

/// The slot one vector step's second source stands in.
fn second_source() -> usize {
    first_source().saturating_add(1)
}

/// Performs one vector step.
///
/// Every operand is reached through the file
/// [`::polyasm_format::executable::Opcode::banks`] declares for its slot, so
/// a splat reads the integer file for its byte and writes the vector one, and
/// a bitmask does the reverse. Nothing here reads a slot's file off the
/// opcode's spelling.
pub(crate) struct Performing<'a, E: ?Sized> {
    pub(crate) shape: Shape,
    pub(crate) bodies: &'a Bodies,
    pub(crate) step: &'a Step,
    pub(crate) environment: &'a mut E,
    pub(crate) packets: &'a crate::packet::provenance::State,
    pub(crate) captured: crate::packet::provenance::Captured,
}

pub(crate) fn performed<E>(performing: Performing<'_, E>) -> Result<()>
where
    E: Environment + ?Sized,
{
    let Performing {
        shape,
        bodies,
        step,
        environment,
        packets,
        captured,
    } = performing;
    match shape.operation {
        Operation::Splat => {
            let bytes = filed(environment, shape, step.opcode)?;
            let held = integer(environment, step, first_source())?;
            let [lane, ..] = held.to_le_bytes();
            let filled = ::alloc::vec![lane; bytes];
            place(environment, shape, step, VALUE_SLOT, &filled)
        }
        Operation::Load => {
            let bytes = filed(environment, shape, step.opcode)?;
            let resolved = reached(environment, step)?;
            let pointer = step.regs[ADDRESS_SLOT].and_then(|register| {
                captured[usize::from(register.number())].pointer
            });
            let span = access(step.opcode)
                .ok_or_else(|| {
                    error!(
                        InvalidData,
                        "a vector load declares no memory access"
                    )
                })?
                .width;
            let read =
                match packets.read(crate::packet::provenance::Reading {
                    pointer,
                    base: resolved.base,
                    address: resolved.address,
                    span,
                    environment,
                })? {
                    Some(bytes) => bytes.to_vec(),
                    None => carried(environment, resolved.address, bytes)?,
                };
            place(environment, shape, step, VALUE_SLOT, &read)
        }
        Operation::Store => {
            let bytes = filed(environment, shape, step.opcode)?;
            let at = reached(environment, step)?.address;
            if step.regs[ADDRESS_SLOT].is_some_and(|register| {
                captured[usize::from(register.number())].pointer.is_some()
            }) {
                bail!(
                    PermissionDenied,
                    "a packet context lends no writable storage"
                )
            }
            let held = taken(environment, shape, step, VALUE_SLOT)?;
            let Some(cells) =
                environment.write_at(::polytime_core::environment::Ranged {
                    at,
                    len: bytes,
                })
            else {
                if environment
                    .read_at(::polytime_core::environment::Ranged {
                        at,
                        len: bytes,
                    })
                    .is_some()
                {
                    bail!(
                        PermissionDenied,
                        "a vector store reaches read-only memory"
                    )
                }
                bail!(
                    InvalidInput,
                    "a vector store reaches {at}, which is outside the memory \
                     this environment lent"
                )
            };
            cells.copy_from_slice(&held);
            Ok(())
        }
        Operation::And
        | Operation::CompareEqualBytes
        | Operation::CompareLessOrEqualSignedBytes
        | Operation::CompareLessOrEqualUnsignedBytes
        | Operation::CompareLessSignedBytes
        | Operation::CompareLessUnsignedBytes
        | Operation::Or
        | Operation::Xor => {
            let left = taken(environment, shape, step, first_source())?;
            let right = taken(environment, shape, step, second_source())?;
            let Some(answer) = combined(shape.operation, &left, &right) else {
                bail!(
                    InvalidData,
                    "{:?} reached the lane-wise combination and is some other operation",
                    shape.operation
                )
            };
            place(environment, shape, step, VALUE_SLOT, &answer)
        }
        Operation::Bitmask => {
            let held = taken(environment, shape, step, first_source())?;
            let gathered = gathered(&held);
            let Some(register) = step.regs.first() else {
                bail!(InvalidData, "a bitmask names no destination")
            };
            let Some(named) = *register else {
                bail!(
                    InvalidData,
                    "a bitmask writes a slot its own row leaves unnamed, and \
                     an unnamed slot differs from register zero"
                )
            };
            let Some(cell) =
                environment.registers().get_mut(usize::from(named.number()))
            else {
                bail!(
                    InvalidInput,
                    "a bitmask writes register {}, which is past the end of \
                     the file this environment carries",
                    named.number()
                )
            };
            *cell = gathered;
            Ok(())
        }
        Operation::Swizzle => {
            settled(shape, step.opcode)?;
            let source = taken(environment, shape, step, first_source())?;
            let order = taken(environment, shape, step, second_source())?;
            let answer = swizzled(&source, &order);
            place(environment, shape, step, VALUE_SLOT, &answer)
        }
        Operation::Shuffle => {
            settled(shape, step.opcode)?;
            let left = taken(environment, shape, step, first_source())?;
            let right = taken(environment, shape, step, second_source())?;
            let Some(order) = bodies.mask_of(step) else {
                bail!(
                    InvalidData,
                    "a shuffle names no lane order, and this step invents \
                     none"
                )
            };
            let answer = shuffled(&left, &right, order);
            place(environment, shape, step, VALUE_SLOT, &answer)
        }
        Operation::Constant => {
            let Some(value) = bodies.mask_of(step) else {
                bail!(
                    InvalidData,
                    "a vector constant names no value, and this step invents \
                     none"
                )
            };
            place(environment, shape, step, VALUE_SLOT, &value.to_le_bytes())
        }
        Operation::ShiftLeft
        | Operation::ShiftRightUnsigned
        | Operation::ShiftRightSigned => {
            let count = integer(environment, step, second_source())?;
            let held = taken(environment, shape, step, first_source())?;
            let Some(answer) = held
                .iter()
                .map(|lane| lane_shifted(*lane, count, shape.operation))
                .collect::<Option<Vec<u8>>>()
            else {
                bail!(
                    InvalidData,
                    "{:?} reached the lane-wise shift and is some other operation",
                    shape.operation
                )
            };
            place(environment, shape, step, VALUE_SLOT, &answer)
        }
        Operation::Move => {
            let held = taken(environment, shape, step, first_source())?;
            place(environment, shape, step, VALUE_SLOT, &held)
        }
        Operation::ExtractLane => {
            let lane = lane_of(step)?;
            let reach = lane_span(step, lane)?;
            let held = taken(environment, shape, step, first_source())?;
            let Some(cells) = held.get(reach) else {
                bail!(
                    InvalidInput,
                    "{:?} names a lane that runs off the register this \
                     environment lent",
                    step.opcode
                )
            };
            let signed = packed(step.opcode).and_then(|lane| lane.signed);
            let Some(answer) = widened(cells, signed) else {
                bail!(
                    InvalidData,
                    "{:?} reads a lane wider than the register it lands in",
                    step.opcode
                )
            };
            write_slot(environment, step, VALUE_SLOT, answer)
        }
        Operation::InsertLane => {
            let lane = lane_of(step)?;
            let reach = lane_span(step, lane)?;
            let scalar =
                read_slot(environment, step, second_source())?.to_le_bytes();
            let mut held = taken(environment, shape, step, first_source())?;
            let Some(cells) = held.get_mut(reach) else {
                bail!(
                    InvalidInput,
                    "{:?} names a lane that runs off the register this \
                     environment lent",
                    step.opcode
                )
            };
            let Some(taken) = scalar.get(..cells.len()) else {
                bail!(
                    InvalidData,
                    "{:?} writes a lane wider than the register it reads",
                    step.opcode
                )
            };
            cells.copy_from_slice(taken);
            place(environment, shape, step, VALUE_SLOT, &held)
        }
    }
}

/// Answers how many bytes of one register this step crosses.
///
/// The registry's number where a row declares one, and the file's own where
/// no row does. The vector move is the second case and the only one: it
/// copies whatever a register holds, so the width is the state's fact. Every
/// other settled row states a width, and [`held`] is where a state that
/// disagrees with it is turned away.
fn filed<E>(environment: &mut E, shape: Shape, opcode: Opcode) -> Result<usize>
where
    E: Environment + ?Sized,
{
    if let Some(bytes) = shape.bytes {
        return Ok(bytes);
    }
    Ok(held(environment, shape, opcode)?.width().get())
}

/// Stops a lane order naming fewer lanes than the register holds.
///
/// The swizzle and the shuffle are the two steps whose answer a wider register
/// changes, and this tree writes down what each means up to a hundred and
/// twenty-eight bits alone. A reading chosen here would be this interpreter
/// settling a question the format leaves open, and a judge settles a question
/// once the format does.
fn settled(shape: Shape, opcode: Opcode) -> Result<()> {
    if shape.bytes == Some(ordered_lanes()) {
        return Ok(());
    }
    let Some(bytes) = shape.bytes else {
        bail!(
            InvalidData,
            "{opcode:?} orders lanes and the registry states no width for it"
        )
    };
    bail!(
        Unsupported,
        "{opcode:?} orders {bytes} lanes and a lane order names {}; nothing \
         in this tree writes down which lanes the rest take, and an answer \
         chosen here would be this walk settling it",
        ordered_lanes()
    )
}

/// Answers one integer operand of a vector step.
///
/// Reached through the integer file by the slot's own declaration, so a
/// splat's byte and a shift's count come from where the registry says they
/// do.
fn integer<E>(environment: &mut E, step: &Step, slot: usize) -> Result<u64>
where
    E: Environment + ?Sized,
{
    let Some(register) = step.regs.get(slot) else {
        bail!(InvalidInput, "a vector step names no operand {slot}")
    };
    if !matches!(banked(step.opcode, slot), Some(Bank::Integer)) {
        bail!(
            InvalidData,
            "{:?} names a file other than the integer one at operand {slot}",
            step.opcode
        )
    }
    let Some(named) = *register else {
        bail!(
            InvalidData,
            "a vector step reads a slot its own row leaves unnamed, and an \
             unnamed slot differs from register zero"
        )
    };
    let Some(value) = environment.registers().get(usize::from(named.number()))
    else {
        bail!(
            InvalidInput,
            "a vector step reads register {}, which is past the end of the \
             file this environment carries",
            named.number()
        )
    };
    Ok(*value)
}

/// Answers where one vector access reaches.
fn reached<E>(
    environment: &mut E,
    step: &Step,
) -> Result<crate::address::Resolved>
where
    E: Environment + ?Sized,
{
    let base = integer(environment, step, ADDRESS_SLOT)?;
    crate::address::Offset {
        access: access(step.opcode).ok_or_else(|| {
            error!(InvalidData, "a vector memory step declares no access")
        })?,
        base,
        displacement: step.immediate,
    }
    .resolve()
}

/// Answers the bytes one vector access reads out of linear memory.
fn carried<E>(environment: &mut E, at: u64, bytes: usize) -> Result<Vec<u8>>
where
    E: Environment + ?Sized,
{
    let Some(cells) = environment
        .read_at(::polytime_core::environment::Ranged { at, len: bytes })
    else {
        bail!(
            InvalidInput,
            "a vector load reaches {at}, which is outside the memory this \
             environment lent"
        )
    };
    Ok(cells.to_vec())
}

/// Answers one vector operand's bytes.
fn taken<E>(
    environment: &mut E,
    shape: Shape,
    step: &Step,
    slot: usize,
) -> Result<Vec<u8>>
where
    E: Environment + ?Sized,
{
    let register = vectorial(step, slot)?;
    let file = held(environment, shape, step.opcode)?;
    let Some(bytes) = file.read(usize::from(register)) else {
        bail!(
            InvalidInput,
            "a vector step reads vector register {register}, which is past \
             the end of the file this environment carries"
        )
    };
    Ok(bytes.to_vec())
}

/// Writes one vector operand's bytes.
fn place<E>(
    environment: &mut E,
    shape: Shape,
    step: &Step,
    slot: usize,
    bytes: &[u8],
) -> Result<()>
where
    E: Environment + ?Sized,
{
    let register = vectorial(step, slot)?;
    let mut file = held(environment, shape, step.opcode)?;
    let Some(cells) = file.write(usize::from(register)) else {
        bail!(
            InvalidInput,
            "a vector step writes vector register {register}, which is past \
             the end of the file this environment carries"
        )
    };
    if cells.len() != bytes.len() {
        bail!(
            InvalidData,
            "a vector step answered {} bytes for a register of {}",
            bytes.len(),
            cells.len()
        )
    }
    cells.copy_from_slice(bytes);
    Ok(())
}

/// Answers the vector register one slot names, stopping a slot naming another
/// file.
fn vectorial(step: &Step, slot: usize) -> Result<u8> {
    let Some(register) = step.regs.get(slot) else {
        bail!(InvalidInput, "a vector step names no operand {slot}")
    };
    if !matches!(banked(step.opcode, slot), Some(Bank::Vector)) {
        bail!(
            InvalidData,
            "{:?} names a file other than the vector one at operand {slot}",
            step.opcode
        )
    }
    let Some(named) = *register else {
        bail!(
            InvalidData,
            "a vector step names operand {slot} at a slot its own row leaves \
             unnamed, and an unnamed slot differs from register zero"
        )
    };
    Ok(named.number())
}

/// Answers the vector file, stopping where it is absent or a different width.
///
/// Two separate stops and deliberately so. An environment carrying no
/// vector file at all is stopped by name, and one whose registers are a
/// different width from the step's is stopped for the width: serving the low
/// half of a wider step out of a narrower file would answer half a register
/// and call it whole.
fn held<'a, E>(
    environment: &'a mut E,
    shape: Shape,
    opcode: Opcode,
) -> Result<::polytime_core::environment::Vectors<'a>>
where
    E: Environment + ?Sized,
{
    let Some(file) = environment.vectors() else {
        bail!(
            Unsupported,
            "{opcode:?} names the vector file, which this environment \
             lacks"
        )
    };
    let Some(bytes) = shape.bytes else {
        return Ok(file);
    };
    if file.width().get() != bytes {
        bail!(
            InvalidInput,
            "{opcode:?} names a register of {bytes} bytes and this \
             environment carries a file of {}",
            file.width().get()
        )
    }
    Ok(file)
}

/// Answers which register file one slot of one opcode names.
fn banked(opcode: Opcode, slot: usize) -> Option<Bank> {
    opcode.banks().slots().get(slot).copied().flatten()
}

/// Answers what one lane-wise combination makes of two registers, or nothing
/// where the operation combines no lanes.
///
/// The absence is the point. Every operation is named in the match below, so a
/// second bitwise row declared later reaches its own arm and answers its own
/// combination, and an operation that is apart from a lane-wise combination
/// answers absent, apart from the last arm's answer.
fn combined(
    operation: Operation,
    left: &[u8],
    right: &[u8],
) -> Option<Vec<u8>> {
    left.iter()
        .zip(right)
        .map(|(first, second)| lane(operation, *first, *second))
        .collect()
}

/// Answers what one lane-wise combination makes of two lanes.
///
/// The comparisons read their lanes at the width the row names, which is one
/// byte, and answer the lane filled or empty. A signed comparison reads the
/// same byte as a signed number: which of the two readings a row asks for is
/// the row's own, and it is what separates `VectorCompareSlt8X128` from
/// `VectorCompareUlt8X128` — two rows whose answers differ for exactly the
/// lanes whose top bit is set.
fn lane(operation: Operation, first: u8, second: u8) -> Option<u8> {
    let answer = match operation {
        Operation::And => first & second,
        Operation::Or => first | second,
        Operation::Xor => first ^ second,
        Operation::CompareEqualBytes => filled(first == second),
        Operation::CompareLessSignedBytes => {
            filled(first.to_signed() < second.to_signed())
        }
        Operation::CompareLessOrEqualSignedBytes => {
            filled(first.to_signed() <= second.to_signed())
        }
        Operation::CompareLessUnsignedBytes => filled(first < second),
        Operation::CompareLessOrEqualUnsignedBytes => filled(first <= second),
        Operation::Bitmask
        | Operation::Constant
        | Operation::ExtractLane
        | Operation::InsertLane
        | Operation::Load
        | Operation::Move
        | Operation::ShiftLeft
        | Operation::ShiftRightSigned
        | Operation::ShiftRightUnsigned
        | Operation::Shuffle
        | Operation::Splat
        | Operation::Store
        | Operation::Swizzle => return None,
    };
    Some(answer)
}

/// Answers the lane one comparison leaves: all of its bits, or none of them.
///
/// Which is what the silicon every machine in this tree emits onto answers,
/// and it is why a comparison's answer is a mask a later step selects with
/// rather than a one or a zero.
fn filled(held: bool) -> u8 {
    if held { u8::MAX } else { u8::ZERO }
}

/// Answers the high bit of every lane, the lowest lane in the lowest bit.
///
/// A lane past the width a whole word carries is dropped, which no settled
/// width reaches: the widest register the registry names is sixty-four lanes
/// and a word holds sixty-four bits.
fn gathered(held: &[u8]) -> u64 {
    held.iter()
        .enumerate()
        .filter(|(_at, lane)| lane.leading_ones() > u32::ZERO)
        .filter_map(|(at, _lane)| u32::try_from_usize(at))
        .filter_map(|at| u64::ONE.checked_shl(at))
        .fold(u64::ZERO, |gathered, bit| gathered | bit)
}

/// Answers the lane each order byte names, and zero where it names none.
///
/// An order byte carrying its high bit names no lane and answers zero, which
/// is what the silicon this step is emitted onto does and is read from there
/// rather than chosen. The bits between the lane index and that high bit take
/// no part, so the index is the byte over the register's own lane count.
fn swizzled(source: &[u8], order: &[u8]) -> Vec<u8> {
    order
        .iter()
        .map(|byte| {
            if byte.leading_ones() > u32::ZERO {
                return u8::ZERO;
            }
            usize::from(*byte)
                .checked_rem(source.len())
                .and_then(|named| source.get(named))
                .copied()
                .unwrap_or(u8::ZERO)
        })
        .collect()
}

/// Answers the lane a constant order names, counted across two sources.
///
/// The order counts the left register's lanes first and the right one's after
/// them, so an index below the width names the left, one below twice the
/// width names the right, and anything above both names nothing and answers
/// zero. That is the same statement the machine emitting this step makes when
/// it splits one order into two masks that zero each other's lanes.
fn shuffled(left: &[u8], right: &[u8], order: u128) -> Vec<u8> {
    order
        .to_le_bytes()
        .iter()
        .map(|byte| {
            let named = usize::from(*byte);
            match named.checked_sub(left.len()) {
                None => left.get(named).copied().unwrap_or(u8::ZERO),
                Some(beyond) => right.get(beyond).copied().unwrap_or(u8::ZERO),
            }
        })
        .collect()
}

/// Answers what one shift makes of one lane, or nothing where the operation
/// shifts nothing.
///
/// The count rides whole in an integer register at its full width: a count at
/// or above the bits one lane carries leaves zero of that lane's own bits
/// behind it, so the unsigned directions answer a cleared lane and the signed
/// one answers the lane's sign throughout. That is the arithmetic the
/// direction's own statement makes.
///
/// The absence is the point, and it is the same absence [`combined`] exists
/// for. Every operation is named below, so a row that reaches here as something
/// other than a shift answers absent, apart from the last arm's answer, and its
/// lanes stay as they are.
fn lane_shifted(lane: u8, count: u64, operation: Operation) -> Option<u8> {
    let amount = u32::try_from(count).ok();
    let answer = match operation {
        Operation::ShiftLeft => amount
            .and_then(|by| lane.checked_shl(by))
            .unwrap_or(u8::ZERO),
        Operation::ShiftRightUnsigned => amount
            .and_then(|by| lane.checked_shr(by))
            .unwrap_or(u8::ZERO),
        Operation::ShiftRightSigned => {
            let signed = lane.to_signed();
            let emptied = u8::BITS
                .checked_sub(u32::ONE)
                .and_then(|by| signed.checked_shr(by))
                .unwrap_or(signed);
            amount
                .and_then(|by| signed.checked_shr(by))
                .unwrap_or(emptied)
                .to_unsigned()
        }
        Operation::And
        | Operation::Bitmask
        | Operation::CompareEqualBytes
        | Operation::CompareLessOrEqualSignedBytes
        | Operation::CompareLessOrEqualUnsignedBytes
        | Operation::CompareLessSignedBytes
        | Operation::CompareLessUnsignedBytes
        | Operation::Constant
        | Operation::ExtractLane
        | Operation::InsertLane
        | Operation::Load
        | Operation::Move
        | Operation::Or
        | Operation::Shuffle
        | Operation::Splat
        | Operation::Store
        | Operation::Swizzle
        | Operation::Xor => return None,
    };
    Some(answer)
}
