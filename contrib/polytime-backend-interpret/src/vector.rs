//! The steps that name the third register file.
//!
//! PolyASM names three register files. This is the third one's steps, and a
//! refusal by name stands in place of every one of them wherever it is
//! absent: a judge that never reaches an operation is green about it whatever
//! it does, which is the shape four wrong answers in this crate hid behind.
//!
//! # Which steps stand here
//!
//! Thirty-six, and the registry says which. A vector row whose operand schema
//! the registry leaves unsettled carries no statement of its operands at all,
//! and a decoder refuses one before a walk sees it, so those are outside this
//! module. The rest are twelve operations at each of three widths, and
//! [`named`] is the whole list.
//!
//! # Where each answer comes from
//!
//! Not from the opcode's spelling. Every one of the twelve is written down by
//! a machine in this tree that emits it, and this reads that machine rather
//! than inventing a reading: the comparison is a byte-wise equality answering
//! a whole lane or none of it, the bitmask gathers each lane's high bit with
//! the lowest lane in the lowest bit, the swizzle answers zero for a lane
//! whose order byte carries its high bit, and the shuffle counts its lanes
//! across the two sources it names and zeroes an index reaching past both.
//!
//! The two that a wider register would change are refused at the wider two
//! widths. A shuffle's lane order is a hundred and twenty-eight bits whatever
//! the register is, so above that width it names a fraction of the lanes and
//! nothing says what the rest hold; a swizzle over a wider register is one
//! function on silicon that reads the whole register and a different one on
//! silicon that reads each half. Answering either would be this interpreter
//! deciding a question the format has not settled.
//!
//! # How wide a register is
//!
//! Twice over, and the two have to agree. The step's width is the registry's,
//! read off the access its own family's load declares, and the file's width
//! is the environment's, carried beside its bytes by
//! [`::polytime_core::environment::Vectors`]. A step
//! naming a register wider than the file carries is refused rather than
//! served the low half of one, because a machine that answered half a
//! register and called it whole would pass every test that never looked at
//! the high half.

extern crate alloc;

use alloc::vec::Vec;

use ::polyasm_format::{access::access, bank::Bank, executable::Opcode};
use ::polytime_backend_jit::analysis::{Bodies, steps::Step};
use ::polytime_core::{Result, environment::Environment};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, SignedPrimitive, UnsignedPrimitive},
};

use crate::consts::{ADDRESS_SLOT, VALUE_SLOT};

/// What one settled vector step does to the registers it names.
///
/// A closed set of twelve and not a tag read off the opcode, because three
/// opcodes share each row and the width is carried apart. Naming the
/// operations here is what lets [`performed`] answer each one once instead of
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

    /// Every bit is the conjunction of the two bits above it.
    And,

    /// Every bit is the disjunction of the two bits above it.
    Or,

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
}

/// One vector step: what it does, and how wide the register it names is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    /// What the step does.
    operation: Operation,

    /// How many bytes the register it names carries.
    bytes: usize,
}

impl Shape {
    /// Answers what this step does.
    #[inline]
    pub const fn operation(&self) -> Operation {
        self.operation
    }

    /// Answers how many bytes the register this step names carries.
    #[inline]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Answers the vector step one opcode names, or nothing where it names none.
///
/// The width comes from the access the family's own load declares, so the
/// three numbers this walk works in are the registry's and are never written
/// again here. An opcode outside the settled thirty-six answers nothing, and
/// nothing is the statement "this opcode names no vector step" and never a
/// refusal: a vector row with an unsettled operand schema meets the decoder's
/// refusal first and reaches no walk at all.
pub fn named(opcode: Opcode) -> Option<Shape> {
    let (operation, load) = match opcode {
        Opcode::VectorSplat8X128 => (Operation::Splat, Opcode::VectorLoadX128),
        Opcode::VectorLoadX128 => (Operation::Load, Opcode::VectorLoadX128),
        Opcode::VectorStoreX128 => (Operation::Store, Opcode::VectorLoadX128),
        Opcode::VectorCompareEq8X128 => {
            (Operation::CompareEqualBytes, Opcode::VectorLoadX128)
        }
        Opcode::VectorAndX128 => (Operation::And, Opcode::VectorLoadX128),
        Opcode::VectorOrX128 => (Operation::Or, Opcode::VectorLoadX128),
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
        _ => return None,
    };
    Some(Shape {
        operation,
        bytes: usize::from(access(load)?.width),
    })
}

/// How many lanes one lane order carries, whatever the register is.
///
/// A shuffle spells its order as a `ThreeRegistersU128` immediate, which is
/// sixteen bytes of one lane index each, so this is what the order can name
/// and never what the register holds. The two agree at one width and part at
/// the other two, where the order leaves most lanes unnamed and the step is
/// refused by name for exactly that.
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
pub fn performed<E>(
    shape: Shape,
    bodies: &Bodies,
    step: &Step,
    environment: &mut E,
) -> Result<()>
where
    E: Environment + ?Sized,
{
    match shape.operation {
        Operation::Splat => {
            let held = integer(environment, step, first_source())?;
            let [lane, ..] = held.to_le_bytes();
            let filled = ::alloc::vec![lane; shape.bytes];
            place(environment, shape, step, VALUE_SLOT, &filled)
        }
        Operation::Load => {
            let at = reached(environment, step)?;
            let read = carried(environment, at, shape.bytes)?;
            place(environment, shape, step, VALUE_SLOT, &read)
        }
        Operation::Store => {
            let at = reached(environment, step)?;
            let held = taken(environment, shape, step, VALUE_SLOT)?;
            let linear = environment.linear();
            let Some(cells) =
                span(at, shape.bytes).and_then(|reach| linear.get_mut(reach))
            else {
                bail!(
                    InvalidInput,
                    "a vector store reaches {at}, which is outside the memory \
                     this environment lent"
                )
            };
            cells.copy_from_slice(&held);
            Ok(())
        }
        Operation::CompareEqualBytes | Operation::And | Operation::Or => {
            let left = taken(environment, shape, step, first_source())?;
            let right = taken(environment, shape, step, second_source())?;
            let answer = combined(shape.operation, &left, &right);
            place(environment, shape, step, VALUE_SLOT, &answer)
        }
        Operation::Bitmask => {
            let held = taken(environment, shape, step, first_source())?;
            let gathered = gathered(&held);
            let Some(register) = step.regs.first() else {
                bail!(InvalidData, "a bitmask names no destination")
            };
            let register = *register;
            let Some(cell) =
                environment.registers().get_mut(usize::from(register))
            else {
                bail!(
                    InvalidInput,
                    "a bitmask writes register {register}, which is past the \
                     end of the file this environment carries"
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
            let answer = shuffled(&left, &right, bodies.mask_of(step));
            place(environment, shape, step, VALUE_SLOT, &answer)
        }
        Operation::ShiftLeft
        | Operation::ShiftRightUnsigned
        | Operation::ShiftRightSigned => {
            let count = integer(environment, step, second_source())?;
            let held = taken(environment, shape, step, first_source())?;
            let answer = held
                .iter()
                .map(|lane| lane_shifted(*lane, count, shape.operation))
                .collect::<Vec<u8>>();
            place(environment, shape, step, VALUE_SLOT, &answer)
        }
    }
}

/// Refuses a lane order naming fewer lanes than the register holds.
///
/// The swizzle and the shuffle are the two steps whose answer a wider
/// register changes, and nothing in this tree writes down what either means
/// above a hundred and twenty-eight bits. A reading chosen here would be this
/// interpreter settling a question the format has left open, which is the one
/// thing a judge may never do.
fn settled(shape: Shape, opcode: Opcode) -> Result<()> {
    if shape.bytes == ordered_lanes() {
        return Ok(());
    }
    bail!(
        Unsupported,
        "{opcode:?} orders {} lanes and a lane order names {}; nothing in \
         this tree writes down which lanes the rest take, and an answer \
         chosen here would be this walk settling it",
        shape.bytes,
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
            "{:?} does not name the integer file at operand {slot}",
            step.opcode
        )
    }
    let register = *register;
    let Some(value) = environment.registers().get(usize::from(register)) else {
        bail!(
            InvalidInput,
            "a vector step reads register {register}, which is past the end \
             of the file this environment carries"
        )
    };
    Ok(*value)
}

/// Answers where one vector access reaches.
fn reached<E>(environment: &mut E, step: &Step) -> Result<u64>
where
    E: Environment + ?Sized,
{
    let base = integer(environment, step, ADDRESS_SLOT)?;
    Ok(base.wrapping_add(step.immediate.to_unsigned()))
}

/// Answers the bytes one vector access reads out of linear memory.
fn carried<E>(environment: &mut E, at: u64, bytes: usize) -> Result<Vec<u8>>
where
    E: Environment + ?Sized,
{
    let linear = environment.linear();
    let Some(cells) = span(at, bytes).and_then(|reach| linear.get(reach))
    else {
        bail!(
            InvalidInput,
            "a vector load reaches {at}, which is outside the memory this \
             environment lent"
        )
    };
    Ok(cells.to_vec())
}

/// Answers the span of linear memory one whole-register access covers.
///
/// A guest address is sixty-four bits wide whatever the host is, so the
/// narrowing is answered as absence rather than taken on trust, and the end
/// is formed before the narrowing so an access whose last byte wraps is
/// refused rather than folded back to a low address.
fn span(at: u64, bytes: usize) -> Option<::core::ops::Range<usize>> {
    let start = at.try_to_usize()?;
    Some(start..start.checked_add(bytes)?)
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

/// Answers the vector register one slot names, refusing a slot naming another
/// file.
fn vectorial(step: &Step, slot: usize) -> Result<u8> {
    let Some(register) = step.regs.get(slot) else {
        bail!(InvalidInput, "a vector step names no operand {slot}")
    };
    if !matches!(banked(step.opcode, slot), Some(Bank::Vector)) {
        bail!(
            InvalidData,
            "{:?} does not name the vector file at operand {slot}",
            step.opcode
        )
    }
    Ok(*register)
}

/// Answers the vector file, refusing where it is absent or a different width.
///
/// Two separate refusals and deliberately so. An environment carrying no
/// vector file at all is refused by name, and one whose registers are a
/// different width from the step's is refused for the width: serving the low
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
            "{opcode:?} names the vector file, which this environment does \
             not carry"
        )
    };
    if file.width().get() != shape.bytes {
        bail!(
            InvalidInput,
            "{opcode:?} names a register of {} bytes and this environment \
             carries a file of {}",
            shape.bytes,
            file.width().get()
        )
    }
    Ok(file)
}

/// Answers which register file one slot of one opcode names.
fn banked(opcode: Opcode, slot: usize) -> Option<Bank> {
    opcode.banks().slots().get(slot).copied().flatten()
}

/// Answers what one lane-wise combination makes of two registers.
fn combined(operation: Operation, left: &[u8], right: &[u8]) -> Vec<u8> {
    left.iter()
        .zip(right)
        .map(|(first, second)| match operation {
            Operation::CompareEqualBytes => {
                if first == second {
                    u8::MAX
                } else {
                    u8::ZERO
                }
            }
            Operation::And => first & second,
            _ => first | second,
        })
        .collect()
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

/// Answers what one shift makes of one lane.
///
/// The count rides whole in an integer register and is never narrowed to fit:
/// a count at or above the bits one lane carries leaves none of that lane's
/// own bits behind it, so the unsigned directions answer a cleared lane and
/// the signed one answers the lane's sign throughout. That is the arithmetic
/// the direction's own statement makes and not a rule chosen here.
fn lane_shifted(lane: u8, count: u64, operation: Operation) -> u8 {
    let amount = u32::try_from(count).ok();
    match operation {
        Operation::ShiftLeft => amount
            .and_then(|by| lane.checked_shl(by))
            .unwrap_or(u8::ZERO),
        Operation::ShiftRightUnsigned => amount
            .and_then(|by| lane.checked_shr(by))
            .unwrap_or(u8::ZERO),
        _ => {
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
    }
}
