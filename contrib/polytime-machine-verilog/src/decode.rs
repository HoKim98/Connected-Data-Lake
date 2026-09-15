//! Reading one framed instruction into the wires that carry it.
//!
//! The design and the emitter read the same operands, so they read them in
//! one place: what a record means when it runs and what it becomes when it
//! is emitted cannot drift apart. The layout of every operand list is the
//! one the opcode registry publishes, so nothing here decides what an
//! operand looks like; it only reads the shape the format already named.

use ::polyasm_format::{
    access::{AddressFamily, Direction, Value},
    executable::{
        ByteOrder, Instruction, Instructions, Opcode, OperandLayout,
        PACKED_REGISTER_BITS, PACKED_REGISTER_MASK, PACKED_SHIFT_AMOUNT_MASK,
        instructions,
    },
    register::Register,
    spill::Slot,
};
use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

use crate::consts::DRIVEN_ADDRESS_BYTES;

/// The operands one instruction carries, as the wires the datapath reads.
#[derive(Copy, Clone, Debug)]
pub struct Fields {
    /// The unsigned immediate an opcode carries beside its registers.
    pub aux: u32,
    /// The signed immediate an opcode carries beside its registers.
    pub immediate: i64,
    /// The registers the opcode named, in the order its layout names them.
    ///
    /// Four, because `FourRegisters` is a layout the registry carries and a
    /// three-slot array cannot hold one: a conditional move names a
    /// destination, a condition and two arms. Every layout narrower than that
    /// leaves the slots it does not name standing at zero.
    pub regs: [Register; 4],
    /// The record a direct call enters.
    pub record: u32,
    /// Invocation-private identity, never a guest address.
    pub slot: Slot,
    /// The program counter a control transfer resolved to.
    pub target: u32,
}

impl Default for Fields {
    fn default() -> Self {
        Self {
            aux: 0,
            immediate: 0,
            regs: [Register::R0; 4],
            record: 0,
            slot: Slot { index: 0 },
            target: 0,
        }
    }
}

/// The access one memory opcode names.
///
/// Width, signedness and direction travel together because the tag carries
/// them together: an eight-bit signed load and an eight-bit unsigned one are
/// the same width and are not the same instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Access {
    /// Whether the step reads memory rather than writing it.
    pub load: bool,

    /// Whether the value read is widened by its own top bit.
    pub signed: bool,

    /// How many bytes the port moves.
    pub width: u32,

    /// Whether a null base faults before the memory port is driven.
    pub null_checked: bool,
}

/// The comparison one branch opcode names.
///
/// A design has no predicate register to consume, so the comparator is part
/// of the arm the branch becomes and every field of it has to be read off
/// the tag before that arm is written.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Comparison {
    /// How many bits of each operand the comparison reads.
    pub bits: u32,

    /// Which relation decides the transfer.
    pub relation: Relation,

    /// Where the right operand comes from.
    pub right: Right,

    /// Whether both operands are read as signed.
    pub signed: bool,
}

/// Where a comparison reads its right operand.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Right {
    /// The step's own immediate.
    Immediate,

    /// The second register the step names.
    Second,

    /// Nothing, so the comparison stands against zero.
    ///
    /// `BrIf` and `BrIfNot` test one register, and the relation they carry
    /// reads a right operand all the same, so the operand they are compared
    /// against is named here rather than left to each reader to supply. Two
    /// booleans spelled these three answers in four states, and the writer
    /// and the walker filled the fourth differently.
    Zero,
}

/// The relation one comparison tests.
///
/// Named rather than spelled as an operator string, so this module stays a
/// reader of the format and the Verilog spelling stays in the emitter.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Relation {
    /// The two operands are equal.
    Equal,

    /// The left operand is greater than the right.
    Greater,

    /// The left operand is greater than or equal to the right.
    GreaterOrEqual,

    /// The left operand is less than the right.
    Less,

    /// The left operand is less than or equal to the right.
    LessOrEqual,

    /// The two operands differ.
    NotEqual,

    /// The one operand read is not zero.
    NotZero,

    /// The one operand read is zero.
    Zero,
}

/// A fail-closed reader over one instruction's operand bytes.
struct Operands<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Operands<'a> {
    #[inline]
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(len)
            .ok_or_else(|| error!(InvalidData, "operand list overflowed"))?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| error!(InvalidData, "operand list ended early"))?;
        self.position = end;
        Ok(bytes)
    }

    #[inline]
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    #[inline]
    fn register(&mut self) -> Result<Register> {
        Register::named(self.byte()?).ok_or_else(|| {
            error!(InvalidData, "an operand names no integer register")
        })
    }

    #[inline]
    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(size_of::<u16>())?;
        Ok(u16::from_le_bytes(bytes.try_into().map_err(|_| {
            error!(InvalidData, "operand is not two bytes wide")
        })?))
    }

    #[inline]
    fn i16(&mut self) -> Result<i16> {
        let bytes = self.take(size_of::<i16>())?;
        Ok(i16::from_le_bytes(bytes.try_into().map_err(|_| {
            error!(InvalidData, "operand is not two bytes wide")
        })?))
    }

    #[inline]
    fn i32(&mut self) -> Result<i32> {
        let bytes = self.take(size_of::<i32>())?;
        Ok(i32::from_le_bytes(bytes.try_into().map_err(|_| {
            error!(InvalidData, "operand is not four bytes wide")
        })?))
    }

    #[inline]
    fn i64(&mut self) -> Result<i64> {
        let bytes = self.take(size_of::<i64>())?;
        Ok(i64::from_le_bytes(bytes.try_into().map_err(|_| {
            error!(InvalidData, "operand is not eight bytes wide")
        })?))
    }

    #[inline]
    fn u32(&mut self) -> Result<u32> {
        Ok(self.i32()?.cast_unsigned())
    }
}

/// Reads the operands of one framed instruction.
pub fn fields(frame: Instruction<'_>, pc: u32) -> Result<Fields> {
    let mut operands = Operands::new(frame.operands());
    let mut fields = Fields::default();
    let target = |operands: &mut Operands<'_>| -> Result<u32> {
        let offset = i64::from(operands.i32()?);
        u32::try_from(i64::from(pc) + offset).map_err(|_| {
            error!(InvalidData, "a transfer left the record it is in")
        })
    };
    match frame.opcode().operand_layout() {
        OperandLayout::None | OperandLayout::Site => {}
        OperandLayout::Record => fields.record = operands.u32()?,
        OperandLayout::OneRegisterRecord => {
            fields.regs[0] = operands.register()?;
            fields.record = operands.u32()?;
        }
        OperandLayout::TwoRegistersRecord => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.record = operands.u32()?;
        }
        OperandLayout::ThreeRegistersRecord => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.regs[2] = operands.register()?;
            fields.record = operands.u32()?;
        }
        OperandLayout::FourRegistersRecord => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.regs[2] = operands.register()?;
            fields.regs[3] = operands.register()?;
            fields.record = operands.u32()?;
        }
        OperandLayout::IntegerSpill | OperandLayout::IntegerRestore => {
            fields.regs[0] = operands.register()?;
            fields.slot = Slot {
                index: operands.u16()?,
            };
        }
        OperandLayout::Register => fields.regs[0] = operands.register()?,
        OperandLayout::CountedCopy => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.regs[2] = operands.register()?;
        }
        OperandLayout::JumpTable => {
            fields.regs[0] = operands.register()?;
            fields.aux = operands.u32()?;
            if fields.aux == 0 {
                bail!(InvalidData, "a jump table has no default arm")
            }
        }
        OperandLayout::RegisterDisplacement => {
            fields.regs[0] = operands.register()?;
            fields.immediate = i64::from(target(&mut operands)?);
        }
        OperandLayout::TwoRegisters => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
        }
        OperandLayout::RegisterI8 => {
            fields.regs[0] = operands.register()?;
            fields.immediate = i64::from(operands.byte()?.cast_signed());
        }
        OperandLayout::RegisterI16 => {
            fields.regs[0] = operands.register()?;
            fields.immediate = i64::from(operands.i16()?);
        }
        OperandLayout::RegisterI32 => {
            fields.regs[0] = operands.register()?;
            fields.immediate = i64::from(operands.i32()?);
        }
        OperandLayout::RegisterI64 => {
            fields.regs[0] = operands.register()?;
            fields.immediate = operands.i64()?;
        }
        OperandLayout::TwoRegistersI8 => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.immediate = i64::from(operands.byte()?.cast_signed());
        }
        OperandLayout::TwoRegistersU8 => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.aux = u32::from(operands.byte()?);
        }
        OperandLayout::TwoRegistersU32 => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.aux = operands.u32()?;
        }
        OperandLayout::ThreeRegisters => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.regs[2] = operands.register()?;
        }
        OperandLayout::AccumulateRegisters | OperandLayout::SelectRegisters => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.regs[2] = operands.register()?;
            fields.regs[3] = operands.register()?;
        }
        OperandLayout::PackedRegisters => {
            let bits = operands.u16()?;
            fields.regs = [
                packed_register(bits, 0)?,
                packed_register(bits, PACKED_REGISTER_BITS)?,
                packed_register(bits, PACKED_REGISTER_BITS * 2)?,
                Register::R0,
            ];
        }
        OperandLayout::PackedU6 => {
            let bits = operands.u16()?;
            fields.aux =
                u32::from(packed_amount(bits, PACKED_REGISTER_BITS * 2)?);
            fields.regs = [
                packed_register(bits, 0)?,
                packed_register(bits, PACKED_REGISTER_BITS)?,
                Register::R0,
                Register::R0,
            ];
        }
        OperandLayout::Target => fields.target = target(&mut operands)?,
        OperandLayout::RegisterTarget => {
            fields.regs[0] = operands.register()?;
            fields.target = target(&mut operands)?;
        }
        OperandLayout::TwoRegistersTarget => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.target = target(&mut operands)?;
        }
        OperandLayout::SteppedTarget => {
            fields.regs[0] = operands.register()?;
            fields.immediate = i64::from(operands.i32()?);
            fields.aux = operands.u32()?;
            fields.target = target(&mut operands)?;
        }
        OperandLayout::AccumulateU32 => {
            fields.regs[0] = operands.register()?;
            fields.aux = operands.u32()?;
        }
        OperandLayout::AddressOffsetLoad => {
            let Some(shape) = access(frame.opcode()) else {
                bail!(Unsupported, "this design has no {:?}", frame.opcode())
            };
            if !shape.load {
                bail!(InvalidData, "a load layout names a store")
            }
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.immediate = i64::from(operands.i32()?);
        }
        OperandLayout::AddressOffsetStore => {
            let Some(shape) = access(frame.opcode()) else {
                bail!(Unsupported, "this design has no {:?}", frame.opcode())
            };
            if shape.load {
                bail!(InvalidData, "a store layout names a load")
            }
            fields.regs[1] = operands.register()?;
            fields.immediate = i64::from(operands.i32()?);
            fields.regs[0] = operands.register()?;
        }
        OperandLayout::RegisterImmediate8Target => {
            let signed = comparison(frame.opcode())
                .is_some_and(|comparison| comparison.signed);
            fields.regs[0] = operands.register()?;
            let byte = operands.byte()?;
            fields.immediate = if signed {
                i64::from(byte.cast_signed())
            } else {
                i64::from(byte)
            };
            fields.target = target(&mut operands)?;
        }
        OperandLayout::RegisterImmediate32Target => {
            let signed = comparison(frame.opcode())
                .is_some_and(|comparison| comparison.signed);
            fields.regs[0] = operands.register()?;
            let word = operands.i32()?;
            fields.immediate = if signed {
                i64::from(word)
            } else {
                i64::from(word.cast_unsigned())
            };
            fields.target = target(&mut operands)?;
        }
        OperandLayout::U32 | OperandLayout::TwoU16 => {
            fields.aux = operands.u32()?;
        }
        OperandLayout::SyscallId => {
            fields.aux = u32::from(operands.byte()?);
        }
        OperandLayout::EpipeRunHost => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.regs[2] = operands.register()?;
            fields.regs[3] = operands.register()?;
        }
        OperandLayout::RuntimeWorkRead
        | OperandLayout::RuntimeWorkAbort
        | OperandLayout::RuntimeWorkWake => {
            fields.regs[0] = operands.register()?;
        }
        OperandLayout::RuntimeWorkWakeCurrent => {}
        OperandLayout::AtomicLoad => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.immediate = i64::from(operands.i32()?);
        }
        OperandLayout::AtomicStore => {
            fields.regs[1] = operands.register()?;
            fields.immediate = i64::from(operands.i32()?);
            fields.regs[2] = operands.register()?;
        }
        OperandLayout::Atomic => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.immediate = i64::from(operands.i32()?);
            fields.regs[2] = operands.register()?;
        }
        layout => bail!(Unsupported, "this design has no {layout:?} operand"),
    }
    Ok(fields)
}

/// Resolves a jump table's low-word index, including its final default arm.
pub fn table(frame: Instruction<'_>, pc: u32, index: u32) -> Result<u32> {
    let mut operands = Operands::new(frame.operands());
    let _ = operands.register()?;
    let count = operands.u32()?;
    let last = count.checked_sub(1).ok_or_else(|| {
        error!(InvalidData, "a jump table has no default arm")
    })?;
    let selected = index.min(last);
    let mut landing = None;
    for arm in 0..count {
        let displacement = operands.i32()?;
        if arm == selected {
            let origin = i64::from(pc)
                + i64::from(frame.operand_offset())
                + 5
                + i64::from(arm) * 4;
            landing =
                Some(u32::try_from(origin + i64::from(displacement)).map_err(
                    |_| {
                        error!(
                            InvalidData,
                            "a jump table arm leaves the program counter"
                        )
                    },
                )?);
        }
    }
    landing
        .ok_or_else(|| error!(InvalidData, "a jump table has no selected arm"))
}

/// Answers the access one load or store tag names.
///
/// What an opcode touches is `polyasm_format`'s answer and is read from it;
/// an earlier form of this crate derived it by position within the
/// registry's run of tags, which is a second statement of that layout and
/// would have gone quietly wrong the first time the run moved.
///
/// What stays this design's own is which answers it will drive. Only the
/// families whose address is a base register and a four-byte displacement are
/// answered: a guarded access carries a bound this design has no port to
/// check, and an eight-byte address is wider than the port it would drive, so
/// both are refused where they are met rather than silently spelled as an
/// access this design can make.
pub fn access(opcode: Opcode) -> Option<Access> {
    let shape = ::polyasm_format::access::access(opcode).filter(|shape| {
        shape.atomic.is_none()
            && shape.address_bytes == DRIVEN_ADDRESS_BYTES
            && matches!(
                shape.family,
                AddressFamily::Offset | AddressFamily::Zero
            )
            && matches!(shape.value, Value::Integer { .. })
            && !matches!(shape.order, Some(ByteOrder::Big))
    })?;
    Some(Access {
        load: matches!(shape.direction, Direction::Read),
        signed: matches!(shape.value, Value::Integer { signed: true }),
        width: u32::from(shape.width.bytes()),
        null_checked: matches!(shape.family, AddressFamily::Zero),
    })
}

/// Answers the comparison one branch tag names.
///
/// Every branch PolyASM spells is here, including the ones whose right
/// operand is an immediate, because a design that had to be handed a
/// materialised predicate would pay a compare, a widen and a test where one
/// comparator does.
pub fn comparison(opcode: Opcode) -> Option<Comparison> {
    let one = |relation, bits| Comparison {
        bits,
        relation,
        right: Right::Zero,
        signed: false,
    };
    let two = |relation, bits, signed| Comparison {
        bits,
        relation,
        right: Right::Second,
        signed,
    };
    let with = |relation, bits, signed| Comparison {
        bits,
        relation,
        right: Right::Immediate,
        signed,
    };
    Some(match opcode {
        Opcode::BrIf => one(Relation::NotZero, u64::BITS),
        Opcode::BrIfNot => one(Relation::Zero, u64::BITS),
        Opcode::BrIfXeq32 => two(Relation::Equal, u32::BITS, false),
        Opcode::BrIfXneq32 => two(Relation::NotEqual, u32::BITS, false),
        Opcode::BrIfXslt32 => two(Relation::Less, u32::BITS, true),
        Opcode::BrIfXslteq32 => two(Relation::LessOrEqual, u32::BITS, true),
        Opcode::BrIfXult32 => two(Relation::Less, u32::BITS, false),
        Opcode::BrIfXulteq32 => two(Relation::LessOrEqual, u32::BITS, false),
        Opcode::BrIfXeq64 => two(Relation::Equal, u64::BITS, false),
        Opcode::BrIfXneq64 => two(Relation::NotEqual, u64::BITS, false),
        Opcode::BrIfXslt64 => two(Relation::Less, u64::BITS, true),
        Opcode::BrIfXslteq64 => two(Relation::LessOrEqual, u64::BITS, true),
        Opcode::BrIfXult64 => two(Relation::Less, u64::BITS, false),
        Opcode::BrIfXulteq64 => two(Relation::LessOrEqual, u64::BITS, false),
        Opcode::BrIfXsgt32 => two(Relation::Greater, u32::BITS, true),
        Opcode::BrIfXsgteq32 => two(Relation::GreaterOrEqual, u32::BITS, true),
        Opcode::BrIfXugt32 => two(Relation::Greater, u32::BITS, false),
        Opcode::BrIfXugteq32 => two(Relation::GreaterOrEqual, u32::BITS, false),
        Opcode::BrIfXsgt64 => two(Relation::Greater, u64::BITS, true),
        Opcode::BrIfXsgteq64 => two(Relation::GreaterOrEqual, u64::BITS, true),
        Opcode::BrIfXugt64 => two(Relation::Greater, u64::BITS, false),
        Opcode::BrIfXugteq64 => two(Relation::GreaterOrEqual, u64::BITS, false),
        Opcode::BrIfXeq32I8 | Opcode::BrIfXeq32I32 => {
            with(Relation::Equal, u32::BITS, true)
        }
        Opcode::BrIfXneq32I8 | Opcode::BrIfXneq32I32 => {
            with(Relation::NotEqual, u32::BITS, true)
        }
        Opcode::BrIfXslt32I8 | Opcode::BrIfXslt32I32 => {
            with(Relation::Less, u32::BITS, true)
        }
        Opcode::BrIfXsgt32I8 | Opcode::BrIfXsgt32I32 => {
            with(Relation::Greater, u32::BITS, true)
        }
        Opcode::BrIfXslteq32I8 | Opcode::BrIfXslteq32I32 => {
            with(Relation::LessOrEqual, u32::BITS, true)
        }
        Opcode::BrIfXsgteq32I8 | Opcode::BrIfXsgteq32I32 => {
            with(Relation::GreaterOrEqual, u32::BITS, true)
        }
        Opcode::BrIfXult32U8 | Opcode::BrIfXult32U32 => {
            with(Relation::Less, u32::BITS, false)
        }
        Opcode::BrIfXugt32U8 | Opcode::BrIfXugt32U32 => {
            with(Relation::Greater, u32::BITS, false)
        }
        Opcode::BrIfXulteq32U8 | Opcode::BrIfXulteq32U32 => {
            with(Relation::LessOrEqual, u32::BITS, false)
        }
        Opcode::BrIfXugteq32U8 | Opcode::BrIfXugteq32U32 => {
            with(Relation::GreaterOrEqual, u32::BITS, false)
        }
        Opcode::BrIfXeq64I8 | Opcode::BrIfXeq64I32 => {
            with(Relation::Equal, u64::BITS, true)
        }
        Opcode::BrIfXneq64I8 | Opcode::BrIfXneq64I32 => {
            with(Relation::NotEqual, u64::BITS, true)
        }
        Opcode::BrIfXslt64I8 | Opcode::BrIfXslt64I32 => {
            with(Relation::Less, u64::BITS, true)
        }
        Opcode::BrIfXsgt64I8 | Opcode::BrIfXsgt64I32 => {
            with(Relation::Greater, u64::BITS, true)
        }
        Opcode::BrIfXslteq64I8 | Opcode::BrIfXslteq64I32 => {
            with(Relation::LessOrEqual, u64::BITS, true)
        }
        Opcode::BrIfXsgteq64I8 | Opcode::BrIfXsgteq64I32 => {
            with(Relation::GreaterOrEqual, u64::BITS, true)
        }
        Opcode::BrIfXult64U8 | Opcode::BrIfXult64U32 => {
            with(Relation::Less, u64::BITS, false)
        }
        Opcode::BrIfXugt64U8 | Opcode::BrIfXugt64U32 => {
            with(Relation::Greater, u64::BITS, false)
        }
        Opcode::BrIfXulteq64U8 | Opcode::BrIfXulteq64U32 => {
            with(Relation::LessOrEqual, u64::BITS, false)
        }
        Opcode::BrIfXugteq64U8 | Opcode::BrIfXugteq64U32 => {
            with(Relation::GreaterOrEqual, u64::BITS, false)
        }
        _ => return None,
    })
}

/// Reads the framed instructions of one body.
pub fn frames(body: &[u8], code_size: u32) -> Result<Instructions<'_>> {
    instructions(body, code_size)
        .map_err(|error| error!(InvalidData, "{error}"))
}

/// Answers the instruction stream positioned at one program counter.
pub fn seek(
    body: &[u8],
    code_size: u32,
    target: u32,
) -> Result<Instructions<'_>> {
    let mut cursor = frames(body, code_size)?;
    let mut pc: u32 = 0;
    while pc < target {
        let frame = cursor.next().ok_or_else(|| {
            error!(InvalidData, "a transfer named a counter past the record")
        })?;
        pc = pc.checked_add(u32::from(frame.advance())).ok_or_else(|| {
            error!(InvalidData, "a record outran its program counter")
        })?;
    }
    if pc != target {
        bail!(InvalidData, "a transfer landed between two instructions")
    }
    Ok(cursor)
}

/// Answers one register out of a packed-register operand.
///
/// Three register numbers share one sixteen-bit operand, each
/// [`PACKED_REGISTER_BITS`] wide. The mask is applied before the narrowing so
/// the narrowing cannot lose anything, and it refuses rather than truncating
/// because a field wider than a register number means the operand is not the
/// one this layout describes.
fn packed_register(bits: u16, shift: u16) -> Result<Register> {
    let field = (bits >> shift) & PACKED_REGISTER_MASK;
    u8::try_from(field)
        .ok()
        .and_then(Register::named)
        .ok_or_else(|| {
            error!(InvalidData, "a packed register operand names no register")
        })
}

/// Reads one packed shift amount out of a `PackedU6` operand word.
///
/// Six bits and not five, which is the whole of what separates this schema
/// from [`OperandLayout::PackedRegisters`]: a shift names a distance of up to
/// sixty-three and a register number stops one bit below that. The width is
/// `polyasm-format`'s [`PACKED_SHIFT_AMOUNT_MASK`], read rather than written
/// out again, because a design that masked one bit narrower would answer a
/// shift by thirty-three as a shift by one and nothing would say so.
///
/// The amount lands in the third slot, where the format's own decoder puts
/// it, so the two roads through this crate read the same place: the emitter
/// takes it out of a step's register array and this takes it off the wire.
fn packed_amount(bits: u16, shift: u16) -> Result<u8> {
    let field = (bits >> shift) & PACKED_SHIFT_AMOUNT_MASK;
    u8::try_from(field).map_err(|_| {
        error!(InvalidData, "a packed shift amount is wider than a byte")
    })
}
