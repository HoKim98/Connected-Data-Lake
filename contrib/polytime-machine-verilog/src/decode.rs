//! Reading one framed instruction into the wires that carry it.
//!
//! The design and the emitter read the same operands, so they read them in
//! one place: what a record means when it runs and what it becomes when it
//! is emitted cannot drift apart. The layout of every operand list is the
//! one the opcode registry publishes, so nothing here decides what an
//! operand looks like; it only reads the shape the format already named.

use ::polyasm_format::executable::{
    Instruction, Instructions, Opcode, OperandLayout, instructions,
};
use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

/// The operands one instruction carries, as the wires the datapath reads.
#[derive(Copy, Clone, Debug, Default)]
pub struct Fields {
    /// The unsigned immediate an opcode carries beside its registers.
    pub aux: u32,
    /// The signed immediate an opcode carries beside its registers.
    pub immediate: i64,
    /// The registers the opcode named, in the order its layout names them.
    pub regs: [u8; 3],
    /// The program counter a control transfer resolved to.
    pub target: u32,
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

    /// Whether the right operand is the step's own immediate.
    pub immediate: bool,

    /// Which relation decides the transfer.
    pub relation: Relation,

    /// Whether the right operand is a second register.
    pub second: bool,

    /// Whether both operands are read as signed.
    pub signed: bool,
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
    fn register(&mut self) -> Result<u8> {
        self.byte()
    }

    #[inline]
    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(size_of::<u16>())?;
        Ok(u16::from_le_bytes(bytes.try_into().map_err(|_| {
            error!(InvalidData, "operand was not two bytes wide")
        })?))
    }

    #[inline]
    fn i32(&mut self) -> Result<i32> {
        let bytes = self.take(size_of::<i32>())?;
        Ok(i32::from_le_bytes(bytes.try_into().map_err(|_| {
            error!(InvalidData, "operand was not four bytes wide")
        })?))
    }

    #[inline]
    fn i64(&mut self) -> Result<i64> {
        let bytes = self.take(size_of::<i64>())?;
        Ok(i64::from_le_bytes(bytes.try_into().map_err(|_| {
            error!(InvalidData, "operand was not eight bytes wide")
        })?))
    }

    #[inline]
    fn u32(&mut self) -> Result<u32> {
        Ok(self.i32()? as u32)
    }
}

/// Reads the operands of one framed instruction.
pub fn fields(frame: Instruction<'_>, pc: u32) -> Result<Fields> {
    let mut operands = Operands::new(frame.operands());
    let mut fields = Fields::default();
    let target = |operands: &mut Operands<'_>| -> Result<u32> {
        let offset = i64::from(operands.i32()?);
        u32::try_from(i64::from(pc) + offset).map_err(|_| {
            error!(InvalidData, "a transfer left the record it was in")
        })
    };
    match frame.opcode().operand_layout() {
        OperandLayout::None => {}
        OperandLayout::Register => fields.regs[0] = operands.register()?,
        OperandLayout::TwoRegisters => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
        }
        OperandLayout::RegisterI32 => {
            fields.regs[0] = operands.register()?;
            fields.immediate = i64::from(operands.i32()?);
        }
        OperandLayout::RegisterI64 => {
            fields.regs[0] = operands.register()?;
            fields.immediate = operands.i64()?;
        }
        OperandLayout::TwoRegistersU32 => {
            fields.regs[0] = operands.register()?;
            fields.regs[1] = operands.register()?;
            fields.aux = operands.u32()?;
        }
        OperandLayout::PackedRegisters => {
            let bits = operands.u16()?;
            fields.regs = [
                (bits & 0x1f) as u8,
                ((bits >> 5) & 0x1f) as u8,
                ((bits >> 10) & 0x1f) as u8,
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
        OperandLayout::AddressOffset => {
            let Some(shape) = access(frame.opcode()) else {
                bail!(
                    Unsupported,
                    "this design has no {:?}",
                    frame.opcode()
                )
            };
            if shape.load {
                fields.regs[0] = operands.register()?;
                fields.regs[1] = operands.register()?;
                fields.immediate = i64::from(operands.i32()?);
            } else {
                fields.regs[1] = operands.register()?;
                fields.immediate = i64::from(operands.i32()?);
                fields.regs[0] = operands.register()?;
            }
        }
        OperandLayout::RegisterImmediate8Target => {
            let signed = comparison(frame.opcode())
                .is_some_and(|comparison| comparison.signed);
            fields.regs[0] = operands.register()?;
            let byte = operands.byte()?;
            fields.immediate = if signed {
                i64::from(byte as i8)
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
                i64::from(word as u32)
            };
            fields.target = target(&mut operands)?;
        }
        OperandLayout::U32 => fields.aux = operands.u32()?,
        OperandLayout::Byte => fields.aux = u32::from(operands.byte()?),
        layout => bail!(Unsupported, "this design has no {layout:?} operand"),
    }
    Ok(fields)
}

/// Answers the access one load or store tag names.
///
/// The two register-plus-offset families sit in one run of tags, ten wide
/// each, so the shape is read by position within that run rather than by a
/// table this crate would have to keep agreeing with the registry. The
/// guarded families are not answered: they carry a bound this design has no
/// port to check, so they are refused where they are met rather than
/// silently spelled as an unguarded access.
pub fn access(opcode: Opcode) -> Option<Access> {
    let tag = opcode.tag();
    let first = Opcode::XLoad8U32O32.tag();
    let last = Opcode::XLoad8U32G32.tag();
    if tag < first || tag >= last {
        return None;
    }
    let local = (tag - first) % 10;
    Some(Access {
        load: local < 6,
        signed: local == 1 || local == 3,
        width: match local {
            0 | 1 | 6 => 1,
            2 | 3 | 7 => 2,
            4 | 8 => 4,
            _ => 8,
        },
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
        immediate: false,
        relation,
        second: false,
        signed: false,
    };
    let two = |relation, bits, signed| Comparison {
        bits,
        immediate: false,
        relation,
        second: true,
        signed,
    };
    let with = |relation, bits, signed| Comparison {
        bits,
        immediate: true,
        relation,
        second: false,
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

/// How many registers one opcode's layout names.
pub fn named_registers(opcode: Opcode) -> usize {
    match opcode.operand_layout() {
        OperandLayout::None
        | OperandLayout::Target
        | OperandLayout::U32
        | OperandLayout::Byte => 0,
        OperandLayout::Register
        | OperandLayout::RegisterImmediate8Target
        | OperandLayout::RegisterImmediate32Target
        | OperandLayout::RegisterTarget
        | OperandLayout::RegisterI32
        | OperandLayout::RegisterI64 => 1,
        OperandLayout::TwoRegisters
        | OperandLayout::TwoRegistersU32
        | OperandLayout::TwoRegistersTarget
        | OperandLayout::AddressOffset => 2,
        _ => 3,
    }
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
