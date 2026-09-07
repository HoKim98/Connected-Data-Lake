//! What a body becomes when something emits it for a GPU.
//!
//! One record becomes one PTX `.func`, its guest registers become virtual
//! `.b64` registers, and every directive becomes one or two PTX instructions. A
//! separate `.entry` is written once every record is closed, and it is
//! what a launch reaches, a record cannot be launched directly, because a
//! record is a body and a launch needs a geometry the body does not carry.
//!
//! # What a GPU cannot be asked for through this trait
//!
//! Three refusals here are properties of the target and one is a property of
//! the trait.
//!
//! There is no host call: a kernel that is running cannot ask the process that
//! launched it for anything, and the answer (end the kernel, serve the call,
//! launch the rest) is a second kernel, which is not something a directive can
//! become. There is no indirect call without a prototype the trait has no way
//! to hand over. And there is no vector step, not because the hardware lacks
//! width but because the width is the *threads*: a PolyASM vector directive
//! asks for one lane to do four things at once, which is the opposite of how
//! this machine is fast.
//!
//! The fourth is the one worth naming. A transfer here is written as though
//! the lanes of a warp may disagree about it, because nothing in a
//! [`::polyasm_format::ir::Step`] says whether they do. A uniform branch is
//! one instruction and a divergent one is a reconvergence, and the difference
//! is the difference between fast and not; but it is a property of the
//! *values* flowing through the branch across the whole warp, and the trait
//! hands one step at a time for one thread.

use polyasm_format::{
    access::{AddressFamily, Direction, Value},
    executable::{AtomicOperation, ByteOrder, Opcode, OperandLayout},
    width::{Extension, Width as IntegerWidth, condition, extension, width},
};
use polytime_core::Result;
use wasm_direct_core::error::{bail, error};
use wasm_direct_core::primitive::SignedPrimitive;

use crate::{
    consts::{
        ADDRESS, ADDRESSED_BYTES, ANSWER, BASE, BITS, BODY, FLOAT_SLOTS, FRAME,
        MEMORY, NARROW, POINTER, PREDICATES, WORD,
    },
    float,
    options::GpuMachineOptions,
    sink::Sink,
};

/// Answers the opcode one tag names.
///
/// Public because every road into this machine has to ask it before it can
/// ask anything else: whether a step names a float file, whether it touches
/// memory and what it does there are all the opcode's answers, and a crate
/// that decoded the tag twice would have two ways to disagree about it.
pub fn named(operation: u32) -> Result<Opcode> {
    u16::try_from(operation)
        .ok()
        .and_then(Opcode::from_tag)
        .ok_or_else(|| error!(Unsupported, "no opcode is tagged {operation}"))
}

/// Refuses a register the emitted file has no room for.
///
/// A body declares `%r<REGISTERS>` and PTX has no register past that, so a
/// step naming one would be text the assembler refuses. It is asked here so
/// the refusal names the guest register, well before an assembler
/// diagnostic about a body nobody wrote by hand.
#[inline]
pub fn admits(registers: u32, register: u8) -> Result<()> {
    if u32::from(register) >= registers {
        bail!(
            InvalidInput,
            "%r{register} is past the {registers} registers this body declares"
        )
    }
    Ok(())
}

/// What one arithmetic opcode becomes.
///
/// The mnemonic and the type suffix travel together because PTX carries them
/// together: `add.s32` and `add.s64` are one instruction at two widths and
/// `and.b64` is a third type entirely.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Operation {
    /// The PTX mnemonic, with its type suffix.
    pub mnemonic: &'static str,

    /// Whether the right operand is narrowed to thirty-two bits first.
    ///
    /// PTX takes a shift amount as a `.u32` however wide the value shifted
    /// is, so a shift is the one arithmetic step that needs a conversion
    /// written before it.
    pub narrows: bool,

    /// The predicate comparison this step lands on, where it is one.
    ///
    /// A PolyASM comparison writes a register and PTX comparisons write a
    /// predicate, so a comparison is a `setp` and a `selp` rather than one
    /// instruction.
    pub predicate: Option<&'static str>,

    /// The part of each guest register the operation reads and writes.
    pub width: IntegerWidth,

    /// Whether a zero right operand faults instead of producing a value.
    pub zero_fault: bool,
}

impl Operation {
    /// Answers whether this step reads and writes the whole register.
    ///
    /// Read off the mnemonic, which is the type suffix PTX will be handed and
    /// therefore the only statement of the width that cannot drift from what
    /// is emitted. A second `wide` field beside it would be a copy of the
    /// same fact, and the two would part company the first time a row is
    /// added.
    #[inline]
    pub fn wide(&self) -> bool {
        matches!(self.width, IntegerWidth::Whole)
    }
}

/// Answers what one arithmetic or comparison opcode becomes.
pub fn operation(operation: u32) -> Result<Operation> {
    let opcode = named(operation)?;
    let Some(width) = width(opcode) else {
        bail!(Unsupported, "{opcode:?} states no scalar integer width")
    };
    let plain = |mnemonic| Operation {
        mnemonic,
        narrows: false,
        predicate: None,
        width,
        zero_fault: false,
    };
    let divide = |mnemonic| Operation {
        mnemonic,
        narrows: false,
        predicate: None,
        width,
        zero_fault: true,
    };
    let shift = |mnemonic| Operation {
        mnemonic,
        narrows: true,
        predicate: None,
        width,
        zero_fault: false,
    };
    let compare = |suffix| Operation {
        mnemonic: "",
        narrows: false,
        predicate: Some(suffix),
        width,
        zero_fault: false,
    };
    let answer = match opcode {
        Opcode::Xadd32 | Opcode::Xadd32U8 | Opcode::Xadd32U32 => {
            plain("add.s32")
        }
        Opcode::Xadd64 | Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
            plain("add.s64")
        }
        Opcode::Xsub32 | Opcode::Xsub32U8 | Opcode::Xsub32U32 => {
            plain("sub.s32")
        }
        Opcode::Xsub64 | Opcode::Xsub64U8 | Opcode::Xsub64U32 => {
            plain("sub.s64")
        }
        Opcode::XMul32 | Opcode::Xmul32S8 | Opcode::Xmul32S32 => {
            plain("mul.lo.s32")
        }
        Opcode::XMul64 | Opcode::Xmul64S8 | Opcode::Xmul64S32 => {
            plain("mul.lo.s64")
        }
        Opcode::XBand32 | Opcode::Xband32S8 | Opcode::Xband32S32 => {
            plain("and.b32")
        }
        Opcode::XBand64 | Opcode::Xband64S8 | Opcode::Xband64S32 => {
            plain("and.b64")
        }
        Opcode::XBor32 | Opcode::Xbor32S8 | Opcode::Xbor32S32 => {
            plain("or.b32")
        }
        Opcode::XBor64 | Opcode::Xbor64S8 | Opcode::Xbor64S32 => {
            plain("or.b64")
        }
        Opcode::XBxor32 | Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => {
            plain("xor.b32")
        }
        Opcode::XBxor64 | Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => {
            plain("xor.b64")
        }
        Opcode::XDiv32S => divide("div.s32"),
        Opcode::XDiv32U => divide("div.u32"),
        Opcode::XDiv64S => divide("div.s64"),
        Opcode::XDiv64U => divide("div.u64"),
        Opcode::XRem32S => divide("rem.s32"),
        Opcode::XRem32U => divide("rem.u32"),
        Opcode::XRem64S => divide("rem.s64"),
        Opcode::XRem64U => divide("rem.u64"),
        Opcode::Xshl32 | Opcode::Xshl32U6 => shift("shl.b32"),
        Opcode::Xshl64 | Opcode::Xshl64U6 => shift("shl.b64"),
        Opcode::Xshr32S | Opcode::Xshr32SU6 => shift("shr.s32"),
        Opcode::Xshr32U | Opcode::Xshr32UU6 => shift("shr.u32"),
        Opcode::Xshr64S | Opcode::Xshr64SU6 => shift("shr.s64"),
        Opcode::Xshr64U | Opcode::Xshr64UU6 => shift("shr.u64"),
        Opcode::Xeq32 => compare("setp.eq.u32"),
        Opcode::Xeq64 => compare("setp.eq.u64"),
        Opcode::Xneq32 => compare("setp.ne.u32"),
        Opcode::Xneq64 => compare("setp.ne.u64"),
        Opcode::Xslt32 => compare("setp.lt.s32"),
        Opcode::Xslt64 => compare("setp.lt.s64"),
        Opcode::Xslteq32 => compare("setp.le.s32"),
        Opcode::Xslteq64 => compare("setp.le.s64"),
        Opcode::Xult32 => compare("setp.lt.u32"),
        Opcode::Xult64 => compare("setp.lt.u64"),
        Opcode::Xulteq32 => compare("setp.le.u32"),
        Opcode::Xulteq64 => compare("setp.le.u64"),
        opcode => bail!(Unsupported, "PTX spells no {opcode:?}"),
    };
    Ok(answer)
}

/// The comparison one branch tag carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Comparison {
    /// Whether the right operand is the step's own immediate.
    pub immediate: bool,

    /// The PTX `setp` that decides the transfer.
    pub setp: &'static str,

    /// Whether the right operand is a second register.
    pub second: bool,

    /// The part of each guest register the comparison reads.
    pub width: IntegerWidth,
}

/// Answers the comparison one branch tag carries.
pub fn comparison(operation: u32) -> Result<Comparison> {
    let opcode = named(operation)?;
    let Some(width) = width(opcode).or_else(|| condition(opcode)) else {
        bail!(Unsupported, "{opcode:?} states no comparison width")
    };
    let one = |setp| Comparison {
        immediate: false,
        setp,
        second: false,
        width,
    };
    let two = |setp| Comparison {
        immediate: false,
        setp,
        second: true,
        width,
    };
    let with = |setp| Comparison {
        immediate: true,
        setp,
        second: false,
        width,
    };
    let answer = match opcode {
        Opcode::BrIf => one("setp.ne.u64"),
        Opcode::BrIfNot => one("setp.eq.u64"),
        Opcode::BrIfXeq32 => two("setp.eq.u32"),
        Opcode::BrIfXneq32 => two("setp.ne.u32"),
        Opcode::BrIfXslt32 => two("setp.lt.s32"),
        Opcode::BrIfXslteq32 => two("setp.le.s32"),
        Opcode::BrIfXult32 => two("setp.lt.u32"),
        Opcode::BrIfXulteq32 => two("setp.le.u32"),
        Opcode::BrIfXeq64 => two("setp.eq.u64"),
        Opcode::BrIfXneq64 => two("setp.ne.u64"),
        Opcode::BrIfXslt64 => two("setp.lt.s64"),
        Opcode::BrIfXslteq64 => two("setp.le.s64"),
        Opcode::BrIfXult64 => two("setp.lt.u64"),
        Opcode::BrIfXulteq64 => two("setp.le.u64"),
        Opcode::BrIfXeq32I8 | Opcode::BrIfXeq32I32 => with("setp.eq.u32"),
        Opcode::BrIfXneq32I8 | Opcode::BrIfXneq32I32 => with("setp.ne.u32"),
        Opcode::BrIfXslt32I8 | Opcode::BrIfXslt32I32 => with("setp.lt.s32"),
        Opcode::BrIfXsgt32I8 | Opcode::BrIfXsgt32I32 => with("setp.gt.s32"),
        Opcode::BrIfXslteq32I8 | Opcode::BrIfXslteq32I32 => with("setp.le.s32"),
        Opcode::BrIfXsgteq32I8 | Opcode::BrIfXsgteq32I32 => with("setp.ge.s32"),
        Opcode::BrIfXult32U8 | Opcode::BrIfXult32U32 => with("setp.lt.u32"),
        Opcode::BrIfXugt32U8 | Opcode::BrIfXugt32U32 => with("setp.gt.u32"),
        Opcode::BrIfXulteq32U8 | Opcode::BrIfXulteq32U32 => with("setp.le.u32"),
        Opcode::BrIfXugteq32U8 | Opcode::BrIfXugteq32U32 => with("setp.ge.u32"),
        Opcode::BrIfXeq64I8 | Opcode::BrIfXeq64I32 => with("setp.eq.u64"),
        Opcode::BrIfXneq64I8 | Opcode::BrIfXneq64I32 => with("setp.ne.u64"),
        Opcode::BrIfXslt64I8 | Opcode::BrIfXslt64I32 => with("setp.lt.s64"),
        Opcode::BrIfXsgt64I8 | Opcode::BrIfXsgt64I32 => with("setp.gt.s64"),
        Opcode::BrIfXslteq64I8 | Opcode::BrIfXslteq64I32 => with("setp.le.s64"),
        Opcode::BrIfXsgteq64I8 | Opcode::BrIfXsgteq64I32 => with("setp.ge.s64"),
        Opcode::BrIfXult64U8 | Opcode::BrIfXult64U32 => with("setp.lt.u64"),
        Opcode::BrIfXugt64U8 | Opcode::BrIfXugt64U32 => with("setp.gt.u64"),
        Opcode::BrIfXulteq64U8 | Opcode::BrIfXulteq64U32 => with("setp.le.u64"),
        Opcode::BrIfXugteq64U8 | Opcode::BrIfXugteq64U32 => with("setp.ge.u64"),
        opcode => bail!(Unsupported, "{opcode:?} is not a transfer PTX takes"),
    };
    Ok(answer)
}

/// The access one memory opcode names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Access {
    /// Whether the step reads memory rather than writing it.
    pub load: bool,

    /// Whether a narrow load fills the rest of the guest register with its
    /// sign rather than zeroes.
    pub signed: bool,

    /// The PTX type the access moves, with its sign.
    pub kind: &'static str,

    /// How many bytes the access moves.
    pub width: u32,
}

/// Answers the access one load or store tag names.
///
/// What an opcode touches is `polyasm_format`'s answer and is read from it;
/// an earlier form of this crate derived it by position within the
/// registry's run of tags, which is a second statement of that layout and
/// would have gone quietly wrong the first time the run moved.
///
/// The PTX type is this crate's own, because only the emitted text needs it,
/// and it follows from the width and the sign: a load that is widened by its
/// own top bit is signed and every other access is unsigned.
pub fn access(operation: u32) -> Result<Access> {
    let opcode = named(operation)?;
    let Some(shape) =
        ::polyasm_format::access::access(opcode).filter(|shape| {
            shape.atomic.is_none()
                && shape.address_bytes == ADDRESSED_BYTES
                && !matches!(shape.family, AddressFamily::Guarded)
                && matches!(shape.value, Value::Integer { .. })
                && !matches!(shape.order, Some(ByteOrder::Big))
        })
    else {
        bail!(
            Unsupported,
            "{opcode:?} is not an access this machine addresses: a guarded \
             one carries a bound no PTX instruction checks, and an eight-byte \
             address is not the one this module forms"
        )
    };
    let signed = matches!(shape.value, Value::Integer { signed: true });
    let kind = match (signed, shape.width.bytes()) {
        (true, 1) => "s8",
        (true, 2) => "s16",
        (true, 4) => "s32",
        (true, _) => "s64",
        (false, 1) => "u8",
        (false, 2) => "u16",
        (false, 4) => "u32",
        (false, _) => "u64",
    };
    Ok(Access {
        load: matches!(shape.direction, Direction::Read),
        signed,
        kind,
        width: u32::from(shape.width.bytes()),
    })
}

/// The scaled register an indexed address adds to its base.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScaledIndex {
    /// The guest register that supplies the index.
    pub register: u8,

    /// How far its low word is shifted before it is added.
    pub shift: u8,
}

/// The complete address one memory step carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /// Which address family supplied the operands.
    pub family: AddressFamily,

    /// The guest register that supplies the base.
    pub base: u8,

    /// The scaled index, present only for an indexed family.
    pub index: Option<ScaledIndex>,

    /// The signed displacement added in the guest's address width.
    pub displacement: i64,
}

impl Address {
    /// Builds one address from a selected instruction's flat operands.
    #[inline]
    pub fn selected(
        family: AddressFamily,
        base: u8,
        index: u8,
        scale: u32,
        displacement: i64,
    ) -> Result<Self> {
        let Ok(displacement) = i32::try_from(displacement) else {
            bail!(
                InvalidData,
                "an address displacement does not fit its signed word"
            )
        };
        let index = match family {
            AddressFamily::Indexed => {
                let Ok(shift) = u8::try_from(scale) else {
                    bail!(
                        InvalidData,
                        "an indexed address carries a scale wider than one byte"
                    )
                };
                if shift >= 32 {
                    bail!(
                        Unsupported,
                        "a 32-bit indexed address cannot shift by {shift}"
                    )
                }
                Some(ScaledIndex {
                    register: index,
                    shift,
                })
            }
            AddressFamily::Offset | AddressFamily::Zero => None,
            AddressFamily::Guarded => bail!(
                Unsupported,
                "a guarded address carries a bound no PTX instruction checks"
            ),
        };
        Ok(Self {
            family,
            base,
            index,
            displacement: i64::from(displacement),
        })
    }
}

/// The float access one memory opcode names.
///
/// Two fields and not three: what a float access moves is the width's own
/// answer (a `.f32` is four bytes and there is no sign to widen by), which is
/// the whole difference from [`Access`] and the reason it is a type of its
/// own rather than a variant of that one.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FloatAccess {
    /// Whether the step reads memory rather than writing it.
    pub load: bool,

    /// The floating-point file the value crosses through.
    pub width: float::Width,
}

/// Answers the float access one load or store tag names.
///
/// The same four questions [`access`] asks, minus the one about the value's
/// kind: this is only reached where the registry already answered that the
/// value is a float. A guarded access is refused for the reason it is
/// refused there, and a big-endian one for the reason PTX has no instruction
/// that reverses while it moves.
pub fn float_accessed(operation: u32) -> Result<FloatAccess> {
    let opcode = named(operation)?;
    let Some(width) = float::accessed(opcode) else {
        bail!(Unsupported, "{opcode:?} moves no float this machine names")
    };
    let Some(shape) =
        ::polyasm_format::access::access(opcode).filter(|shape| {
            shape.atomic.is_none()
                && shape.address_bytes == ADDRESSED_BYTES
                && !matches!(shape.family, AddressFamily::Guarded)
                && !matches!(shape.order, Some(ByteOrder::Big))
        })
    else {
        bail!(
            Unsupported,
            "{opcode:?} is not a float access this machine addresses: a \
             guarded one carries a bound no PTX instruction checks, a \
             big-endian one reverses bytes no PTX access reverses, and an \
             eight-byte address is not the one this module forms"
        )
    };
    Ok(FloatAccess {
        load: matches!(shape.direction, Direction::Read),
        width,
    })
}

/// Writes one float access, address and all.
pub fn float_transfer(
    sink: &mut Sink<'_>,
    shape: FloatAccess,
    register: u8,
    addressed: Address,
) -> Result<()> {
    address(sink, addressed)?;
    float::transfer(sink, shape.width, shape.load, register, ADDRESS)
}

/// Writes one floating-point step that touches no memory.
///
/// The condition of a select is narrowed here rather than inside
/// [`float::lower`], because it names the *integer* file and every other
/// operand of every other shape names a float one; folding it in would have
/// put an integer slot on shapes that have none.
pub fn floating(
    sink: &mut Sink<'_>,
    shape: float::Shape,
    registers: [u8; FLOAT_SLOTS],
    constant: Option<u64>,
) -> Result<()> {
    if let float::Shape::Select { tested, .. } = shape {
        let [_, condition, ..] = registers;
        float::narrowed(sink, tested, condition)?;
    }
    float::lower(sink, shape, registers, constant)
}

/// Writes the module header every emitted image opens with.
pub fn header(sink: &mut Sink<'_>, options: &GpuMachineOptions) -> Result<()> {
    sink.text(".version 8.0\n.target ")?;
    sink.text(&options.target)?;
    sink.text("\n.address_size 64\n\n")
}

/// Writes the head of one record's function, up to its first instruction.
pub fn open(
    sink: &mut Sink<'_>,
    options: &GpuMachineOptions,
    record: u32,
    registers: u32,
) -> Result<()> {
    sink.text(".visible .func (.param .b64 ")?;
    sink.text(ANSWER)?;
    sink.text(") ")?;
    name(sink, options, record)?;
    sink.text(" (\n")?;
    sink.indent(BODY)?;
    sink.text(".param .b64 ")?;
    sink.text(MEMORY)?;
    sink.text("\n)\n{\n")?;
    sink.indent(BODY)?;
    sink.text(".reg .b64 %r<")?;
    sink.decimal(u64::from(registers))?;
    sink.text(">;\n")?;
    sink.indent(BODY)?;
    sink.text(".reg .pred %p<")?;
    sink.decimal(u64::from(PREDICATES))?;
    sink.text(">;\n")?;
    float::declare(sink, registers)?;
    for declaration in [
        (".reg .b64 ", BASE),
        (".reg .b64 ", POINTER),
        (".reg .b64 ", ADDRESS),
        (".reg .b32 ", NARROW),
        (".reg .b32 ", WORD),
    ] {
        sink.indent(BODY)?;
        sink.text(declaration.0)?;
        sink.text(declaration.1)?;
        sink.text(";\n")?;
    }
    sink.indent(BODY)?;
    sink.text(".local .align 8 .b8 ")?;
    sink.text(FRAME)?;
    sink.text("[")?;
    sink.decimal(u64::from(options.frame_bytes))?;
    sink.text("];\n")?;
    sink.indent(BODY)?;
    sink.text("ld.param.u64 ")?;
    sink.text(BASE)?;
    sink.text(", [")?;
    sink.text(MEMORY)?;
    sink.text("];\n")?;
    sink.indent(BODY)?;
    sink.text("cvta.local.u64 ")?;
    sink.text(POINTER)?;
    sink.text(", ")?;
    sink.text(FRAME)?;
    sink.text(";\n")?;
    sink.indent(BODY)?;
    sink.text("add.s64 ")?;
    sink.text(POINTER)?;
    sink.text(", ")?;
    sink.text(POINTER)?;
    sink.text(", ")?;
    sink.decimal(u64::from(options.frame_bytes))?;
    sink.text(";\n")
}

/// Writes everything after the last instruction of one record's function.
pub fn close(sink: &mut Sink<'_>) -> Result<()> {
    sink.text("}\n\n")
}

/// Writes one constant into a register.
pub fn constant(sink: &mut Sink<'_>, into: u8, value: u64) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("mov.u64 ")?;
    sink.register(into)?;
    sink.text(", ")?;
    sink.decimal(value)?;
    sink.text(";")?;
    sink.newline()
}

/// Writes one register-to-register move.
pub fn moved(sink: &mut Sink<'_>, into: u8, from: u8) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("mov.u64 ")?;
    sink.register(into)?;
    sink.text(", ")?;
    sink.register(from)?;
    sink.text(";")?;
    sink.newline()
}

/// Writes one arithmetic or comparison step over two registers.
pub fn binary(
    sink: &mut Sink<'_>,
    shape: Operation,
    into: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    if let Some(setp) = shape.predicate {
        return compared(sink, setp, shape.width, into, left, right);
    }
    if !shape.wide() {
        sink.indent(BODY)?;
        sink.text("cvt.u32.u64 ")?;
        sink.text(WORD)?;
        sink.text(", ")?;
        sink.register(left)?;
        sink.text(";")?;
        sink.newline()?;
        sink.indent(BODY)?;
        sink.text("cvt.u32.u64 ")?;
        sink.text(NARROW)?;
        sink.text(", ")?;
        sink.register(right)?;
        sink.text(";")?;
        sink.newline()?;
    } else if shape.narrows {
        sink.indent(BODY)?;
        sink.text("cvt.u32.u64 ")?;
        sink.text(NARROW)?;
        sink.text(", ")?;
        sink.register(right)?;
        sink.text(";")?;
        sink.newline()?;
    }
    if shape.zero_fault {
        sink.indent(BODY)?;
        sink.text(if shape.wide() {
            "setp.eq.u64 "
        } else {
            "setp.eq.u32 "
        })?;
        sink.predicate(0)?;
        sink.text(", ")?;
        if shape.wide() {
            sink.register(right)?;
        } else {
            sink.text(NARROW)?;
        }
        sink.text(", 0;")?;
        sink.newline()?;
        sink.indent(BODY)?;
        sink.text("@")?;
        sink.predicate(0)?;
        sink.text(" trap;")?;
        sink.newline()?;
    }
    if shape.narrows {
        sink.indent(BODY)?;
        sink.text("and.b32 ")?;
        sink.text(NARROW)?;
        sink.text(", ")?;
        sink.text(NARROW)?;
        sink.text(", ")?;
        sink.decimal(u64::from(shape.width.bits() - 1))?;
        sink.text(";")?;
        sink.newline()?;
    }
    sink.indent(BODY)?;
    sink.text(shape.mnemonic)?;
    sink.text(" ")?;
    if shape.wide() {
        sink.register(into)?;
    } else {
        sink.text(BITS)?;
    }
    sink.text(", ")?;
    if shape.wide() {
        sink.register(left)?;
    } else {
        sink.text(WORD)?;
    }
    sink.text(", ")?;
    if shape.narrows {
        sink.text(NARROW)?;
    } else if shape.wide() {
        sink.register(right)?;
    } else {
        sink.text(NARROW)?;
    }
    sink.text(";")?;
    sink.newline()?;
    if !shape.wide() {
        sink.indent(BODY)?;
        sink.text("cvt.u64.u32 ")?;
        sink.register(into)?;
        sink.text(", ")?;
        sink.text(BITS)?;
        sink.text(";")?;
        sink.newline()?;
    }
    Ok(())
}

/// Writes one arithmetic step whose right operand is a constant.
pub fn binary_constant(
    sink: &mut Sink<'_>,
    shape: Operation,
    into: u8,
    left: u8,
    immediate: i64,
) -> Result<()> {
    if shape.predicate.is_some() {
        bail!(
            Unsupported,
            "a comparison carries no folded constant in PTX"
        )
    }
    let immediate = if shape.narrows {
        i64::from(shape.width.shift_count(immediate.to_unsigned()))
    } else {
        immediate
    };
    if !shape.wide() {
        sink.indent(BODY)?;
        sink.text("cvt.u32.u64 ")?;
        sink.text(WORD)?;
        sink.text(", ")?;
        sink.register(left)?;
        sink.text(";")?;
        sink.newline()?;
    }
    sink.indent(BODY)?;
    sink.text(shape.mnemonic)?;
    sink.text(" ")?;
    if shape.wide() {
        sink.register(into)?;
    } else {
        sink.text(BITS)?;
    }
    sink.text(", ")?;
    if shape.wide() {
        sink.register(left)?;
    } else {
        sink.text(WORD)?;
    }
    sink.text(", ")?;
    sink.signed(immediate)?;
    sink.text(";")?;
    sink.newline()?;
    if !shape.wide() {
        sink.indent(BODY)?;
        sink.text("cvt.u64.u32 ")?;
        sink.register(into)?;
        sink.text(", ")?;
        sink.text(BITS)?;
        sink.text(";")?;
        sink.newline()?;
    }
    Ok(())
}

/// Writes one comparison into a register, through the predicate file.
fn compared(
    sink: &mut Sink<'_>,
    setp: &str,
    width: IntegerWidth,
    into: u8,
    left: u8,
    right: u8,
) -> Result<()> {
    if width.is_narrowed() {
        sink.indent(BODY)?;
        sink.text("cvt.u32.u64 ")?;
        sink.text(WORD)?;
        sink.text(", ")?;
        sink.register(left)?;
        sink.text(";")?;
        sink.newline()?;
        sink.indent(BODY)?;
        sink.text("cvt.u32.u64 ")?;
        sink.text(NARROW)?;
        sink.text(", ")?;
        sink.register(right)?;
        sink.text(";")?;
        sink.newline()?;
    }
    sink.indent(BODY)?;
    sink.text(setp)?;
    sink.text(" ")?;
    sink.predicate(0)?;
    sink.text(", ")?;
    if width.is_narrowed() {
        sink.text(WORD)?;
    } else {
        sink.register(left)?;
    }
    sink.text(", ")?;
    if width.is_narrowed() {
        sink.text(NARROW)?;
    } else {
        sink.register(right)?;
    }
    sink.text(";")?;
    sink.newline()?;
    sink.indent(BODY)?;
    sink.text("selp.u64 ")?;
    sink.register(into)?;
    sink.text(", 1, 0, ")?;
    sink.predicate(0)?;
    sink.text(";")?;
    sink.newline()
}

/// Writes the address one access is driven with.
fn address(sink: &mut Sink<'_>, addressed: Address) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("cvt.u32.u64 ")?;
    sink.text(WORD)?;
    sink.text(", ")?;
    sink.register(addressed.base)?;
    sink.text(";")?;
    sink.newline()?;
    if matches!(addressed.family, AddressFamily::Zero) {
        sink.indent(BODY)?;
        sink.text("setp.eq.u32 ")?;
        sink.predicate(0)?;
        sink.text(", ")?;
        sink.text(WORD)?;
        sink.text(", 0;")?;
        sink.newline()?;
        sink.indent(BODY)?;
        sink.text("@")?;
        sink.predicate(0)?;
        sink.text(" trap;")?;
        sink.newline()?;
    }
    if let Some(index) = addressed.index {
        sink.indent(BODY)?;
        sink.text("cvt.u32.u64 ")?;
        sink.text(NARROW)?;
        sink.text(", ")?;
        sink.register(index.register)?;
        sink.text(";")?;
        sink.newline()?;
        if index.shift != 0 {
            sink.indent(BODY)?;
            sink.text("shl.b32 ")?;
            sink.text(NARROW)?;
            sink.text(", ")?;
            sink.text(NARROW)?;
            sink.text(", ")?;
            sink.decimal(u64::from(index.shift))?;
            sink.text(";")?;
            sink.newline()?;
        }
        sink.indent(BODY)?;
        sink.text("add.u32 ")?;
        sink.text(WORD)?;
        sink.text(", ")?;
        sink.text(WORD)?;
        sink.text(", ")?;
        sink.text(NARROW)?;
        sink.text(";")?;
        sink.newline()?;
    }
    if addressed.displacement != 0 {
        sink.indent(BODY)?;
        sink.text("add.s32 ")?;
        sink.text(WORD)?;
        sink.text(", ")?;
        sink.text(WORD)?;
        sink.text(", ")?;
        sink.signed(addressed.displacement)?;
        sink.text(";")?;
        sink.newline()?;
    }
    sink.indent(BODY)?;
    sink.text("cvt.u64.u32 ")?;
    sink.text(ADDRESS)?;
    sink.text(", ")?;
    sink.text(WORD)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(BODY)?;
    sink.text("add.u64 ")?;
    sink.text(ADDRESS)?;
    sink.text(", ")?;
    sink.text(BASE)?;
    sink.text(", ")?;
    sink.text(ADDRESS)?;
    sink.text(";")?;
    sink.newline()
}

/// Writes one load out of the global window.
pub fn load(
    sink: &mut Sink<'_>,
    shape: Access,
    into: u8,
    addressed: Address,
) -> Result<()> {
    address(sink, addressed)?;
    sink.indent(BODY)?;
    sink.text("ld.global.")?;
    sink.text(shape.kind)?;
    sink.text(" ")?;
    if shape.width < 8 {
        sink.text(BITS)?;
    } else {
        sink.register(into)?;
    }
    sink.text(", [")?;
    sink.text(ADDRESS)?;
    sink.text("];")?;
    sink.newline()?;
    if shape.width < 8 {
        sink.indent(BODY)?;
        if shape.signed {
            sink.text("cvt.s64.s32 ")?;
        } else {
            sink.text("cvt.u64.u32 ")?;
        }
        sink.register(into)?;
        sink.text(", ")?;
        sink.text(BITS)?;
        sink.text(";")?;
        sink.newline()?;
    }
    Ok(())
}

/// Writes one store into the global window.
pub fn store(
    sink: &mut Sink<'_>,
    shape: Access,
    from: u8,
    addressed: Address,
) -> Result<()> {
    address(sink, addressed)?;
    if shape.width < 8 {
        sink.indent(BODY)?;
        sink.text("cvt.u32.u64 ")?;
        sink.text(BITS)?;
        sink.text(", ")?;
        sink.register(from)?;
        sink.text(";")?;
        sink.newline()?;
    }
    sink.indent(BODY)?;
    sink.text("st.global.")?;
    sink.text(shape.kind)?;
    sink.text(" [")?;
    sink.text(ADDRESS)?;
    sink.text("], ")?;
    if shape.width < 8 {
        sink.text(BITS)?;
    } else {
        sink.register(from)?;
    }
    sink.text(";")?;
    sink.newline()
}

/// Writes one indivisible load or store.
///
/// PolyASM carries ordering as a separate fence row. Naturally aligned PTX
/// global transfers of these widths are indivisible, so this spelling adds
/// no ordering the row did not ask for.
#[inline]
pub fn atomic_transfer(
    sink: &mut Sink<'_>,
    operation: u32,
    register: u8,
    addressed: Address,
) -> Result<()> {
    let opcode = named(operation)?;
    let Some(shape) = ::polyasm_format::access::access(opcode) else {
        bail!(Unsupported, "{opcode:?} names no atomic transfer")
    };
    let Some(atomic) = shape.atomic else {
        bail!(Unsupported, "{opcode:?} is not an atomic transfer")
    };
    if !matches!(atomic, AtomicOperation::Load | AtomicOperation::Store) {
        bail!(Unsupported, "{opcode:?} is not an atomic load or store")
    }
    if matches!(shape.order, Some(ByteOrder::Big)) {
        bail!(Unsupported, "PTX spells no big-endian atomic {opcode:?}")
    }
    let kind = match shape.width.bytes() {
        1 => "u8",
        2 => "u16",
        4 => "u32",
        8 => "u64",
        bytes => bail!(Unsupported, "PTX spells no {bytes}-byte atomic"),
    };
    let access = Access {
        load: matches!(atomic, AtomicOperation::Load),
        signed: false,
        kind,
        width: u32::from(shape.width.bytes()),
    };
    if access.load {
        load(sink, access, register, addressed)
    } else {
        store(sink, access, register, addressed)
    }
}

/// Writes one ordering fence at the configured device scope.
#[inline]
pub fn atomic_fence(
    sink: &mut Sink<'_>,
    options: &GpuMachineOptions,
) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("membar.")?;
    sink.text(if options.scope == "gpu" {
        "gl"
    } else {
        &options.scope
    })?;
    sink.text(";")?;
    sink.newline()
}

/// Writes one unconditional transfer.
///
/// It is always the uniform form: a transfer no comparison decided is one
/// every lane of the warp takes, so there is nothing to diverge about.
pub fn jump(sink: &mut Sink<'_>, target: u32) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("bra.uni ")?;
    sink.label(target)?;
    sink.text(";")?;
    sink.newline()
}

/// Writes one conditional transfer, comparator and all.
pub fn branch(
    sink: &mut Sink<'_>,
    options: &GpuMachineOptions,
    shape: Comparison,
    left: u8,
    right: u8,
    immediate: i64,
    target: u32,
) -> Result<()> {
    if shape.width.is_narrowed() {
        sink.indent(BODY)?;
        sink.text("cvt.u32.u64 ")?;
        sink.text(WORD)?;
        sink.text(", ")?;
        sink.register(left)?;
        sink.text(";")?;
        sink.newline()?;
        if shape.second {
            sink.indent(BODY)?;
            sink.text("cvt.u32.u64 ")?;
            sink.text(NARROW)?;
            sink.text(", ")?;
            sink.register(right)?;
            sink.text(";")?;
            sink.newline()?;
        }
    }
    sink.indent(BODY)?;
    sink.text(shape.setp)?;
    sink.text(" ")?;
    sink.predicate(0)?;
    sink.text(", ")?;
    if shape.width.is_narrowed() {
        sink.text(WORD)?;
    } else {
        sink.register(left)?;
    }
    sink.text(", ")?;
    if shape.second {
        if shape.width.is_narrowed() {
            sink.text(NARROW)?;
        } else {
            sink.register(right)?;
        }
    } else if shape.immediate {
        sink.signed(immediate)?;
    } else {
        sink.text("0")?;
    }
    sink.text(";")?;
    sink.newline()?;
    sink.indent(BODY)?;
    sink.text("@")?;
    sink.predicate(0)?;
    sink.text(if options.divergent_branches {
        " bra "
    } else {
        " bra.uni "
    })?;
    sink.label(target)?;
    sink.text(";")?;
    sink.newline()
}

/// Writes the landing a transfer names.
pub fn landing(sink: &mut Sink<'_>, step: u32) -> Result<()> {
    sink.label(step)?;
    sink.text(":")?;
    sink.newline()
}

/// Writes one read of the frame pointer.
pub fn frame_pointer(sink: &mut Sink<'_>, into: u8) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("mov.u64 ")?;
    sink.register(into)?;
    sink.text(", ")?;
    sink.text(POINTER)?;
    sink.text(";")?;
    sink.newline()
}

/// Writes one move of the frame pointer.
pub fn frame(sink: &mut Sink<'_>, bytes: u32, opening: bool) -> Result<()> {
    sink.indent(BODY)?;
    sink.text(if opening { "sub.s64 " } else { "add.s64 " })?;
    sink.text(POINTER)?;
    sink.text(", ")?;
    sink.text(POINTER)?;
    sink.text(", ")?;
    sink.decimal(u64::from(bytes))?;
    sink.text(";")?;
    sink.newline()
}

/// Writes one call of another record.
pub fn call(
    sink: &mut Sink<'_>,
    options: &GpuMachineOptions,
    record: u32,
) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("{ .param .b64 %answer; .param .b64 %given;")?;
    sink.newline()?;
    sink.indent(BODY + 1)?;
    sink.text("st.param.b64 [%given], ")?;
    sink.text(BASE)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(BODY + 1)?;
    sink.text("call.uni (%answer), ")?;
    name(sink, options, record)?;
    sink.text(", (%given);")?;
    sink.newline()?;
    sink.indent(BODY + 1)?;
    sink.text("ld.param.b64 ")?;
    sink.register(0)?;
    sink.text(", [%answer];")?;
    sink.newline()?;
    sink.indent(BODY)?;
    sink.text("}")?;
    sink.newline()?;
    Ok(())
}

/// Writes one atomic read-modify-write.
pub fn atomic(
    sink: &mut Sink<'_>,
    options: &GpuMachineOptions,
    operation: u32,
    into: u8,
    addressed: Address,
    operand: u8,
) -> Result<()> {
    let opcode = named(operation)?;
    if opcode == Opcode::AtomicFence {
        return atomic_fence(sink, options);
    }
    if !matches!(opcode.operand_layout(), OperandLayout::Atomic) {
        bail!(Unsupported, "{opcode:?} is not an atomic step")
    }
    let Some(access) = ::polyasm_format::access::access(opcode) else {
        bail!(Unsupported, "{opcode:?} names no atomic access")
    };
    let Some(atomic) = access.atomic else {
        bail!(Unsupported, "{opcode:?} names no atomic operation")
    };
    if matches!(access.order, Some(ByteOrder::Big)) {
        bail!(Unsupported, "PTX spells no big-endian atomic {opcode:?}")
    }
    let bits = access.width.bits();
    if !matches!(bits, 32 | 64) {
        bail!(
            Unsupported,
            "PTX sm_70 spells no {bits}-bit atomic {opcode:?}"
        )
    }
    let mnemonic = match atomic {
        AtomicOperation::Add | AtomicOperation::Sub => "add.u",
        AtomicOperation::And => "and.b",
        AtomicOperation::CompareAndSwap => "cas.b",
        AtomicOperation::Exchange => "exch.b",
        AtomicOperation::Or => "or.b",
        AtomicOperation::SignedMax => "max.s",
        AtomicOperation::SignedMin => "min.s",
        AtomicOperation::UnsignedMax => "max.u",
        AtomicOperation::UnsignedMin => "min.u",
        AtomicOperation::Xor => "xor.b",
        atomic => bail!(Unsupported, "PTX has no atomic {atomic:?}"),
    };
    address(sink, addressed)?;
    let wide_operand = if bits == 64 && matches!(atomic, AtomicOperation::Sub) {
        sink.indent(BODY)?;
        sink.text("neg.s64 ")?;
        sink.register(into)?;
        sink.text(", ")?;
        sink.register(operand)?;
        sink.text(";")?;
        sink.newline()?;
        into
    } else {
        operand
    };
    if bits == 32 {
        if matches!(atomic, AtomicOperation::CompareAndSwap) {
            sink.indent(BODY)?;
            sink.text("cvt.u32.u64 ")?;
            sink.text(BITS)?;
            sink.text(", ")?;
            sink.register(into)?;
            sink.text(";")?;
            sink.newline()?;
        }
        sink.indent(BODY)?;
        sink.text("cvt.u32.u64 ")?;
        sink.text(WORD)?;
        sink.text(", ")?;
        sink.register(operand)?;
        sink.text(";")?;
        sink.newline()?;
        if matches!(atomic, AtomicOperation::Sub) {
            sink.indent(BODY)?;
            sink.text("neg.s32 ")?;
            sink.text(WORD)?;
            sink.text(", ")?;
            sink.text(WORD)?;
            sink.text(";")?;
            sink.newline()?;
        }
    }
    sink.indent(BODY)?;
    sink.text("atom.global.")?;
    sink.text(&options.scope)?;
    sink.text(".")?;
    sink.text(mnemonic)?;
    sink.decimal(u64::from(bits))?;
    sink.text(" ")?;
    if bits == 32 {
        sink.text(BITS)?;
    } else {
        sink.register(into)?;
    }
    sink.text(", [")?;
    sink.text(ADDRESS)?;
    sink.text("], ")?;
    if matches!(atomic, AtomicOperation::CompareAndSwap) {
        if bits == 32 {
            sink.text(BITS)?;
        } else {
            sink.register(into)?;
        }
        sink.text(", ")?;
    }
    if bits == 32 {
        sink.text(WORD)?;
    } else {
        sink.register(wide_operand)?;
    }
    sink.text(";")?;
    sink.newline()?;
    if bits == 32 {
        sink.indent(BODY)?;
        sink.text("cvt.u64.u32 ")?;
        sink.register(into)?;
        sink.text(", ")?;
        sink.text(BITS)?;
        sink.text(";")?;
        sink.newline()?;
    }
    Ok(())
}

/// Writes one refusal.
pub fn trap(sink: &mut Sink<'_>) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("trap;")?;
    sink.newline()
}

/// Writes one unary step.
pub fn unary(
    sink: &mut Sink<'_>,
    operation: u32,
    into: u8,
    from: u8,
) -> Result<()> {
    let opcode = named(operation)?;
    if let Some(reads) = extension(opcode) {
        return extended(sink, reads, into, from);
    }
    let (mnemonic, source_is_low, answer_is_low) = match opcode {
        Opcode::Xneg32 => ("neg.s32", true, true),
        Opcode::Xneg64 => ("neg.s64", false, false),
        Opcode::XBnot32 => ("not.b32", true, true),
        Opcode::XBnot64 => ("not.b64", false, false),
        Opcode::Xpopcnt32 => ("popc.b32", true, true),
        Opcode::Xpopcnt64 => ("popc.b64", false, true),
        Opcode::Xclz32 => ("clz.b32", true, true),
        Opcode::Xclz64 => ("clz.b64", false, true),
        opcode => bail!(Unsupported, "PTX spells no {opcode:?}"),
    };
    if source_is_low {
        sink.indent(BODY)?;
        sink.text("cvt.u32.u64 ")?;
        sink.text(WORD)?;
        sink.text(", ")?;
        sink.register(from)?;
        sink.text(";")?;
        sink.newline()?;
    }
    sink.indent(BODY)?;
    sink.text(mnemonic)?;
    sink.text(" ")?;
    if answer_is_low {
        sink.text(BITS)?;
    } else {
        sink.register(into)?;
    }
    sink.text(", ")?;
    if source_is_low {
        sink.text(WORD)?;
    } else {
        sink.register(from)?;
    }
    sink.text(";")?;
    sink.newline()?;
    if answer_is_low {
        sink.indent(BODY)?;
        sink.text("cvt.u64.u32 ")?;
        sink.register(into)?;
        sink.text(", ")?;
        sink.text(BITS)?;
        sink.text(";")?;
        sink.newline()?;
    }
    Ok(())
}

/// Writes one extension as PTX spells it.
///
/// **How many low bits are read, and whether their highest fills the register
/// above them, are the registry's answers.** This file wrote `cvt.s64.s8`
/// beside `Some(0xff)` and read both off the opcode's spelling, the way five
/// other machines in this tree did, and a spelling is not a statement.
///
/// The bit count is written into the mnemonic rather than looked up beside
/// it, which is the direction that costs nothing: PTX names a conversion's
/// source by the same number the registry states, so the text is derived from
/// the answer instead of being a second table keyed on the same row. An
/// unsigned extension is a mask, and the mask is [`Extension::mask`]'s.
fn extended(
    sink: &mut Sink<'_>,
    reads: Extension,
    into: u8,
    from: u8,
) -> Result<()> {
    if reads.is_signed() {
        sink.indent(BODY)?;
        sink.text("cvt.u32.u64 ")?;
        sink.text(WORD)?;
        sink.text(", ")?;
        sink.register(from)?;
        sink.text(";")?;
        sink.newline()?;
    }
    sink.indent(BODY)?;
    if reads.is_signed() {
        sink.text("cvt.s64.s")?;
        sink.decimal(u64::from(reads.bits()))?;
    } else {
        sink.text("and.b64")?;
    }
    sink.text(" ")?;
    sink.register(into)?;
    sink.text(", ")?;
    if reads.is_signed() {
        sink.text(WORD)?;
    } else {
        sink.register(from)?;
    }
    if !reads.is_signed() {
        sink.text(", ")?;
        sink.decimal(reads.mask())?;
    }
    sink.text(";")?;
    sink.newline()
}

/// Writes one answer out of a record's function.
///
/// The parameter it stores into is named without the record, because a PTX
/// parameter is scoped to the function that declares it and needed no wider
/// name. Carrying the ordinal in it made this directive (and the load of the
/// window, and the frame array) ask for a record that the text does not
/// otherwise need, and a selection is handed none.
pub fn ret(sink: &mut Sink<'_>) -> Result<()> {
    sink.indent(BODY)?;
    sink.text("st.param.b64 [")?;
    sink.text(ANSWER)?;
    sink.text("], ")?;
    sink.register(0)?;
    sink.text(";")?;
    sink.newline()?;
    sink.indent(BODY)?;
    sink.text("ret;")?;
    sink.newline()
}

/// Writes the name one record's function carries.
fn name(
    sink: &mut Sink<'_>,
    options: &GpuMachineOptions,
    record: u32,
) -> Result<()> {
    sink.text(&options.module_prefix)?;
    sink.text("_r")?;
    sink.decimal(u64::from(record))
}

/// Writes the entry a launch reaches, once every record is closed.
///
/// It exists because a record cannot be launched. A launch needs a geometry
/// (how many threads, in how many blocks), and a PolyASM record is a sequence
/// of steps for one thread and carries none of it. So the geometry is named
/// here, out of the options a caller set, and this is the one place in the
/// emitted image whose content did not come from the program.
///
/// # Why the answer is a parameter
///
/// A kernel returns nothing. `Ret` answers through a register, and a record
/// reached from here answers into a call parameter, and neither of those
/// outlives the launch, so an entry that only called the record would compute
/// the body and throw it away. An assembler is entitled to notice that and
/// delete the whole body, and it does: without this parameter the machine code
/// for a body holding a load and a store held neither.
///
/// So the answer leaves through global memory, which is the only thing a
/// host and a kernel share. The caller hands in where to put it and the
/// record's answer is stored there before the entry returns.
pub fn entry(
    sink: &mut Sink<'_>,
    options: &GpuMachineOptions,
    records: &[crate::machine::Emitted],
) -> Result<()> {
    if records.is_empty() {
        bail!(InvalidInput, "no record is emitted")
    }
    sink.text(".visible .entry ")?;
    sink.text(&options.module_prefix)?;
    sink.text("_entry (\n")?;
    sink.indent(BODY)?;
    sink.text(".param .b64 memory,\n")?;
    sink.indent(BODY)?;
    sink.text(".param .u32 record,\n")?;
    sink.indent(BODY)?;
    sink.text(".param .b64 answer\n)\n")?;
    sink.indent(BODY)?;
    sink.text(".maxntid ")?;
    sink.decimal(u64::from(options.threads))?;
    sink.text(", 1, 1\n{\n")?;
    sink.indent(BODY)?;
    sink.text(".reg .b64 %m;\n")?;
    sink.indent(BODY)?;
    sink.text(".reg .b32 %which;\n")?;
    sink.indent(BODY)?;
    sink.text(".reg .pred %q;\n")?;
    sink.indent(BODY)?;
    sink.text(".reg .b64 %out;\n")?;
    sink.indent(BODY)?;
    sink.text(".reg .b64 %got;\n")?;
    sink.indent(BODY)?;
    sink.text("ld.param.u64 %m, [memory];\n")?;
    sink.indent(BODY)?;
    sink.text("ld.param.u32 %which, [record];\n")?;
    sink.indent(BODY)?;
    sink.text("ld.param.u64 %out, [answer];\n")?;
    for (ordinal, emitted) in (0_u64..).zip(records) {
        sink.indent(BODY)?;
        sink.text("setp.ne.u32 %q, %which, ")?;
        sink.decimal(ordinal)?;
        sink.text(";")?;
        sink.newline()?;
        sink.indent(BODY)?;
        sink.text("@%q bra $E")?;
        sink.decimal(ordinal)?;
        sink.text(";")?;
        sink.newline()?;
        sink.indent(BODY)?;
        sink.text("{ .param .b64 %answer; .param .b64 %given;")?;
        sink.newline()?;
        sink.indent(BODY + 1)?;
        sink.text("st.param.b64 [%given], %m;")?;
        sink.newline()?;
        sink.indent(BODY + 1)?;
        sink.text("call.uni (%answer), ")?;
        name(sink, options, emitted.record)?;
        sink.text(", (%given);")?;
        sink.newline()?;
        sink.indent(BODY + 1)?;
        sink.text("ld.param.b64 %got, [%answer];")?;
        sink.newline()?;
        sink.indent(BODY + 1)?;
        sink.text("st.global.u64 [%out], %got;")?;
        sink.newline()?;
        sink.indent(BODY)?;
        sink.text("}")?;
        sink.newline()?;
        sink.text("$E")?;
        sink.decimal(ordinal)?;
        sink.text(":")?;
        sink.newline()?;
    }
    sink.indent(BODY)?;
    sink.text("ret;\n}\n")
}
