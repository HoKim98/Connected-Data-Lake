//! What a floating-point step becomes in PTX.
//!
//! A GPU is the machine floating point is named after, and this crate
//! declared [`::polytime_core::capability::Instructions::FLOATING`] while
//! refusing every opcode that named the floating-point file. That is the
//! worst of the two ways to be wrong: a placement engine reads the
//! capability, hands the record over, and the refusal arrives at emission
//! rather than at placement. This module is the other half of that
//! capability.
//!
//! # Two files and not one
//!
//! PolyASM has one floating-point bank
//! ([`::polyasm_format::bank::Bank::Float`]) holding one scalar of the opcode's
//! own width. PTX has no such register: a `.f32` and a `.f64` are different
//! declarations and an instruction takes the one its type suffix names. So an
//! emitted body declares both files at the guest's width, `%f<N>` and `%fd<N>`,
//! and guest float register `N` is `%fN` in a thirty-two-bit step and `%fdN` in
//! a sixty-four-bit one.
//!
//! Every floating-point opcode in the registry names its width except one.
//! [`Opcode::Fmov`] is a copy and says nothing about what it copies, so it is
//! written as a copy of *both* files, which is correct under either reading
//! and costs one instruction. Guessing a width there would be the quiet
//! wrongness this module exists to remove.
//!
//! # Where PTX and the format disagree, the format wins
//!
//! Two disagreements are paid for here rather than papered over.
//!
//! `setp.ne.f32` is PTX's *ordered* not-equal and answers false when either
//! operand is a NaN. [`Opcode::Fneq32`] is the format's not-equal and answers
//! true there, so it is written `setp.neu.f32`, the unordered form. The two
//! spellings differ only on NaN, which is exactly the input a test that
//! compared emitted text against a constant would not have carried.
//!
//! Eight float-to-integer rows are refused rather than written, and the
//! reason is the same shape as the one above. PTX clamps a float-to-integer
//! conversion to the destination range; the registry's non-`Sat` rows are
//! `i32.trunc_f32_s` and its family, which *end the record* when the value
//! does not fit. The first draft of this table wrote both families as `cvt`,
//! which `ptxas` accepts and which answers a number where the format ends the
//! body. Only the eight `*Sat` rows are written now.
//!
//! A rounding mode is required exactly where PTX says it is, and where that
//! is was settled by `ptxas` and not by reasoning. Every `s32` is an `f64`
//! exactly, so `cvt.f64.s32` looked like the row that must not name a mode;
//! `ptxas` answers `Rounding modifier required for instruction 'cvt'`. Float
//! widening (`cvt.f64.f32`) really does refuse one. So [`Shape::FromInteger`]
//! and [`Shape::Convert`] carry the whole mnemonic rather than composing one
//! out of a suffix and a flag, because the rule that would have driven the
//! composition is not the rule the assembler holds.

use polyasm_format::{
    access::{Value, access},
    executable::Opcode,
    register::Register,
    width::{Width as Tested, condition, precision},
};
use polytime_core::Result;
use wasm_direct_core::error::bail;

use crate::{
    consts::{BITS, BODY, FLOAT_SLOTS},
    sink::Sink,
};

/// One of the two floating-point files an emitted body declares.
///
/// A closed set and not a byte count, because every use of it picks a
/// spelling: the register prefix, the literal marker and the width of that
/// literal are each one answer per file and none of them is arithmetic on a
/// number.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Width {
    /// `.f64`, whose registers this crate names `%fd`.
    Double,

    /// `.f32`, whose registers this crate names `%f`.
    Single,
}

impl Width {
    /// Answers which of the two files one row writes its answer into, and
    /// nothing where the row writes no floating register.
    ///
    /// [`::polyasm_format::width::precision`] is the floating bank's own
    /// table and this is the one place that reading crosses into this
    /// machine's spelling of the two files. Every row below that named
    /// [`Width::Single`] or [`Width::Double`] out of its own reading of the
    /// opcode's name was writing the format's answer down a second time, and
    /// a second statement of a table is the thing this tree keeps finding
    /// wrong: the same question answered privately in five machines left the
    /// half above a `FSelect32`'s answer holding a different value on each of
    /// them.
    #[inline]
    pub fn answering(opcode: Opcode) -> Option<Self> {
        Some(match precision(opcode)? {
            Tested::Sixteen => return None,
            Tested::Low => Self::Single,
            Tested::Whole => Self::Double,
        })
    }

    /// Answers how many hexadecimal digits one literal of this width spells.
    ///
    /// PTX takes a floating literal as the *exact* bit pattern and requires
    /// the full width of it: eight digits after `0f` and sixteen after `0d`,
    /// leading zeroes and all. A shorter spelling is not a smaller number, it
    /// is a syntax error, which is why this is a width and never a minimum.
    #[inline]
    pub const fn digits(self) -> usize {
        match self {
            Self::Double => 16,
            Self::Single => 8,
        }
    }

    /// Answers what PTX spells a constant of this width after.
    #[inline]
    pub const fn marker(self) -> &'static str {
        match self {
            Self::Double => "0d",
            Self::Single => "0f",
        }
    }

    /// Answers the move one constant of this width is placed with.
    #[inline]
    pub const fn placed(self) -> &'static str {
        match self {
            Self::Double => "mov.f64 ",
            Self::Single => "mov.f32 ",
        }
    }

    /// Answers the register-name prefix the file this width names carries.
    #[inline]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Double => "%fd",
            Self::Single => "%f",
        }
    }

    /// Answers the select this width is chosen with.
    #[inline]
    pub const fn selected(self) -> &'static str {
        match self {
            Self::Double => "selp.f64 ",
            Self::Single => "selp.f32 ",
        }
    }
}

/// What one floating-point opcode becomes in PTX.
///
/// The shapes are told apart by *which files their operands name*, not by
/// what the arithmetic means, because that is the only difference the
/// emitter has to act on: an operand in the integer file is written `%r`
/// and one in a float file is written `%f` or `%fd`, and every mnemonic is
/// carried whole rather than composed, so no row can be spelled by
/// concatenating a suffix onto an operation that does not take it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// Two registers of one float file into a third of the same file.
    Binary {
        /// The whole PTX mnemonic, type suffix and rounding mode included.
        mnemonic: &'static str,

        /// The file all three operands name.
        width: Width,
    },

    /// The bits of one file read as the other's, with no conversion.
    Bitcast {
        /// Whether the destination is the float file rather than the integer
        /// one.
        to_float: bool,

        /// The float file that takes part.
        width: Width,
    },

    /// Two float registers into one integer register, through a predicate.
    Compare {
        /// The whole PTX `setp`, its ordering included.
        setp: &'static str,

        /// The file both sources name.
        width: Width,
    },

    /// A constant placed into a float register.
    Constant {
        /// The file it is placed in.
        width: Width,
    },

    /// One float register into another of the other file.
    Convert {
        /// The whole PTX `cvt`.
        mnemonic: &'static str,

        /// The file the destination names.
        into: Width,

        /// The file the source names.
        from: Width,
    },

    /// One integer register into one float register.
    FromInteger {
        /// The whole PTX `cvt`, its rounding mode present exactly where the
        /// conversion can round.
        mnemonic: &'static str,

        /// The file the destination names.
        into: Width,

        /// The part of the integer source register the conversion reads.
        integer: Tested,
    },

    /// A whole file entry copied, at a width the opcode does not name.
    Move,

    /// One of two float registers, chosen by an integer one.
    Select {
        /// The file the destination and both sources name.
        width: Width,

        /// How much of the integer register the condition is, which
        /// [`::polyasm_format::width::condition`] answers and this machine
        /// does not decide. It is a separate field from `width` because it is
        /// a separate fact: `width` is the precision of the three float slots
        /// and says nothing about the integer one between them.
        tested: Tested,
    },

    /// One float register into one integer register.
    ToInteger {
        /// The whole PTX `cvt`, its rounding mode and saturation included.
        mnemonic: &'static str,

        /// The file the source names.
        from: Width,

        /// The part of the integer destination register the conversion writes.
        integer: Tested,
    },

    /// One register of one float file into another of the same file.
    Unary {
        /// The whole PTX mnemonic.
        mnemonic: &'static str,

        /// The file both operands name.
        width: Width,
    },
}

/// Answers what one opcode becomes, or nothing where it is no float step.
///
/// `None` is not a refusal: an integer opcode reaches here and answers
/// nothing, and the caller goes on to its own tables. What this machine
/// cannot spell is refused by [`spells`] instead, so the two questions
/// ("is this floating point" and "does this machine write it") never
/// collapse into one answer that means both.
pub fn shape(opcode: Opcode) -> Option<Shape> {
    let binary = |mnemonic, width| Some(Shape::Binary { mnemonic, width });
    let unary = |mnemonic, width| Some(Shape::Unary { mnemonic, width });
    let compare = |setp, width| Some(Shape::Compare { setp, width });
    let from = |mnemonic, into, integer| {
        Some(Shape::FromInteger {
            mnemonic,
            into,
            integer,
        })
    };
    let to = |mnemonic, from, integer| {
        Some(Shape::ToInteger {
            mnemonic,
            from,
            integer,
        })
    };
    match opcode {
        Opcode::Fadd32 => binary("add.f32", Width::Single),
        Opcode::Fadd64 => binary("add.f64", Width::Double),
        Opcode::Fsub32 => binary("sub.f32", Width::Single),
        Opcode::Fsub64 => binary("sub.f64", Width::Double),
        Opcode::Fmul32 => binary("mul.f32", Width::Single),
        Opcode::Fmul64 => binary("mul.f64", Width::Double),
        Opcode::Fdiv32 => binary("div.rn.f32", Width::Single),
        Opcode::Fdiv64 => binary("div.rn.f64", Width::Double),
        Opcode::Fmaximum32 => binary("max.f32", Width::Single),
        Opcode::Fmaximum64 => binary("max.f64", Width::Double),
        Opcode::Fminimum32 => binary("min.f32", Width::Single),
        Opcode::Fminimum64 => binary("min.f64", Width::Double),
        Opcode::FCopySign32 => binary("copysign.f32", Width::Single),
        Opcode::FCopySign64 => binary("copysign.f64", Width::Double),
        Opcode::Fneg32 => unary("neg.f32", Width::Single),
        Opcode::Fneg64 => unary("neg.f64", Width::Double),
        Opcode::Fabs32 => unary("abs.f32", Width::Single),
        Opcode::Fabs64 => unary("abs.f64", Width::Double),
        Opcode::Fsqrt32 => unary("sqrt.rn.f32", Width::Single),
        Opcode::Fsqrt64 => unary("sqrt.rn.f64", Width::Double),
        Opcode::Ftrunc32 => unary("cvt.rzi.f32.f32", Width::Single),
        Opcode::Ftrunc64 => unary("cvt.rzi.f64.f64", Width::Double),
        Opcode::Ffloor32 => unary("cvt.rmi.f32.f32", Width::Single),
        Opcode::Ffloor64 => unary("cvt.rmi.f64.f64", Width::Double),
        Opcode::Fceil32 => unary("cvt.rpi.f32.f32", Width::Single),
        Opcode::Fceil64 => unary("cvt.rpi.f64.f64", Width::Double),
        Opcode::Fnearest32 => unary("cvt.rni.f32.f32", Width::Single),
        Opcode::Fnearest64 => unary("cvt.rni.f64.f64", Width::Double),
        Opcode::Feq32 => compare("setp.eq.f32", Width::Single),
        Opcode::Feq64 => compare("setp.eq.f64", Width::Double),
        Opcode::Fneq32 => compare("setp.neu.f32", Width::Single),
        Opcode::Fneq64 => compare("setp.neu.f64", Width::Double),
        Opcode::Flt32 => compare("setp.lt.f32", Width::Single),
        Opcode::Flt64 => compare("setp.lt.f64", Width::Double),
        Opcode::Flteq32 => compare("setp.le.f32", Width::Single),
        Opcode::Flteq64 => compare("setp.le.f64", Width::Double),
        Opcode::FConst32 => Some(Shape::Constant {
            width: Width::Single,
        }),
        Opcode::FConst64 => Some(Shape::Constant {
            width: Width::Double,
        }),
        Opcode::Fmov => Some(Shape::Move),
        Opcode::FSelect32 | Opcode::FSelect64 => Some(Shape::Select {
            width: Width::answering(opcode)?,
            tested: condition(opcode)?,
        }),
        Opcode::F32FromF64 => Some(Shape::Convert {
            mnemonic: "cvt.rn.f32.f64",
            into: Width::Single,
            from: Width::Double,
        }),
        Opcode::F64FromF32 => Some(Shape::Convert {
            mnemonic: "cvt.f64.f32",
            into: Width::Double,
            from: Width::Single,
        }),
        Opcode::F32FromX32S => {
            from("cvt.rn.f32.s32", Width::Single, Tested::Low)
        }
        Opcode::F32FromX32U => {
            from("cvt.rn.f32.u32", Width::Single, Tested::Low)
        }
        Opcode::F32FromX64S => {
            from("cvt.rn.f32.s64", Width::Single, Tested::Whole)
        }
        Opcode::F32FromX64U => {
            from("cvt.rn.f32.u64", Width::Single, Tested::Whole)
        }
        Opcode::F64FromX32S => {
            from("cvt.rn.f64.s32", Width::Double, Tested::Low)
        }
        Opcode::F64FromX32U => {
            from("cvt.rn.f64.u32", Width::Double, Tested::Low)
        }
        Opcode::F64FromX64S => {
            from("cvt.rn.f64.s64", Width::Double, Tested::Whole)
        }
        Opcode::F64FromX64U => {
            from("cvt.rn.f64.u64", Width::Double, Tested::Whole)
        }
        Opcode::X32FromF32SSat => {
            to("cvt.rzi.sat.s32.f32", Width::Single, Tested::Low)
        }
        Opcode::X32FromF32USat => {
            to("cvt.rzi.sat.u32.f32", Width::Single, Tested::Low)
        }
        Opcode::X32FromF64SSat => {
            to("cvt.rzi.sat.s32.f64", Width::Double, Tested::Low)
        }
        Opcode::X32FromF64USat => {
            to("cvt.rzi.sat.u32.f64", Width::Double, Tested::Low)
        }
        Opcode::X64FromF32SSat => {
            to("cvt.rzi.sat.s64.f32", Width::Single, Tested::Whole)
        }
        Opcode::X64FromF32USat => {
            to("cvt.rzi.sat.u64.f32", Width::Single, Tested::Whole)
        }
        Opcode::X64FromF64SSat => {
            to("cvt.rzi.sat.s64.f64", Width::Double, Tested::Whole)
        }
        Opcode::X64FromF64USat => {
            to("cvt.rzi.sat.u64.f64", Width::Double, Tested::Whole)
        }
        Opcode::BitcastIntFromFloat32 => Some(Shape::Bitcast {
            to_float: false,
            width: Width::Single,
        }),
        Opcode::BitcastIntFromFloat64 => Some(Shape::Bitcast {
            to_float: false,
            width: Width::Double,
        }),
        Opcode::BitcastFloatFromInt32 => Some(Shape::Bitcast {
            to_float: true,
            width: Width::Single,
        }),
        Opcode::BitcastFloatFromInt64 => Some(Shape::Bitcast {
            to_float: true,
            width: Width::Double,
        }),
        _ => None,
    }
}

/// Answers the file one float access moves, or nothing where the opcode moves
/// no float.
///
/// Read off [`::polyasm_format::access::access`], which is where the registry
/// declares what crosses, so a load added to the float run needs no row here.
/// The width is the access's own and the mapping from it to a file is the
/// only judgement made: a four-byte float access is the single file and an
/// eight-byte one is the double, and no other width is a float PTX names.
pub fn accessed(opcode: Opcode) -> Option<Width> {
    let shape = access(opcode)?;
    if !matches!(shape.value, Value::Float) {
        return None;
    }
    match shape.width.bytes() {
        4 => Some(Width::Single),
        8 => Some(Width::Double),
        _ => None,
    }
}

/// Answers whether this machine writes the floating-point step one opcode
/// names.
///
/// The question [`crate::select::banked`] asks before it refuses a bank. A
/// float opcode this answers `false` for is refused there and named, which is
/// the difference between a machine that has no floating point at all and one
/// that has it and has not reached a particular row yet.
#[inline]
pub fn spells(opcode: Opcode) -> bool {
    shape(opcode).is_some() || accessed(opcode).is_some()
}

/// Writes the declarations an emitted body needs before it names a float
/// register.
///
/// Both files are declared in every body, whether or not it holds a float
/// step. A declaration nothing names costs no instruction and no register:
/// `ptxas` allocates what is used, and the alternative is a walk over the
/// whole record before its head is written, which this machine (which writes
/// one directive at a time and never revisits) cannot do.
pub fn declare(sink: &mut Sink<'_>, registers: u32) -> Result<()> {
    for width in [Width::Single, Width::Double] {
        sink.indent(BODY)?;
        sink.text(".reg .")?;
        sink.text(match width {
            Width::Double => "f64 ",
            Width::Single => "f32 ",
        })?;
        sink.text(width.prefix())?;
        sink.text("<")?;
        sink.decimal(u64::from(registers))?;
        sink.text(">;\n")?;
    }
    sink.indent(BODY)?;
    sink.text(".reg .b32 ")?;
    sink.text(BITS)?;
    sink.text(";\n")
}

/// Writes the instructions one floating-point step becomes.
///
/// `registers` are the step's own slots in schema order, and which of them
/// name a float file is the shape's answer rather than a position this
/// function assumes: a comparison writes the integer file from its first
/// slot and reads the float file from the two after it, and a select reads
/// the integer file from its *second*.
///
/// `constant` is absent for every shape but [`Shape::Constant`], because
/// every other shape reads none. It was a bare number, which meant the caller
/// had to have one for a row that places nothing, and what it had was the
/// step's immediate field read for a row that carries no immediate.
pub fn lower(
    sink: &mut Sink<'_>,
    shape: Shape,
    registers: [Register; FLOAT_SLOTS],
    constant: Option<u64>,
) -> Result<()> {
    let [first, second, third, fourth] = registers;
    match shape {
        Shape::Binary { mnemonic, width } => {
            sink.indent(BODY)?;
            sink.text(mnemonic)?;
            sink.text(" ")?;
            sink.float(width, first)?;
            sink.text(", ")?;
            sink.float(width, second)?;
            sink.text(", ")?;
            sink.float(width, third)?;
            sink.text(";")?;
            sink.newline()
        }
        Shape::Unary { mnemonic, width } => {
            sink.indent(BODY)?;
            sink.text(mnemonic)?;
            sink.text(" ")?;
            sink.float(width, first)?;
            sink.text(", ")?;
            sink.float(width, second)?;
            sink.text(";")?;
            sink.newline()
        }
        Shape::Convert {
            mnemonic,
            into,
            from,
        } => {
            sink.indent(BODY)?;
            sink.text(mnemonic)?;
            sink.text(" ")?;
            sink.float(into, first)?;
            sink.text(", ")?;
            sink.float(from, second)?;
            sink.text(";")?;
            sink.newline()
        }
        Shape::FromInteger {
            mnemonic,
            into,
            integer,
        } => {
            if integer.is_narrowed() {
                sink.indent(BODY)?;
                sink.text("cvt.u32.u64 ")?;
                sink.text(BITS)?;
                sink.text(", ")?;
                sink.register(second)?;
                sink.text(";")?;
                sink.newline()?;
            }
            sink.indent(BODY)?;
            sink.text(mnemonic)?;
            sink.text(" ")?;
            sink.float(into, first)?;
            sink.text(", ")?;
            if integer.is_narrowed() {
                sink.text(BITS)?;
            } else {
                sink.register(second)?;
            }
            sink.text(";")?;
            sink.newline()
        }
        Shape::ToInteger {
            mnemonic,
            from,
            integer,
        } => {
            sink.indent(BODY)?;
            sink.text(mnemonic)?;
            sink.text(" ")?;
            if integer.is_narrowed() {
                sink.text(BITS)?;
            } else {
                sink.register(first)?;
            }
            sink.text(", ")?;
            sink.float(from, second)?;
            sink.text(";")?;
            sink.newline()?;
            if integer.is_narrowed() {
                sink.indent(BODY)?;
                sink.text("cvt.u64.u32 ")?;
                sink.register(first)?;
                sink.text(", ")?;
                sink.text(BITS)?;
                sink.text(";")?;
                sink.newline()?;
            }
            Ok(())
        }
        Shape::Compare { setp, width } => {
            sink.indent(BODY)?;
            sink.text(setp)?;
            sink.text(" ")?;
            sink.predicate(0)?;
            sink.text(", ")?;
            sink.float(width, second)?;
            sink.text(", ")?;
            sink.float(width, third)?;
            sink.text(";")?;
            sink.newline()?;
            sink.indent(BODY)?;
            sink.text("selp.u64 ")?;
            sink.register(first)?;
            sink.text(", 1, 0, ")?;
            sink.predicate(0)?;
            sink.text(";")?;
            sink.newline()
        }
        Shape::Select { width, tested } => {
            sink.indent(BODY)?;
            sink.text(match tested {
                Tested::Sixteen => bail!(
                    InvalidData,
                    "a floating selection has no sixteen-bit condition"
                ),
                Tested::Low => "setp.ne.u32 ",
                Tested::Whole => "setp.ne.u64 ",
            })?;
            sink.predicate(0)?;
            sink.text(", ")?;
            match tested {
                Tested::Sixteen => bail!(
                    InvalidData,
                    "a floating selection has no sixteen-bit condition"
                ),
                Tested::Low => sink.text(BITS)?,
                Tested::Whole => sink.register(second)?,
            }
            sink.text(", 0;")?;
            sink.newline()?;
            sink.indent(BODY)?;
            sink.text(width.selected())?;
            sink.float(width, first)?;
            sink.text(", ")?;
            sink.float(width, third)?;
            sink.text(", ")?;
            sink.float(width, fourth)?;
            sink.text(", ")?;
            sink.predicate(0)?;
            sink.text(";")?;
            sink.newline()
        }
        Shape::Constant { width } => {
            let Some(placed) = constant else {
                bail!(
                    InvalidData,
                    "a float constant is directed with no value to place"
                )
            };
            sink.indent(BODY)?;
            sink.text(width.placed())?;
            sink.float(width, first)?;
            sink.text(", ")?;
            sink.text(width.marker())?;
            sink.hexadecimal(placed, width.digits())?;
            sink.text(";")?;
            sink.newline()
        }
        Shape::Move => {
            for width in [Width::Single, Width::Double] {
                sink.indent(BODY)?;
                sink.text(match width {
                    Width::Double => "mov.f64 ",
                    Width::Single => "mov.f32 ",
                })?;
                sink.float(width, first)?;
                sink.text(", ")?;
                sink.float(width, second)?;
                sink.text(";")?;
                sink.newline()?;
            }
            Ok(())
        }
        Shape::Bitcast { to_float, width } => {
            bitcast(sink, to_float, width, first, second)
        }
    }
}

/// Cuts a [`Shape::Select`]'s condition down to the width it is read at,
/// ahead of the select, and writes nothing where no cut is needed.
///
/// This machine's integer file is sixty-four wide, so a condition the format
/// reads whole is tested where it already sits and only a narrowed one costs
/// an instruction. Which of the two a row asks for is
/// [`::polyasm_format::width::condition`]'s answer and arrives in
/// [`Shape::Select`]'s own field; this once cut at thirty-two bits for every
/// row and said here that the format asked for it, and the format said
/// nothing about either float row at all.
///
/// It is written apart from [`lower`] because it names the *integer* slot,
/// and folding it in would have made every shape carry an integer operand it
/// does not have.
pub fn narrowed(
    sink: &mut Sink<'_>,
    tested: Tested,
    register: Register,
) -> Result<()> {
    if !tested.is_narrowed() {
        return Ok(());
    }
    sink.indent(BODY)?;
    sink.text("cvt.u32.u64 ")?;
    sink.text(BITS)?;
    sink.text(", ")?;
    sink.register(register)?;
    sink.text(";")?;
    sink.newline()
}

/// Writes one float access out of or into the global window.
///
/// The address is already formed when this is reached; only the transfer
/// itself differs from the integer case, and it differs in exactly one way:
/// the register named is a float file's.
pub fn transfer(
    sink: &mut Sink<'_>,
    width: Width,
    load: bool,
    register: Register,
    address: &str,
) -> Result<()> {
    let suffix = match width {
        Width::Double => "f64",
        Width::Single => "f32",
    };
    sink.indent(BODY)?;
    if load {
        sink.text("ld.global.")?;
        sink.text(suffix)?;
        sink.text(" ")?;
        sink.float(width, register)?;
        sink.text(", [")?;
        sink.text(address)?;
        sink.text("];")?;
    } else {
        sink.text("st.global.")?;
        sink.text(suffix)?;
        sink.text(" [")?;
        sink.text(address)?;
        sink.text("], ")?;
        sink.float(width, register)?;
        sink.text(";")?;
    }
    sink.newline()
}

/// Writes one reinterpretation between a float file and the integer one.
///
/// A `.f64` and this machine's `.b64` integer register are the same width, so
/// one `mov.b64` carries the bits. A `.f32` is not: the integer file is
/// sixty-four bits wide, and `mov.b32` refuses a destination that is not
/// thirty-two, so the single-width case goes through a scratch of exactly
/// that width and is widened or narrowed around it. Widening is zero-filling,
/// which is what a thirty-two-bit bit pattern held in a sixty-four-bit
/// register means.
fn bitcast(
    sink: &mut Sink<'_>,
    to_float: bool,
    width: Width,
    into: Register,
    from: Register,
) -> Result<()> {
    match (width, to_float) {
        (Width::Double, true) => {
            sink.indent(BODY)?;
            sink.text("mov.b64 ")?;
            sink.float(width, into)?;
            sink.text(", ")?;
            sink.register(from)?;
            sink.text(";")?;
            sink.newline()
        }
        (Width::Double, false) => {
            sink.indent(BODY)?;
            sink.text("mov.b64 ")?;
            sink.register(into)?;
            sink.text(", ")?;
            sink.float(width, from)?;
            sink.text(";")?;
            sink.newline()
        }
        (Width::Single, true) => {
            sink.indent(BODY)?;
            sink.text("cvt.u32.u64 ")?;
            sink.text(BITS)?;
            sink.text(", ")?;
            sink.register(from)?;
            sink.text(";")?;
            sink.newline()?;
            sink.indent(BODY)?;
            sink.text("mov.b32 ")?;
            sink.float(width, into)?;
            sink.text(", ")?;
            sink.text(BITS)?;
            sink.text(";")?;
            sink.newline()
        }
        (Width::Single, false) => {
            sink.indent(BODY)?;
            sink.text("mov.b32 ")?;
            sink.text(BITS)?;
            sink.text(", ")?;
            sink.float(width, from)?;
            sink.text(";")?;
            sink.newline()?;
            sink.indent(BODY)?;
            sink.text("cvt.u64.u32 ")?;
            sink.register(into)?;
            sink.text(", ")?;
            sink.text(BITS)?;
            sink.text(";")?;
            sink.newline()
        }
    }
}

/// Answers whether one opcode is a float-to-integer conversion that ends the
/// record rather than saturating.
///
/// Its own question, so the refusal below can name what is missing rather
/// than saying only that the row is unspelled. These eight rows are
/// `i32.trunc_f32_s` and its family: the format ends the record when the
/// value does not fit, which is what the wasm machine beside this one spells
/// them as, and the `*Sat` rows next to them are the clamping ones.
pub const fn traps_rather_than_saturating(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::X32FromF32S
            | Opcode::X32FromF32U
            | Opcode::X32FromF64S
            | Opcode::X32FromF64U
            | Opcode::X64FromF32S
            | Opcode::X64FromF32U
            | Opcode::X64FromF64S
            | Opcode::X64FromF64U
    )
}

/// Refuses a float step this machine has no spelling for.
///
/// Named separately from [`spells`] so the refusal carries the opcode. Every
/// vector row that names the float bank lands here, which is the honest
/// answer: this machine writes two scalar files and no packed one.
pub fn refuse(opcode: Opcode) -> Result<()> {
    if traps_rather_than_saturating(opcode) {
        bail!(
            Unsupported,
            "{opcode:?} ends the record when the value does not fit, and PTX \
             float-to-integer conversions clamp to the destination range \
             instead: `cvt.rzi.s32.f32` answers the largest `s32` where the \
             format ends the body. The saturating row beside this one is \
             written; this one is refused rather than spelled as the \
             clamping instruction and reported as emitted"
        )
    }
    bail!(
        Unsupported,
        "{opcode:?} names the floating-point file and this machine writes no \
         spelling for it; the two scalar files it declares are `.f32` and \
         `.f64`, and a packed float is a vector step, which it has none of"
    )
}
