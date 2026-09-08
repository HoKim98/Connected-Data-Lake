//! What a floating-point step becomes on a data-path unit.
//!
//! The unit is an AArch64 core and AArch64 has a full floating-point file.
//! This crate wrote none of it and its capabilities claimed none of it, which
//! is not a lie but is a placeholder: a machine whose answer to a whole
//! register file is a refusal has not been asked the question.
//!
//! # One file, two spellings
//!
//! AArch64 numbers thirty-two vector registers and names the low thirty-two
//! bits of one `s` and the low sixty-four `d`. They are *views* and not
//! separate registers, so a value written as `s3` is the low half of `d3` and
//! nothing has to be copied between them. That is the whole difference from
//! the PTX machine beside this one, where `.f32` and `.f64` are separate
//! declarations and a width-less [`Opcode::Fmov`] has to be written twice.
//! Here it is one `fmov d`, and the sixty-four bits it moves contain the
//! thirty-two a single-width guest meant.
//!
//! # What execution decided, and reasoning would have got wrong
//!
//! Four comparisons write an integer from a float compare, and which
//! condition each is cannot be read off the mnemonic. `fcmp` leaves NZCV as
//! `0011` when either operand is a NaN, and:
//!
//! * `lt` is `N != V`, which the unordered flags satisfy, so `lt` answers
//!   **true** for a NaN. [`Opcode::Flt32`] answers false.
//! * `le` answers true for a NaN for the same reason. [`Opcode::Flteq32`]
//!   answers false.
//! * `mi` is `N == 1`, which unordered does not satisfy, so it is the ordered
//!   less-than the format means.
//! * `ls` is `C == 0 || Z == 1`, which unordered does not satisfy, so it is the
//!   ordered less-or-equal.
//! * `ne` is `Z == 0`, which unordered *does* satisfy, so it is the unordered
//!   not-equal [`Opcode::Fneq32`] means.
//!
//! Every line of that was run rather than reasoned: the obvious `lt` and `le`
//! are the wrong instructions, an assembler takes all six alike, and only
//! executing them on a NaN tells them apart.
//!
//! # Why eight rows are refused
//!
//! `fcvtzs` and `fcvtzu` **saturate**: `1e30` becomes `2147483647` and a NaN
//! becomes zero, which was measured and not assumed. That makes them exactly
//! the `*Sat` rows of the registry and exactly *not* the eight rows beside
//! them, which the format defines as ending the record when the value does
//! not fit (they are `i32.trunc_f32_s` and its family, which trap). AArch64
//! has no trapping conversion, and the bounds test that would stand in for
//! one needs two float constants and a register to hold them, which a walk
//! handing over one step at a time has none of. So the eight saturating rows
//! are written and the eight trapping rows are refused by name, rather than
//! written as the saturating instruction and reported as emitted.

use ::polyasm_format::{
    access::{Value, access},
    executable::Opcode,
    width::{Width as Tested, condition, precision},
};
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use crate::{
    consts::{BODY, FLOAT_SLOTS, SCRATCH},
    sink::Sink,
};

/// One of the two views AArch64 gives a floating-point register.
///
/// A closed set and not a byte count, because every use picks a spelling
/// rather than doing arithmetic: the register letter and the general register
/// a bit pattern travels through are one answer each per view.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Width {
    /// The low sixty-four bits, spelled `d`.
    Double,

    /// The low thirty-two bits, spelled `s`.
    Single,
}

impl Width {
    /// Answers which view one row writes its answer through, and nothing
    /// where the row writes no floating register.
    ///
    /// [`::polyasm_format::width::precision`] is the floating bank's own
    /// table and this is the one place that reading crosses into this
    /// machine's two views. A row that named [`Width::Single`] or
    /// [`Width::Double`] out of its own reading of the opcode's name was
    /// writing the format's answer down a second time, which is how five
    /// machines came to leave five different values in the half above a
    /// `FSelect32`'s answer.
    #[inline]
    pub fn answering(opcode: Opcode) -> Option<Self> {
        Some(match precision(opcode)? {
            Tested::Sixteen => return None,
            Tested::Low => Self::Single,
            Tested::Whole => Self::Double,
        })
    }

    /// Answers whether a bit pattern of this width crosses through a whole
    /// general register rather than its low half.
    ///
    /// `fmov` pairs a `s` with a `w` and a `d` with an `x`, and pairing them
    /// any other way is an instruction the assembler refuses. It is answered
    /// here so the two places that move bits between the files read one
    /// statement of it.
    #[inline]
    pub const fn wide(self) -> bool {
        matches!(self, Self::Double)
    }

    /// Answers the register letter this view is spelled with.
    #[inline]
    pub const fn letter(self) -> &'static str {
        match self {
            Self::Double => "d",
            Self::Single => "s",
        }
    }
}

/// The condition one floating-point comparison is read on.
///
/// Spelled as its own set rather than borrowed from
/// [`crate::emit::Condition`], because the integer conditions and these are
/// drawn from different halves of the same four-bit field and the ones that
/// look interchangeable are the ones that are not: an integer less-than is
/// `lt` and a floating less-than is `mi`, and writing `lt` here answers true
/// for a NaN. Sharing the set would have made that substitution a one-word
/// change nothing objected to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Ordered {
    /// `eq`, true only when both are numbers and they are equal.
    Equal,

    /// `mi`, true only when both are numbers and the first is less.
    Less,

    /// `ls`, true only when both are numbers and the first is not greater.
    LessOrEqual,

    /// `ne`, true when they differ *and* when either is a NaN.
    ///
    /// The one condition here that is deliberately unordered, because the
    /// format's not-equal is.
    NotEqual,
}

impl Ordered {
    /// Answers the AArch64 condition this is spelled with.
    #[inline]
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::Equal => "eq",
            Self::Less => "mi",
            Self::LessOrEqual => "ls",
            Self::NotEqual => "ne",
        }
    }
}

/// What one floating-point opcode becomes.
///
/// The shapes are told apart by which file each operand names, because that
/// is the only thing the writer acts on: an operand in the general file is
/// `w` or `x` and one in the floating file is `s` or `d`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// Two floating registers into a third of the same view.
    Binary {
        /// The AArch64 mnemonic.
        mnemonic: &'static str,

        /// The view all three operands are spelled at.
        width: Width,
    },

    /// The bits of the floating file read as the general file's, or the
    /// reverse, with no conversion.
    Bitcast {
        /// Whether the destination is the floating file.
        to_float: bool,

        /// The view that takes part.
        width: Width,
    },

    /// Two floating registers into one general register, through the flags.
    Compare {
        /// The condition the answer is set on.
        ordered: Ordered,

        /// The view both sources are spelled at.
        width: Width,
    },

    /// A constant placed into a floating register.
    Constant {
        /// The view it is placed at.
        width: Width,
    },

    /// One floating register into another at the other view.
    Convert {
        /// The view the destination is spelled at.
        into: Width,

        /// The view the source is spelled at.
        from: Width,
    },

    /// One general register into one floating register.
    FromInteger {
        /// The AArch64 mnemonic, its sign included.
        mnemonic: &'static str,

        /// The view the destination is spelled at.
        into: Width,

        /// Whether the source is a whole general register.
        source_wide: bool,
    },

    /// A whole register copied, at a view the opcode does not name.
    Move,

    /// One of two floating registers, chosen by a general one.
    Select {
        /// The view the destination and both sources are spelled at.
        width: Width,

        /// How much of the general register the condition is, which
        /// [`::polyasm_format::width::condition`] answers and this machine
        /// does not decide. A separate field from `width` because it is a
        /// separate fact: `width` is the precision of the three floating
        /// slots and says nothing about the general one between them.
        tested: Tested,
    },

    /// One floating register into one general register, saturating.
    ToInteger {
        /// The AArch64 mnemonic, its sign included.
        mnemonic: &'static str,

        /// The view the source is spelled at.
        from: Width,

        /// Whether the destination is a whole general register.
        into_wide: bool,
    },

    /// One floating register into another of the same view.
    Unary {
        /// The AArch64 mnemonic.
        mnemonic: &'static str,

        /// The view both operands are spelled at.
        width: Width,
    },
}

/// Answers what one opcode becomes, or nothing where it is no float step.
///
/// `None` is not a refusal: an integer opcode reaches here and answers
/// nothing, and the caller goes on to its own tables. A float row this
/// machine has no spelling for is refused by [`refuse`] instead, so the two
/// questions never collapse into one answer that means both.
pub fn shape(opcode: Opcode) -> Option<Shape> {
    let binary = |mnemonic, width| Some(Shape::Binary { mnemonic, width });
    let unary = |mnemonic, width| Some(Shape::Unary { mnemonic, width });
    let compare = |ordered, width| Some(Shape::Compare { ordered, width });
    let from = |mnemonic, into, source_wide| {
        Some(Shape::FromInteger {
            mnemonic,
            into,
            source_wide,
        })
    };
    let to = |mnemonic, from, into_wide| {
        Some(Shape::ToInteger {
            mnemonic,
            from,
            into_wide,
        })
    };
    match opcode {
        Opcode::Fadd32 => binary("fadd", Width::Single),
        Opcode::Fadd64 => binary("fadd", Width::Double),
        Opcode::Fsub32 => binary("fsub", Width::Single),
        Opcode::Fsub64 => binary("fsub", Width::Double),
        Opcode::Fmul32 => binary("fmul", Width::Single),
        Opcode::Fmul64 => binary("fmul", Width::Double),
        Opcode::Fdiv32 => binary("fdiv", Width::Single),
        Opcode::Fdiv64 => binary("fdiv", Width::Double),
        Opcode::Fmaximum32 => binary("fmax", Width::Single),
        Opcode::Fmaximum64 => binary("fmax", Width::Double),
        Opcode::Fminimum32 => binary("fmin", Width::Single),
        Opcode::Fminimum64 => binary("fmin", Width::Double),
        Opcode::Fneg32 => unary("fneg", Width::Single),
        Opcode::Fneg64 => unary("fneg", Width::Double),
        Opcode::Fabs32 => unary("fabs", Width::Single),
        Opcode::Fabs64 => unary("fabs", Width::Double),
        Opcode::Fsqrt32 => unary("fsqrt", Width::Single),
        Opcode::Fsqrt64 => unary("fsqrt", Width::Double),
        Opcode::Ftrunc32 => unary("frintz", Width::Single),
        Opcode::Ftrunc64 => unary("frintz", Width::Double),
        Opcode::Ffloor32 => unary("frintm", Width::Single),
        Opcode::Ffloor64 => unary("frintm", Width::Double),
        Opcode::Fceil32 => unary("frintp", Width::Single),
        Opcode::Fceil64 => unary("frintp", Width::Double),
        Opcode::Fnearest32 => unary("frintn", Width::Single),
        Opcode::Fnearest64 => unary("frintn", Width::Double),
        Opcode::Feq32 => compare(Ordered::Equal, Width::Single),
        Opcode::Feq64 => compare(Ordered::Equal, Width::Double),
        Opcode::Fneq32 => compare(Ordered::NotEqual, Width::Single),
        Opcode::Fneq64 => compare(Ordered::NotEqual, Width::Double),
        Opcode::Flt32 => compare(Ordered::Less, Width::Single),
        Opcode::Flt64 => compare(Ordered::Less, Width::Double),
        Opcode::Flteq32 => compare(Ordered::LessOrEqual, Width::Single),
        Opcode::Flteq64 => compare(Ordered::LessOrEqual, Width::Double),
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
            into: Width::Single,
            from: Width::Double,
        }),
        Opcode::F64FromF32 => Some(Shape::Convert {
            into: Width::Double,
            from: Width::Single,
        }),
        Opcode::F32FromX32S => from("scvtf", Width::Single, false),
        Opcode::F32FromX32U => from("ucvtf", Width::Single, false),
        Opcode::F32FromX64S => from("scvtf", Width::Single, true),
        Opcode::F32FromX64U => from("ucvtf", Width::Single, true),
        Opcode::F64FromX32S => from("scvtf", Width::Double, false),
        Opcode::F64FromX32U => from("ucvtf", Width::Double, false),
        Opcode::F64FromX64S => from("scvtf", Width::Double, true),
        Opcode::F64FromX64U => from("ucvtf", Width::Double, true),
        Opcode::X32FromF32SSat => to("fcvtzs", Width::Single, false),
        Opcode::X32FromF32USat => to("fcvtzu", Width::Single, false),
        Opcode::X32FromF64SSat => to("fcvtzs", Width::Double, false),
        Opcode::X32FromF64USat => to("fcvtzu", Width::Double, false),
        Opcode::X64FromF32SSat => to("fcvtzs", Width::Single, true),
        Opcode::X64FromF32USat => to("fcvtzu", Width::Single, true),
        Opcode::X64FromF64SSat => to("fcvtzs", Width::Double, true),
        Opcode::X64FromF64USat => to("fcvtzu", Width::Double, true),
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

/// Answers whether one opcode is a float-to-integer conversion that ends the
/// record rather than saturating.
///
/// Its own question, so the refusal below can name what is missing rather
/// than saying only that the row is unspelled. These eight rows are
/// `i32.trunc_f32_s` and its family: the format ends the record when the
/// value does not fit, and `fcvtzs` answers the nearest representable number
/// instead, which was measured on this machine and not assumed.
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

/// Answers the view one float access moves, or nothing where it moves none.
///
/// Read off [`::polyasm_format::access::access`], which is where the registry
/// declares what crosses, so a load added to the float run needs no row here.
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
#[inline]
pub fn spells(opcode: Opcode) -> bool {
    shape(opcode).is_some() || accessed(opcode).is_some()
}

/// Refuses a register the floating file has not.
///
/// AArch64 numbers thirty-two of them and the guest may name more, so the
/// refusal names the register rather than leaving an assembler to answer
/// about text nobody wrote by hand. The general file's own reservations
/// ([`crate::emit::admits`]) do not apply: nothing in this convention spends
/// a floating register on the window, the scratch pair or the frame pointer.
///
/// `held` is what the file is left with after
/// [`crate::vector::division`] has taken the packed bank off the top of it,
/// and is the whole [`FLOAT_REGISTERS`] where a caller asked for no packed
/// bank. It is a parameter and not a constant because the two banks are views
/// of one file: a machine asked for sixteen packed registers has sixteen
/// floating ones, and a refusal that still named thirty-two would let a guest
/// assemble `d20` onto a register the packed bank owns.
pub fn admits(register: u8, held: u8) -> Result<()> {
    if register >= held {
        bail!(
            InvalidInput,
            "d{register} is past the {held} registers this convention's \
             floating file was left with, out of {FLOAT_REGISTERS}"
        )
    }
    Ok(())
}

/// How many registers the AArch64 floating-point file holds.
///
/// Thirty-two, which is the architecture's number and not a policy: `v0`
/// through `v31` are what the encoding can name, and a guest register past
/// them has no spelling at all.
pub const FLOAT_REGISTERS: u8 = 32;

/// Writes the instructions one floating-point step becomes.
///
/// `registers` are the step's own slots in schema order, and which of them
/// name the floating file is the shape's answer rather than a position this
/// function assumes: a comparison writes the general file from its first slot
/// and a select reads the general file from its second.
/// `constant` is absent for every shape but [`Shape::Constant`], because
/// every other shape reads none. It was a bare number, which meant the caller
/// had to have one for a row that places nothing, and what it had was the
/// step's immediate field read for a row that carries no immediate.
pub fn lower(
    sink: &mut Sink<'_>,
    shape: Shape,
    registers: [u8; FLOAT_SLOTS],
    constant: Option<u64>,
) -> Result<()> {
    let [first, second, third, fourth] = registers;
    match shape {
        Shape::Binary { mnemonic, width } => {
            sink.indent(BODY)?;
            sink.text(mnemonic)?;
            sink.text(" ")?;
            floating(sink, width, first)?;
            sink.text(", ")?;
            floating(sink, width, second)?;
            sink.text(", ")?;
            floating(sink, width, third)?;
            sink.newline()
        }
        Shape::Unary { mnemonic, width } => {
            sink.indent(BODY)?;
            sink.text(mnemonic)?;
            sink.text(" ")?;
            floating(sink, width, first)?;
            sink.text(", ")?;
            floating(sink, width, second)?;
            sink.newline()
        }
        Shape::Convert { into, from } => {
            sink.indent(BODY)?;
            sink.text("fcvt ")?;
            floating(sink, into, first)?;
            sink.text(", ")?;
            floating(sink, from, second)?;
            sink.newline()
        }
        Shape::FromInteger {
            mnemonic,
            into,
            source_wide,
        } => {
            sink.indent(BODY)?;
            sink.text(mnemonic)?;
            sink.text(" ")?;
            floating(sink, into, first)?;
            sink.text(", ")?;
            general(sink, source_wide, second)?;
            sink.newline()
        }
        Shape::ToInteger {
            mnemonic,
            from,
            into_wide,
        } => {
            sink.indent(BODY)?;
            sink.text(mnemonic)?;
            sink.text(" ")?;
            general(sink, into_wide, first)?;
            sink.text(", ")?;
            floating(sink, from, second)?;
            sink.newline()
        }
        Shape::Compare { ordered, width } => {
            sink.indent(BODY)?;
            sink.text("fcmp ")?;
            floating(sink, width, second)?;
            sink.text(", ")?;
            floating(sink, width, third)?;
            sink.newline()?;
            sink.indent(BODY)?;
            sink.text("cset ")?;
            sink.wide(first)?;
            sink.text(", ")?;
            sink.text(ordered.mnemonic())?;
            sink.newline()
        }
        Shape::Select { width, tested } => {
            sink.indent(BODY)?;
            sink.text("cmp ")?;
            match tested {
                Tested::Sixteen => bail!(
                    InvalidInput,
                    "no floating select tests a sixteen-bit predicate"
                ),
                Tested::Low => sink.narrow(second)?,
                Tested::Whole => sink.wide(second)?,
            }
            sink.text(", #0")?;
            sink.newline()?;
            sink.indent(BODY)?;
            sink.text("fcsel ")?;
            floating(sink, width, first)?;
            sink.text(", ")?;
            floating(sink, width, third)?;
            sink.text(", ")?;
            floating(sink, width, fourth)?;
            sink.text(", ne")?;
            sink.newline()
        }
        Shape::Constant { width } => {
            let Some(placed) = constant else {
                bail!(
                    InvalidData,
                    "a float constant is directed with no value to place"
                )
            };
            crate::emit::constant(sink, SCRATCH, placed)?;
            sink.indent(BODY)?;
            sink.text("fmov ")?;
            floating(sink, width, first)?;
            sink.text(", ")?;
            general(sink, width.wide(), SCRATCH)?;
            sink.newline()
        }
        Shape::Move => {
            sink.indent(BODY)?;
            sink.text("fmov ")?;
            floating(sink, Width::Double, first)?;
            sink.text(", ")?;
            floating(sink, Width::Double, second)?;
            sink.newline()
        }
        Shape::Bitcast { to_float, width } => {
            sink.indent(BODY)?;
            sink.text("fmov ")?;
            if to_float {
                floating(sink, width, first)?;
                sink.text(", ")?;
                general(sink, width.wide(), second)?;
            } else {
                general(sink, width.wide(), first)?;
                sink.text(", ")?;
                floating(sink, width, second)?;
            }
            sink.newline()
        }
    }
}

/// Writes one float access of the window this unit is handed.
///
/// The address is formed the way every other access forms it, into the
/// scratch register, and only the register named differs from the integer
/// case.
pub fn transfer(
    sink: &mut Sink<'_>,
    width: Width,
    load: bool,
    register: u8,
    scratch: u8,
    offset: i64,
) -> Result<()> {
    sink.indent(BODY)?;
    sink.text(if load { "ldr " } else { "str " })?;
    floating(sink, width, register)?;
    sink.text(", [")?;
    sink.wide(scratch)?;
    if offset != 0 {
        sink.text(", #")?;
        sink.signed(offset)?;
    }
    sink.text("]")?;
    sink.newline()
}

/// Refuses a float step this machine has no spelling for.
///
/// Named separately from [`spells`] so the refusal carries the opcode and,
/// for the eight conversions the format ends a record on, says what is
/// missing rather than only that nothing is written.
pub fn refuse(opcode: Opcode) -> Result<()> {
    if traps_rather_than_saturating(opcode) {
        bail!(
            Unsupported,
            "{opcode:?} ends the record when the value does not fit, and \
             AArch64 has only `fcvtzs`, which saturates: it answers \
             2147483647 for 1e30 and zero for a NaN, which was measured on \
             this machine. The saturating row beside this one is written; \
             this one is refused rather than spelled as an instruction that \
             answers a number where the format ends the body"
        )
    }
    bail!(
        Unsupported,
        "{opcode:?} names the floating-point file and this machine writes no \
         spelling for it; the file it writes is the scalar one AArch64 views \
         as `s` and `d`, and a packed float is a vector step, which it has \
         none of"
    )
}

/// Writes one register of the floating file at one view.
fn floating(sink: &mut Sink<'_>, width: Width, register: u8) -> Result<()> {
    sink.text(width.letter())?;
    sink.decimal(u64::from(register))
}

/// Writes one register of the general file at the width `fmov` pairs with.
fn general(sink: &mut Sink<'_>, wide: bool, register: u8) -> Result<()> {
    if wide {
        sink.wide(register)
    } else {
        sink.narrow(register)
    }
}
