//! PTX floating register names, declarations and selection availability.
use crate::{
    consts::{BITS, BODY},
    sink::Sink,
};
use polyasm_format::{
    access::{Value, access},
    executable::Opcode,
    width::{Width as IntegerWidth, condition, precision},
};
use polytime_core::Result;
use wasm_direct_core::error::bail;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Width {
    Double,
    Single,
}
impl Width {
    #[inline]
    pub fn answering(opcode: Opcode) -> Option<Self> {
        Some(match precision(opcode)? {
            IntegerWidth::Sixteen => return None,
            IntegerWidth::Low => Self::Single,
            IntegerWidth::Whole => Self::Double,
        })
    }

    #[inline]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Double => "%fd",
            Self::Single => "%f",
        }
    }
}
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Shape {
    /// A natural exponential through base-two reduction and the GPU SFU.
    Exponential,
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
        /// conversion rounds.
        mnemonic: &'static str,

        /// The file the destination names.
        into: Width,

        /// The part of the integer source register the conversion reads.
        integer: IntegerWidth,
    },

    /// A whole file entry copied, at a width the opcode leaves unnamed.
    Move,

    /// One of two float registers, chosen by an integer one.
    Select {
        /// The file the destination and both sources name.
        width: Width,

        /// How much of the integer register the condition is, which
        /// [`::polyasm_format::width::condition`] answers and this machine
        /// takes as given. It is a separate field from `width` because it is
        /// a separate fact: `width` is the precision of the three float slots
        /// and says nothing about the integer one between them.
        condition_width: IntegerWidth,
    },

    /// One float register into one integer register.
    ToInteger {
        /// The whole PTX `cvt`, its rounding mode and saturation included.
        mnemonic: &'static str,

        /// The file the source names.
        from: Width,

        /// The part of the integer destination register the conversion writes.
        integer: IntegerWidth,
    },

    /// One register of one float file into another of the same file.
    Unary {
        /// The whole PTX mnemonic.
        mnemonic: &'static str,

        /// The file both operands name.
        width: Width,
    },
}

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
        Opcode::Fexp32 => Some(Shape::Exponential),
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
            condition_width: condition(opcode)?,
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
            from("cvt.rn.f32.s32", Width::Single, IntegerWidth::Low)
        }
        Opcode::F32FromX32U => {
            from("cvt.rn.f32.u32", Width::Single, IntegerWidth::Low)
        }
        Opcode::F32FromX64S => {
            from("cvt.rn.f32.s64", Width::Single, IntegerWidth::Whole)
        }
        Opcode::F32FromX64U => {
            from("cvt.rn.f32.u64", Width::Single, IntegerWidth::Whole)
        }
        Opcode::F64FromX32S => {
            from("cvt.rn.f64.s32", Width::Double, IntegerWidth::Low)
        }
        Opcode::F64FromX32U => {
            from("cvt.rn.f64.u32", Width::Double, IntegerWidth::Low)
        }
        Opcode::F64FromX64S => {
            from("cvt.rn.f64.s64", Width::Double, IntegerWidth::Whole)
        }
        Opcode::F64FromX64U => {
            from("cvt.rn.f64.u64", Width::Double, IntegerWidth::Whole)
        }
        Opcode::X32FromF32SSat => {
            to("cvt.rzi.sat.s32.f32", Width::Single, IntegerWidth::Low)
        }
        Opcode::X32FromF32USat => {
            to("cvt.rzi.sat.u32.f32", Width::Single, IntegerWidth::Low)
        }
        Opcode::X32FromF64SSat => {
            to("cvt.rzi.sat.s32.f64", Width::Double, IntegerWidth::Low)
        }
        Opcode::X32FromF64USat => {
            to("cvt.rzi.sat.u32.f64", Width::Double, IntegerWidth::Low)
        }
        Opcode::X64FromF32SSat => {
            to("cvt.rzi.sat.s64.f32", Width::Single, IntegerWidth::Whole)
        }
        Opcode::X64FromF32USat => {
            to("cvt.rzi.sat.u64.f32", Width::Single, IntegerWidth::Whole)
        }
        Opcode::X64FromF64SSat => {
            to("cvt.rzi.sat.s64.f64", Width::Double, IntegerWidth::Whole)
        }
        Opcode::X64FromF64USat => {
            to("cvt.rzi.sat.u64.f64", Width::Double, IntegerWidth::Whole)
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

pub fn spells(opcode: Opcode) -> bool {
    shape(opcode).is_some() || accessed(opcode).is_some()
}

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

pub fn unsupported(opcode: Opcode) -> Result<()> {
    if traps_rather_than_saturating(opcode) {
        bail!(
            Unsupported,
            "{opcode:?} ends the record when the value overflows, and PTX \
             float-to-integer conversions clamp to the destination range \
             instead: `cvt.rzi.s32.f32` answers the largest `s32` where the \
             format ends the body. The saturating row beside this one is \
             written; this one ends with an error, since the clamping \
             instruction computes a different answer"
        )
    }
    bail!(
        Unsupported,
        "{opcode:?} names the floating-point file and this machine writes no \
         spelling for it; the two scalar files it declares are `.f32` and \
         `.f64`, and a packed float is a vector step, which it has none of"
    )
}
