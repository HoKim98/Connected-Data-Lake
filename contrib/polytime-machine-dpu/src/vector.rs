//! What a packed step becomes on a data-path unit.
//!
//! The unit is an AArch64 core with NEON, and NEON spells most of the packed
//! rows the registry carries as one instruction. What holds every one of them
//! refused is not the instruction set. It is that `v0` through `v31` are the
//! whole of the part's vector file, that [`crate::float`] spells the floating
//! bank as the `s` and `d` views of exactly those registers, and that PolyASM
//! declares [`::polyasm_format::bank::Bank::Float`] and
//! [`::polyasm_format::bank::Bank::Vector`] as two banks a guest indexes from
//! its own zero. A machine writing both onto one physical file has to divide
//! it, and [`::polytime_core::capability::Banks::vector_over_floating`] is
//! the one place a division can be said.
//!
//! # The division is a policy and never a derivation
//!
//! [`DpuMachineOptions::vector_registers`] says how many of the thirty-two the
//! packed bank takes, and the floating bank takes the rest. It is an
//! `Option` and not a count with a reserved zero: a machine asked for no
//! packed registers holds none of that bank, which is a different answer from
//! holding a bank of width zero, and only one of the two can be spelled here.
//!
//! Absent, the whole file is the floating bank and every packed step is
//! refused, which keeps the option from being a tax on a guest that names no
//! packed step.
//!
//! # Which register a packed step reaches
//!
//! The floating bank keeps the low registers, because [`crate::float`]'s `s`
//! and `d` spellings name them directly. The packed bank stands above it, so
//! bank-local `v3` under a division at sixteen is the part's `v19`.
//! [`admits`] is the one place that addition happens, so a step naming a
//! register past the bank meets a refusal carrying the bank's own width, and
//! never an assembly onto a register the floating bank owns.
//!
//! # What is refused, and why each one is
//!
//! * A packed constant. NEON's `movi` carries one byte replicated or one
//!   shifted halfword, and a general hundred-and-twenty-eight-bit value needs a
//!   literal in the text and a `ldr q` reaching it. A selection is handed one
//!   step and no place to put a literal, so the constant is refused rather than
//!   written as the nearest `movi` it fits.
//! * A sixty-four-bit lane multiply. NEON's `mul` stops at `.4s`; there is no
//!   `mul v.2d`. It is refused by name rather than written as the narrower
//!   arrangement.
//! * The narrowing rows. Each of them reads two whole vectors and writes one,
//!   which AArch64 spells as `sqxtn` into the low half and `sqxtn2` into the
//!   high half of the same destination, and the second of those reads what the
//!   first writes. That is two instructions whose order matters against a
//!   destination that can alias either source, and a selection lowering one
//!   step at a time cannot see whether it does.
//! * A select and a fused multiply-add. Both read four vectors and both write
//!   their answer into a register they also read, so a lowering has to copy
//!   first, and which register is free to copy into is the walk's question.

use ::polyasm_format::executable::Opcode;
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

use crate::{
    consts::BODY, float::FLOAT_REGISTERS, options::DpuMachineOptions,
    sink::Sink,
};

/// How many source registers one packed instruction reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Sources {
    /// One, so the step is a unary operation over a whole vector.
    One,

    /// Two.
    Two,
}

/// The NEON instruction one packed step becomes.
///
/// Every field is a spelling and not a number, because the operands of a NEON
/// instruction are registers with an *arrangement* after them and the
/// arrangement of the destination is not always the arrangement of the
/// sources: a lengthening shift reads `.8b` and writes `.8h`. Two fields is
/// what lets one lowering write both.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    /// The arrangement the destination register carries.
    pub destination: &'static str,

    /// Whether a lengthening shift of zero is written after the sources.
    ///
    /// `sshll` and `ushll` are the only widening spellings AArch64 has and
    /// both are shifts; a widening by no shift is the shift of zero, and
    /// leaving the operand off is an instruction the assembler refuses.
    pub lengthened: bool,

    /// The mnemonic written before the operands.
    pub mnemonic: &'static str,

    /// Whether the two sources are written in the opposite order to the one
    /// the step names them in.
    ///
    /// AArch64 has `cmgt` and `cmge` and no `cmlt` or `cmle` against a second
    /// register, so a less-than is a greater-than of the operands swapped.
    /// Stating the swap here is what keeps it out of the lowering, where it
    /// would be a comment beside two register names that look the right way
    /// round.
    pub reversed: bool,

    /// The arrangement each source register carries.
    pub source: &'static str,

    /// How many source registers the instruction reads.
    pub sources: Sources,
}

/// Answers one instruction reading two vectors of one arrangement.
const fn binary(mnemonic: &'static str, lanes: &'static str) -> Shape {
    Shape {
        destination: lanes,
        lengthened: false,
        mnemonic,
        reversed: false,
        source: lanes,
        sources: Sources::Two,
    }
}

/// Answers one comparison AArch64 spells only the other way round.
const fn swapped(mnemonic: &'static str, lanes: &'static str) -> Shape {
    Shape {
        reversed: true,
        ..binary(mnemonic, lanes)
    }
}

/// Answers one instruction reading one vector of one arrangement.
const fn unary(mnemonic: &'static str, lanes: &'static str) -> Shape {
    Shape {
        destination: lanes,
        lengthened: false,
        mnemonic,
        reversed: false,
        source: lanes,
        sources: Sources::One,
    }
}

/// Answers one instruction whose destination arrangement is not its source's.
const fn across(
    mnemonic: &'static str,
    destination: &'static str,
    source: &'static str,
) -> Shape {
    Shape {
        destination,
        lengthened: false,
        mnemonic,
        reversed: false,
        source,
        sources: Sources::One,
    }
}

/// Answers one lengthening shift of zero.
const fn lengthened(
    mnemonic: &'static str,
    destination: &'static str,
    source: &'static str,
) -> Shape {
    Shape {
        lengthened: true,
        ..across(mnemonic, destination, source)
    }
}

/// Answers the NEON instruction one packed opcode becomes, and nothing where
/// this machine writes none.
///
/// One table and no arithmetic on the opcode's name. Which arrangement a row
/// means is in the row's name and nowhere else, and a lowering that derived it
/// from the tag would be reading a number the registry never promised carried
/// a lane width.
#[expect(
    clippy::too_many_lines,
    reason = "the registry's packed rows are a table, and a table split \\
              across functions is a table a reader has to reassemble"
)]
pub const fn shape(opcode: Opcode) -> Option<Shape> {
    Some(match opcode {
        Opcode::Vmov => unary("mov", "16b"),
        Opcode::VBand128 | Opcode::VectorAndX128 => binary("and", "16b"),
        Opcode::VBor128 | Opcode::VectorOrX128 => binary("orr", "16b"),
        Opcode::VBxor128 | Opcode::VectorXorX128 => binary("eor", "16b"),
        Opcode::VBnot128 => unary("not", "16b"),

        Opcode::VAddI8x16 => binary("add", "16b"),
        Opcode::VAddI16x8 => binary("add", "8h"),
        Opcode::VAddI32x4 => binary("add", "4s"),
        Opcode::VAddI64x2 => binary("add", "2d"),
        Opcode::VSubI8x16 => binary("sub", "16b"),
        Opcode::VSubI16x8 => binary("sub", "8h"),
        Opcode::VSubI32x4 => binary("sub", "4s"),
        Opcode::VSubI64x2 => binary("sub", "2d"),
        Opcode::VMulI8x16 => binary("mul", "16b"),
        Opcode::VMulI16x8 => binary("mul", "8h"),
        Opcode::VMulI32x4 => binary("mul", "4s"),

        Opcode::VAddI8x16Sat => binary("sqadd", "16b"),
        Opcode::VAddU8x16Sat => binary("uqadd", "16b"),
        Opcode::VAddI16x8Sat => binary("sqadd", "8h"),
        Opcode::VAddU16x8Sat => binary("uqadd", "8h"),
        Opcode::VSubI8x16Sat => binary("sqsub", "16b"),
        Opcode::VSubU8x16Sat => binary("uqsub", "16b"),
        Opcode::VSubI16x8Sat => binary("sqsub", "8h"),
        Opcode::VSubU16x8Sat => binary("uqsub", "8h"),
        Opcode::VQmulrsI16x8 => binary("sqrdmulh", "8h"),

        Opcode::VAddF32x4 => binary("fadd", "4s"),
        Opcode::VAddF64x2 => binary("fadd", "2d"),
        Opcode::Vsubf32x4 => binary("fsub", "4s"),
        Opcode::VSubF64x2 => binary("fsub", "2d"),
        Opcode::Vmulf32x4 => binary("fmul", "4s"),
        Opcode::VMulF64x2 => binary("fmul", "2d"),
        Opcode::Vdivf32x4 => binary("fdiv", "4s"),
        Opcode::VDivF64x2 => binary("fdiv", "2d"),
        Opcode::Vmaximumf32x4 => binary("fmax", "4s"),
        Opcode::Vmaximumf64x2 => binary("fmax", "2d"),
        Opcode::Vminimumf32x4 => binary("fmin", "4s"),
        Opcode::Vminimumf64x2 => binary("fmin", "2d"),

        Opcode::Vmin8x16S => binary("smin", "16b"),
        Opcode::Vmin8x16U => binary("umin", "16b"),
        Opcode::Vmin16x8S => binary("smin", "8h"),
        Opcode::Vmin16x8U => binary("umin", "8h"),
        Opcode::Vmin32x4S => binary("smin", "4s"),
        Opcode::Vmin32x4U => binary("umin", "4s"),
        Opcode::Vmax8x16S => binary("smax", "16b"),
        Opcode::Vmax8x16U => binary("umax", "16b"),
        Opcode::Vmax16x8S => binary("smax", "8h"),
        Opcode::Vmax16x8U => binary("umax", "8h"),
        Opcode::Vmax32x4S => binary("smax", "4s"),
        Opcode::Vmax32x4U => binary("umax", "4s"),
        Opcode::Vavground8x16 => binary("urhadd", "16b"),
        Opcode::Vavground16x8 => binary("urhadd", "8h"),

        Opcode::Veq8x16 | Opcode::VectorCompareEq8X128 => binary("cmeq", "16b"),
        Opcode::Veq16x8 => binary("cmeq", "8h"),
        Opcode::Veq32x4 => binary("cmeq", "4s"),
        Opcode::Veq64x2 => binary("cmeq", "2d"),
        Opcode::Vslt8x16 | Opcode::VectorCompareSlt8X128 => {
            swapped("cmgt", "16b")
        }
        Opcode::Vslt16x8 => swapped("cmgt", "8h"),
        Opcode::Vslt32x4 => swapped("cmgt", "4s"),
        Opcode::Vslt64x2 => swapped("cmgt", "2d"),
        Opcode::Vslteq8x16 | Opcode::VectorCompareSlteq8X128 => {
            swapped("cmge", "16b")
        }
        Opcode::Vslteq16x8 => swapped("cmge", "8h"),
        Opcode::Vslteq32x4 => swapped("cmge", "4s"),
        Opcode::Vslteq64x2 => swapped("cmge", "2d"),
        Opcode::Vult8x16 | Opcode::VectorCompareUlt8X128 => {
            swapped("cmhi", "16b")
        }
        Opcode::Vult16x8 => swapped("cmhi", "8h"),
        Opcode::Vult32x4 => swapped("cmhi", "4s"),
        Opcode::Vult64x2 => swapped("cmhi", "2d"),
        Opcode::Vulteq8x16 | Opcode::VectorCompareUlteq8X128 => {
            swapped("cmhs", "16b")
        }
        Opcode::Vulteq16x8 => swapped("cmhs", "8h"),
        Opcode::Vulteq32x4 => swapped("cmhs", "4s"),
        Opcode::Vulteq64x2 => swapped("cmhs", "2d"),

        Opcode::VeqF32x4 => binary("fcmeq", "4s"),
        Opcode::VeqF64x2 => binary("fcmeq", "2d"),
        Opcode::VltF32x4 => swapped("fcmgt", "4s"),
        Opcode::VltF64x2 => swapped("fcmgt", "2d"),
        Opcode::VlteqF32x4 => swapped("fcmge", "4s"),
        Opcode::VlteqF64x2 => swapped("fcmge", "2d"),

        Opcode::Vneg8x16 => unary("neg", "16b"),
        Opcode::Vneg16x8 => unary("neg", "8h"),
        Opcode::Vneg32x4 => unary("neg", "4s"),
        Opcode::Vneg64x2 => unary("neg", "2d"),
        Opcode::Vnegf32x4 => unary("fneg", "4s"),
        Opcode::VnegF64x2 => unary("fneg", "2d"),
        Opcode::Vabs8x16 => unary("abs", "16b"),
        Opcode::Vabs16x8 => unary("abs", "8h"),
        Opcode::Vabs32x4 => unary("abs", "4s"),
        Opcode::Vabs64x2 => unary("abs", "2d"),
        Opcode::Vabsf32x4 => unary("fabs", "4s"),
        Opcode::Vabsf64x2 => unary("fabs", "2d"),
        Opcode::VPopcnt8x16 => unary("cnt", "16b"),
        Opcode::Vsqrt32x4 => unary("fsqrt", "4s"),
        Opcode::Vsqrt64x2 => unary("fsqrt", "2d"),
        Opcode::Vtrunc32x4 => unary("frintz", "4s"),
        Opcode::Vtrunc64x2 => unary("frintz", "2d"),
        Opcode::Vfloor32x4 => unary("frintm", "4s"),
        Opcode::Vfloor64x2 => unary("frintm", "2d"),
        Opcode::Vceil32x4 => unary("frintp", "4s"),
        Opcode::Vceil64x2 => unary("frintp", "2d"),
        Opcode::Vnearest32x4 => unary("frintn", "4s"),
        Opcode::Vnearest64x2 => unary("frintn", "2d"),

        Opcode::VF32x4FromI32x4S => unary("scvtf", "4s"),
        Opcode::VF32x4FromI32x4U => unary("ucvtf", "4s"),
        Opcode::VF64x2FromI64x2S => unary("scvtf", "2d"),
        Opcode::VF64x2FromI64x2U => unary("ucvtf", "2d"),
        Opcode::VI32x4FromF32x4S => unary("fcvtzs", "4s"),
        Opcode::VI32x4FromF32x4U => unary("fcvtzu", "4s"),
        Opcode::VI64x2FromF64x2S => unary("fcvtzs", "2d"),
        Opcode::VI64x2FromF64x2U => unary("fcvtzu", "2d"),

        Opcode::VFpromoteLow => across("fcvtl", "2d", "2s"),
        Opcode::VFdemote => across("fcvtn", "2s", "2d"),
        Opcode::VAddpairwiseI16x8S => across("saddlp", "8h", "16b"),
        Opcode::VAddpairwiseI32x4S => across("saddlp", "4s", "8h"),

        Opcode::VWidenLow8x16S => lengthened("sshll", "8h", "8b"),
        Opcode::VWidenLow8x16U => lengthened("ushll", "8h", "8b"),
        Opcode::VWidenLow16x8S => lengthened("sshll", "4s", "4h"),
        Opcode::VWidenLow16x8U => lengthened("ushll", "4s", "4h"),
        Opcode::VWidenLow32x4S => lengthened("sshll", "2d", "2s"),
        Opcode::VWidenLow32x4U => lengthened("ushll", "2d", "2s"),
        Opcode::VWidenHigh8x16S => lengthened("sshll2", "8h", "16b"),
        Opcode::VWidenHigh8x16U => lengthened("ushll2", "8h", "16b"),
        Opcode::VWidenHigh16x8S => lengthened("sshll2", "4s", "8h"),
        Opcode::VWidenHigh16x8U => lengthened("ushll2", "4s", "8h"),
        Opcode::VWidenHigh32x4S => lengthened("sshll2", "2d", "4s"),
        Opcode::VWidenHigh32x4U => lengthened("ushll2", "2d", "4s"),

        _ => return None,
    })
}

/// Answers whether this machine writes the packed step one opcode names.
#[inline]
pub const fn spells(opcode: Opcode) -> bool {
    shape(opcode).is_some()
}

/// Answers how the file is divided, and nothing where the packed bank is
/// absent.
///
/// The pair is the floating bank's width and the number the packed bank's
/// first register takes, which is the same number: the floating bank stands
/// below the division and the packed bank above it. Answered as one value so
/// no caller can read one of the two and derive the other differently.
///
/// A division of zero or one past the file meets a refusal and never a clamp:
/// it is a policy a caller states, and answering the nearest legal division
/// leaves a guest holding registers nothing gave it.
pub fn division(options: &DpuMachineOptions) -> Result<Option<u8>> {
    let Some(packed) = options.vector_registers else {
        return Ok(None);
    };
    if packed == 0 {
        bail!(
            InvalidInput,
            "a packed bank of no registers is a bank this machine does not \
             hold, which is what leaving `vector_registers` unset says; a \
             width of zero says it twice and differently"
        )
    }
    let Some(division) = FLOAT_REGISTERS.checked_sub(packed) else {
        bail!(
            InvalidInput,
            "a packed bank of {packed} registers is wider than the \
             {FLOAT_REGISTERS} this part's file holds"
        )
    };
    if division == 0 {
        bail!(
            InvalidInput,
            "a packed bank of {packed} registers leaves the floating bank \
             none of the {FLOAT_REGISTERS} this part's file holds"
        )
    }
    Ok(Some(division))
}

/// Answers how many registers the floating bank holds under one policy.
#[inline]
pub fn floating_registers(options: &DpuMachineOptions) -> Result<u8> {
    Ok(division(options)?.unwrap_or(FLOAT_REGISTERS))
}

/// Answers the part's register one bank-local packed register is.
///
/// The one place the division is added, so a register past the bank is
/// refused here and never assembled onto a register the floating bank owns.
pub fn admits(register: u8, options: &DpuMachineOptions) -> Result<u8> {
    let Some(base) = division(options)? else {
        bail!(
            Unsupported,
            "v{register} names the packed bank, and this machine holds none \
             of it: `v0`-`v31` are the same registers its floating bank is \
             the `s` and `d` views of, so a packed bank stands only where a \
             caller says how many of the {FLOAT_REGISTERS} it takes"
        )
    };
    let Some(width) = FLOAT_REGISTERS.checked_sub(base) else {
        bail!(InvalidData, "the division stands past the file")
    };
    if register >= width {
        bail!(
            InvalidInput,
            "v{register} is past the {width} registers this machine's packed \
             bank holds, which is what {FLOAT_REGISTERS} leaves above a \
             floating bank of {base}"
        )
    }
    let Some(named) = base.checked_add(register) else {
        bail!(InvalidData, "a packed register outran the file")
    };
    Ok(named)
}

/// Refuses a packed opcode this machine writes none of, by name.
pub fn refuse(opcode: Opcode) -> Result<()> {
    match opcode {
        Opcode::Vconst128 => bail!(
            Unsupported,
            "{opcode:?} places a hundred and twenty-eight bits, and NEON's \
             `movi` carries one replicated byte or one shifted halfword; the \
             rest needs a literal in the text and a `ldr q` reaching it, and \
             a selection is handed one step and no place to put a literal"
        ),
        Opcode::VMulI64x2 => bail!(
            Unsupported,
            "{opcode:?} multiplies sixty-four-bit lanes and NEON's `mul` \
             stops at `.4s`; writing the narrower arrangement would answer \
             for four lanes a guest asked about two of"
        ),
        Opcode::Vnarrow16x8S
        | Opcode::Vnarrow16x8U
        | Opcode::Vnarrow32x4S
        | Opcode::Vnarrow32x4U
        | Opcode::Vnarrow64x2S
        | Opcode::Vnarrow64x2U
        | Opcode::Vunarrow64x2U => bail!(
            Unsupported,
            "{opcode:?} reads two whole vectors into one, which AArch64 \
             spells as `sqxtn` into the low half and `sqxtn2` into the high \
             half of one destination, the second reading what the first \
             writes; whether that destination aliases either source is a \
             thing a lowering handed one step cannot see"
        ),
        Opcode::VBitselect128 | Opcode::Vfma32x4 | Opcode::Vfma64x2 => bail!(
            Unsupported,
            "{opcode:?} reads four vectors and writes its answer into one it \
             also reads, so a lowering has to copy first, and which register \
             is free to copy into is the walk's question and not a step's"
        ),
        Opcode::VShuffle
        | Opcode::VectorShuffle8X128
        | Opcode::VectorShuffle8X256
        | Opcode::VectorShuffle8X512 => bail!(
            Unsupported,
            "{opcode:?} reads a lane order this machine is handed no room to \
             write; `tbl` reads its order out of a register and the step \
             carries an immediate one"
        ),
        Opcode::Vswizzlei8x16
        | Opcode::VectorSwizzle8X128
        | Opcode::VectorSwizzle8X256
        | Opcode::VectorSwizzle8X512 => bail!(
            Unsupported,
            "{opcode:?} is `tbl` over a register list, whose braces this \
             lowering's operand shape has no spelling for"
        ),
        Opcode::VectorCompareEq8X256
        | Opcode::VectorAndX256
        | Opcode::VectorOrX256
        | Opcode::VectorCompareEq8X512
        | Opcode::VectorAndX512
        | Opcode::VectorOrX512 => bail!(
            Unsupported,
            "{opcode:?} names a register wider than the hundred and \
             twenty-eight bits this part's file holds"
        ),
        opcode => bail!(
            Unsupported,
            "{opcode:?} names the packed bank and this machine writes no \
             NEON spelling of it"
        ),
    }
}

/// Writes one packed register, by the number the part gives it.
fn packed(sink: &mut Sink<'_>, lanes: &str, register: u8) -> Result<()> {
    sink.text("v")?;
    sink.decimal(u64::from(register))?;
    sink.text(".")?;
    sink.text(lanes)
}

/// Writes the instruction one packed step becomes.
///
/// `registers` are the step's own slots in schema order and are bank-local;
/// every one of them passes [`admits`] here, so nothing downstream holds a
/// number that has not been divided.
pub fn lower(
    sink: &mut Sink<'_>,
    shape: Shape,
    registers: [u8; 3],
    options: &DpuMachineOptions,
) -> Result<()> {
    let [into, left, right] = registers;
    let into = admits(into, options)?;
    let left = admits(left, options)?;
    sink.indent(BODY)?;
    sink.text(shape.mnemonic)?;
    sink.text(" ")?;
    packed(sink, shape.destination, into)?;
    sink.text(", ")?;
    match shape.sources {
        Sources::One => packed(sink, shape.source, left)?,
        Sources::Two => {
            let right = admits(right, options)?;
            let (first, second) = if shape.reversed {
                (right, left)
            } else {
                (left, right)
            };
            packed(sink, shape.source, first)?;
            sink.text(", ")?;
            packed(sink, shape.source, second)?;
        }
    }
    if shape.lengthened {
        sink.text(", #0")?;
    }
    sink.newline()
}
