//! What a packed step becomes on a data-path unit.
//!
//! The unit is an AArch64 core with NEON, and NEON spells most of the packed
//! rows the registry carries as one instruction. What decides which of them
//! this machine writes is the register file: `v0` through `v31` are the
//! whole of the part's vector file, that [`crate::float`] spells the floating
//! bank as the `s` and `d` views of exactly those registers, and that PolyASM
//! declares [`::polyasm_format::bank::Bank::Float`] and
//! [`::polyasm_format::bank::Bank::Vector`] as two banks a guest indexes from
//! its own zero. A machine writing both onto one physical file has to divide
//! it, and [`::polytime_core::capability::Banks::vector_over_floating`] is
//! the one place a division is said.
//!
//! # The division is a policy rather than a derivation
//!
//! [`DpuMachineOptions::vector_registers`] says how many of the thirty-two the
//! packed bank takes, and the floating bank takes the rest. It is an
//! `Option` rather than a count with a reserved zero: a machine asked for no
//! packed registers holds none of that bank, which is a different answer from
//! holding a bank of width zero, and only the first of the two is spelled here.
//!
//! Absent, the whole file is the floating bank and every packed step ends
//! with an error, which keeps the option free for a guest that names no
//! packed step.
//!
//! # Which register a packed step reaches
//!
//! The floating bank keeps the low registers, because [`crate::float`]'s `s`
//! and `d` spellings name them directly. The packed bank stands above it, so
//! bank-local `v3` under a division at sixteen is the part's `v19`.
//! [`admits`] is the one place that addition happens, so a step naming a
//! register past the bank meets an error carrying the bank's own width, and
//! zero assemblies onto a register the floating bank owns.
//!
//! # What ends with an error, and why each one is
//!
//! * A packed constant. NEON's `movi` carries one byte replicated or one
//!   shifted halfword, and a general hundred-and-twenty-eight-bit value needs a
//!   literal in the text and a `ldr q` reaching it. A selection is handed one
//!   step and no place to put a literal, so the constant ends with an error
//!   rather than becoming the nearest `movi` it fits.
//! * A sixty-four-bit lane multiply. NEON's `mul` stops at `.4s`; there is no
//!   `mul v.2d`. It ends with an error that names it rather than becoming the
//!   narrower arrangement.
//! * The narrowing rows. Each of them reads two whole vectors and writes one,
//!   which AArch64 spells as `sqxtn` into the low half and `sqxtn2` into the
//!   high half of the same destination, and the second of those reads what the
//!   first writes. That is two instructions whose order matters against a
//!   destination that aliases either source at times, and a selection lowering
//!   one step at a time sees one step and misses whether it does.
//! * A select and a fused multiply-add. Both read four vectors and both write
//!   their answer into a register they also read, so a lowering has to copy
//!   first, and which register is free to copy into is the walk's question.

use polyasm_format::executable::Opcode;
use polytime_core::Result;
use wasm_direct_core::error::bail;

use crate::{
    consts::{BODY, FLOAT_REGISTERS},
    options::DpuMachineOptions,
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
/// Every field is a spelling rather than a number, because the operands of a
/// NEON instruction are registers with an *arrangement* after them and the
/// arrangement of the destination differs at times from the arrangement of
/// the sources: a lengthening shift reads `.8b` and writes `.8h`. Two fields is
/// what lets one lowering write both.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Shape {
    /// The arrangement the destination register carries.
    pub destination: &'static str,

    /// Whether a lengthening shift of zero is written after the sources.
    ///
    /// `sshll` and `ushll` are the only widening spellings AArch64 has and
    /// both are shifts; a widening by no shift is the shift of zero, and
    /// leaving the operand off is an instruction the assembler stops at.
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

/// Answers the NEON instruction one packed opcode becomes, and nothing where
/// this machine writes none.
///
/// One table and no arithmetic on the opcode's name. Which arrangement a row
/// means is in the row's name and nowhere else, and a lowering that derived it
/// from the tag would be reading a number the registry keeps free of any lane
/// width.
#[allow(
    clippy::too_many_lines,
    reason = "the registry's packed rows are a table, and a table split \\
              across functions is a table a reader has to reassemble"
)]
pub const fn shape(opcode: Opcode) -> Option<Shape> {
    Some(match opcode {
        Opcode::Vmov => unary("mov", "16b"),
        Opcode::VectorAndX128 => binary("and", "16b"),
        Opcode::VectorOrX128 => binary("orr", "16b"),
        Opcode::VectorXorX128 => binary("eor", "16b"),
        Opcode::VectorCompareEq8X128 => binary("cmeq", "16b"),
        Opcode::VectorCompareSlt8X128 => swapped("cmgt", "16b"),
        Opcode::VectorCompareSlteq8X128 => swapped("cmge", "16b"),
        Opcode::VectorCompareUlt8X128 => swapped("cmhi", "16b"),
        Opcode::VectorCompareUlteq8X128 => swapped("cmhs", "16b"),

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
/// every caller reads the two together and derives neither from the other.
///
/// A division of zero or one past the file meets an error rather than a clamp:
/// it is a policy a caller states, and answering the nearest legal division
/// leaves a guest holding registers nothing gave it.
pub fn division(options: &DpuMachineOptions) -> Result<Option<u8>> {
    let Some(packed) = options.vector_registers else {
        return Ok(None);
    };
    if packed == 0 {
        bail!(
            InvalidInput,
            "a packed bank of no registers is a bank this machine leaves \
             out, which is what leaving `vector_registers` unset says; a \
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
/// The one place the division is added, so a register past the bank ends
/// with an error here before it lands on a register the floating bank owns.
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

/// Stops with an error that names a packed opcode this machine leaves
/// unwritten.
pub fn unsupported(opcode: Opcode) -> Result<()> {
    match opcode {
        Opcode::Vconst128 => bail!(
            Unsupported,
            "{opcode:?} places a hundred and twenty-eight bits, and NEON's \
             `movi` carries one replicated byte or one shifted halfword; the \
             rest needs a literal in the text and a `ldr q` reaching it, and \
             a selection is handed one step and no place to put a literal"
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
        Opcode::VectorSwizzle8X128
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
/// number that skipped the division.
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
