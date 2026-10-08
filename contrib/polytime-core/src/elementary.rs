//! The one meaning of PolyASM's elementary rows.
//!
//! The ISO C `<math.h>` functions and the narrow float formats are rows of
//! the registry, and every machine answers them through this module: the
//! interpreter calls it directly, and the emitted libraries enter it through
//! the host symbols `polytime-machine-host` publishes. One implementation
//! behind every lane is what makes an image answer the same bits on each of
//! them, so a lifted region, a captured call and a device stage all compare
//! bit for bit.
//!
//! A register holds a value as a word: a binary32 value in its low half with
//! the high half clear, a binary64 value in the whole word, and a narrow
//! format's bits in the low bits of an integer word. Every function here
//! takes and answers words in exactly that shape.
//!
//! The transcendental functions are the `libm` crate's, which is the C
//! library's algorithms written in Rust and identical on every host. The
//! narrow formats round to nearest with ties to even and treat overflow and
//! NaN the way PyTorch's `c10` conversions do, so a guest converted from a
//! PyTorch graph keeps the reference's bits.

pub use crate::consts::elementary::ROWS;
use ::polyasm_format::executable::Opcode;
use ::wasm_direct_core::math::kernel::{
    e4m3_to_single, half_to_single, single_to_brain, single_to_e4m3,
    single_to_e5m2, single_to_half,
};

/// How many operands one elementary row reads.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Arity {
    /// One operand register.
    Unary,
    /// Two operand registers, left then right.
    Binary,
}

/// Answers how many operands an elementary row reads, and nothing for every
/// other row.
#[inline]
#[must_use]
pub const fn arity(opcode: Opcode) -> Option<Arity> {
    match opcode {
        Opcode::Fexp64
        | Opcode::Flog32
        | Opcode::Flog64
        | Opcode::Fsin32
        | Opcode::Fsin64
        | Opcode::Fcos32
        | Opcode::Fcos64
        | Opcode::Ftanh32
        | Opcode::Ftanh64
        | Opcode::Ferf32
        | Opcode::Ferf64
        | Opcode::Fround32
        | Opcode::Fround64
        | Opcode::F32FromF16
        | Opcode::F16FromF32
        | Opcode::F32FromBf16
        | Opcode::Bf16FromF32
        | Opcode::F32FromF8E4m3
        | Opcode::F8E4m3FromF32
        | Opcode::F32FromF8E5m2
        | Opcode::F8E5m2FromF32 => Some(Arity::Unary),
        Opcode::Fpow32 | Opcode::Fpow64 => Some(Arity::Binary),
        _ => None,
    }
}

/// The binary32 value a word holds in its low half.
#[inline]
#[allow(
    clippy::as_conversions,
    reason = "the cast keeps the low half of the word, which is where a \
              binary32 value lives"
)]
fn narrow(word: u64) -> f32 {
    f32::from_bits(word as u32)
}

/// The word a binary32 value is held in.
#[inline]
fn narrowed(value: f32) -> u64 {
    u64::from(value.to_bits())
}

/// Answers one single-operand elementary row on one operand word, and
/// nothing for a row that is not one.
#[must_use]
#[allow(
    clippy::as_conversions,
    reason = "each cast keeps the low bits of the word, which is where a \
              narrow format's bits live"
)]
pub fn unary(opcode: Opcode, word: u64) -> Option<u64> {
    let wide = f64::from_bits(word);
    Some(match opcode {
        Opcode::Fexp64 => ::libm::exp(wide).to_bits(),
        Opcode::Flog32 => narrowed(::libm::logf(narrow(word))),
        Opcode::Flog64 => ::libm::log(wide).to_bits(),
        Opcode::Fsin32 => narrowed(::libm::sinf(narrow(word))),
        Opcode::Fsin64 => ::libm::sin(wide).to_bits(),
        Opcode::Fcos32 => narrowed(::libm::cosf(narrow(word))),
        Opcode::Fcos64 => ::libm::cos(wide).to_bits(),
        Opcode::Ftanh32 => narrowed(::libm::tanhf(narrow(word))),
        Opcode::Ftanh64 => ::libm::tanh(wide).to_bits(),
        Opcode::Ferf32 => narrowed(::libm::erff(narrow(word))),
        Opcode::Ferf64 => ::libm::erf(wide).to_bits(),
        Opcode::Fround32 => narrowed(::libm::roundf(narrow(word))),
        Opcode::Fround64 => ::libm::round(wide).to_bits(),
        Opcode::F32FromF16 => narrowed(half_to_single(word as u16)),
        Opcode::F16FromF32 => u64::from(single_to_half(narrow(word))),
        Opcode::F32FromBf16 => u64::from(u32::from(word as u16) << 16),
        Opcode::Bf16FromF32 => u64::from(single_to_brain(narrow(word))),
        Opcode::F32FromF8E4m3 => narrowed(e4m3_to_single(word as u8)),
        Opcode::F8E4m3FromF32 => u64::from(single_to_e4m3(narrow(word))),
        Opcode::F32FromF8E5m2 => {
            narrowed(half_to_single(u16::from(word as u8) << 8))
        }
        Opcode::F8E5m2FromF32 => u64::from(single_to_e5m2(narrow(word))),
        _ => return None,
    })
}

/// Answers one two-operand elementary row on its operand words, and nothing
/// for a row that is not one.
#[must_use]
pub fn binary(opcode: Opcode, left: u64, right: u64) -> Option<u64> {
    Some(match opcode {
        Opcode::Fpow32 => narrowed(::libm::powf(narrow(left), narrow(right))),
        Opcode::Fpow64 => {
            ::libm::pow(f64::from_bits(left), f64::from_bits(right)).to_bits()
        }
        _ => return None,
    })
}
