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

use ::polyasm_format::executable::Opcode;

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

/// Every elementary row, in registry order.
pub const ROWS: [Opcode; 23] = [
    Opcode::Fexp64,
    Opcode::Flog32,
    Opcode::Flog64,
    Opcode::Fsin32,
    Opcode::Fsin64,
    Opcode::Fcos32,
    Opcode::Fcos64,
    Opcode::Ftanh32,
    Opcode::Ftanh64,
    Opcode::Ferf32,
    Opcode::Ferf64,
    Opcode::Fround32,
    Opcode::Fround64,
    Opcode::Fpow32,
    Opcode::Fpow64,
    Opcode::F32FromF16,
    Opcode::F16FromF32,
    Opcode::F32FromBf16,
    Opcode::Bf16FromF32,
    Opcode::F32FromF8E4m3,
    Opcode::F8E4m3FromF32,
    Opcode::F32FromF8E5m2,
    Opcode::F8E5m2FromF32,
];

/// The binary32 value a word holds in its low half.
#[inline]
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

/// Widens IEEE binary16 bits exactly.
#[must_use]
pub fn half_to_single(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exponent = u32::from((bits >> 10) & 0x1f);
    let mantissa = u32::from(bits & 0x03ff);
    let magnitude = match (exponent, mantissa) {
        (0, 0) => 0,
        (0, _) => {
            // A subnormal: normalise the mantissa into the implicit bit.
            let shift = mantissa.leading_zeros() - 21;
            let normal = (mantissa << shift) & 0x03ff;
            ((113 - shift) << 23) | (normal << 13)
        }
        (0x1f, 0) => 0x7f80_0000,
        (0x1f, _) => 0x7f80_0000 | (mantissa << 13),
        _ => ((exponent + 112) << 23) | (mantissa << 13),
    };
    f32::from_bits(sign | magnitude)
}

/// Narrows to IEEE binary16 bits, to nearest with ties to even.
#[must_use]
pub fn single_to_half(value: f32) -> u16 {
    let bits = value.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let magnitude = bits & 0x7fff_ffff;
    if magnitude > 0x7f80_0000 {
        return sign | 0x7e00;
    }
    if magnitude >= 0x4780_0000 {
        return sign | 0x7c00;
    }
    if magnitude < 0x3880_0000 {
        // Below the smallest normal: one addition of 0.5 rounds the value
        // onto the subnormal grid with ties to even.
        let rounded = f32::from_bits(magnitude) + 0.5;
        return sign | (rounded.to_bits() - 0x3f00_0000) as u16;
    }
    let odd = (magnitude >> 13) & 1;
    let biased = magnitude
        .wrapping_add(((15_u32.wrapping_sub(127)) << 23).wrapping_add(0xfff))
        .wrapping_add(odd);
    sign | (biased >> 13) as u16
}

/// Narrows to bfloat16 bits, to nearest with ties to even; every NaN answers
/// the one quiet NaN `0x7fc0`.
#[must_use]
pub fn single_to_brain(value: f32) -> u16 {
    if value.is_nan() {
        return 0x7fc0;
    }
    let bits = value.to_bits();
    let bias = ((bits >> 16) & 1) + 0x7fff;
    (bits.wrapping_add(bias) >> 16) as u16
}

/// Widens float8 E4M3FN bits exactly: no infinity, and `S.1111.111` is NaN.
#[must_use]
pub fn e4m3_to_single(bits: u8) -> f32 {
    let sign = u32::from(bits & 0x80) << 24;
    let exponent = u32::from((bits >> 3) & 0x0f);
    let mantissa = u32::from(bits & 0x07);
    let magnitude = match (exponent, mantissa) {
        (0x0f, 0x07) => 0x7ff0_0000,
        (0, 0) => 0,
        (0, _) => {
            let shift = mantissa.leading_zeros() - 28;
            let normal = (mantissa << shift) & 0x07;
            ((121 - shift) << 23) | (normal << 20)
        }
        _ => ((exponent + 120) << 23) | (mantissa << 20),
    };
    f32::from_bits(sign | magnitude)
}

/// Narrows to float8 E4M3FN bits, to nearest with ties to even; a magnitude
/// at or above 480 and every NaN answer NaN.
#[must_use]
pub fn single_to_e4m3(value: f32) -> u8 {
    let bits = value.to_bits();
    let sign = ((bits >> 24) & 0x80) as u8;
    let magnitude = bits & 0x7fff_ffff;
    let answer = if magnitude >= 1087 << 20 {
        0x7f
    } else if magnitude < 121 << 23 {
        let denormal = f32::from_bits(141 << 23);
        let rounded = (f32::from_bits(magnitude) + denormal).to_bits();
        rounded.wrapping_sub(141 << 23) as u8
    } else {
        let odd = (magnitude >> 20) & 1;
        let biased = magnitude
            .wrapping_add((7_u32.wrapping_sub(127) << 23).wrapping_add(0x7_ffff))
            .wrapping_add(odd);
        (biased >> 20) as u8
    };
    answer | sign
}

/// Narrows to float8 E5M2 bits, to nearest with ties to even; overflow
/// answers infinity and NaN answers NaN.
#[must_use]
pub fn single_to_e5m2(value: f32) -> u8 {
    let bits = value.to_bits();
    let sign = ((bits >> 24) & 0x80) as u8;
    let magnitude = bits & 0x7fff_ffff;
    let answer = if magnitude >= 143 << 23 {
        if magnitude > 0x7f80_0000 { 0x7f } else { 0x7c }
    } else if magnitude < 113 << 23 {
        let denormal = f32::from_bits(134 << 23);
        let rounded = (f32::from_bits(magnitude) + denormal).to_bits();
        rounded.wrapping_sub(134 << 23) as u8
    } else {
        let odd = (magnitude >> 21) & 1;
        let biased = magnitude
            .wrapping_add((15_u32.wrapping_sub(127) << 23).wrapping_add(0xf_ffff))
            .wrapping_add(odd);
        (biased >> 21) as u8
    };
    answer | sign
}
