//! Number formats and the conversions a guest spells out in bit arithmetic.
//!
//! [`FORMATS`] describes every format by its fields: sign, exponent and
//! mantissa widths, bias, whether it has infinities, how it spells NaN, and
//! the block scale a micro-scaled format carries. [`encode`] and [`decode`]
//! read any of them generically, rounding to nearest with ties to even.
//!
//! [`recognize`] reads one scalar cone of a lifted record — a value computed
//! from a single input by pure operations — as a conversion when it answers
//! what a descriptor pair answers: exhaustively for an input of 16 bits or
//! fewer, and over probes at every exponent, at every rounding boundary of
//! the narrow format and at the special values for a binary32 input.

use std::collections::{BTreeMap, BTreeSet};

pub use crate::consts::lift::format::FORMATS;
use crate::lift::ir::{Node, Region, V, Wide};

/// How a format spells NaN.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NanForm {
    /// The all-ones exponent with a nonzero mantissa.
    Ieee,
    /// Only the all-ones pattern below the sign (E4M3FN).
    AllOnes,
    /// No NaN at all.
    Absent,
}

/// The scale one block of a micro-scaled format shares.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub elements: u32,
    pub scale: &'static str,
}

/// One number format.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Format {
    pub name: &'static str,
    pub bits: u8,
    /// Zero for an integer format.
    pub exponent: u8,
    pub mantissa: u8,
    pub bias: i32,
    pub signed: bool,
    pub infinity: bool,
    pub nan: NanForm,
    pub block: Option<Block>,
}

pub(crate) const fn float(
    name: &'static str,
    exponent: u8,
    mantissa: u8,
    infinity: bool,
    nan: NanForm,
    block: Option<Block>,
) -> Format {
    Format {
        name,
        bits: 1 + exponent + mantissa,
        exponent,
        mantissa,
        bias: (1 << (exponent - 1)) - 1,
        signed: true,
        infinity,
        nan,
        block,
    }
}

pub(crate) const fn integer(
    name: &'static str,
    bits: u8,
    signed: bool,
    block: Option<Block>,
) -> Format {
    Format {
        name,
        bits,
        exponent: 0,
        mantissa: 0,
        bias: 0,
        signed,
        infinity: false,
        nan: NanForm::Absent,
        block,
    }
}

pub fn format(name: &str) -> Option<&'static Format> {
    FORMATS.iter().find(|format| format.name == name)
}

/// How a narrowing answers a NaN.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Nan {
    /// One fixed pattern, the sign kept.
    Canonical(u64),
    /// The source payload's top bits, made quiet.
    Quieted,
}

/// What a narrowing answers past the largest finite value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Overflow {
    /// The format's infinity.
    Infinity,
    /// The largest finite value.
    Saturate,
    /// The format's NaN.
    Nan,
}

/// One conversion between two formats.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Convert {
    pub from: &'static str,
    pub to: &'static str,
    /// Where the destination is narrower, how a NaN lands.
    pub nan: Option<Nan>,
    /// Where the destination is narrower, what overflow answers.
    pub overflow: Option<Overflow>,
}

/// The value of one floating format's bits, exactly, as binary64.
pub fn decode(format: &Format, bits: u64) -> f64 {
    let width = u32::from(format.bits);
    let mask = if width >= 64 {
        u64::MAX
    } else {
        (1 << width) - 1
    };
    let bits = bits & mask;
    if format.exponent == 0 {
        let negative = format.signed && bits >> (width - 1) & 1 == 1;
        return if negative {
            bits as f64 - (1_u64 << width) as f64
        } else {
            bits as f64
        };
    }
    if format.name == "f64" {
        return f64::from_bits(bits);
    }
    let mantissa_bits = u32::from(format.mantissa);
    let exponent_bits = u32::from(format.exponent);
    let negative = format.signed && bits >> (width - 1) & 1 == 1;
    let exponent =
        ((bits >> mantissa_bits) & ((1 << exponent_bits) - 1)) as i64;
    let mantissa = bits & ((1 << mantissa_bits) - 1);
    let top = (1_i64 << exponent_bits) - 1;
    let magnitude = if exponent == top && format.infinity {
        if mantissa == 0 {
            f64::INFINITY
        } else {
            f64::NAN
        }
    } else if format.nan == NanForm::AllOnes
        && exponent == top
        && mantissa == (1 << mantissa_bits) - 1
    {
        f64::NAN
    } else if exponent == 0 && format.mantissa > 0 {
        mantissa as f64 * 2_f64.powi(1 - format.bias - mantissa_bits as i32)
    } else {
        (1.0 + mantissa as f64 / (1_u64 << mantissa_bits) as f64)
            * 2_f64.powi(exponent as i32 - format.bias)
    };
    if negative { -magnitude } else { magnitude }
}

/// The bits of `value` in a floating format, to nearest with ties to even;
/// past the largest finite value an infinity where the format has one and
/// the largest finite value where it has none.
pub fn encode(
    format: &Format,
    value: f64,
    nan: Nan,
    nan_source: u64,
    overflow: Overflow,
) -> u64 {
    let mantissa_bits = u32::from(format.mantissa);
    let exponent_bits = u32::from(format.exponent);
    let sign = if value.is_sign_negative() && format.signed {
        1_u64 << (format.bits - 1)
    } else {
        0
    };
    let all_ones = (1_u64 << (format.bits - u8::from(format.signed))) - 1;
    if value.is_nan() {
        // A NaN keeps the sign of its binary32 source.
        let sign = if format.signed && nan_source >> 31 & 1 == 1 {
            1_u64 << (format.bits - 1)
        } else {
            0
        };
        return match nan {
            Nan::Canonical(bits) => bits,
            Nan::Quieted if format.nan == NanForm::AllOnes => sign | all_ones,
            Nan::Quieted => {
                // The top payload bits of a binary32 source, quiet.
                let shift = 23 - mantissa_bits;
                let payload = (nan_source & 0x7f_ffff) >> shift;
                sign | (((1 << exponent_bits) - 1) << mantissa_bits)
                    | payload
                    | (1 << (mantissa_bits - 1))
            }
        };
    }
    let magnitude = value.abs();
    let top = (1_u64 << exponent_bits) - 1;
    let largest_exponent = if format.infinity { top - 1 } else { top };
    let largest_mantissa = if format.nan == NanForm::AllOnes && !format.infinity
    {
        (1 << mantissa_bits) - 2
    } else {
        (1 << mantissa_bits) - 1
    };
    let largest = decode(
        format,
        (largest_exponent << mantissa_bits) | largest_mantissa,
    );
    // Scale onto the grid of the narrow format and round there.
    let smallest_exponent = 1 - format.bias;
    let exponent = if magnitude == 0.0 {
        smallest_exponent
    } else {
        (magnitude.log2().floor() as i32).max(smallest_exponent)
    };
    let quantum = 2_f64.powi(exponent - mantissa_bits as i32);
    let scaled = magnitude / quantum;
    let rounded = scaled.round_ties_even() * quantum;
    if rounded > largest || magnitude.is_infinite() {
        return match overflow {
            Overflow::Infinity if format.infinity => {
                sign | (top << mantissa_bits)
            }
            Overflow::Nan if format.nan == NanForm::AllOnes => sign | all_ones,
            _ => sign | (largest_exponent << mantissa_bits) | largest_mantissa,
        };
    }
    if rounded == 0.0 {
        return sign;
    }
    let exponent = rounded.log2().floor() as i32;
    if exponent < smallest_exponent {
        return sign
            | (rounded / 2_f64.powi(smallest_exponent - mantissa_bits as i32))
                as u64;
    }
    let field = (exponent + format.bias) as u64;
    let mantissa = ((rounded / 2_f64.powi(exponent) - 1.0)
        * (1_u64 << mantissa_bits) as f64) as u64;
    sign | (field << mantissa_bits) | mantissa
}

/// The value of one node of a region with its only input set to `input`.
fn cone(
    region: &Region,
    value: V,
    leaf: V,
    input: u128,
    memo: &mut BTreeMap<V, u128>,
) -> Option<u128> {
    if value == leaf {
        return Some(input);
    }
    if let Some(&known) = memo.get(&value) {
        return Some(known);
    }
    let answer = match region.node(value) {
        Node::Const(constant) => constant,
        Node::Un(op, a) => {
            crate::lift::eval::unary(op, cone(region, a, leaf, input, memo)?)?
        }
        Node::Bin(op, a, b) => {
            let (x, y) = (
                cone(region, a, leaf, input, memo)?,
                cone(region, b, leaf, input, memo)?,
            );
            crate::lift::eval::binary(op, x, y)?
        }
        Node::Select {
            condition,
            condition_bits,
            taken,
            other,
            bits,
        } => {
            let mask = if condition_bits >= 128 {
                u128::MAX
            } else {
                (1_u128 << condition_bits) - 1
            };
            let chosen =
                if cone(region, condition, leaf, input, memo)? & mask != 0 {
                    cone(region, taken, leaf, input, memo)?
                } else {
                    cone(region, other, leaf, input, memo)?
                };
            match bits {
                32 => chosen & 0xffff_ffff,
                64 => chosen & u128::from(u64::MAX),
                _ => chosen,
            }
        }
        Node::Madd {
            bits,
            left,
            right,
            addend,
        } => {
            let (l, r, a) = (
                cone(region, left, leaf, input, memo)? as u64,
                cone(region, right, leaf, input, memo)? as u64,
                cone(region, addend, leaf, input, memo)? as u64,
            );
            if bits == 32 {
                u128::from(
                    (l as u32).wrapping_mul(r as u32).wrapping_add(a as u32),
                )
            } else {
                u128::from(l.wrapping_mul(r).wrapping_add(a))
            }
        }
        Node::Wide(op, operands) => {
            let mut words = [0_u64; 4];
            for (word, &operand) in words.iter_mut().zip(&operands) {
                *word = cone(region, operand, leaf, input, memo)? as u64;
            }
            let left = u128::from(words[0]) | u128::from(words[1]) << 64;
            let right = u128::from(words[2]) | u128::from(words[3]) << 64;
            let answer = match op {
                Wide::Add128Low | Wide::Add128High => left.wrapping_add(right),
                Wide::Sub128Low | Wide::Sub128High => left.wrapping_sub(right),
            };
            match op {
                Wide::Add128Low | Wide::Sub128Low => u128::from(answer as u64),
                _ => u128::from((answer >> 64) as u64),
            }
        }
        _ => return None,
    };
    memo.insert(value, answer);
    Some(answer)
}

/// The non-constant atoms a value is computed from, up to `limit` nodes.
pub fn inputs(region: &Region, value: V, limit: usize) -> Option<BTreeSet<V>> {
    let mut found = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut work = vec![value];
    while let Some(at) = work.pop() {
        if !seen.insert(at) {
            continue;
        }
        if seen.len() > limit {
            return None;
        }
        match region.node(at) {
            Node::Const(_) => {}
            Node::Un(_, a) => work.push(a),
            Node::Bin(_, a, b) => work.extend([a, b]),
            Node::Select {
                condition,
                taken,
                other,
                ..
            } => work.extend([condition, taken, other]),
            Node::Madd {
                left,
                right,
                addend,
                ..
            } => work.extend([left, right, addend]),
            Node::Wide(_, operands) => work.extend(operands),
            _ => {
                found.insert(at);
            }
        }
    }
    Some(found)
}

/// Binary32 probes: both signs, every exponent, the mantissa at zero, at
/// one, at the largest value and on both sides of every rounding boundary
/// of a narrower mantissa, and the NaNs.
fn probes() -> Vec<u32> {
    let mut found = Vec::new();
    for sign in [0_u32, 1 << 31] {
        for exponent in 0..=255_u32 {
            let mut mantissas =
                vec![0_u32, 1, 0x7f_ffff, 0x40_0000, 0x55_5555, 0x2a_aaaa];
            for kept in 0..23_u32 {
                let half = 1_u32 << (22 - kept);
                for low in [half - 1, half, half + 1] {
                    for odd in [0_u32, 1] {
                        mantissas
                            .push(((odd << (23 - kept)) | low) & 0x7f_ffff);
                    }
                }
            }
            for mantissa in mantissas {
                found.push(sign | (exponent << 23) | mantissa);
            }
        }
    }
    found
}

/// Reads the cone of `root` over its single input `leaf` as a conversion.
/// `input_bits` and `output_bits` are the widths the input arrives in and
/// the answer is used at.
pub fn recognize(
    region: &Region,
    root: V,
    leaf: V,
    input_bits: u8,
    output_bits: u8,
) -> Option<Convert> {
    let evaluate =
        |input: u128| cone(region, root, leaf, input, &mut BTreeMap::new());
    let narrow = |bits: u8| {
        FORMATS.iter().filter(move |format| {
            format.bits == bits
                && format.exponent > 0
                && format.block.is_none()
                && format.name != "e8m0"
        })
    };
    if input_bits <= 16 && output_bits == 32 {
        // Widening: every input pattern.
        'formats: for format in narrow(input_bits) {
            for bits in 0..(1_u64 << input_bits) {
                let answer = evaluate(u128::from(bits))? as u32;
                let expected = decode(format, bits) as f32;
                if expected.is_nan() {
                    if !f32::from_bits(answer).is_nan() {
                        continue 'formats;
                    }
                } else if answer != expected.to_bits() {
                    continue 'formats;
                }
            }
            return Some(Convert {
                from: format.name,
                to: "f32",
                nan: None,
                overflow: None,
            });
        }
        return None;
    }
    if input_bits == 32 && output_bits <= 16 {
        let probes = probes();
        let mask = (1_u64 << output_bits) - 1;
        for format in narrow(output_bits) {
            for overflow in
                [Overflow::Infinity, Overflow::Saturate, Overflow::Nan]
            {
                let mut nan: Option<Nan> = None;
                let mut equal = true;
                for &probe in &probes {
                    let answer = evaluate(u128::from(probe))? as u64 & mask;
                    let value = f32::from_bits(probe);
                    if value.is_nan() {
                        let quieted = encode(
                            format,
                            f64::NAN,
                            Nan::Quieted,
                            u64::from(probe),
                            overflow,
                        );
                        let policy = if answer == quieted {
                            Nan::Quieted
                        } else {
                            Nan::Canonical(answer)
                        };
                        match nan {
                            None => nan = Some(policy),
                            Some(held) if held == policy => {}
                            Some(_) => {
                                equal = false;
                                break;
                            }
                        }
                        continue;
                    }
                    if answer
                        != encode(
                            format,
                            f64::from(value),
                            Nan::Quieted,
                            0,
                            overflow,
                        )
                    {
                        equal = false;
                        break;
                    }
                }
                if equal {
                    return Some(Convert {
                        from: "f32",
                        to: format.name,
                        nan: Some(nan.unwrap_or(Nan::Quieted)),
                        overflow: Some(overflow),
                    });
                }
            }
        }
    }
    None
}
