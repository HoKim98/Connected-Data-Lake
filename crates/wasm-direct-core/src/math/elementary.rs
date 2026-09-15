//! Scalar f32 decoder math using integer operations and f64 arithmetic.
//!
//! Range reduction keeps exponential/logarithmic series near zero.
//! Trigonometric reduction multiplies the exact f32 significand by a 256-bit
//! fixed-point 2/pi value, retaining quadrant and fractional bits even for
//! large angles. No allocation, platform intrinsic or external math symbol is
//! required.

use super::{consts::*, decoder::Math};

#[derive(Clone, Copy, Debug, Default)]
pub struct Portable;

fn exponential(value: f64) -> f32 {
    if value.is_nan() {
        return value as f32;
    }
    if value > ELEMENTARY_EXP_UPPER {
        return f32::INFINITY;
    }
    if value < ELEMENTARY_EXP_LOWER {
        return F32_ZERO;
    }
    let scaled = value * ELEMENTARY_LOG2_E;
    let exponent = (scaled
        + if scaled < F64_ZERO {
            -F64_HALF
        } else {
            F64_HALF
        }) as i32;
    let reduced = value - f64::from(exponent) * ELEMENTARY_LN_2;
    let mut term = F64_ONE;
    let mut sum = F64_ONE;
    for index in ONE..=ELEMENTARY_EXP_TERMS {
        term *= reduced / index as f64;
        sum += term;
    }
    let scale = f64::from_bits(
        ((exponent + ELEMENTARY_F64_BIAS) as u64) << ELEMENTARY_F64_SHIFT,
    );
    (sum * scale) as f32
}

fn logarithm(mut value: f32) -> f64 {
    let mut adjustment = ZERO as i32;
    if value < f32::MIN_POSITIVE {
        value *= ELEMENTARY_SUBNORMAL_SCALE;
        adjustment = -ELEMENTARY_SUBNORMAL_SHIFT;
    }
    let bits = value.to_bits();
    let mut exponent =
        (bits >> F32_EXPONENT_SHIFT) as i32 - ELEMENTARY_F32_BIAS + adjustment;
    let mut mantissa = f64::from(f32::from_bits(
        (bits & ELEMENTARY_F32_FRACTION)
            | ((ELEMENTARY_F32_BIAS as u32) << F32_EXPONENT_SHIFT),
    ));
    if mantissa > ELEMENTARY_SQRT_2 {
        mantissa *= F64_HALF;
        exponent += ONE as i32;
    }
    let ratio = (mantissa - F64_ONE) / (mantissa + F64_ONE);
    let square = ratio * ratio;
    let mut power = ratio;
    let mut sum = ratio;
    for index in ONE..ELEMENTARY_LOG_TERMS {
        power *= square;
        sum += power / (index + index + ONE) as f64;
    }
    F64_TWO * sum + f64::from(exponent) * ELEMENTARY_LN_2
}

fn reduced(angle: f32) -> (usize, f64) {
    if f64::from(angle) <= ELEMENTARY_QUARTER_PI {
        return (ZERO, f64::from(angle));
    }
    let bits = angle.to_bits();
    let significand =
        u64::from((bits & ELEMENTARY_F32_FRACTION) | ELEMENTARY_F32_HIDDEN);
    let exponent = (bits >> F32_EXPONENT_SHIFT) as i32 - ELEMENTARY_F32_BIAS;
    let mut product = [U32_ZERO; ELEMENTARY_TWO_OVER_PI.len() + ONE];
    let mut carry = ZERO as u64;
    for (index, &word) in ELEMENTARY_TWO_OVER_PI.iter().enumerate() {
        let value = u64::from(word) * significand + carry;
        product[index] = value as u32;
        carry = value >> ELEMENTARY_WORD_BITS;
    }
    product[ELEMENTARY_TWO_OVER_PI.len()] = carry as u32;
    let shift = (ELEMENTARY_REDUCTION_BITS as i32 + F32_EXPONENT_SHIFT as i32
        - exponent) as usize;
    let bit = |index: usize| {
        ((product[index / ELEMENTARY_WORD_BITS]
            >> (index % ELEMENTARY_WORD_BITS))
            & ONE as u32) as usize
    };
    let mut quadrant = bit(shift) + (bit(shift + ONE) << ONE);
    let round = bit(shift - ONE) != ZERO;
    let mut fraction = F64_ZERO;
    let mut place = F64_HALF;
    for offset in ONE..=ELEMENTARY_FRACTION_BITS {
        let digit = bit(shift - offset) != ZERO;
        if digit != round {
            fraction += place;
        }
        place *= F64_HALF;
    }
    if round {
        quadrant = (quadrant + ONE) & ELEMENTARY_QUADRANT_MASK;
        fraction = -fraction;
    }
    (quadrant, fraction * ELEMENTARY_HALF_PI)
}

impl Math for Portable {
    fn exp(&mut self, value: f32) -> f32 {
        exponential(f64::from(value))
    }

    fn pow(&mut self, base: f32, exponent: f32) -> f32 {
        if exponent == F32_ZERO || base == F32_ONE {
            return F32_ONE;
        }
        if base.is_nan() || exponent.is_nan() {
            return f32::NAN;
        }
        let magnitude = base.abs();
        if exponent.is_infinite() {
            if magnitude == F32_ONE {
                return F32_ONE;
            }
            return if (magnitude > F32_ONE) == (exponent > F32_ZERO) {
                f32::INFINITY
            } else {
                F32_ZERO
            };
        }
        let integral = exponent.abs() >= ELEMENTARY_SUBNORMAL_SCALE
            || exponent == (exponent as i32) as f32;
        let odd = integral
            && exponent.abs() < ELEMENTARY_SUBNORMAL_SCALE
            && (exponent as i32 & ONE as i32) != ZERO as i32;
        let negative = base.is_sign_negative() && odd;
        let result = if magnitude == F32_ZERO {
            if exponent > F32_ZERO {
                F32_ZERO
            } else {
                f32::INFINITY
            }
        } else if magnitude.is_infinite() {
            if exponent > F32_ZERO {
                f32::INFINITY
            } else {
                F32_ZERO
            }
        } else {
            if base < F32_ZERO && !integral {
                return f32::NAN;
            }
            exponential(f64::from(exponent) * logarithm(magnitude))
        };
        if negative { -result } else { result }
    }

    fn sin_cos(&mut self, angle: f32) -> (f32, f32) {
        if !angle.is_finite() {
            return (f32::NAN, f32::NAN);
        }
        if angle == F32_ZERO {
            return (angle, F32_ONE);
        }
        let (quadrant, value) = reduced(angle.abs());
        let square = -value * value;
        let mut sine = value;
        let mut cosine = F64_ONE;
        let mut sin_term = value;
        let mut cos_term = F64_ONE;
        for index in ONE..ELEMENTARY_TRIG_TERMS {
            let twice = index + index;
            sin_term *= square / (twice * (twice + ONE)) as f64;
            cos_term *= square / (twice * (twice - ONE)) as f64;
            sine += sin_term;
            cosine += cos_term;
        }
        let (sine, cosine) = match quadrant {
            ZERO => (sine, cosine),
            ONE => (cosine, -sine),
            MATRIX_RANK => (-sine, -cosine),
            _ => (-cosine, sine),
        };
        (
            if angle.is_sign_negative() {
                -sine as f32
            } else {
                sine as f32
            },
            cosine as f32,
        )
    }

    fn sqrt(&mut self, value: f32) -> f32 {
        if value == F32_ZERO || value == f32::INFINITY {
            return value;
        }
        if value < F32_ZERO || value.is_nan() {
            return f32::NAN;
        }
        let value = f64::from(value);
        let mut root =
            f64::from_bits((value.to_bits() >> ONE) + ELEMENTARY_SQRT_SEED);
        for _ in ZERO..ELEMENTARY_SQRT_STEPS {
            root = F64_HALF * (root + value / root);
        }
        root as f32
    }
}
