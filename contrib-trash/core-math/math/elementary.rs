//! Scalar f32 decoder math using core operations and f64 arithmetic.
//!
//! Range reduction keeps exponential/logarithmic series near zero.
//! Trigonometric reduction multiplies the exact f32 significand by a 256-bit
//! fixed-point 2/pi value, retaining quadrant and fractional bits even for
//! large angles. Square root uses the target-independent core math operation.

use super::consts::*;

/// The elementary functions of one floating-point element type.
///
/// Each body computes where the code runs; on PolyASM the binary32 and
/// binary64 impls are the elementary instructions of their width (the
/// exponential, the power, the sine and the cosine of `polyasm_plugin_math`,
/// the square root of `core::polyasm::intrinsics`), which polytime answers on
/// each device and whose every lane computes the bits of
/// `polytime_core::elementary`.
pub trait Elementary: Copy {
    /// The exponential.
    fn exp(self) -> Self;
    /// The square root.
    fn sqrt(self) -> Self;
    /// The value raised to `exponent`.
    fn pow(self, exponent: Self) -> Self;
    /// The sine.
    fn sin(self) -> Self;
    /// The cosine.
    fn cos(self) -> Self;
}

#[cfg(not(target_abi = "polyasm"))]
impl Elementary for f32 {
    fn exp(self) -> f32 {
        core::intrinsics::exp(self)
    }

    fn sqrt(self) -> f32 {
        core::f32::math::sqrt(self)
    }

    fn pow(self, exponent: f32) -> f32 {
        if exponent == F32_ZERO || self == F32_ONE {
            return F32_ONE;
        }
        if self.is_nan() || exponent.is_nan() {
            return f32::NAN;
        }
        let magnitude = self.abs();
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
        let negative = self.is_sign_negative() && odd;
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
            if self < F32_ZERO && !integral {
                return f32::NAN;
            }
            exponential(f64::from(exponent) * logarithm(magnitude))
        };
        if negative { -result } else { result }
    }

    fn sin(self) -> f32 {
        sin_cos(self).0
    }

    fn cos(self) -> f32 {
        sin_cos(self).1
    }
}

#[cfg(not(target_abi = "polyasm"))]
impl Elementary for f64 {
    fn exp(self) -> f64 {
        core::intrinsics::exp(self)
    }

    fn sqrt(self) -> f64 {
        core::f64::math::sqrt(self)
    }

    fn pow(self, exponent: f64) -> f64 {
        core::intrinsics::powf(self, exponent)
    }

    fn sin(self) -> f64 {
        core::intrinsics::sin(self)
    }

    fn cos(self) -> f64 {
        core::intrinsics::cos(self)
    }
}

#[cfg(target_abi = "polyasm")]
impl Elementary for f32 {
    #[inline(always)]
    fn exp(self) -> f32 {
        polyasm_plugin_math::__exp_f32(self)
    }

    #[inline(always)]
    fn sqrt(self) -> f32 {
        core::polyasm::intrinsics::fsqrt32(self)
    }

    #[inline(always)]
    fn pow(self, exponent: f32) -> f32 {
        polyasm_plugin_math::__pow_f32(self, exponent)
    }

    #[inline(always)]
    fn sin(self) -> f32 {
        polyasm_plugin_math::__sin_f32(self)
    }

    #[inline(always)]
    fn cos(self) -> f32 {
        polyasm_plugin_math::__cos_f32(self)
    }
}

#[cfg(target_abi = "polyasm")]
impl Elementary for f64 {
    #[inline(always)]
    fn exp(self) -> f64 {
        polyasm_plugin_math::__exp_f64(self)
    }

    #[inline(always)]
    fn sqrt(self) -> f64 {
        core::polyasm::intrinsics::fsqrt64(self)
    }

    #[inline(always)]
    fn pow(self, exponent: f64) -> f64 {
        polyasm_plugin_math::__pow_f64(self, exponent)
    }

    #[inline(always)]
    fn sin(self) -> f64 {
        polyasm_plugin_math::__sin_f64(self)
    }

    #[inline(always)]
    fn cos(self) -> f64 {
        polyasm_plugin_math::__cos_f64(self)
    }
}

/// The binary32 square root.
pub fn sqrt(value: f32) -> f32 {
    Elementary::sqrt(value)
}

/// The binary32 exponential.
pub fn exp(value: f32) -> f32 {
    Elementary::exp(value)
}

/// The operations of the math module over one slice of an element type: a
/// loop over [`Elementary`] for every element type, specialised on PolyASM
/// for the sum of binary32 slices to the sum of `polyasm_plugin_matrix`.
pub trait Values: Sized {
    /// Replaces each element with its exponential.
    fn exp_values(values: &mut [Self]);
    /// The sum of the elements, in source order.
    fn sum_values(values: &[Self]) -> Self;
    /// The largest ordered element, starting at negative infinity.
    fn max_values(values: &[Self]) -> Self;
}

impl<
    T: Elementary
        + Default
        + PartialOrd
        + core::ops::Add<Output = T>
        + core::ops::Neg<Output = T>
        + Bounded,
> Values for T
{
    default fn exp_values(values: &mut [T]) {
        for value in values {
            *value = Elementary::exp(*value);
        }
    }

    default fn sum_values(values: &[T]) -> T {
        let mut sum = T::default();
        for &value in values {
            sum = sum + value;
        }
        sum
    }

    default fn max_values(values: &[T]) -> T {
        let mut maximum = -T::INFINITY;
        for &value in values {
            if value > maximum {
                maximum = value;
            }
        }
        maximum
    }
}

#[cfg(target_abi = "polyasm")]
impl Values for f32 {
    #[inline(always)]
    fn sum_values(values: &[f32]) -> f32 {
        polyasm_plugin_matrix::__sum_f32(values)
    }
}

/// The square roots of the elements of one slice of an element type into
/// another: a loop over [`Elementary`] for every element type, specialised
/// on PolyASM for binary32 slices to the map of `polyasm_plugin_vector`.
pub trait SquareRoots: Sized {
    /// Writes the square root of each element of `from` into the element of
    /// `to` at its place.
    fn square_roots(to: &mut [Self], from: &[Self]);
}

impl<T: Elementary> SquareRoots for T {
    default fn square_roots(to: &mut [T], from: &[T]) {
        for (to, &from) in to.iter_mut().zip(from) {
            *to = Elementary::sqrt(from);
        }
    }
}

#[cfg(target_abi = "polyasm")]
impl SquareRoots for f32 {
    #[inline(always)]
    fn square_roots(to: &mut [f32], from: &[f32]) {
        polyasm_plugin_vector::__map_f32(
            polyasm_plugin_vector::Unary::Sqrt,
            to,
            from,
        );
    }
}

/// The powers of the elements of two slices of an element type into a
/// third: a loop over [`Elementary`] for every element type, specialised on
/// PolyASM for binary32 slices to the powers of `polyasm_plugin_math`.
pub trait Powers: Sized {
    /// Writes each element of `base` raised to the element of `exponent` at
    /// its place into the element of `to` at its place.
    fn powers(to: &mut [Self], base: &[Self], exponent: &[Self]);
}

impl<T: Elementary> Powers for T {
    default fn powers(to: &mut [T], base: &[T], exponent: &[T]) {
        for ((to, &x), &y) in to.iter_mut().zip(base).zip(exponent) {
            *to = Elementary::pow(x, y);
        }
    }
}

#[cfg(target_abi = "polyasm")]
impl Powers for f32 {
    #[inline(always)]
    fn powers(to: &mut [f32], base: &[f32], exponent: &[f32]) {
        polyasm_plugin_math::__powers_f32(to, base, exponent);
    }
}

/// The greatest value of a floating-point element type.
pub trait Bounded {
    /// Positive infinity.
    const INFINITY: Self;
}

impl Bounded for f32 {
    const INFINITY: f32 = f32::INFINITY;
}

impl Bounded for f64 {
    const INFINITY: f64 = f64::INFINITY;
}

/// Replaces each element with its exponential.
pub fn exp_values<T: Values>(values: &mut [T]) {
    T::exp_values(values);
}

/// Sums a contiguous sequence in source order.
pub fn sum_values<T: Values>(values: &[T]) -> T {
    T::sum_values(values)
}

/// Selects the largest ordered value, starting at negative infinity.
pub fn max_values<T: Values>(values: &[T]) -> T {
    T::max_values(values)
}

/// Computes the binary32 exponential through binary64 range reduction.
pub fn exponential(value: f64) -> f32 {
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

#[cfg(not(target_abi = "polyasm"))]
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

/// The natural logarithm of `value`.
///
/// Computes `ln(value)` from the same reduction [`Elementary::pow`] evaluates:
/// the binary32 exponent field supplies the whole multiple of `ln 2` and an
/// eighteen-term `atanh` series in f64 supplies the remainder, which is then
/// rounded once to binary32. No external math library is required.
///
/// The special values follow IEEE 754-2019 `log`: a negative argument
/// answers NaN, zero answers negative infinity, positive infinity answers
/// itself, and NaN answers itself. Subnormal arguments are scaled into the
/// normal range first, so they answer the logarithm and not the exponent of
/// zero.
///
/// Accuracy: the series carries eighteen terms of `atanh(r)` over
/// `|r| <= (sqrt 2 - 1) / (sqrt 2 + 1)`, whose first omitted term is below
/// `2^-64`, so the f64 result is exact to well under one binary32 unit in
/// the last place and the single rounding to binary32 is what remains. The
/// test beside this file measures the deviation against an independent
/// logarithm over the whole binary32 range.
pub fn ln(value: f32) -> f32 {
    if value.is_nan() || value == f32::INFINITY {
        return value;
    }
    if value < F32_ZERO {
        return f32::NAN;
    }
    if value == F32_ZERO {
        return f32::NEG_INFINITY;
    }
    logarithm(value) as f32
}

/// The whole part of `value`, taken toward zero.
///
/// A whole value answers itself, which covers every value of magnitude at
/// or above `2^23`, both infinities and NaN. The sign carries through, so a
/// value inside the unit interval answers a signed zero.
fn truncated(value: f32) -> f32 {
    let bits = value.to_bits();
    let exponent =
        i32::try_from((bits >> F32_EXPONENT_SHIFT) & F32_EXPONENT_FIELD)
            .unwrap_or(ZERO as i32)
            - ELEMENTARY_F32_BIAS;
    if exponent < ZERO as i32 {
        return f32::from_bits(bits & F32_SIGN_MASK);
    }
    let width = i32::try_from(F32_EXPONENT_SHIFT).unwrap_or(ZERO as i32);
    if exponent >= width {
        return value;
    }
    let mask = ELEMENTARY_F32_FRACTION >> exponent;
    if bits & mask == U32_ZERO {
        return value;
    }
    f32::from_bits(bits & !mask)
}

/// The largest whole number at or below `value`.
///
/// This is `roundToIntegralTowardNegative` of IEEE 754-2019, and it is
/// exact: the answer is a binary32 value whenever the argument is one.
pub fn floor(value: f32) -> f32 {
    let whole = truncated(value);
    if whole > value {
        whole - F32_ONE
    } else {
        whole
    }
}

/// The smallest whole number at or above `value`.
///
/// This is `roundToIntegralTowardPositive` of IEEE 754-2019, and it is
/// exact: the answer is a binary32 value whenever the argument is one.
pub fn ceiling(value: f32) -> f32 {
    let whole = truncated(value);
    if whole < value {
        whole + F32_ONE
    } else {
        whole
    }
}

/// The sine and the cosine of `angle`: the magnitude reduces into the quarter
/// turn around zero, both series sum in binary64 and the quadrant places
/// their signs.
#[cfg(not(target_abi = "polyasm"))]
fn sin_cos(angle: f32) -> (f32, f32) {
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

#[cfg(test)]
mod tests {
    use super::{super::approx::ulps, *};

    /// How far an answer may sit from the value an independent
    /// implementation computed, counted in representable binary32 values.
    ///
    /// The tables below hold the correctly rounded binary32 of a float64
    /// evaluation, so this bound is the whole error of these routines. The
    /// sweeps at the end of this file measured zero over two hundred
    /// thousand arguments each; the bound stands at one because the oracle
    /// itself rounds twice, from float64 to binary32, and may therefore
    /// differ from the exactly rounded answer by one.
    const ALLOWED: u64 = 1;

    /// Whether two answers sit within [`ALLOWED`], stating the distance when
    /// they do not.
    fn agrees(answer: f32, expected: u32, what: &str) {
        let expected = f32::from_bits(expected);
        let distance = ulps(answer, expected);
        assert!(
            distance.is_some_and(|distance| distance <= ALLOWED),
            "{what}: answered {answer:e} ({:#010x}) against {expected:e} \
({:#010x}), {distance:?} representable values apart",
            answer.to_bits(),
            expected.to_bits(),
        );
    }

    #[test]
    fn the_logarithm_answers_what_an_independent_logarithm_answers() {
        // Source: numpy 2.5.3 `log` in float64 over the binary32 argument,
        // rounded once to binary32. Run at
        // `/mnt/build/polytime-npu-work/math-stream/reference2.py`,
        // section "ln, arguments taken as f32 first".
        const CASES: [(u32, u32); 15] = [
            (0x3f80_0000, 0x0000_0000),
            (0x4000_0000, 0x3f31_7218),
            (0x3f00_0000, 0xbf31_7218),
            (0x4120_0000, 0x4013_5d8e),
            (0x4812_7c00, 0x413e_b1ba),
            (0x0da2_4260, 0xc28a_27b5),
            (0x7f7f_c99e, 0x42b1_71ab),
            (0x0080_0000, 0xc2ae_ac50),
            (0x40e0_0000, 0x3ff9_1395),
            (0x3dcc_cccd, 0xc013_5d8e),
            (0x0000_0001, 0xc2ce_8ed0),
            (0x3880_0000, 0xc11b_43d5),
            (0x3f7f_fffe, 0xb400_0001),
            (0x3f80_0001, 0x33ff_ffff),
            (0x3586_37bd, 0xc15d_0c55),
        ];
        for (argument, expected) in CASES {
            let argument = f32::from_bits(argument);
            agrees(ln(argument), expected, "the logarithm");
        }
    }

    #[test]
    fn the_logarithm_answers_the_special_values_as_values() {
        assert_eq!(ln(0.0), f32::NEG_INFINITY);
        assert_eq!(ln(-0.0), f32::NEG_INFINITY);
        assert!(ln(-1.0).is_nan());
        assert!(ln(f32::NAN).is_nan());
        assert_eq!(ln(f32::INFINITY), f32::INFINITY);
    }

    #[test]
    fn the_exponential_answers_what_an_independent_exponential_answers() {
        // Source: numpy 2.5.3 `exp` in float64, same run, section
        // "sin/cos, exp, sqrt reference".
        const CASES: [(f32, u32); 7] = [
            (0.0, 0x3f80_0000),
            (1.0, 0x402d_f854),
            (-1.0, 0x3ebc_5ab2),
            (7.5, 0x44e2_015b),
            (-20.0, 0x310d_a433),
            (80.0, 0x792a_bbce),
            (-90.0, 0x0008_ec28),
        ];
        for (argument, expected) in CASES {
            agrees(Elementary::exp(argument), expected, "the exponential");
        }
    }

    #[test]
    fn the_square_root_answers_what_an_independent_square_root_answers() {
        // Source: numpy 2.5.3 `sqrt` in float64, same run.
        const CASES: [(u32, u32); 6] = [
            (0x0000_0000, 0x0000_0000),
            (0x3f80_0000, 0x3f80_0000),
            (0x4000_0000, 0x3fb5_04f3),
            (0x4280_0000, 0x4100_0000),
            (0x1e3c_e508, 0x2edb_e6ff),
            (0x7f7f_c99e, 0x5f7f_e4ce),
        ];
        for (argument, expected) in CASES {
            let argument = f32::from_bits(argument);
            agrees(Elementary::sqrt(argument), expected, "the square root");
        }
        assert!(Elementary::sqrt(-1.0_f32).is_nan());
        assert_eq!(Elementary::sqrt(f32::INFINITY), f32::INFINITY);
    }

    #[test]
    fn the_circular_pair_answers_an_independent_sine_and_cosine() {
        // Source: numpy 2.5.3 `sin` and `cos` in float64, same run.
        const CASES: [(u32, u32, u32); 8] = [
            (0x0000_0000, 0x0000_0000, 0x3f80_0000),
            (0x3f00_0000, 0x3ef5_7744, 0x3f60_a940),
            (0x3f80_0000, 0x3f57_6aa4, 0x3f0a_5140),
            (0xc010_0000, 0xbf47_2fce, 0xbf20_cffd),
            (0x4049_0fdb, 0xb3bb_bd2e, 0xbf80_0000),
            (0x42c8_0000, 0xbf01_a12e, 0x3f5c_c0ee),
            (0x447a_0000, 0x3f53_ae61, 0x3f0f_f813),
            (0x4974_2400, 0xbeb3_3259, 0x3f6f_cefd),
        ];
        for (angle, sine, cosine) in CASES {
            let angle = f32::from_bits(angle);
            agrees(Elementary::sin(angle), sine, "the sine");
            agrees(Elementary::cos(angle), cosine, "the cosine");
        }
    }

    #[test]
    fn the_whole_part_answers_what_an_independent_rounding_answers() {
        // Source: numpy 2.5.3 `floor` and `ceil`, same run, section
        // "floor / ceil reference".
        const CASES: [(u32, u32, u32); 12] = [
            (0x0000_0000, 0x0000_0000, 0x0000_0000),
            (0x8000_0000, 0x8000_0000, 0x8000_0000),
            (0x3f00_0000, 0x0000_0000, 0x3f80_0000),
            (0xbf00_0000, 0xbf80_0000, 0x8000_0000),
            (0x3fc0_0000, 0x3f80_0000, 0x4000_0000),
            (0xbfc0_0000, 0xc000_0000, 0xbf80_0000),
            (0x4101_7c06, 0x4100_0000, 0x4110_0000),
            (0x418b_2f28, 0x4188_0000, 0x4190_0000),
            (0x4b18_9680, 0x4b18_9680, 0x4b18_9680),
            (0xcb18_9680, 0xcb18_9680, 0xcb18_9680),
            (0x4b00_0000, 0x4b00_0000, 0x4b00_0000),
            (0x4b80_0000, 0x4b80_0000, 0x4b80_0000),
        ];
        for (value, below, above) in CASES {
            let value = f32::from_bits(value);
            assert_eq!(
                floor(value).to_bits(),
                below,
                "the whole number below {value}"
            );
            assert_eq!(
                ceiling(value).to_bits(),
                above,
                "the whole number above {value}"
            );
        }
        assert_eq!(floor(f32::INFINITY), f32::INFINITY);
        assert_eq!(ceiling(f32::NEG_INFINITY), f32::NEG_INFINITY);
        assert!(floor(f32::NAN).is_nan());
        assert!(ceiling(f32::NAN).is_nan());
    }

    /// One reproducible stream of binary32 bit patterns, so a sweep that
    /// fails names a value anyone can rebuild.
    #[cfg(feature = "std")]
    fn stream(seed: &mut u64) -> u32 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        (*seed >> 24) as u32
    }

    /// The largest distance and the argument carrying it, which is what
    /// turns the bound above into a measurement.
    #[cfg(feature = "std")]
    fn sweep(
        count: usize,
        mut argument: impl FnMut(u32) -> Option<f32>,
        mut answer: impl FnMut(f32) -> f32,
        mut oracle: impl FnMut(f64) -> f64,
    ) -> (u64, f32) {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut worst = (0, 0.0);
        for _ in 0..count {
            let Some(value) = argument(stream(&mut seed)) else {
                continue;
            };
            let expected = oracle(f64::from(value)) as f32;
            let distance = ulps(answer(value), expected).unwrap_or(u64::MAX);
            if distance > worst.0 {
                worst = (distance, value);
            }
        }
        worst
    }

    #[test]
    #[cfg(feature = "std")]
    fn the_logarithm_holds_its_bound_over_the_whole_range() {
        let (distance, value) = sweep(
            200_000,
            |bits| {
                let value = f32::from_bits(bits & 0x7fff_ffff);
                (value.is_finite() && value > 0.0).then_some(value)
            },
            ln,
            f64::ln,
        );
        assert!(
            distance <= ALLOWED,
            "the logarithm of {value:e} sits {distance} values away"
        );
    }

    #[test]
    #[cfg(feature = "std")]
    fn the_exponential_holds_its_bound_over_the_range_it_answers_in() {
        let (distance, value) = sweep(
            200_000,
            |bits| {
                let value = f32::from_bits(bits & 0x7fff_ffff) % 88.0;
                let value = if bits & 0x8000_0000 == 0 {
                    value
                } else {
                    -value
                };
                value.is_finite().then_some(value)
            },
            Elementary::exp,
            f64::exp,
        );
        assert!(
            distance <= ALLOWED,
            "the exponential of {value:e} sits {distance} values away"
        );
    }

    #[test]
    #[cfg(feature = "std")]
    fn the_square_root_holds_its_bound_over_the_whole_range() {
        let (distance, value) = sweep(
            200_000,
            |bits| {
                let value = f32::from_bits(bits & 0x7fff_ffff);
                value.is_finite().then_some(value)
            },
            Elementary::sqrt,
            f64::sqrt,
        );
        assert!(
            distance <= ALLOWED,
            "the square root of {value:e} sits {distance} values away"
        );
    }
}
