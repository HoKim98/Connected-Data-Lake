//! Normalization and positional transforms for decoder attention heads.
//!
//! [`rms_norm`] and [`rotary`] are the two transforms one head takes before
//! it scores. [`Yarn`] is the frequency schedule a long-context release
//! publishes beside them: it decides, per rotary pair, how far the trained
//! frequency is stretched toward the extended context.

use super::{
    consts::{
        F32_ONE, F32_ZERO, MATRIX_RANK, YARN_MSCALE, YARN_MSCALE_OFFSET,
        YARN_RAMP_SINGULARITY, ZERO,
    },
    elementary::{ceiling, floor},
};

/// RMS normalization over one feature vector or one Q/K head.
/// `None` supplies unit weights. The caller selects square-root precision.
/// Invalid inputs leave the output unchanged.
pub fn rms_norm<const WIDTH: usize>(
    input: &[f32; WIDTH],
    weight: Option<&[f32; WIDTH]>,
    output: &mut [f32; WIDTH],
    epsilon: f32,
    mut sqrt: impl FnMut(f32) -> f32,
) -> Option<()> {
    if WIDTH == ZERO || !epsilon.is_finite() || epsilon <= F32_ZERO {
        return None;
    }
    let mut squares = F32_ZERO;
    for &value in input {
        if !value.is_finite() {
            return None;
        }
        squares += value * value;
    }
    let denominator = sqrt(squares / WIDTH as f32 + epsilon);
    if !denominator.is_finite() || denominator <= F32_ZERO {
        return None;
    }
    let scale = F32_ONE / denominator;
    for index in ZERO..WIDTH {
        let weight = weight.map_or(F32_ONE, |weight| weight[index]);
        if !(input[index] * scale * weight).is_finite() {
            return None;
        }
    }
    for index in ZERO..WIDTH {
        let weight = weight.map_or(F32_ONE, |weight| weight[index]);
        output[index] = input[index] * scale * weight;
    }
    Some(())
}

/// Applies RoPE over split-half pairs, the `Rotate` row's `SplitHalf` layout.
///
/// Pair `i` connects components `i` and `i + WIDTH/2`. Its angle is
/// `position * base^(-2*i/WIDTH)`. This differs from adjacent-pair storage.
/// The callbacks provide power and `(sine, cosine)` without a libm dependency.
pub fn rotary<const WIDTH: usize>(
    input: &[f32; WIDTH],
    output: &mut [f32; WIDTH],
    position: usize,
    base: f32,
    mut pow: impl FnMut(f32, f32) -> f32,
    mut sin_cos: impl FnMut(f32) -> (f32, f32),
) -> Option<()> {
    if WIDTH == ZERO
        || WIDTH % MATRIX_RANK != ZERO
        || !base.is_finite()
        || base <= F32_ZERO
    {
        return None;
    }
    let half = WIDTH / MATRIX_RANK;
    let mut result = [F32_ZERO; WIDTH];
    for index in ZERO..half {
        let angle = position as f32 * pow(base, -(index as f32) / half as f32);
        let (sin, cos) = sin_cos(angle);
        result[index] = input[index] * cos - input[index + half] * sin;
        result[index + half] = input[index + half] * cos + input[index] * sin;
        if !result[index].is_finite() || !result[index + half].is_finite() {
            return None;
        }
    }
    *output = result;
    Some(())
}

/// The YaRN rotary schedule a long-context release publishes.
///
/// The released frequencies cover `original_context` positions from
/// training, and the release serves `factor` times that many. YaRN reaches the
/// longer context by interpolating the low-frequency pairs, which would
/// otherwise leave the trained range, while extrapolating the high-frequency
/// pairs, which stay inside it, and ramping linearly between the two over the
/// pairs whose wavelength falls between `beta_fast` and `beta_slow` whole
/// rotations of the trained context.
///
/// Reference: *YaRN: Efficient Context Window Extension of Large Language
/// Models*, equations for the correction range and the ramp, as the
/// published model configurations parameterize them with `factor`,
/// `beta_fast`, `beta_slow`, `original_max_position_embeddings` and
/// `truncate`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Yarn {
    /// The unscaled rotary frequency base.
    pub base: f32,
    /// How many times the trained context the release serves.
    pub factor: f32,
    /// Whole rotations bounding the pairs that are extrapolated.
    pub beta_fast: f32,
    /// Whole rotations bounding the pairs that are interpolated.
    pub beta_slow: f32,
    /// Positions the released frequencies cover from training.
    pub original_context: f32,
    /// Whether the correction range is taken to whole dimensions. The
    /// released configuration states this, and a release that states nothing
    /// takes the whole dimensions.
    pub truncate: bool,
}

impl Yarn {
    /// The dimension at which `rotations` whole rotations fit inside the
    /// trained context.
    ///
    /// This is the inverse of the wavelength formula: a pair whose rotary
    /// wavelength is `original_context / rotations` stands at this
    /// dimension, and `None` means the logarithm the formula needs does not
    /// exist for this configuration.
    fn correction(
        &self,
        rotations: f32,
        head: f32,
        ln: &mut impl FnMut(f32) -> f32,
    ) -> Option<f32> {
        let turn = rotations * MATRIX_RANK as f32 * core::f32::consts::PI;
        if !turn.is_finite() || turn <= F32_ZERO {
            return None;
        }
        let wavelength = ln(self.original_context / turn);
        let base = ln(self.base);
        if !wavelength.is_finite() || !base.is_finite() || base <= F32_ZERO {
            return None;
        }
        let bound = head * wavelength / (MATRIX_RANK as f32 * base);
        bound.is_finite().then_some(bound)
    }

    /// The factor the released schedule scales every sine and cosine by.
    ///
    /// A release that stretches its context by more than one takes
    /// `0.1 * ln(factor) + 1`, which is the value the paper recommends and
    /// the published configurations leave unstated. A release that stretches
    /// by one or less takes unity, and so does a factor that is not a finite
    /// stretch at all, because a schedule that states no stretch scales
    /// nothing.
    ///
    /// Accuracy: one multiplication and one addition in binary32 over the
    /// supplied logarithm, so at most two roundings beyond that logarithm's
    /// own error.
    pub fn attention_factor(&self, mut ln: impl FnMut(f32) -> f32) -> f32 {
        if !self.factor.is_finite() || self.factor <= F32_ONE {
            return F32_ONE;
        }
        YARN_MSCALE * ln(self.factor) + YARN_MSCALE_OFFSET
    }

    /// Writes the inverse rotary frequency of every pair of one head.
    ///
    /// `head` is the head width and `frequencies` holds one value per pair,
    /// so its length is exactly half the head width. Pair `i` takes
    /// `base^(2i/head)` as its position scale, the interpolated frequency
    /// `1 / (factor * scale)` where the ramp has reached one, the
    /// extrapolated frequency `1 / scale` where it stands at zero, and the
    /// linear blend of the two in between.
    ///
    /// Accuracy: each frequency is five binary32 operations over the
    /// supplied power and the two correction bounds, which are themselves
    /// three operations over the supplied logarithm. The bounds dominate:
    /// the ramp subtracts a pair index from a bound and the blend weighs
    /// one frequency against another thirty-two times larger, so an error
    /// in a bound is amplified where the ramp runs. Measured against a
    /// float64 evaluation of the same definition at the published
    /// GPT-OSS-120B configuration, over all thirty-two pairs, the largest
    /// relative deviation is 7.877e-7, about six and a half units in the
    /// last place of binary32. A caller needing tighter frequencies
    /// supplies a logarithm carrying more than binary32 precision.
    ///
    /// A head width that is zero or odd, a `frequencies` length that is not
    /// half of it, a base at or below one, a factor that is not positive, a
    /// context that is not positive, a rotation bound that is not positive,
    /// and any supplied power or logarithm that answers a value the schedule
    /// cannot use all answer `None`.
    pub fn frequencies(
        &self,
        head: usize,
        frequencies: &mut [f32],
        mut pow: impl FnMut(f32, f32) -> f32,
        mut ln: impl FnMut(f32) -> f32,
    ) -> Option<()> {
        if head == ZERO
            || head % MATRIX_RANK != ZERO
            || frequencies.len() != head / MATRIX_RANK
            || !self.base.is_finite()
            || self.base <= F32_ONE
            || !self.factor.is_finite()
            || self.factor <= F32_ZERO
            || !self.original_context.is_finite()
            || self.original_context <= F32_ZERO
        {
            return None;
        }
        let width = head as f32;
        let mut low = self.correction(self.beta_fast, width, &mut ln)?;
        let mut high = self.correction(self.beta_slow, width, &mut ln)?;
        if self.truncate {
            low = floor(low);
            high = ceiling(high);
        }
        low = low.max(F32_ZERO);
        high = high.min(width - F32_ONE);
        if low == high {
            high += YARN_RAMP_SINGULARITY;
        }
        let span = high - low;
        if !span.is_finite() || span == F32_ZERO {
            return None;
        }
        for (pair, frequency) in frequencies.iter_mut().enumerate() {
            let exponent = (MATRIX_RANK * pair) as f32 / width;
            let position = pow(self.base, exponent);
            if !position.is_finite() || position <= F32_ZERO {
                return None;
            }
            let extrapolation = F32_ONE / position;
            let interpolation = F32_ONE / (self.factor * position);
            let ramp = ((pair as f32 - low) / span).clamp(F32_ZERO, F32_ONE);
            let share = F32_ONE - ramp;
            *frequency =
                interpolation * (F32_ONE - share) + extrapolation * share;
            if !frequency.is_finite() {
                return None;
            }
        }
        Some(())
    }

    /// Rotates one head in place at `position`, under the split-half
    /// convention and a frequency schedule this carries.
    ///
    /// Pair `i` connects components `i` and `i + head/2`, the same pairing
    /// [`rotary`] uses. The angle of pair `i` is `position * frequencies[i]`
    /// and both the sine and the cosine are scaled by `attention`, which is
    /// what [`Yarn::attention_factor`] answers.
    ///
    /// Accuracy: each component takes two products and one sum in binary32
    /// over the supplied sine and cosine, so three roundings beyond their
    /// own error.
    ///
    /// A head that is zero or odd, a `frequencies` length that is not half
    /// of it, and any component that leaves the finite range answer `None`;
    /// the rotation then may have written earlier pairs.
    pub fn rotate(
        values: &mut [f32],
        head: usize,
        position: usize,
        frequencies: &[f32],
        attention: f32,
        mut sin_cos: impl FnMut(f32) -> (f32, f32),
    ) -> Option<()> {
        if head == ZERO
            || head % MATRIX_RANK != ZERO
            || frequencies.len() != head / MATRIX_RANK
            || values.len() % head != ZERO
            || !attention.is_finite()
        {
            return None;
        }
        let pairs = head / MATRIX_RANK;
        let heads = values.len() / head;
        for index in ZERO..heads {
            let base = index * head;
            for pair in ZERO..pairs {
                let angle = position as f32 * frequencies[pair];
                let (sin, cos) = sin_cos(angle);
                let (sin, cos) = (sin * attention, cos * attention);
                let low = values[base + pair];
                let high = values[base + pairs + pair];
                let turned = (low * cos - high * sin, high * cos + low * sin);
                if !turned.0.is_finite() || !turned.1.is_finite() {
                    return None;
                }
                values[base + pair] = turned.0;
                values[base + pairs + pair] = turned.1;
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            approx::ulps,
            consts::ONE,
            decoder::Math,
            elementary::{Portable, ln},
        },
        *,
    };

    fn agrees(answer: f32, expected: f32, allowed: u64, what: &str) {
        let distance = ulps(answer, expected);
        assert!(
            distance.is_some_and(|distance| distance <= allowed),
            "{what}: answered {answer:e} against {expected:e}, \
{distance:?} representable values apart"
        );
    }

    #[test]
    fn normalization_answers_an_independent_normalization() {
        // Source: numpy 2.5.3 in float64 over the same definition,
        // `value / sqrt(mean(value^2) + epsilon) * weight`. Run at
        // `/mnt/build/polytime-npu-work/math-stream/reference2.py`,
        // section "rms_norm reference".
        const EXPECTED: [u32; 8] = [
            0x3ea0_5997,
            0xbef0_8662,
            0x4020_5997,
            0x3e48_6ffc,
            0x3ef0_8662,
            0x3fd2_7596,
            0xbdf0_8662,
            0x3e20_5997,
        ];
        let input = [0.5_f32, -1.5, 2.0, 0.25, -0.75, 3.5, -0.125, 1.0];
        let weight = [1.0_f32, 0.5, 2.0, 1.25, -1.0, 0.75, 1.5, 0.25];
        let mut output = [F32_ZERO; 8];
        let mut math = Portable;
        rms_norm(&input, Some(&weight), &mut output, 1.0e-5, |value| {
            math.sqrt(value)
        })
        .expect("a width of eight normalizes");
        for (index, (answer, expected)) in
            output.iter().zip(&EXPECTED).enumerate()
        {
            agrees(
                *answer,
                f32::from_bits(*expected),
                2,
                alloc_free_label(index),
            );
        }
    }

    /// A label a failure can name a component by, without allocating.
    fn alloc_free_label(index: usize) -> &'static str {
        const LABELS: [&str; 8] = [
            "component 0",
            "component 1",
            "component 2",
            "component 3",
            "component 4",
            "component 5",
            "component 6",
            "component 7",
        ];
        LABELS[index]
    }

    /// How far a scheduled frequency may sit from the float64 evaluation
    /// of the same definition, as a relative deviation.
    ///
    /// Each frequency takes five binary32 operations over a power and two
    /// logarithms whose own error this covers, so several units in the last
    /// place are expected where the ramp subtracts nearby quantities.
    /// Measured over all thirty-two pairs of the published schedule: the
    /// largest deviation is 7.877e-7 at pair seventeen, about six and a
    /// half units in the last place of binary32.
    const ALLOWED_SCHEDULE: f32 = 1.0e-6;

    /// The schedule the published GPT-OSS-120B configuration states.
    const PUBLISHED: Yarn = Yarn {
        base: 150_000.0,
        factor: 32.0,
        beta_fast: 32.0,
        beta_slow: 1.0,
        original_context: 4096.0,
        truncate: false,
    };

    #[test]
    fn the_published_schedule_answers_the_published_frequencies() {
        // Source: the float64 evaluation of the YaRN definition at the
        // published configuration, cross-checked against
        // `transformers.modeling_rope_utils._compute_yarn_parameters` of
        // transformers 5.17.0, whose own float32 schedule sits within
        // 1.343e-7 relative of the same float64 values. Run at
        // `/mnt/build/polytime-npu-work/math-stream/reference2.py`,
        // section "yarn inverse frequencies".
        const IDEAL: [u32; 32] = [
            0x3f80_0000,
            0x3f30_6535,
            0x3ef3_16a2,
            0x3ea7_7faa,
            0x3e66_d3fa,
            0x3e1f_0cfd,
            0x3ddb_2f9f,
            0x3d97_0764,
            0x3d50_2195,
            0x3d01_ddd5,
            0x3c9e_6470,
            0x3c3d_ec94,
            0x3bde_a840,
            0x3b7c_fe15,
            0x3b09_3802,
            0x3a89_f777,
            0x39ef_543c,
            0x3907_99b9,
            0x3820_adc6,
            0x37dd_6dfc,
            0x3798_9328,
            0x3752_42fa,
            0x3710_e12c,
            0x36c7_a82b,
            0x3689_928c,
            0x363d_9647,
            0x3602_a245,
            0x35b4_0669,
            0x3578_1728,
            0x352a_f200,
            0x34eb_93ea,
            0x34a2_52d3,
        ];
        let mut frequencies = [F32_ZERO; 32];
        let mut math = Portable;
        PUBLISHED
            .frequencies(
                64,
                &mut frequencies,
                |base, exponent| math.pow(base, exponent),
                ln,
            )
            .expect("the published schedule is well formed");
        let mut worst = (F32_ZERO, ZERO);
        for (pair, expected) in IDEAL.iter().enumerate() {
            let expected = f32::from_bits(*expected);
            let deviation = (frequencies[pair] - expected).abs() / expected;
            if deviation > worst.0 {
                worst = (deviation, pair);
            }
        }
        assert!(
            worst.0 <= ALLOWED_SCHEDULE,
            "pair {} deviates {:e} relative, the worst of the schedule",
            worst.1,
            worst.0
        );
        // The schedule runs from the fully extrapolated high frequencies to
        // the fully interpolated low ones, and never turns back.
        assert_eq!(frequencies[ZERO].to_bits(), F32_ONE.to_bits());
        for pair in ONE..frequencies.len() {
            assert!(
                frequencies[pair] < frequencies[pair - ONE],
                "pair {pair} did not fall"
            );
        }
    }

    #[test]
    fn the_published_schedule_answers_the_published_attention_factor() {
        // Source: `_compute_yarn_parameters` answers 1.3465735902799727 for
        // a factor of 32, which is `0.1 * ln(32) + 1`. Same run.
        let answer = PUBLISHED.attention_factor(ln);
        agrees(
            answer,
            f32::from_bits(0x3fac_5c86),
            0,
            "the attention factor",
        );
        let unscaled = Yarn {
            factor: 1.0,
            ..PUBLISHED
        };
        assert_eq!(unscaled.attention_factor(ln), F32_ONE);
    }

    #[test]
    fn a_schedule_the_definition_cannot_take_answers_nothing() {
        let mut frequencies = [F32_ZERO; 32];
        let mut math = Portable;
        let mut ask = |schedule: Yarn, head: usize, len: usize| {
            schedule.frequencies(
                head,
                &mut frequencies[..len],
                |base, exponent| math.pow(base, exponent),
                ln,
            )
        };
        assert_eq!(ask(PUBLISHED, ZERO, ZERO), None);
        assert_eq!(ask(PUBLISHED, 63, 31), None);
        assert_eq!(ask(PUBLISHED, 64, 31), None);
        assert_eq!(
            ask(
                Yarn {
                    base: 1.0,
                    ..PUBLISHED
                },
                64,
                32
            ),
            None
        );
        assert_eq!(
            ask(
                Yarn {
                    factor: 0.0,
                    ..PUBLISHED
                },
                64,
                32
            ),
            None
        );
        assert_eq!(
            ask(
                Yarn {
                    original_context: 0.0,
                    ..PUBLISHED
                },
                64,
                32
            ),
            None
        );
        assert_eq!(
            ask(
                Yarn {
                    beta_fast: 0.0,
                    ..PUBLISHED
                },
                64,
                32
            ),
            None
        );
    }

    #[test]
    fn a_truncated_correction_range_takes_whole_dimensions() {
        // With `truncate`, the range runs from floor(8.0927791) = 8 to
        // ceil(17.398025) = 18, so the ramp reaches zero one pair later and
        // one at pair eighteen in place of 17.398. Pair eight then stands
        // fully extrapolated and pair eighteen fully interpolated.
        let truncated = Yarn {
            truncate: true,
            ..PUBLISHED
        };
        let mut frequencies = [F32_ZERO; 32];
        let mut math = Portable;
        truncated
            .frequencies(
                64,
                &mut frequencies,
                |base, exponent| math.pow(base, exponent),
                ln,
            )
            .expect("the truncated schedule is well formed");
        let position = math.pow(150_000.0, 2.0 * 8.0 / 64.0);
        agrees(
            frequencies[8],
            F32_ONE / position,
            1,
            "pair eight under truncation",
        );
        let position = math.pow(150_000.0, 2.0 * 18.0 / 64.0);
        agrees(
            frequencies[18],
            F32_ONE / (32.0 * position),
            1,
            "pair eighteen under truncation",
        );
    }

    #[test]
    fn the_rotation_turns_the_split_halves_by_the_same_angle() {
        // A head of four at position one under a single unit frequency
        // turns pair zero by one radian: the reference is the rotation
        // matrix itself, with sine and cosine of one taken from numpy
        // 2.5.3 at 0x3f576aa4 and 0x3f0a5140.
        let sine = f32::from_bits(0x3f57_6aa4);
        let cosine = f32::from_bits(0x3f0a_5140);
        let mut values = [1.0_f32, 0.0, 0.0, 1.0];
        let mut math = Portable;
        Yarn::rotate(&mut values, 4, ONE, &[1.0, 0.0], F32_ONE, |angle| {
            math.sin_cos(angle)
        })
        .expect("a head of four carries two pairs");
        agrees(values[ZERO], cosine, 1, "the low half of pair zero");
        agrees(values[MATRIX_RANK], sine, 1, "the high half of pair zero");
        // Pair one saw a zero frequency, so it stands where it stood.
        assert_eq!(values[ONE], F32_ZERO);
        assert_eq!(values[3], F32_ONE);
        assert_eq!(
            Yarn::rotate(&mut values, 4, ONE, &[1.0], F32_ONE, |angle| {
                math.sin_cos(angle)
            }),
            None
        );
    }
}
