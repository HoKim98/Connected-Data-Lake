/// FERIVer's reported qsort verification peak (5.31 MIPS).
///
/// Source: <https://arxiv.org/pdf/2504.05284>, section 4.2.
pub const FERIVER_PEAK_INSTRUCTIONS_PER_SECOND: u64 = 5_310_000;

/// A dual-model retired-instruction throughput measurement.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VerificationThroughput {
    elapsed_nanoseconds: u64,
    instructions: u64,
}

/// One fixed-size campaign of independent wall-clock measurements.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VerificationCampaign<const SAMPLES: usize> {
    samples: [VerificationThroughput; SAMPLES],
}

impl VerificationThroughput {
    /// Creates a measurement from instructions retired and compared by both
    /// RV32I models and the elapsed wall-clock time.
    #[inline]
    pub const fn new(instructions: u64, elapsed_nanoseconds: u64) -> Self {
        Self {
            elapsed_nanoseconds,
            instructions,
        }
    }

    /// Returns integer instructions per second without floating-point drift.
    #[inline]
    pub const fn instructions_per_second(self) -> Option<u128> {
        if self.elapsed_nanoseconds == 0 {
            return None;
        }
        match (self.instructions as u128).checked_mul(1_000_000_000) {
            Some(instructions) => {
                Some(instructions / self.elapsed_nanoseconds as u128)
            }
            None => None,
        }
    }

    /// Returns whether this measurement strictly exceeds FERIVer's peak.
    #[inline]
    pub const fn exceeds_feriver(self) -> bool {
        match self.instructions_per_second() {
            Some(value) => value > FERIVER_PEAK_INSTRUCTIONS_PER_SECOND as u128,
            None => false,
        }
    }
}

impl<const SAMPLES: usize> VerificationCampaign<SAMPLES> {
    /// Creates a campaign from the complete raw sample set.
    #[inline]
    pub const fn new(samples: [VerificationThroughput; SAMPLES]) -> Self {
        Self { samples }
    }

    /// Returns the median observed throughput for an odd, non-empty campaign.
    pub fn median_instructions_per_second(&self) -> Option<u128> {
        if SAMPLES == 0 || SAMPLES.is_multiple_of(2) {
            return None;
        }
        let mut values = [0_u128; SAMPLES];
        for (value, sample) in values.iter_mut().zip(&self.samples) {
            *value = sample.instructions_per_second()?;
        }
        values.sort_unstable();
        Some(values[SAMPLES / 2])
    }

    /// Returns the minimum observed throughput.
    pub fn minimum_instructions_per_second(&self) -> Option<u128> {
        self.samples
            .iter()
            .map(|sample| sample.instructions_per_second())
            .try_fold(u128::MAX, |minimum, value| {
                value.map(|value| minimum.min(value))
            })
            .filter(|_| SAMPLES != 0)
    }

    /// Returns the raw samples in collection order.
    #[inline]
    pub const fn samples(&self) -> &[VerificationThroughput; SAMPLES] {
        &self.samples
    }

    /// Returns whether every independent sample strictly exceeds FERIVer's
    /// published 5.31 MIPS peak.
    pub fn strictly_exceeds_feriver(&self) -> bool {
        SAMPLES != 0
            && self.samples.iter().all(|sample| sample.exceeds_feriver())
    }
}

#[cfg(test)]
mod tests {
    use crate::performance::throughput::{
        FERIVER_PEAK_INSTRUCTIONS_PER_SECOND, VerificationCampaign,
        VerificationThroughput,
    };

    #[test]
    fn compares_exactly_without_floating_point() {
        assert!(
            VerificationThroughput::new(
                FERIVER_PEAK_INSTRUCTIONS_PER_SECOND + 1,
                1_000_000_000,
            )
            .exceeds_feriver()
        );
        assert!(
            !VerificationThroughput::new(
                FERIVER_PEAK_INSTRUCTIONS_PER_SECOND,
                1_000_000_000,
            )
            .exceeds_feriver()
        );
    }

    #[test]
    fn campaign_requires_every_raw_sample_to_clear_the_peak() {
        let above = VerificationThroughput::new(
            FERIVER_PEAK_INSTRUCTIONS_PER_SECOND + 1,
            1_000_000_000,
        );
        let equal = VerificationThroughput::new(
            FERIVER_PEAK_INSTRUCTIONS_PER_SECOND,
            1_000_000_000,
        );
        let passing = VerificationCampaign::new([above; 21]);
        assert!(passing.strictly_exceeds_feriver());
        assert_eq!(
            passing.minimum_instructions_per_second(),
            Some((FERIVER_PEAK_INSTRUCTIONS_PER_SECOND + 1) as u128),
        );
        assert_eq!(
            passing.median_instructions_per_second(),
            passing.minimum_instructions_per_second(),
        );

        let mut samples = [above; 21];
        samples[20] = equal;
        assert!(!VerificationCampaign::new(samples).strictly_exceeds_feriver());
        assert_eq!(
            VerificationCampaign::<0>::new([]).median_instructions_per_second(),
            None,
        );
        assert_eq!(
            VerificationCampaign::new([above; 2])
                .median_instructions_per_second(),
            None,
        );
    }
}
