/// FERIVer's reported qsort verification peak (5.31 MIPS).
///
/// Source: <https://arxiv.org/pdf/2504.05284>, section 4.2.
pub const FERIVER_PEAK_INSTRUCTIONS_PER_SECOND: u64 = 5_310_000;

/// A transport-independent verification throughput measurement.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct VerificationThroughput {
    elapsed_nanoseconds: u64,
    instructions: u64,
}

impl VerificationThroughput {
    /// Creates a measurement from actually visited instructions and time.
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

#[cfg(test)]
mod tests {
    use super::{FERIVER_PEAK_INSTRUCTIONS_PER_SECOND, VerificationThroughput};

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
}
