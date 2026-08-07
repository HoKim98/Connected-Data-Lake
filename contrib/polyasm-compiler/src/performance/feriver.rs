/// Workloads evaluated by FERIVer in section 4.2.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FeriverWorkload {
    Md5,
    Qsort,
    Ssort,
}

impl FeriverWorkload {
    /// Returns the workload name used by the paper.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Qsort => "qsort",
            Self::Ssort => "ssort",
        }
    }
}

/// Error rates evaluated by FERIVer in figure 7.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FeriverErrorRate {
    None,
    TenPercent,
    TwentyPercent,
    FiftyPercent,
}

impl FeriverErrorRate {
    /// Returns the percentage used in the paper's evaluation matrix.
    #[inline]
    pub const fn percent(self) -> u8 {
        match self {
            Self::None => 0,
            Self::TenPercent => 10,
            Self::TwentyPercent => 20,
            Self::FiftyPercent => 50,
        }
    }

    /// Returns the deterministic mismatch interval, when errors are enabled.
    #[inline]
    pub const fn mismatch_interval(self) -> Option<u64> {
        match self {
            Self::None => None,
            Self::TenPercent => Some(10),
            Self::TwentyPercent => Some(5),
            Self::FiftyPercent => Some(2),
        }
    }
}

/// The complete FERIVer section 4.2 and figure 7 scenario matrix.
pub const FERIVER_SCENARIOS: [(FeriverWorkload, FeriverErrorRate); 12] = [
    (FeriverWorkload::Ssort, FeriverErrorRate::None),
    (FeriverWorkload::Ssort, FeriverErrorRate::TenPercent),
    (FeriverWorkload::Ssort, FeriverErrorRate::TwentyPercent),
    (FeriverWorkload::Ssort, FeriverErrorRate::FiftyPercent),
    (FeriverWorkload::Qsort, FeriverErrorRate::None),
    (FeriverWorkload::Qsort, FeriverErrorRate::TenPercent),
    (FeriverWorkload::Qsort, FeriverErrorRate::TwentyPercent),
    (FeriverWorkload::Qsort, FeriverErrorRate::FiftyPercent),
    (FeriverWorkload::Md5, FeriverErrorRate::None),
    (FeriverWorkload::Md5, FeriverErrorRate::TenPercent),
    (FeriverWorkload::Md5, FeriverErrorRate::TwentyPercent),
    (FeriverWorkload::Md5, FeriverErrorRate::FiftyPercent),
];

#[cfg(test)]
mod tests {
    use super::{FERIVER_SCENARIOS, FeriverErrorRate};

    #[test]
    fn covers_every_workload_and_error_rate() {
        assert_eq!(FERIVER_SCENARIOS.len(), 12);
        for workload in ["ssort", "qsort", "md5"] {
            for error_rate in [0, 10, 20, 50] {
                assert!(FERIVER_SCENARIOS.iter().any(|&(candidate, rate)| {
                    candidate.name() == workload && rate.percent() == error_rate
                }));
            }
        }
        assert_eq!(FeriverErrorRate::TenPercent.mismatch_interval(), Some(10));
        assert_eq!(
            FeriverErrorRate::TwentyPercent.mismatch_interval(),
            Some(5)
        );
        assert_eq!(FeriverErrorRate::FiftyPercent.mismatch_interval(), Some(2));
    }
}
