//! FERIVer's RV32I workload and instruction-level comparison matrix.

mod image;
mod iss;
mod rtl;
mod verify;

pub use self::{
    image::FeriverProgram,
    verify::{
        CHECKPOINT_CAPACITY, DualModelVerifier, MismatchPolicy, Rv32Checkpoint,
        Rv32Difference, Rv32Verification,
    },
};

pub(crate) use self::{iss::FunctionalIss, rtl::RtlMachine};

/// Bytes in each fixed RV32I data-memory image.
pub const RV32_MEMORY_BYTES: usize = 1_024;

/// Architectural integer registers compared after every retired instruction.
pub const RV32_REGISTER_COUNT: usize = 32;

/// The 32 GPRs plus the program counter compared at each checkpoint strobe.
pub const RV32_STATE_WORDS: usize = RV32_REGISTER_COUNT + 1;

/// One complete RV32I architectural state.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Rv32State {
    registers: [u32; RV32_REGISTER_COUNT],
    pc: u32,
}

impl Rv32State {
    pub(crate) const ZERO: Self = Self {
        registers: [0; RV32_REGISTER_COUNT],
        pc: 0,
    };

    /// Returns the current program counter.
    #[inline]
    pub const fn pc(&self) -> u32 {
        self.pc
    }

    /// Returns all 32 architectural integer registers, including hardwired x0.
    #[inline]
    pub const fn registers(&self) -> &[u32; RV32_REGISTER_COUNT] {
        &self.registers
    }

    #[inline]
    pub(crate) fn read(&self, register: u8) -> u32 {
        self.registers[register as usize]
    }

    #[inline]
    pub(crate) fn set_pc(&mut self, pc: u32) {
        self.pc = pc;
    }

    #[inline]
    pub(crate) fn write(&mut self, register: u8, value: u32) {
        if register != 0 {
            self.registers[register as usize] = value;
        }
        self.registers[0] = 0;
    }
}

/// Workloads evaluated by FERIVer in section 4.2.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FeriverWorkload {
    Md5,
    Qsort,
    /// Repository suffix-ordering proxy for FERIVer's unpublished `ssort`
    /// (`skew sort`) workload image.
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

    /// Builds the actual RV32I instruction and fixed-memory workload image.
    #[inline]
    pub fn program(self) -> FeriverProgram {
        FeriverProgram::new(self)
    }
}

/// DUT mismatch rates evaluated in FERIVer's figure 7.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FeriverErrorRate {
    None,
    TenPercent,
    TwentyPercent,
    FiftyPercent,
}

impl FeriverErrorRate {
    /// Returns the percentage used by the evaluation matrix.
    #[inline]
    pub const fn percent(self) -> u8 {
        match self {
            Self::None => 0,
            Self::TenPercent => 10,
            Self::TwentyPercent => 20,
            Self::FiftyPercent => 50,
        }
    }

    /// Returns the deterministic DUT-fault interval, when enabled.
    #[inline]
    pub const fn mismatch_interval(self) -> Option<u64> {
        match self {
            Self::None => None,
            Self::TenPercent => Some(10),
            Self::TwentyPercent => Some(5),
            Self::FiftyPercent => Some(2),
        }
    }

    #[inline]
    pub(crate) const fn injects(self, retired: u64) -> bool {
        match self.mismatch_interval() {
            Some(interval) => retired.is_multiple_of(interval),
            None => false,
        }
    }
}

/// The complete FERIVer workload/error-rate matrix.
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
