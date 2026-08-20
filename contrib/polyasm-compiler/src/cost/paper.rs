#[cfg(test)]
mod tests;

use crate::error::{Error, ErrorKind, Result};

use super::{
    AdditiveCost, Cost, CostBreakdown, CostEquation, PaperCrossover,
    PaperDecision, PaperEquationEvidence, PaperIndis2026, RationalThreshold,
    TargetCost, Workload,
};

impl PaperIndis2026 {
    pub const NAME: &str = "paper-indis-2026";
    /// Stable evidence version of the implemented paper equation.
    pub const VERSION: u32 = 1;

    /// Evaluates the paper's direct sync/offload comparison with exact wide
    /// integer arithmetic.
    pub fn evidence(
        crossover: PaperCrossover,
        workload: Workload,
    ) -> Result<PaperEquationEvidence> {
        let queries = u128::from(workload.queries);
        let sync_setup_ns = u128::from(crossover.sync_setup_ns);
        let sync_latency_ns = u128::from(crossover.sync_latency_ns);
        let offload_elapsed_ns = u128::from(crossover.offload_elapsed_ns);
        let sync_total_ns = queries
            .checked_mul(sync_latency_ns)
            .and_then(|value| value.checked_add(sync_setup_ns))
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        let offload_total_ns = queries
            .checked_mul(offload_elapsed_ns)
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        Ok(PaperEquationEvidence {
            equation_name: Self::NAME,
            equation_version: Self::VERSION,
            sync_setup_ns,
            sync_latency_ns,
            offload_elapsed_ns,
            sync_total_ns,
            offload_total_ns,
            workload,
        })
    }
}

impl Cost for PaperIndis2026 {
    #[inline]
    fn evaluate(
        &self,
        target: &TargetCost,
        workload: Workload,
    ) -> Result<CostBreakdown> {
        target.evaluate_components(workload, true)
    }

    fn additive(
        &self,
        target: &TargetCost,
        workload: Workload,
    ) -> Result<Option<AdditiveCost>> {
        target.additive(workload).map(Some)
    }

    #[inline]
    fn equation(&self) -> Option<CostEquation> {
        Some(CostEquation {
            name: Self::NAME,
            version: Self::VERSION,
        })
    }
}

impl PaperCrossover {
    /// Returns the exact rational threshold `N* = S / (E_offload - L)`.
    ///
    /// `None` means the denominator is non-positive and offload never loses
    /// under the paper's zero-setup offload model.
    #[inline]
    pub const fn threshold(&self) -> Option<RationalThreshold> {
        if self.offload_elapsed_ns > self.sync_latency_ns {
            Some(RationalThreshold {
                numerator: self.sync_setup_ns,
                denominator: self.offload_elapsed_ns - self.sync_latency_ns,
            })
        } else {
            None
        }
    }

    /// Compares the paper's two direct costs for an integer query count.
    pub const fn compare(&self, queries: u64) -> PaperDecision {
        let sync = (self.sync_setup_ns as u128)
            + (queries as u128) * (self.sync_latency_ns as u128);
        let offload = (queries as u128) * (self.offload_elapsed_ns as u128);
        if offload < sync {
            PaperDecision::Offload
        } else if offload > sync {
            PaperDecision::Synchronous
        } else {
            PaperDecision::Equal
        }
    }
}

impl RationalThreshold {
    /// Returns the positive denominator.
    #[inline]
    pub const fn denominator(&self) -> u64 {
        self.denominator
    }

    /// Returns the numerator.
    #[inline]
    pub const fn numerator(&self) -> u64 {
        self.numerator
    }

    /// Returns whether a query count is strictly below the threshold.
    #[inline]
    pub const fn contains_offload_win(&self, queries: u64) -> bool {
        (queries as u128) * (self.denominator as u128) < self.numerator as u128
    }
}
