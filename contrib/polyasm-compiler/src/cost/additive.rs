#[cfg(test)]
mod tests;

use crate::error::{Error, ErrorKind, Result};

use super::{
    AdditiveCost, BuiltinCost, Cost, CostBreakdown, CostEquation,
    PaperIndis2026, SharedActivationCost, SteadyState, TargetCost, Workload,
};

impl AdditiveCost {
    /// Returns this region's non-shared cost for a conservative visit count.
    pub fn region_total(self, visits: u128) -> Result<u128> {
        if visits == 0 {
            return Ok(0);
        }
        visits
            .checked_mul(self.variable_ns_per_visit)
            .and_then(|value| value.checked_add(self.region_setup_ns))
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))
    }
}

impl SteadyState {
    pub const NAME: &str = "steady-state";
}

impl Cost for SteadyState {
    #[inline]
    fn evaluate(
        &self,
        target: &TargetCost,
        workload: Workload,
    ) -> Result<CostBreakdown> {
        target.evaluate_components(workload, false)
    }

    fn additive(
        &self,
        target: &TargetCost,
        workload: Workload,
    ) -> Result<Option<AdditiveCost>> {
        let mut additive = target.additive(workload)?;
        additive.activation_setup_ns = 0;
        Ok(Some(additive))
    }

    #[inline]
    fn equation(&self) -> Option<CostEquation> {
        Some(CostEquation {
            name: Self::NAME,
            version: 1,
        })
    }
}

impl SharedActivationCost {
    pub const NAME: &str = "shared-activation";
    pub const VERSION: u32 = 1;
}

impl Cost for SharedActivationCost {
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

impl BuiltinCost {
    pub const DEFAULT_NAME: &str = PaperIndis2026::NAME;
    pub const NAMES: &[&str] = &[PaperIndis2026::NAME, SteadyState::NAME];

    /// Parses a stable CLI equation name.
    #[inline]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            PaperIndis2026::NAME => Some(Self::PaperIndis2026),
            SteadyState::NAME => Some(Self::SteadyState),
            _ => None,
        }
    }

    /// Returns the stable CLI equation name.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PaperIndis2026 => PaperIndis2026::NAME,
            Self::SteadyState => SteadyState::NAME,
        }
    }
}

impl Cost for BuiltinCost {
    #[inline]
    fn evaluate(
        &self,
        target: &TargetCost,
        workload: Workload,
    ) -> Result<CostBreakdown> {
        match self {
            Self::PaperIndis2026 => PaperIndis2026.evaluate(target, workload),
            Self::SteadyState => SteadyState.evaluate(target, workload),
        }
    }

    fn additive(
        &self,
        target: &TargetCost,
        workload: Workload,
    ) -> Result<Option<AdditiveCost>> {
        match self {
            Self::PaperIndis2026 => PaperIndis2026.additive(target, workload),
            Self::SteadyState => SteadyState.additive(target, workload),
        }
    }

    #[inline]
    fn equation(&self) -> Option<CostEquation> {
        match self {
            Self::PaperIndis2026 => PaperIndis2026.equation(),
            Self::SteadyState => SteadyState.equation(),
        }
    }
}

impl Default for BuiltinCost {
    #[inline]
    fn default() -> Self {
        Self::PaperIndis2026
    }
}
