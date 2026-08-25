extern crate alloc;

#[cfg(test)]
mod tests;

use alloc::{vec, vec::Vec};

use polytime_compiler::{
    DemandRoot,
    feedback::{MeasuredDemandSnapshot, MeasuredRegionCounter},
};

use crate::{error::Result, memory::GuestMemory, syscall::Host};

use crate::hybrid::{HybridExecutor, RegionExecutor, invalid_module};

impl<H, M, R> HybridExecutor<H, M, R>
where
    H: Host,
    M: GuestMemory,
    R: RegionExecutor,
{
    /// Exports a complete measured-demand snapshot for the last invocation.
    ///
    /// Zero counters for unreached but reachable plan regions are preserved,
    /// so a planner can reject partial profiles instead of undercharging them.
    /// Counters describe one completed representative invocation; measured
    /// replanning scales them by the requested workload query count. A linked
    /// whole-function fallback has no authoritative internal block counters
    /// and therefore makes this method fail closed.
    pub fn measured_demand_snapshot(&self) -> Result<MeasuredDemandSnapshot> {
        if !self.last_invocation_complete
            || !self.last_invocation_regions_complete
            || self.workload_geometry.workload().queries != 1
        {
            return Err(invalid_module());
        }
        let mut counters = self
            .plans
            .iter()
            .enumerate()
            .flat_map(|(function, plan)| {
                plan.graph.regions().iter().map(move |region| {
                    MeasuredRegionCounter {
                        block: region.block(),
                        function: function as u32,
                        visits: 0,
                    }
                })
            })
            .collect::<Vec<_>>();
        for execution in &self.executions {
            let counter = counters
                .iter_mut()
                .find(|counter| {
                    counter.function == execution.function
                        && counter.block == execution.block
                })
                .ok_or_else(invalid_module)?;
            counter.visits =
                counter.visits.checked_add(1).ok_or_else(invalid_module)?;
        }
        Ok(MeasuredDemandSnapshot::new(
            self.module_id,
            self.plan_epoch,
            self.workload_geometry,
            vec![DemandRoot::measured(
                self.last_invocation_function.ok_or_else(invalid_module)?,
                1,
            )],
            counters,
        ))
    }
}
