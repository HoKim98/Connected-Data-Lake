extern crate alloc;

#[cfg(test)]
mod tests;

use alloc::{vec, vec::Vec};
use core::slice;

use polyasm_compiler::{
    ActivationIdentity, CandidateAvailabilityReason, Region,
    environment::RegionTelemetryIdentity, target::Target,
};

use crate::{
    error::Result,
    memory::GuestMemory,
    portable::PortableArtifact,
    syscall::Host,
    value::Value,
    wasm::{self, WasmArtifact},
};

use super::{
    HybridExecutor, RegionContext, RegionExecutor,
    execution::{snapshot, validate_outputs},
    execution_scope, invalid_module,
    plan_transaction::region_fallback,
};

/// A monotonic nanosecond source owned by the process running the guest.
///
/// The runtime issues no clock of its own on a portable target, so the hosted
/// caller supplies the exact source every elapsed time is measured with.
pub type MonotonicClock = fn() -> Result<u64>;

/// Three real elapsed times observed for one region on one lane.
///
/// Every field is measured by executing that region on that lane. None of
/// them is configured, scaled, or derived from a published equation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaneMeasurement {
    /// Lane activation outside this region's own preparation.
    pub activation_setup_ns: u64,
    /// One complete visit of this region on this lane.
    pub execution_ns: u64,
    /// This region's own preparation on this lane.
    pub preparation_ns: u64,
    /// Exact code, host, activation and workload identity measured.
    pub region: RegionTelemetryIdentity,
}

/// Everything one measurement guest observed about its own lanes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LaneMeasurements {
    /// One record per region and lane the guest really prepared and ran.
    pub measurements: Vec<LaneMeasurement>,
    /// Activations no demanded region could enter on this exact host.
    ///
    /// The pass offered every demanded region to each of these lanes and the
    /// lane refused all of them, so their unavailability is observed, not
    /// assumed, and no measurement of them can exist.
    pub unavailable: Vec<ActivationIdentity>,
}

/// State retained for the duration of one measurement guest.
pub(super) struct LaneMeasurementPass {
    clock: MonotonicClock,
    internal_wasm_activation_ns: u64,
    measured: Vec<(u32, u32)>,
    measurements: Vec<LaneMeasurement>,
    pending: Vec<(u32, u32, usize)>,
    probed: Vec<(ActivationIdentity, bool)>,
}

impl<H, M, R> HybridExecutor<H, M, R>
where
    H: Host,
    M: GuestMemory,
    R: RegionExecutor,
{
    /// Executes the planned entry once and measures every demanded region on
    /// every lane that region's executor genuinely offers.
    ///
    /// The guest runs exactly as it would without measurement; each trial
    /// restores fixed memory byte-identically afterwards. Externally visible
    /// eDMA/ePipe effects are not undone, so this guest process, its host and
    /// its lane set must be discarded before the reported placement is run.
    pub fn measure_entry(
        &mut self,
        module: &polyasm::Module,
        args: &[Value],
        clock: MonotonicClock,
    ) -> Result<LaneMeasurements> {
        let entry = self.source_graph.entry.ok_or_else(invalid_module)?;
        // The internal engine's one activation for this guest is the artifact
        // the coordinator builds for it: a linked Pulley image where the
        // container carries one, the whole-module Wasm artifact otherwise.
        // Timing exactly that once keeps it out of every region preparation.
        let opened = clock()?;
        let activated = match PortableArtifact::for_domain(module) {
            Ok(Some(_)) => true,
            Ok(None) => {
                WasmArtifact::compile_graph(&self.source_graph, entry).is_ok()
            }
            Err(_) => false,
        };
        let closed = clock()?;
        self.measurement = Some(LaneMeasurementPass {
            clock,
            internal_wasm_activation_ns: if activated {
                elapsed(opened, closed)
            } else {
                0
            },
            measured: Vec::new(),
            measurements: Vec::new(),
            pending: Vec::new(),
            probed: Vec::new(),
        });
        let executed = self.invoke_entry(args);
        let remaining = if executed.is_ok() {
            self.measure_unreached()
        } else {
            Ok(())
        };
        let mut pass = self.measurement.take().ok_or_else(invalid_module)?;
        executed?;
        remaining?;
        for (_, _, index) in pass.pending.iter().rev() {
            pass.measurements.remove(*index);
        }
        Ok(LaneMeasurements {
            measurements: pass.measurements,
            unavailable: pass
                .probed
                .into_iter()
                .filter(|(_, ready)| !ready)
                .map(|(activation, _)| activation)
                .collect(),
        })
    }

    /// Records whether one lane admitted one demanded region.
    fn note_probe(
        &mut self,
        activation: &ActivationIdentity,
        ready: bool,
    ) -> Result<()> {
        let pass = self.measurement.as_mut().ok_or_else(invalid_module)?;
        match pass
            .probed
            .iter_mut()
            .find(|(probed, _)| probed == activation)
        {
            Some((_, admitted)) => *admitted = *admitted || ready,
            None => pass.probed.push((activation.clone(), ready)),
        }
        Ok(())
    }

    /// Returns whether this region still owes one measurement.
    pub(super) fn measures_region(&self, function: u32, block: u32) -> bool {
        self.measurement
            .as_ref()
            .is_some_and(|pass| !pass.measured.contains(&(function, block)))
    }

    /// Measures one region on every candidate lane it retains.
    pub(super) fn measure_region(
        &mut self,
        function: u32,
        region: &Region,
        inputs: &[Value],
    ) -> Result<()> {
        let block = region.block();
        let pass = self.measurement.as_mut().ok_or_else(invalid_module)?;
        if pass.measured.contains(&(function, block)) {
            return Ok(());
        }
        pass.measured.push((function, block));
        for index in 0..region.candidates().len() {
            let candidate = &region.candidates()[index];
            if candidate.reference_only || !candidate.environment_available {
                continue;
            }
            if candidate.region_telemetry.is_none() {
                continue;
            }
            let Ok(selected) = region.with_candidate(index) else {
                continue;
            };
            let measured = if selected.placement().target == Target::Wasm {
                self.measure_internal_wasm(function, &selected, inputs)?
            } else {
                self.measure_lane(function, &selected, inputs)?
            };
            let Some((measurement, dispatched)) = measured else {
                continue;
            };
            let pass = self.measurement.as_mut().ok_or_else(invalid_module)?;
            if !dispatched {
                pass.pending
                    .push((function, block, pass.measurements.len()));
            }
            pass.measurements.push(measurement);
        }
        Ok(())
    }

    /// Completes the one region whose lane is the coordinator's own dispatch.
    pub(super) fn measure_dispatch(
        &mut self,
        function: u32,
        block: u32,
        execution_ns: u64,
    ) -> Result<()> {
        let pass = self.measurement.as_mut().ok_or_else(invalid_module)?;
        let Some(entry) = pass.pending.iter().position(|(owner, region, _)| {
            *owner == function && *region == block
        }) else {
            return Ok(());
        };
        let (_, _, index) = pass.pending.remove(entry);
        let measurement = pass
            .measurements
            .get_mut(index)
            .ok_or_else(invalid_module)?;
        measurement.execution_ns = execution_ns;
        Ok(())
    }

    /// Returns the clock supplied for this measurement guest.
    pub(super) fn measurement_clock(&self) -> Result<MonotonicClock> {
        self.measurement
            .as_ref()
            .map(|pass| pass.clock)
            .ok_or_else(invalid_module)
    }

    /// Measures every demanded region the guest run never reached.
    ///
    /// Such a region is charged by conservative demand but has no observed
    /// live-in values, so it is entered from the zero frame `execute` builds
    /// before any assignment.
    fn measure_unreached(&mut self) -> Result<()> {
        for function in 0..self.plans.len() {
            let owner =
                u32::try_from(function).map_err(|_| invalid_module())?;
            for index in 0..self.plans[function].graph.regions().len() {
                let region = &self.plans[function].graph.regions()[index];
                if region.visits() == 0
                    || !self.measures_region(owner, region.block())
                {
                    continue;
                }
                let region = region.clone();
                let inputs = region
                    .function()
                    .signature
                    .params
                    .iter()
                    .map(|ty| Value::zero(wasm::value_type(*ty)))
                    .collect::<Vec<_>>();
                self.measure_region(owner, &region, &inputs)?;
            }
        }
        Ok(())
    }

    /// Prepares and executes one region on one target-specific lane.
    fn measure_lane(
        &mut self,
        function: u32,
        region: &Region,
        inputs: &[Value],
    ) -> Result<Option<(LaneMeasurement, bool)>> {
        let clock = self.measurement_clock()?;
        let scope = execution_scope(region);
        let ready = self.regions.probe_candidate(scope, region)
            == CandidateAvailabilityReason::Ready;
        self.note_probe(&region.placement().activation, ready)?;
        if !ready {
            return Ok(None);
        }
        let pages = self.memory_layout.pages();
        let opened = clock()?;
        if self
            .regions
            .begin_plan_update_for(slice::from_ref(region))
            .is_err()
        {
            self.regions.rollback_plan_update();
            return Ok(None);
        }
        let began = clock()?;
        let prepared = self.regions.prepare(function, scope, region, pages);
        let ended = clock()?;
        if !matches!(prepared, Ok(true))
            || self
                .regions
                .retain_plan_regions(slice::from_ref(region))
                .is_err()
        {
            self.regions.rollback_plan_update();
            return Ok(None);
        }
        self.regions.commit_plan_update();
        let closed = clock()?;
        let restore = snapshot(&self.memory, function, region.block())?;
        let started = clock()?;
        let output = self.regions.invoke(
            scope,
            region,
            inputs,
            RegionContext {
                function,
                host: &mut self.host,
                memory: &mut self.memory,
            },
        );
        let finished = clock()?;
        self.memory.as_mut_slice().copy_from_slice(&restore);
        if output
            .and_then(|output| validate_outputs(region, output))
            .is_err()
        {
            return Ok(None);
        }
        Ok(Some((
            LaneMeasurement {
                activation_setup_ns: elapsed(opened, began)
                    .saturating_add(elapsed(ended, closed)),
                execution_ns: elapsed(started, finished),
                preparation_ns: elapsed(began, ended),
                region: region_identity(region)?,
            },
            true,
        )))
    }

    /// Prepares and executes one region on the internal Wasm region lane.
    ///
    /// A region the coordinator dispatches into another function's plan has
    /// no artifact of its own; its preparation is that decision, and its one
    /// visit is timed at the real dispatch by [`Self::measure_dispatch`].
    fn measure_internal_wasm(
        &mut self,
        function: u32,
        region: &Region,
        inputs: &[Value],
    ) -> Result<Option<(LaneMeasurement, bool)>> {
        let clock = self.measurement_clock()?;
        let activation_setup_ns = self
            .measurement
            .as_ref()
            .ok_or_else(invalid_module)?
            .internal_wasm_activation_ns;
        let opened = clock()?;
        let Ok(artifact) = region_fallback(&self.graph, region) else {
            return Ok(None);
        };
        let ended = clock()?;
        let preparation_ns = elapsed(opened, ended);
        let Some(artifact) = artifact else {
            return Ok(Some((
                LaneMeasurement {
                    activation_setup_ns,
                    execution_ns: 0,
                    preparation_ns,
                    region: region_identity(region)?,
                },
                false,
            )));
        };
        let restore = snapshot(&self.memory, function, region.block())?;
        let mut fuel = self.limits.fuel;
        let started = clock()?;
        let output = artifact.invoke_with_fuel(
            artifact.entry(),
            inputs,
            &mut self.memory,
            &mut self.host,
            self.limits,
            &mut fuel,
        );
        let finished = clock()?;
        self.memory.as_mut_slice().copy_from_slice(&restore);
        // The coordinator accepts this lane's result exactly as `execute`
        // does, without the offload output contract that lane never signs.
        if output.is_err() {
            return Ok(None);
        }
        Ok(Some((
            LaneMeasurement {
                activation_setup_ns,
                execution_ns: elapsed(started, finished),
                preparation_ns,
                region: region_identity(region)?,
            },
            true,
        )))
    }

    /// Returns this region's live-in values read from the current frame.
    pub(super) fn measured_inputs(
        &self,
        function: u32,
        block: u32,
        frame: &[Value],
    ) -> Result<Option<(Region, Vec<Value>)>> {
        let plan = self
            .plans
            .get(function as usize)
            .ok_or_else(invalid_module)?;
        let Some(region) = plan.graph.region(block) else {
            return Ok(None);
        };
        let mut inputs = vec![];
        for &register in region.inputs() {
            inputs.push(
                *frame.get(register as usize).ok_or_else(invalid_module)?,
            );
        }
        Ok(Some((region.clone(), inputs)))
    }
}

fn region_identity(region: &Region) -> Result<RegionTelemetryIdentity> {
    region
        .placement()
        .region_telemetry
        .clone()
        .ok_or_else(invalid_module)
}

#[inline]
const fn elapsed(started: u64, finished: u64) -> u64 {
    finished.saturating_sub(started)
}
