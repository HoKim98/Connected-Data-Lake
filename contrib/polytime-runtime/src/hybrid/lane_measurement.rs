extern crate alloc;

#[cfg(test)]
mod tests;

use alloc::{vec, vec::Vec};
use core::slice;

use polytime_compiler::{
    ActivationIdentity, CandidateAvailabilityReason, Region,
    environment::{
        ActivationTelemetrySample, MetricKind, MetricOrigin,
        PlacementEnvironment, RegionTelemetryIdentity, RegionTelemetrySample,
    },
    target::Target,
    telemetry::{MetricStream, RuntimeMetrics, collect_metrics},
};

use crate::{
    error::Result,
    hybrid::{
        HybridExecutor, RegionContext, RegionExecutor, execution::snapshot,
        execution_scope, invalid_module, plan_transaction::region_fallback,
        validate_outputs,
    },
    memory::GuestMemory,
    portable::PortableArtifact,
    syscall::Host,
    value::Value,
    wasm::{self, WasmArtifact},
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
#[derive(Clone, Debug, PartialEq, Eq)]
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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaneMeasurements {
    /// One record per region and lane the guest really prepared and ran.
    pub measurements: Vec<LaneMeasurement>,
    /// Activations an executor explicitly observed as environment-unavailable.
    ///
    /// Missing, non-transactional, or rejecting executors are capability gaps,
    /// not environment observations, and therefore do not enter this list.
    pub unavailable: Vec<ActivationIdentity>,
}

/// Publishes one measurement guest's elapsed lane times into its exact host
/// environment.
///
/// Existing exact observations win, so a caller may safely combine explicit
/// operator telemetry with this one runtime epoch. Every new sample enters
/// through the compiler's ordinary runtime-metrics transport rather than
/// mutating the planner snapshot out of band.
pub fn publish_lane_measurements(
    environment: &mut PlacementEnvironment,
    measured: &LaneMeasurements,
) -> Result<()> {
    let mut epoch = MeasuredMetrics {
        activations: Vec::new(),
        regions: Vec::new(),
    };
    let mut sequence = environment
        .telemetry
        .activation_samples()
        .iter()
        .map(|sample| sample.sequence)
        .chain(
            environment
                .telemetry
                .region_samples()
                .iter()
                .map(|sample| sample.sequence),
        )
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(invalid_module)?;
    for activation in &measured.unavailable {
        epoch.activations.push(ActivationTelemetrySample {
            activation: activation.clone(),
            host: None,
            kind: MetricKind::Available,
            origin: MetricOrigin::Runtime,
            sequence,
            value: 0,
        });
        sequence = sequence.checked_add(1).ok_or_else(invalid_module)?;
    }
    let mut activations = Vec::new();
    for measurement in &measured.measurements {
        let region = &measurement.region;
        if !activations.contains(&region.activation) {
            activations.push(region.activation.clone());
            if !environment
                .telemetry
                .has_exact_activation_setup_observation(
                    &region.activation,
                    region.host,
                )
            {
                epoch.activations.push(ActivationTelemetrySample {
                    activation: region.activation.clone(),
                    host: Some(region.host),
                    kind: MetricKind::ExecutionSetupNs,
                    origin: MetricOrigin::Runtime,
                    sequence,
                    value: measurement.activation_setup_ns,
                });
                sequence =
                    sequence.checked_add(1).ok_or_else(invalid_module)?;
            }
        }
        if !environment
            .telemetry
            .has_exact_region_preparation_observation(region)
        {
            epoch.regions.push(RegionTelemetrySample {
                region: region.clone(),
                kind: MetricKind::RegionPreparationNs,
                origin: MetricOrigin::Runtime,
                sequence,
                value: measurement.preparation_ns,
            });
            sequence = sequence.checked_add(1).ok_or_else(invalid_module)?;
        }
        if !environment
            .telemetry
            .has_exact_region_execution_observation(region)
        {
            epoch.regions.push(RegionTelemetrySample {
                region: region.clone(),
                kind: MetricKind::RegionExecutionNsPerVisit,
                origin: MetricOrigin::Runtime,
                sequence,
                value: measurement.execution_ns,
            });
            sequence = sequence.checked_add(1).ok_or_else(invalid_module)?;
        }
    }
    // A pull-based stream drains from the end, so preserve publication order.
    epoch.activations.reverse();
    epoch.regions.reverse();
    match collect_metrics(
        &mut environment.telemetry,
        &mut RuntimeMetrics(epoch),
    ) {
        Ok(()) => Ok(()),
        Err(error) => match error {},
    }
}

struct MeasuredMetrics {
    activations: Vec<ActivationTelemetrySample>,
    regions: Vec<RegionTelemetrySample>,
}

impl MetricStream for MeasuredMetrics {
    type Error = ::core::convert::Infallible;

    #[inline]
    fn next_sample(
        &mut self,
    ) -> ::core::result::Result<
        Option<::polytime_compiler::environment::TelemetrySample>,
        Self::Error,
    > {
        Ok(None)
    }

    #[inline]
    fn next_activation_sample(
        &mut self,
    ) -> ::core::result::Result<Option<ActivationTelemetrySample>, Self::Error>
    {
        Ok(self.activations.pop())
    }

    #[inline]
    fn next_region_sample(
        &mut self,
    ) -> ::core::result::Result<Option<RegionTelemetrySample>, Self::Error>
    {
        Ok(self.regions.pop())
    }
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
    /// Returns whether this disposable executor owns an unfinished lane pass.
    #[inline]
    pub const fn is_lane_measurement_active(&self) -> bool {
        self.measurement.is_some()
    }

    /// Starts one caller-clocked lane pass before any guest lifecycle call.
    ///
    /// This form deliberately does not require a domain entry: work-library
    /// containers are rooted by their lifecycle table and use the closed
    /// graph's absent-entry sentinel.
    pub fn begin_lane_measurement(
        &mut self,
        module: &::polyasm::Module,
        clock: MonotonicClock,
    ) -> Result<()> {
        if self.measurement.is_some() {
            return Err(invalid_module());
        }
        let opened = clock()?;
        let activated = match PortableArtifact::for_domain(module) {
            Ok(Some(_)) => true,
            Ok(None) => self.source_graph.entry.is_some_and(|entry| {
                WasmArtifact::compile_graph(&self.source_graph, entry).is_ok()
            }),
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
        Ok(())
    }

    /// Finishes one full lifecycle pass and measures demanded but unreached
    /// regions before the caller discards the measurement guest.
    pub fn finish_lane_measurement(&mut self) -> Result<LaneMeasurements> {
        let remaining = self.measure_unreached();
        let mut pass = self.measurement.take().ok_or_else(invalid_module)?;
        remaining?;
        let mut dropped = ::alloc::vec![false; pass.measurements.len()];
        for (_, _, index) in pass.pending.iter() {
            let Some(slot) = dropped.get_mut(*index) else {
                return Err(invalid_module());
            };
            *slot = true;
        }
        let mut measurements = Vec::with_capacity(pass.measurements.len());
        for (index, measurement) in pass.measurements.into_iter().enumerate() {
            if !dropped.get(index).copied().unwrap_or_default() {
                measurements.push(measurement);
            }
        }
        Ok(LaneMeasurements {
            measurements,
            unavailable: pass
                .probed
                .into_iter()
                .filter(|(_, ready)| !ready)
                .map(|(activation, _)| activation)
                .collect(),
        })
    }

    /// Executes the planned entry once and measures every demanded region on
    /// every lane that region's executor genuinely offers.
    ///
    /// The guest runs exactly as it would without measurement; each trial
    /// restores fixed memory byte-identically afterwards. Externally visible
    /// eDMA/ePipe effects are not undone, so this guest process, its host and
    /// its lane set must be discarded before the reported placement is run.
    pub fn measure_entry(
        &mut self,
        module: &::polyasm::Module,
        args: &[Value],
        clock: MonotonicClock,
    ) -> Result<LaneMeasurements> {
        if self.source_graph.entry.is_none() {
            return Err(invalid_module());
        }
        self.begin_lane_measurement(module, clock)?;
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let executed = self.invoke_entry(args, &mut out);
        if let Err(error) = executed {
            self.measurement = None;
            return Err(error);
        }
        self.finish_lane_measurement()
    }

    /// Records explicit environment availability or successful admission.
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
    #[inline]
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
        let Some(&(_, _, index)) = pass.pending.get(entry) else {
            return Err(invalid_module());
        };
        let mut seen = 0_usize;
        pass.pending.retain(|_| {
            let keep = seen != entry;
            seen = seen.saturating_add(1);
            keep
        });
        let measurement = pass
            .measurements
            .get_mut(index)
            .ok_or_else(invalid_module)?;
        measurement.execution_ns = execution_ns;
        Ok(())
    }

    /// Returns the clock supplied for this measurement guest.
    #[inline]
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
        let availability = self.regions.probe_candidate(scope, region);
        let ready = availability == CandidateAvailabilityReason::Ready;
        if matches!(
            availability,
            CandidateAvailabilityReason::Ready
                | CandidateAvailabilityReason::EnvironmentUnavailable
        ) {
            self.note_probe(&region.placement().activation, ready)?;
        }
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
        let identity = self
            .preparations
            .iter()
            .find(|preparation| {
                preparation.function == function
                    && preparation.block == region.block()
            })
            .map(|preparation| preparation.identity)
            .ok_or_else(invalid_module)?;
        self.regions.set_execution_identity(identity);
        let mut region_out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let output = self.regions.invoke(
            scope,
            region,
            inputs,
            RegionContext {
                function,
                host: &mut self.host,
                memory: &mut self.memory,
            },
            &mut region_out,
        );
        let finished = clock()?;
        self.memory.as_mut_slice().copy_from_slice(&restore);
        if output
            .and_then(|count| validate_outputs(region, &region_out[..count]))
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
