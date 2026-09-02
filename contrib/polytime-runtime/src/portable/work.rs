//! Fixed-memory `wasm-direct` work lifecycle over numeric function indexes.

extern crate alloc;

#[cfg(feature = "compiler-graph")]
mod demand;
mod engine;
#[cfg(feature = "compiler-graph")]
mod evidence;
mod lifecycle;
#[cfg(test)]
mod tests;

#[cfg(feature = "compiler-graph")]
use alloc::collections::BTreeMap;
use alloc::{sync::Arc, vec::Vec};
#[cfg(feature = "compiler-graph")]
use core::fmt;
use core::{
    alloc::Layout,
    ffi::{CStr, c_void},
    ptr,
};

use polyasm_format::syscall::Id;
use polyasm_format::work::{Role, Work};
#[cfg(feature = "compiler-graph")]
use polytime_compiler::{
    BuiltinCost, CandidateAvailability, CandidateAvailabilityReason, Cost,
    DemandEvidence, DemandRoot, DemandRootProvenance, ExecutionLane,
    GlobalPlacementEvidence, GlobalPlacementProof, MeasuredDemandSnapshot,
    MetricStream, ModuleId, RegionAssignment, Workload, WorkloadGeometry,
    environment::PlacementEnvironment, target::Target,
};
use wasm_direct_core::dylib::{
    abi::{GuestFutureLayout, GuestPoll},
    handle::GuestWorkHandle,
};

#[cfg(feature = "compiler-graph")]
use crate::{
    AdaptiveError, AdaptiveUpdate, AutoPlacement, BackendExecution,
    ExecutionScope, ExecutionStats, HybridExecutor, LaneMeasurements,
    MonotonicClock, RegionExecution, RegionPreparation, RegionRoute,
    RuntimeOptimizer, Tier1RegionExecutor,
};
use crate::{
    error::{Error, ErrorKind, Result},
    memory::LinearMemory,
    syscall::Host,
};

use crate::portable::{
    PortableArtifact, PortableGuestMemory, PortableHost, PortableInstance,
    PortableLane, UnsupportedPortableHost,
};

#[cfg(feature = "compiler-graph")]
use self::demand::{MeasuredWorkBudget, WorkDemandBudget, WorkDemandState};
#[cfg(feature = "compiler-graph")]
pub use self::demand::{WorkDemand, WorkPollDemand};
use self::engine::WorkEngine;
#[cfg(feature = "compiler-graph")]
pub use self::evidence::{
    WorkExecutionEvidence, WorkExecutionSummary, WorkInvocationEvidence,
    WorkLaneReceipt, WorkOutputIdentity, WorkOutputKind, WorkOutputReceipt,
    WorkSelectedExecutionEngine, WorkSelectedExecutionReceipt,
    WorkSelectedOutputReceipt,
};
pub use self::lifecycle::PolytimeWork;
#[cfg(test)]
use self::lifecycle::decode_layout;

use ::polytime_portable::portable::link::{
    GUEST_LAYOUT_ALIGN, GUEST_LAYOUT_BYTES,
};

use crate::consts::NO_LOCATION;

/// A single provider shared by graph regions and PolyASM-machine fallbacks.
pub trait WorkHost: Host + PortableHost {}

impl<T> WorkHost for T where T: Host + PortableHost {}

/// A decoded PolyASM module with a numeric work-lifecycle table.
#[derive(Clone)]
pub struct PolytimeWorkModule<H = UnsupportedPortableHost> {
    artifact: Arc<PortableArtifact>,
    #[cfg(feature = "compiler-graph")]
    cost: BuiltinCost,
    #[cfg(feature = "compiler-graph")]
    domain: Option<Arc<::polyasm::Module>>,
    #[cfg(feature = "compiler-graph")]
    environment: Option<PlacementEnvironment>,
    host: H,
}

impl PolytimeWorkModule<UnsupportedPortableHost> {
    /// Decodes a `POLY` v6 artifact and requires a work-lifecycle section.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "decode_work_module",
        level = tracing::Level::INFO,
        skip(bytes),
        err(Display),
    ))]
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let artifact = PortableArtifact::decode(bytes)?;
        if artifact.lifecycle().is_none() {
            return Err(invalid());
        }
        Ok(Self {
            artifact: Arc::new(artifact),
            #[cfg(feature = "compiler-graph")]
            cost: BuiltinCost::default(),
            #[cfg(feature = "compiler-graph")]
            domain: ::polyasm::decode(bytes).ok().map(Arc::new),
            #[cfg(feature = "compiler-graph")]
            environment: None,
            host: UnsupportedPortableHost,
        })
    }
}

impl<H> PolytimeWorkModule<H>
where
    H: WorkHost,
{
    /// Selects the built-in equation retained by every work replan.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn with_cost(mut self, cost: BuiltinCost) -> Self {
        self.cost = cost;
        self
    }

    /// Replaces the numeric host provider after validating every import.
    pub fn with_host<T>(self, host: T) -> Result<PolytimeWorkModule<T>>
    where
        T: WorkHost,
    {
        self.artifact.validate_host(&host)?;
        Ok(PolytimeWorkModule {
            artifact: self.artifact,
            #[cfg(feature = "compiler-graph")]
            cost: self.cost,
            #[cfg(feature = "compiler-graph")]
            domain: self.domain,
            #[cfg(feature = "compiler-graph")]
            environment: self.environment,
            host,
        })
    }

    /// Selects the lane every work of this module retires its guest on.
    ///
    /// A lane this build did not compile is refused here rather than answered
    /// by the other lane.
    #[inline]
    pub fn with_lane(mut self, lane: PortableLane) -> Result<Self> {
        self.artifact =
            Arc::new(Arc::unwrap_or_clone(self.artifact).with_lane(lane)?);
        Ok(self)
    }

    /// Sets whether placement withholds a lane with no region telemetry.
    #[inline]
    pub fn with_region_telemetry(mut self, region_telemetry: bool) -> Self {
        self.artifact = Arc::new(
            Arc::unwrap_or_clone(self.artifact)
                .with_region_telemetry(region_telemetry),
        );
        self
    }

    /// Replaces the placement environment every graph-unit solve reads.
    ///
    /// The default local environment carries no host identity, so no region
    /// candidate acquires the `RegionTelemetryIdentity` a generation-2 lane
    /// needs, and every region keeps the reference-only internal-Wasm
    /// candidate. This runtime has no clock and cannot measure that cost
    /// itself, so the caller supplies the host identity together with the
    /// DRA, kernel-probe or Prometheus observations bound to it. The exact
    /// identities to observe are published as each candidate's
    /// `region_telemetry` by [`PolytimeWork::region_preparations`], and later
    /// observations of those identities re-enter the running work through
    /// [`PolytimeWork::refresh_placement`].
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn with_placement_environment(
        mut self,
        environment: PlacementEnvironment,
    ) -> Self {
        self.environment = Some(environment);
        self
    }

    /// Returns every numeric host call this artifact's code reaches.
    ///
    /// A host is installed only when it serves the complete list, so this is
    /// what an installer inspects before [`PolytimeWorkModule::with_host`]
    /// refuses one.
    #[inline]
    pub fn imports(&self) -> &[Id] {
        self.artifact.imports()
    }

    /// Iterates every execution-authoritative numeric work identity.
    #[inline]
    pub fn ids(&self) -> impl ExactSizeIterator<Item = u32> + '_ {
        let works = self
            .artifact
            .lifecycle()
            .map_or(&[][..], ::polyasm_format::work::Table::works);
        works.iter().map(Work::id)
    }
}

impl<H> PolytimeWorkModule<H>
where
    H: Clone + WorkHost,
{
    /// Selects one work exclusively by its execution-authoritative numeric ID.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "get_work_template",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    pub fn get(&self, id: u32) -> Result<PolytimeWorkTemplate<H>> {
        let table = self.artifact.lifecycle().ok_or_else(invalid)?;
        let work = table.get(id).cloned().ok_or_else(invalid)?;
        Ok(PolytimeWorkTemplate {
            artifact: self.artifact.clone(),
            #[cfg(feature = "compiler-graph")]
            cost: self.cost,
            #[cfg(feature = "compiler-graph")]
            domain: self.domain.clone(),
            #[cfg(feature = "compiler-graph")]
            environment: self.environment.clone(),
            heap_alloc: table.heap_alloc(),
            heap_dealloc: table.heap_dealloc(),
            host: self.host.clone(),
            work,
        })
    }
}

/// A reusable numeric guest-work template.
#[derive(Clone)]
pub struct PolytimeWorkTemplate<H> {
    artifact: Arc<PortableArtifact>,
    #[cfg(feature = "compiler-graph")]
    cost: BuiltinCost,
    #[cfg(feature = "compiler-graph")]
    domain: Option<Arc<::polyasm::Module>>,
    #[cfg(feature = "compiler-graph")]
    environment: Option<PlacementEnvironment>,
    heap_alloc: u32,
    heap_dealloc: u32,
    host: H,
    work: Work,
}

impl<H> PolytimeWorkTemplate<H>
where
    H: Clone + WorkHost,
{
    /// Returns the optional manifest without creating executable work state.
    #[inline]
    pub fn manifest_str(&self) -> Option<&CStr> {
        let manifest = self.work.manifest();
        if manifest.is_empty() {
            None
        } else {
            CStr::from_bytes_with_nul(manifest).ok()
        }
    }

    /// Creates one work over a newly allocated, permanently fixed memory.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "instantiate_work",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    pub fn instantiate(&self) -> Result<PolytimeWork<H>> {
        self.instantiate_inner(
            #[cfg(feature = "compiler-graph")]
            Workload::queries(1),
            #[cfg(feature = "compiler-graph")]
            None,
            #[cfg(feature = "compiler-graph")]
            None,
            #[cfg(feature = "compiler-graph")]
            None,
            #[cfg(feature = "compiler-graph")]
            None,
        )
    }

    /// Creates one work planned for an exact repeated-query byte workload.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn instantiate_with_workload(
        &self,
        workload: Workload,
    ) -> Result<PolytimeWork<H>> {
        if workload.queries == 0 {
            return Err(invalid());
        }
        self.instantiate_inner(workload, None, None, None, None)
    }

    /// Creates one work with an enforced complete-lifecycle demand bound.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn instantiate_with_workload_and_demand(
        &self,
        workload: Workload,
        demand: WorkDemand,
    ) -> Result<PolytimeWork<H>> {
        if workload.queries == 0 {
            return Err(invalid());
        }
        self.instantiate_inner(workload, Some(demand), None, None, None)
    }

    /// Creates one disposable conservative work that measures every demanded
    /// lane across construction, Ready completion, and real Dealloc.
    ///
    /// The caller must execute one complete representative query, call
    /// [`PolytimeWork::complete_lane_measurement`], publish the returned epoch,
    /// and discard this work before constructing the reported optimal work.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn instantiate_for_lane_measurement(
        &self,
        workload: Workload,
        demand: WorkDemand,
        clock: MonotonicClock,
    ) -> Result<PolytimeWork<H>> {
        if workload.queries == 0 {
            return Err(invalid());
        }
        self.instantiate_inner(workload, Some(demand), None, None, Some(clock))
    }

    /// Creates a portable profiling work bound to one exact query geometry.
    ///
    /// Construction calls are included automatically. The caller executes one
    /// complete representative query and atomically publishes the first
    /// optimal plan with [`PolytimeWork::complete_measured_bootstrap`].
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn instantiate_for_measured_bootstrap(
        &self,
        workload: Workload,
        dimensions: &str,
    ) -> Result<PolytimeWork<H>> {
        let geometry = WorkloadGeometry::new(workload, dimensions)
            .map_err(|_| missing_demand_bounds())?;
        self.instantiate_inner(workload, None, Some(geometry), None, None)
    }

    /// Creates an optimal work from one complete geometry-bound bootstrap.
    #[cfg(feature = "compiler-graph")]
    pub fn instantiate_with_measured_snapshot(
        &self,
        snapshot: &MeasuredDemandSnapshot,
    ) -> Result<PolytimeWork<H>> {
        let workload = snapshot.geometry().workload();
        if workload.queries != 1 {
            return Err(missing_demand_bounds());
        }
        self.instantiate_inner(
            workload,
            None,
            Some(snapshot.geometry()),
            Some(snapshot),
            None,
        )
    }

    fn instantiate_inner(
        &self,
        #[cfg(feature = "compiler-graph")] workload: Workload,
        #[cfg(feature = "compiler-graph")] demand: Option<WorkDemand>,
        #[cfg(feature = "compiler-graph")] geometry: Option<WorkloadGeometry>,
        #[cfg(feature = "compiler-graph")] snapshot: Option<
            &MeasuredDemandSnapshot,
        >,
        #[cfg(feature = "compiler-graph")] measurement_clock: Option<
            MonotonicClock,
        >,
    ) -> Result<PolytimeWork<H>> {
        #[cfg(feature = "compiler-graph")]
        let demand = match (&self.domain, demand, geometry, snapshot) {
            (Some(_), Some(demand), None, None) => {
                Some(WorkDemandState::Conservative(WorkDemandBudget::new(
                    demand,
                    self.work.clone(),
                    self.heap_alloc,
                    self.heap_dealloc,
                    workload,
                )?))
            }
            (Some(_), None, Some(_), None) => {
                Some(WorkDemandState::Bootstrap {
                    snapshots: Vec::new(),
                })
            }
            (Some(_), None, Some(_), Some(snapshot)) => Some(
                WorkDemandState::Measured(MeasuredWorkBudget::new(snapshot)?),
            ),
            (Some(_), _, _, _) => return Err(missing_demand_bounds()),
            (None, _, _, _) => None,
        };
        let memory = LinearMemory::new(self.artifact.memory_pages())
            .ok_or_else(memory_unavailable)?;
        #[cfg(feature = "compiler-graph")]
        let bootstrap_reachability = engine::bootstrap_reachability_functions(
            self.heap_alloc,
            self.heap_dealloc,
            &self.work,
        );
        let instance = WorkEngine::new(engine::WorkEngineInput {
            artifact: self.artifact.clone(),
            #[cfg(feature = "compiler-graph")]
            bootstrap_reachability,
            #[cfg(feature = "compiler-graph")]
            cost: self.cost,
            #[cfg(feature = "compiler-graph")]
            demand,
            #[cfg(feature = "compiler-graph")]
            domain: self.domain.clone(),
            #[cfg(feature = "compiler-graph")]
            environment: self.environment.clone(),
            #[cfg(feature = "compiler-graph")]
            geometry,
            host: self.host.clone(),
            #[cfg(feature = "compiler-graph")]
            measurement_clock,
            memory,
            #[cfg(feature = "compiler-graph")]
            snapshot: snapshot.cloned(),
            #[cfg(feature = "compiler-graph")]
            workload,
        })?;
        PolytimeWork::instantiate(
            instance,
            self.heap_alloc,
            self.heap_dealloc,
            self.work.clone(),
        )
    }
}

#[cfg(feature = "compiler-graph")]
fn adaptive_runtime_error(
    error: AdaptiveError<::core::convert::Infallible>,
) -> Error {
    match error {
        AdaptiveError::Planner(error) => Error::new(
            ErrorKind::InvalidModule,
            error.function().unwrap_or(NO_LOCATION),
            error.block().unwrap_or(NO_LOCATION),
        ),
        AdaptiveError::Runtime(error) => error,
        AdaptiveError::Telemetry(_) => invalid(),
    }
}

#[inline]
fn invalid() -> Error {
    Error::new(ErrorKind::InvalidModule, NO_LOCATION, NO_LOCATION)
}

#[inline]
fn memory_unavailable() -> Error {
    Error::new(ErrorKind::MemoryUnavailable, NO_LOCATION, NO_LOCATION)
}

#[cfg(feature = "compiler-graph")]
#[inline]
fn missing_demand_bounds() -> Error {
    Error::new(ErrorKind::MissingDemandBounds, NO_LOCATION, NO_LOCATION)
}

#[inline]
fn numeric_overflow() -> Error {
    Error::new(ErrorKind::NumericOverflow, NO_LOCATION, NO_LOCATION)
}
