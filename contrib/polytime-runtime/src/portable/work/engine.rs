#[cfg(feature = "compiler-graph")]
use alloc::{boxed::Box, vec};

#[cfg(feature = "compiler-graph")]
use crate::portable::work::{
    AdaptiveError, AdaptiveUpdate, AutoPlacement, BackendExecution,
    BuiltinCost, CandidateAvailability, DemandRoot, DemandRootProvenance,
    ExecutionStats,
    GlobalPlacementEvidence, HybridExecutor, LaneMeasurements,
    MeasuredDemandSnapshot, MeasuredWorkBudget, MetricStream, ModuleId,
    MonotonicClock, PlacementEnvironment, RegionExecution, RegionPreparation,
    RuntimeOptimizer, Tier1RegionExecutor, WorkDemandState, Workload,
    WorkloadGeometry, adaptive_runtime_error, missing_demand_bounds,
};
use crate::portable::work::{
    Arc, Limits, LinearMemory, PortableArtifact, PortableGuestMemory,
    PortableInstance, Result, Role, Vec, Work, WorkHost, invalid,
    numeric_overflow,
};

pub(super) struct WorkEngineInput<H>
where
    H: WorkHost,
{
    pub(crate) artifact: Arc<PortableArtifact>,
    #[cfg(feature = "compiler-graph")]
    pub(crate) bootstrap_reachability: Vec<u32>,
    #[cfg(feature = "compiler-graph")]
    pub(crate) cost: BuiltinCost,
    #[cfg(feature = "compiler-graph")]
    pub(crate) demand: Option<WorkDemandState>,
    #[cfg(feature = "compiler-graph")]
    pub(crate) domain: Option<Arc<::polyasm::Module>>,
    #[cfg(feature = "compiler-graph")]
    pub(crate) environment: Option<PlacementEnvironment>,
    #[cfg(feature = "compiler-graph")]
    pub(crate) geometry: Option<WorkloadGeometry>,
    pub(crate) host: H,
    #[cfg(feature = "compiler-graph")]
    pub(crate) measurement_clock: Option<MonotonicClock>,
    pub(crate) memory: LinearMemory,
    #[cfg(feature = "compiler-graph")]
    pub(crate) snapshot: Option<MeasuredDemandSnapshot>,
    #[cfg(feature = "compiler-graph")]
    pub(crate) workload: Workload,
}

#[cfg(feature = "compiler-graph")]
pub(super) struct HybridWorkEngine<H>
where
    H: WorkHost,
{
    cost: BuiltinCost,
    pub(crate) demand: WorkDemandState,
    executor: HybridExecutor<H, LinearMemory, Tier1RegionExecutor>,
    optimizer: RuntimeOptimizer,
    placement: AutoPlacement,
}

pub(super) enum WorkEngine<H>
where
    H: WorkHost,
{
    #[cfg(feature = "compiler-graph")]
    Hybrid(Box<HybridWorkEngine<H>>),
    Portable(PortableInstance<LinearMemory, H>),
}

impl<H> WorkEngine<H>
where
    H: WorkHost,
{
    #[cfg(feature = "compiler-graph")]
    pub(super) fn set_execution_evidence(&mut self, enabled: bool) {
        match self {
            Self::Hybrid(state) => {
                state.executor.set_execution_evidence(enabled)
            }
            Self::Portable(_) => {}
        }
    }

    pub(super) fn new(input: WorkEngineInput<H>) -> Result<Self> {
        let WorkEngineInput {
            artifact,
            #[cfg(feature = "compiler-graph")]
            bootstrap_reachability,
            #[cfg(feature = "compiler-graph")]
            cost,
            #[cfg(feature = "compiler-graph")]
            demand,
            #[cfg(feature = "compiler-graph")]
            domain,
            #[cfg(feature = "compiler-graph")]
            environment,
            #[cfg(feature = "compiler-graph")]
            geometry,
            host,
            #[cfg(feature = "compiler-graph")]
            measurement_clock,
            memory,
            #[cfg(feature = "compiler-graph")]
            snapshot,
            #[cfg(feature = "compiler-graph")]
            workload,
        } = input;
        #[cfg(feature = "compiler-graph")]
        if let Some(domain) = domain {
            let demand = demand.ok_or_else(missing_demand_bounds)?;
            let mut placement =
                AutoPlacement::local_requiring_region_telemetry(
                    workload,
                    artifact.requires_region_telemetry(),
                )?;
            // A caller-supplied environment is complete: it carries the host
            // identity, the DRA inventory and every telemetry observation the
            // solve may read. Merging it into the default would silently mix
            // two inventories and leave the selected plan unattributable.
            if let Some(environment) = environment {
                *placement.environment_mut() = environment;
            }
            let regions = Tier1RegionExecutor::new(*placement.board());
            let mut executor = match (&demand, geometry, snapshot.as_ref()) {
                (WorkDemandState::Conservative(demand), None, None) => {
                    HybridExecutor::with_parts_and_cost_and_roots(
                        &domain,
                        memory,
                        host,
                        regions,
                        placement.model(),
                        placement.workload(),
                        placement.environment(),
                        placement.hints(),
                        &cost,
                        demand.roots(),
                    )?
                }
                (WorkDemandState::Bootstrap { .. }, Some(geometry), None)
                | (WorkDemandState::Measured(_), Some(geometry), Some(_)) => {
                    HybridExecutor::with_parts_and_cost_for_measured_bootstrap_reachability(
                        &domain,
                        memory,
                        host,
                        regions,
                        placement.model(),
                        geometry,
                        placement.environment(),
                        placement.hints(),
                        &cost,
                        &bootstrap_reachability,
                    )?
                }
                _ => return Err(missing_demand_bounds()),
            };
            // The executor derived its own artifact from the domain module,
            // so the lane the caller named on `artifact` has to be carried
            // across. Without this the derived artifact keeps the default,
            // and in a build carrying both lanes every PolyASM fallback runs
            // on the switch loop under the compiled lane's name.
            executor.set_portable_lane(artifact.lane())?;
            if let Some(clock) = measurement_clock {
                if !matches!(demand, WorkDemandState::Conservative(_)) {
                    return Err(missing_demand_bounds());
                }
                executor.begin_lane_measurement(&domain, clock)?;
            }
            if let (WorkDemandState::Measured(_), Some(snapshot)) =
                (&demand, snapshot.as_ref())
            {
                RuntimeOptimizer::new()
                    .replan_measured(
                        &mut executor,
                        placement.model(),
                        placement.workload(),
                        placement.environment(),
                        placement.hints(),
                        &cost,
                        snapshot,
                    )
                    .map_err(adaptive_runtime_error)?;
            }
            return Ok(Self::Hybrid(Box::new(HybridWorkEngine {
                cost,
                demand,
                executor,
                optimizer: RuntimeOptimizer::new(),
                placement,
            })));
        }
        artifact.instantiate(memory, host).map(Self::Portable)
    }

    #[inline]
    pub(super) fn finalize_host_work(&mut self, cancelled: bool) -> Result<()> {
        self.host_mut().finalize_work(cancelled)
    }

    /// Compiles every lifecycle entry point before the first one is called.
    ///
    /// A guest that compiled a role on first call would put that compilation
    /// inside the first measured iteration. This is the one place where the
    /// lane, the budget flag, the provider type and the whole entry set are
    /// all fixed, so it is the one place that can do it.
    #[cfg(feature = "runtime-jit")]
    pub(super) fn prepare_lane(
        &mut self,
        entries: &[u32],
        limits: Limits,
    ) -> Result<()> {
        match self {
            #[cfg(feature = "compiler-graph")]
            Self::Hybrid(state) => {
                state.executor.prepare_portable(entries, limits)
            }
            Self::Portable(instance) => instance.prepare(entries, limits),
        }
    }

    #[cfg(all(test, feature = "runtime-jit"))]
    pub(super) fn compiled_fallback_entries(&self) -> usize {
        match self {
            #[cfg(feature = "compiler-graph")]
            Self::Hybrid(state) => state.executor.compiled_fallback_entries(),
            Self::Portable(_) => 0,
        }
    }

    #[cfg(feature = "runtime-jit")]
    pub(super) fn fast_role(
        &mut self,
        function: u32,
        frame: &mut ::polytime_jit::portable::native::Frame,
        limits: Limits,
    ) -> Option<::polytime_jit::portable::native::Entry> {
        match self {
            #[cfg(feature = "compiler-graph")]
            Self::Hybrid(state) => {
                #[cfg(feature = "guard-cost")]
                if !matches!(state.demand, WorkDemandState::Conservative(_)) {
                    return None;
                }
                state.executor.set_limits(limits);
                state.executor.fast_role_entry(function, frame, limits)
            }
            Self::Portable(instance) => {
                instance.fast_entry(function, frame, limits)
            }
        }
    }

    #[cfg(feature = "runtime-jit")]
    pub(super) fn direct_role(
        &mut self,
        function: u32,
        frame: &mut ::polytime_jit::portable::native::Frame,
        limits: Limits,
        host_slot: *mut *mut (),
    ) -> Option<::polytime_jit::portable::native::Direct> {
        match self {
            #[cfg(feature = "compiler-graph")]
            Self::Hybrid(state) => {
                #[cfg(feature = "guard-cost")]
                if !matches!(state.demand, WorkDemandState::Conservative(_)) {
                    return None;
                }
                state.executor.set_limits(limits);
                #[cfg(feature = "guard-cost")]
                state.demand.charge(function).ok()?;
                state
                    .executor
                    .direct_role_entry(function, frame, limits, host_slot)
            }
            Self::Portable(_) => None,
        }
    }

    #[cfg(feature = "runtime-jit")]
    #[inline(always)]
    pub(super) fn invoke_fast(
        &mut self,
        entry: ::polytime_jit::portable::native::Entry,
        frame: &mut ::polytime_jit::portable::native::Frame,
        function: u32,
        args: &[u64; ::polytime_jit::portable::native::MAX_ENTRY_ARGUMENTS],
        limits: Limits,
    ) -> Result<u64> {
        match self {
            #[cfg(feature = "compiler-graph")]
            Self::Hybrid(state) => {
                #[cfg(not(feature = "guard-cost"))]
                let _ = function;
                #[cfg(feature = "guard-cost")]
                state.demand.charge(function)?;
                state.executor.invoke_fast(entry, frame, args)
            }
            Self::Portable(instance) => {
                instance.invoke_fast(entry, frame, args, limits)
            }
        }
    }

    pub(super) fn invoke_record(
        &mut self,
        function: u32,
        args: &[u64],
        limits: Limits,
    ) -> Result<u64> {
        match self {
            #[cfg(feature = "compiler-graph")]
            Self::Hybrid(state) => {
                #[cfg(feature = "guard-cost")]
                state.demand.charge(function)?;
                state.executor.set_limits(limits);
                let result = state.executor.invoke_record(function, args);
                if result.is_ok() {
                    match &mut state.demand {
                        WorkDemandState::Bootstrap { snapshots } => {
                            snapshots.push(
                                state.executor.measured_demand_snapshot()?,
                            );
                        }
                        WorkDemandState::Measured(demand) => {
                            demand.snapshots.push(
                                state.executor.measured_demand_snapshot()?,
                            );
                        }
                        WorkDemandState::Conservative(_) => {}
                    }
                }
                result
            }
            Self::Portable(instance) => {
                instance.invoke_record(function, args, limits)
            }
        }
    }

    /// Runs one cancellation-only portable record without placement evidence.
    pub(super) fn invoke_cancellation_record(
        &mut self,
        function: u32,
        args: &[u64],
        limits: Limits,
    ) -> Result<u64> {
        match self {
            #[cfg(feature = "compiler-graph")]
            Self::Hybrid(state) => {
                state.executor.set_limits(limits);
                state.executor.invoke_portable_record(function, args)
            }
            Self::Portable(instance) => {
                instance.invoke_record(function, args, limits)
            }
        }
    }

    pub(super) fn memory(&self) -> &dyn PortableGuestMemory {
        match self {
            #[cfg(feature = "compiler-graph")]
            Self::Hybrid(state) => state.executor.portable_memory(),
            Self::Portable(instance) => instance.memory(),
        }
    }

    pub(super) fn memory_mut(&mut self) -> &mut dyn PortableGuestMemory {
        match self {
            #[cfg(feature = "compiler-graph")]
            Self::Hybrid(state) => state.executor.portable_memory_mut(),
            Self::Portable(instance) => instance.memory_mut(),
        }
    }

    pub(super) fn host_mut(&mut self) -> &mut H {
        match self {
            #[cfg(feature = "compiler-graph")]
            Self::Hybrid(state) => state.executor.portable_host_mut(),
            Self::Portable(instance) => instance.host_mut(),
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn backend_executions(&self) -> &[BackendExecution] {
        match self {
            Self::Hybrid(state) => state.executor.region_executor().events(),
            Self::Portable(_) => &[],
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn last_stats(&self) -> Option<ExecutionStats> {
        match self {
            Self::Hybrid(state) => Some(state.executor.last_stats()),
            Self::Portable(_) => None,
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn candidate_availability(&self) -> &[CandidateAvailability] {
        match self {
            Self::Hybrid(state) => state.executor.candidate_availability(),
            Self::Portable(_) => &[],
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn candidate_availability_arc(
        &self,
    ) -> Arc<[CandidateAvailability]> {
        match self {
            Self::Hybrid(state) => {
                Arc::clone(state.executor.candidate_availability_arc())
            }
            Self::Portable(_) => Arc::from([]),
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn demand_roots(&self) -> &[DemandRoot] {
        match self {
            Self::Hybrid(state) => state.demand.roots(),
            Self::Portable(_) => &[],
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn placement_evidence(
        &self,
    ) -> Option<&GlobalPlacementEvidence> {
        match self {
            Self::Hybrid(state) => Some(state.executor.placement_evidence()),
            Self::Portable(_) => None,
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn plan_epoch(&self) -> u64 {
        match self {
            Self::Hybrid(state) => state.executor.plan_epoch(),
            Self::Portable(_) => 0,
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn module_id(&self) -> ModuleId {
        match self {
            Self::Hybrid(state) => state.executor.module_id(),
            Self::Portable(_) => ModuleId::NONE,
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn region_executions(&self) -> &[RegionExecution] {
        match self {
            Self::Hybrid(state) => state.executor.region_executions(),
            Self::Portable(_) => &[],
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn region_preparations(&self) -> &[RegionPreparation] {
        match self {
            Self::Hybrid(state) => state.executor.preparations(),
            Self::Portable(_) => &[],
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn region_preparations_arc(&self) -> Arc<[RegionPreparation]> {
        match self {
            Self::Hybrid(state) => {
                Arc::clone(state.executor.preparations_arc())
            }
            Self::Portable(_) => Arc::from([]),
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn validate_role(&self, role: Role) -> Result<()> {
        match self {
            Self::Hybrid(state) => state.demand.validate_role(role),
            Self::Portable(_) => Ok(()),
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn is_measured_bootstrap(&self) -> bool {
        matches!(
            self,
            Self::Hybrid(state)
                if matches!(state.demand, WorkDemandState::Bootstrap { .. })
        )
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn complete_measured_bootstrap(
        &mut self,
        heap_alloc: u32,
        heap_dealloc: u32,
        work: &Work,
    ) -> Result<(AdaptiveUpdate, MeasuredDemandSnapshot)> {
        let Self::Hybrid(state) = self else {
            return Err(missing_demand_bounds());
        };
        let WorkDemandState::Bootstrap { snapshots } = &mut state.demand else {
            return Err(missing_demand_bounds());
        };
        let snapshot = MeasuredDemandSnapshot::merge(snapshots)
            .map_err(|_| missing_demand_bounds())?;
        validate_bootstrap_roots(&snapshot, heap_alloc, heap_dealloc, work)?;
        let replacement = MeasuredWorkBudget::new(&snapshot)?;
        let update = state
            .optimizer
            .replan_measured(
                &mut state.executor,
                state.placement.model(),
                state.placement.workload(),
                state.placement.environment(),
                state.placement.hints(),
                &state.cost,
                &snapshot,
            )
            .map_err(adaptive_runtime_error)?;
        state.demand = WorkDemandState::Measured(replacement);
        Ok((update, snapshot))
    }

    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub(super) fn is_lane_measurement_active(&self) -> bool {
        matches!(
            self,
            Self::Hybrid(state)
                if state.executor.is_lane_measurement_active()
        )
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn finish_lane_measurement(
        &mut self,
    ) -> Result<LaneMeasurements> {
        let Self::Hybrid(state) = self else {
            return Err(missing_demand_bounds());
        };
        state.executor.finish_lane_measurement()
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn complete_measured_execution(&mut self) -> Result<()> {
        let Self::Hybrid(state) = self else {
            return Err(missing_demand_bounds());
        };
        let WorkDemandState::Measured(demand) = &state.demand else {
            return Err(missing_demand_bounds());
        };
        let observed = MeasuredDemandSnapshot::merge(&demand.snapshots)
            .map_err(|_| missing_demand_bounds())?;
        if observed.plan_epoch() != state.executor.plan_epoch()
            || demand.expected.plan_epoch() >= observed.plan_epoch()
            || observed.module_id() != demand.expected.module_id()
            || observed.geometry() != demand.expected.geometry()
            || observed.roots() != demand.expected.roots()
            || observed.counters() != demand.expected.counters()
            || state.executor.measured_counters()
                != Some(demand.expected.counters())
        {
            return Err(missing_demand_bounds());
        }
        Ok(())
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn refresh_placement<S>(
        &mut self,
        source: &mut S,
    ) -> ::core::result::Result<Option<AdaptiveUpdate>, AdaptiveError<S::Error>>
    where
        S: MetricStream,
    {
        match self {
            Self::Hybrid(state) => {
                // A measured work already contains construction snapshots for
                // its current epoch. Replanning in place would retain those
                // old snapshots beside later calls from the new epoch. A
                // complete lifecycle must instead be finalized and a fresh
                // measured instance constructed from the committed snapshot.
                if !matches!(state.demand, WorkDemandState::Conservative(_)) {
                    return Err(
                        AdaptiveError::Runtime(missing_demand_bounds()),
                    );
                }
                let hints = state.placement.hints();
                let model = state.placement.model().clone();
                let workload = state.placement.workload();
                state.optimizer.refresh(
                    &mut state.executor,
                    source,
                    &model,
                    workload,
                    state.placement.environment_mut(),
                    hints,
                    &state.cost,
                )
            }
            Self::Portable(_) => Err(AdaptiveError::Runtime(invalid())),
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn set_workload(
        &mut self,
        workload: Workload,
    ) -> Result<AdaptiveUpdate> {
        if workload.queries == 0 {
            return Err(invalid());
        }
        match self {
            Self::Hybrid(state) => {
                let WorkDemandState::Conservative(current) = &state.demand
                else {
                    return Err(missing_demand_bounds());
                };
                let replacement_demand = current.reset(workload)?;
                let mut replacement_placement = state.placement.clone();
                replacement_placement.set_workload(workload)?;
                let update = state
                    .optimizer
                    .replan_with_roots(
                        &mut state.executor,
                        replacement_placement.model(),
                        workload,
                        replacement_placement.environment(),
                        replacement_placement.hints(),
                        &state.cost,
                        replacement_demand.roots(),
                    )
                    .map_err(adaptive_runtime_error)?;
                state.placement = replacement_placement;
                state.demand =
                    WorkDemandState::Conservative(replacement_demand);
                Ok(update)
            }
            Self::Portable(_) => Err(invalid()),
        }
    }

    #[cfg(feature = "compiler-graph")]
    pub(super) fn workload(&self) -> Option<Workload> {
        match self {
            Self::Hybrid(state) => Some(state.placement.workload()),
            Self::Portable(_) => None,
        }
    }

    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub(super) const fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid(_))
    }
}

#[cfg(feature = "compiler-graph")]
pub(super) fn bootstrap_reachability_functions(
    heap_alloc: u32,
    heap_dealloc: u32,
    work: &Work,
) -> Vec<u32> {
    let mut functions = vec![
        heap_alloc,
        heap_dealloc,
        work.function(Role::Alloc),
        work.function(Role::Start),
        work.function(Role::Poll),
        work.function(Role::Dealloc),
    ];
    functions.sort_unstable();
    functions.dedup();
    functions
}

#[cfg(feature = "compiler-graph")]
fn validate_bootstrap_roots(
    snapshot: &MeasuredDemandSnapshot,
    heap_alloc: u32,
    heap_dealloc: u32,
    work: &Work,
) -> Result<()> {
    let mut minimum = Vec::<(u32, u64)>::new();
    for function in [
        heap_alloc,
        heap_dealloc,
        work.function(Role::Alloc),
        work.function(Role::Start),
        work.function(Role::Dealloc),
    ] {
        if let Some((_, calls)) = minimum
            .iter_mut()
            .find(|(candidate, _)| *candidate == function)
        {
            *calls = calls.checked_add(1).ok_or_else(numeric_overflow)?;
        } else {
            minimum.push((function, 1));
        }
    }
    let poll = work.function(Role::Poll);
    for root in snapshot.roots() {
        if root.provenance != DemandRootProvenance::MeasuredComplete
            || !minimum
                .iter()
                .any(|(function, _)| *function == root.function)
                && root.function != poll
        {
            return Err(missing_demand_bounds());
        }
        let required = minimum
            .iter()
            .find(|(function, _)| *function == root.function)
            .map_or(0, |(_, calls)| *calls);
        if root.invocations_per_query < required
            || (root.function != heap_alloc
                && root.function != poll
                && root.invocations_per_query != required)
        {
            return Err(missing_demand_bounds());
        }
    }
    if minimum.iter().any(|(function, calls)| {
        snapshot
            .roots()
            .iter()
            .find(|root| root.function == *function)
            .is_none_or(|root| root.invocations_per_query < *calls)
    }) {
        return Err(missing_demand_bounds());
    }
    Ok(())
}
