extern crate alloc;

#[cfg(test)]
mod tests;

use alloc::{vec, vec::Vec};

use ::polytime_portable::limits::Limits;
use polytime_compiler::{
    AnalysisHints, CandidateAvailability, CandidateAvailabilityReason,
    DemandEvidence, DemandRoot, ErrorKind as CompilerErrorKind,
    GlobalPlacementEvidence, GraphPlan, GuestPlacementPlanner,
    PlacementCandidate, Region,
    cost::{
        Cost, CostModel, ExecutionCost, PaperIndis2026, TargetCost,
        TransferCost, Workload,
    },
    environment::PlacementEnvironment,
    feedback::{
        MeasuredDemandSnapshot, MeasuredRegionCounter, WorkloadGeometry,
    },
    graph::{
        Instruction as GraphInstruction, Module as GraphModule, Terminator,
    },
    lower_module, specialize_closed_calls,
    target::Target,
};

use crate::{
    error::Result,
    hybrid::{
        ExecutionIdentity, ExecutionStats, FunctionPlan, HybridExecutor,
        RegionExecutor, RegionPreparation, RuntimePlanReplacement,
        UnsupportedRegionExecutor, execution_scope, invalid_module,
    },
    memory::{self, DefaultMemory, GuestMemory},
    portable::{PortableArtifact, memory::Memory},
    syscall::{Host, UnsupportedHost},
    wasm::WasmArtifact,
};

/// Precomputes the zeroed measured-demand counters and their region index.
fn counter_index(
    plans: &[FunctionPlan],
) -> (Vec<MeasuredRegionCounter>, Vec<Vec<u32>>) {
    let template = plans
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
    let slots = crate::hybrid::build_slots(plans.len(), &template, |counter| {
        (counter.function, counter.block)
    });
    (template, slots)
}

impl HybridExecutor<UnsupportedHost, DefaultMemory, UnsupportedRegionExecutor> {
    /// Creates a portable executor whose deterministic placement is Wasm.
    #[inline]
    pub fn new(module: &::polyasm::Module) -> Result<Self> {
        let memory = memory::default_memory(module.memory_pages())?;
        Self::new_wasm(module, memory, UnsupportedHost)
    }
}

impl<H, M> HybridExecutor<H, M, UnsupportedRegionExecutor>
where
    H: Host,
    M: GuestMemory,
{
    /// Creates the import-free Wasm engine while retaining a linked PolyASM
    /// whole-program fallback when one is carried by the same module.
    pub fn new_wasm(
        module: &::polyasm::Module,
        memory: M,
        host: H,
    ) -> Result<Self> {
        let model = CostModel::new(TargetCost {
            target: Target::Wasm,
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query: 1,
            },
        })
        .map_err(|_| invalid_module())?;
        let mut executor = Self::with_parts(
            module,
            memory,
            host,
            UnsupportedRegionExecutor,
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
        )?;
        executor.mark_forced_execution();
        Ok(executor)
    }
}

impl<H, M, R> HybridExecutor<H, M, R>
where
    H: Host,
    M: GuestMemory,
    R: RegionExecutor,
{
    /// Compiles and plans every reachable region before execution begins.
    #[allow(clippy::too_many_arguments)]
    pub fn with_parts(
        module: &::polyasm::Module,
        memory: M,
        host: H,
        regions: R,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        hints: AnalysisHints,
    ) -> Result<Self> {
        Self::with_parts_and_cost(
            module,
            memory,
            host,
            regions,
            model,
            workload,
            environment,
            hints,
            &PaperIndis2026,
        )
    }

    /// Compiles and plans with a caller-selected placement-cost equation.
    #[allow(clippy::too_many_arguments)]
    pub fn with_parts_and_cost<C>(
        module: &::polyasm::Module,
        memory: M,
        host: H,
        regions: R,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        hints: AnalysisHints,
        cost: &C,
    ) -> Result<Self>
    where
        C: Cost + ?Sized,
    {
        Self::with_parts_and_cost_and_roots(
            module,
            memory,
            host,
            regions,
            model,
            workload,
            environment,
            hints,
            cost,
            &[DemandRoot::entry(module.entry())],
        )
    }

    /// Creates a portable-only profiling executor without claiming a global
    /// heterogeneous optimum.
    ///
    /// Every non-Wasm candidate remains retained but deferred. After one
    /// complete representative lifecycle has been merged into a
    /// [`MeasuredDemandSnapshot`], [`crate::RuntimeOptimizer::replan_measured`]
    /// may atomically publish the first optimal heterogeneous plan.
    #[allow(clippy::too_many_arguments)]
    pub fn with_parts_for_measured_bootstrap(
        module: &::polyasm::Module,
        memory: M,
        host: H,
        regions: R,
        model: &CostModel,
        geometry: WorkloadGeometry,
        environment: &PlacementEnvironment,
        hints: AnalysisHints,
    ) -> Result<Self> {
        Self::with_parts_for_measured_bootstrap_reachability(
            module,
            memory,
            host,
            regions,
            model,
            geometry,
            environment,
            hints,
            &[module.entry()],
        )
    }

    /// Creates a portable bootstrap for one canonical function-reachability
    /// inventory without publishing that inventory as invocation demand.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_parts_for_measured_bootstrap_reachability(
        module: &::polyasm::Module,
        memory: M,
        host: H,
        regions: R,
        model: &CostModel,
        geometry: WorkloadGeometry,
        environment: &PlacementEnvironment,
        hints: AnalysisHints,
        reachability_functions: &[u32],
    ) -> Result<Self> {
        Self::with_parts_and_cost_for_measured_bootstrap_reachability(
            module,
            memory,
            host,
            regions,
            model,
            geometry,
            environment,
            hints,
            &PaperIndis2026,
            reachability_functions,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_parts_and_cost_for_measured_bootstrap_reachability<C>(
        module: &::polyasm::Module,
        memory: M,
        host: H,
        regions: R,
        model: &CostModel,
        geometry: WorkloadGeometry,
        environment: &PlacementEnvironment,
        hints: AnalysisHints,
        cost: &C,
        reachability_functions: &[u32],
    ) -> Result<Self>
    where
        C: Cost + ?Sized,
    {
        let workload = geometry.workload();
        if workload.queries != 1 {
            return Err(invalid_module());
        }
        let roots = bootstrap_reachability_roots(
            module,
            workload,
            reachability_functions,
        )?;
        if !environment.host_available {
            return Err(invalid_module());
        }
        let mut deferred = environment.clone();
        // The supplied in-process portable runtime is present even though
        // external accelerators are deliberately deferred during bootstrap.
        // Keeping host authority intact prevents bootstrap policy from
        // bypassing the ordinary `host_available` truth table.
        for resource in environment.devices.resources() {
            let mut resource = resource.clone();
            resource.available = false;
            deferred.devices.insert(resource);
        }
        let mut executor = Self::with_parts_and_cost_and_roots(
            module, memory, host, regions, model, workload, &deferred, hints,
            cost, &roots,
        )?;
        for record in
            ::alloc::sync::Arc::make_mut(&mut executor.candidate_availability)
        {
            if record.activation.target != Target::Wasm
                && record.reason
                    != CandidateAvailabilityReason::EnvironmentUnavailable
            {
                record.available = false;
                record.reason = CandidateAvailabilityReason::BootstrapDeferred;
            }
        }
        executor.placement_evidence.demand = DemandEvidence::Bootstrap {
            geometry: geometry.dimensions(),
            module_id: executor.module_id,
            workload,
        };
        executor.placement_evidence.demand_roots.clear();
        executor.placement_evidence.optimal = false;
        executor.placement_evidence.paper = None;
        executor.placement_evidence.proof =
            ::polytime_compiler::GlobalPlacementProof::PortableBootstrap;
        executor.workload_geometry = geometry;
        Ok(executor)
    }

    /// Compiles one guest against explicit entry or lifecycle demand roots.
    #[allow(clippy::too_many_arguments)]
    pub fn with_parts_and_cost_and_roots<C>(
        module: &::polyasm::Module,
        memory: M,
        host: H,
        mut regions: R,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        hints: AnalysisHints,
        cost: &C,
        roots: &[DemandRoot],
    ) -> Result<Self>
    where
        C: Cost + ?Sized,
    {
        #[cfg(feature = "guard-verify")]
        ::polyasm::verify(module).map_err(|_| invalid_module())?;
        let module_id = ::polytime_compiler::module_artifact_id(module)
            .ok_or_else(invalid_module)?;
        let portable = PortableArtifact::for_domain(module)?;
        let memory = match &portable {
            Some(portable) => portable.attach_preserving(memory)?,
            None => Memory::preserving(
                memory,
                module.memory_pages(),
                &[],
                &[],
                false,
            )?,
        };
        let memory_layout = memory.layout();
        let workload_geometry =
            WorkloadGeometry::entry(workload).map_err(|_| invalid_module())?;
        let source_graph =
            lower_module(module).map_err(|_| invalid_module())?;
        let entry = source_graph.entry.unwrap_or(u32::MAX);
        let fallback = if portable.is_none() {
            let wasm_entry = source_graph.entry.ok_or_else(invalid_module)?;
            Some(WasmArtifact::compile_graph(&source_graph, wasm_entry)?)
        } else {
            None
        };
        let graph = specialize_closed_calls(&source_graph)
            .map_err(|_| invalid_module())?;
        let candidate = GuestPlacementPlanner
            .candidate_graphs_with_cost_and_roots_for_artifact(
                &graph,
                hints,
                model,
                workload,
                environment,
                cost,
                roots,
                module_id,
            )
            .map_err(|_| invalid_module())?;
        let equation = cost.equation().ok_or_else(invalid_module)?;
        let (candidate_entry, mut graphs, demand, demand_roots) =
            candidate.into_parts();
        if candidate_entry != entry {
            return Err(invalid_module());
        }
        let mut availability = probe_candidate_records(&regions, &graphs)?;
        let mut portable_bootstrap =
            enable_incomplete_telemetry_bootstrap(&graphs, &mut availability)?;
        let mut rejected_candidates = 0_usize;
        let mut initial_search = None;
        let selected = loop {
            let selected = match GuestPlacementPlanner
                .reselect_graphs_with_demand(
                    &mut graphs,
                    &availability,
                    entry,
                    equation,
                    workload,
                    demand,
                ) {
                Ok(selected) => selected,
                Err(error)
                    if error.kind() == CompilerErrorKind::TargetIneligible
                        && !portable_bootstrap =>
                {
                    if !enable_portable_bootstrap(&graphs, &mut availability)? {
                        return Err(invalid_module());
                    }
                    portable_bootstrap = true;
                    continue;
                }
                Err(_) => return Err(invalid_module()),
            };
            initial_search.get_or_insert((
                selected.states_examined,
                selected.candidate_evaluations,
            ));
            let active = demanded_regions(&graphs);
            if let Err(error) = regions.begin_plan_update_for(&active) {
                regions.rollback_plan_update();
                return Err(error);
            }
            match prepare_selected_records(
                &mut regions,
                &graphs,
                &mut availability,
                module.memory_pages(),
            ) {
                Ok(true) => break selected,
                Ok(false) => {
                    regions.rollback_plan_update();
                    rejected_candidates = rejected_candidates
                        .checked_add(1)
                        .ok_or_else(invalid_module)?;
                    if rejected_candidates > availability.len() {
                        return Err(invalid_module());
                    }
                }
                Err(error) => {
                    regions.rollback_plan_update();
                    return Err(error);
                }
            }
        };
        let (initial_states_examined, initial_candidate_evaluations) =
            initial_search.ok_or_else(invalid_module)?;
        let staged = (|| {
            let placement_evidence = GlobalPlacementEvidence {
                activation_cost_ns: selected.activation_cost_ns,
                activation_setup_ns: selected.activation_setup_ns,
                activation_variable_ns: selected.activation_variable_ns,
                candidate_evaluations: selected.candidate_evaluations,
                demand: selected.demand,
                demand_roots,
                entry,
                equation,
                optimal: selected.optimal && !portable_bootstrap,
                objective_ns: selected.objective_ns,
                initial_candidate_evaluations,
                initial_states_examined,
                paper: if portable_bootstrap {
                    None
                } else {
                    selected.paper
                },
                plan_fingerprint: selected.plan_fingerprint,
                proof: if portable_bootstrap {
                    ::polytime_compiler::GlobalPlacementProof::PortableBootstrap
                } else {
                    selected.proof
                },
                region_cost_ns: selected.region_cost_ns,
                regions: u32::try_from(
                    graphs
                        .iter()
                        .map(|graph| graph.regions().len())
                        .sum::<usize>(),
                )
                .map_err(|_| invalid_module())?,
                states_examined: selected.states_examined,
                workload,
            };
            let active = demanded_regions(&graphs);
            regions.retain_plan_regions(&active)?;
            let mut plans = graphs
                .into_iter()
                .map(|plan| {
                    let fallbacks = plan
                        .regions()
                        .iter()
                        .map(|region| region_fallback(&graph, region))
                        .collect::<Result<Vec<_>>>()?;
                    Ok(FunctionPlan {
                        fallbacks,
                        graph: plan,
                        prepared: Vec::new(),
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let mut preparations = Vec::new();
            let mut region_sequence = 0_u64;
            for (function, plan) in plans.iter_mut().enumerate() {
                for region in plan.graph.regions() {
                    let target = region.placement().target.clone();
                    let demanded = region.visits() != 0;
                    let scope = demanded.then(|| execution_scope(region));
                    let ready = demanded
                        && (target == Target::Wasm
                            || availability.iter().any(|available| {
                                available.function == function as u32
                                    && available.block == region.block()
                                    && available.activation
                                        == region.placement().activation
                                    && available.available
                            }));
                    preparations.push(RegionPreparation {
                        activation: region.placement().activation.clone(),
                        block: region.block(),
                        candidates: ::alloc::sync::Arc::from(
                            region.candidates(),
                        ),
                        device: region.placement().device.clone(),
                        function: function as u32,
                        identity: ExecutionIdentity {
                            invocation_id: 1,
                            plan_epoch: 1,
                            region_sequence,
                        },
                        ready,
                        scope,
                        target,
                        visits: region.visits(),
                    });
                    plan.prepared.push(ready);
                    region_sequence = region_sequence
                        .checked_add(1)
                        .ok_or_else(invalid_module)?;
                }
            }
            Ok((availability, placement_evidence, plans, preparations))
        })();
        let (candidate_availability, placement_evidence, plans, preparations) =
            match staged {
                Ok(staged) => {
                    regions.commit_plan_update();
                    staged
                }
                Err(error) => {
                    regions.rollback_plan_update();
                    return Err(error);
                }
            };
        let preparation_slots = crate::hybrid::build_slots(
            plans.len(),
            &preparations,
            |preparation| (preparation.function, preparation.block),
        );
        let (counter_template, counter_slots) = counter_index(&plans);
        let source_call_memo = ::alloc::vec![None; graph.functions.len()];
        Ok(Self {
            execution_evidence: true,
            executions: Vec::new(),
            fallback,
            graph,
            host,
            last_invocation_complete: false,
            last_invocation_function: None,
            last_invocation_regions_complete: false,
            last_stats: ExecutionStats::default(),
            limits: Limits::unmetered(u32::MAX),
            memory,
            memory_layout,
            measured_counters: None,
            measurement: None,
            module_id,
            workload_geometry,
            candidate_availability: candidate_availability.into(),
            next_invocation_id: 1,
            placement_evidence,
            plan_epoch: 1,
            plans,
            portable,
            preparations: preparations.into(),
            rollback_buffer: Vec::new(),
            preparation_slots,
            source_call_memo,
            portable_host_validated: false,
            #[cfg(feature = "runtime-jit")]
            portable_frame: ::polytime_jit::portable::native::Frame::new(),
            #[cfg(feature = "runtime-jit")]
            portable_entries: Vec::new(),
            frame_pool: Vec::new(),
            visit_pool: Vec::new(),
            counter_template,
            counter_slots,
            regions,
            source_graph,
        })
    }

    pub(crate) fn replace_runtime_plans(
        &mut self,
        replacement: RuntimePlanReplacement,
    ) -> Result<usize> {
        let RuntimePlanReplacement {
            demand,
            demand_roots,
            equation,
            measured_counters,
            plans: mut replacements,
            workload,
            workload_geometry,
        } = replacement;
        match (demand, measured_counters.as_deref()) {
            (
                DemandEvidence::Measured {
                    geometry,
                    measured_regions,
                    measured_visits,
                    module_id,
                    source_plan_epoch,
                },
                Some(counters),
            ) => {
                let snapshot = MeasuredDemandSnapshot::new(
                    self.module_id,
                    source_plan_epoch,
                    workload_geometry,
                    demand_roots.clone(),
                    counters.to_vec(),
                );
                if module_id != self.module_id
                    || source_plan_epoch != self.plan_epoch
                    || geometry != workload_geometry.dimensions()
                    || workload_geometry.workload() != workload
                    || u32::try_from(counters.len()) != Ok(measured_regions)
                    || snapshot
                        .measured_visits()
                        .map_err(|_| invalid_module())?
                        != measured_visits
                {
                    return Err(invalid_module());
                }
            }
            (DemandEvidence::Measured { .. }, None)
            | (DemandEvidence::Bootstrap { .. }, Some(_))
            | (DemandEvidence::Conservative { .. }, Some(_)) => {
                return Err(invalid_module());
            }
            (
                DemandEvidence::Bootstrap {
                    geometry,
                    module_id,
                    workload: bootstrap_workload,
                },
                None,
            ) => {
                if module_id != self.module_id
                    || geometry != workload_geometry.dimensions()
                    || bootstrap_workload != workload
                    || workload_geometry.workload() != workload
                    || !demand_roots.is_empty()
                {
                    return Err(invalid_module());
                }
            }
            (DemandEvidence::Conservative { .. }, None) => {
                if workload_geometry.workload() != workload {
                    return Err(invalid_module());
                }
            }
        }
        if replacements.len() != self.plans.len() {
            return Err(invalid_module());
        }
        for (plan, replacement) in self.plans.iter().zip(&replacements) {
            if plan.fallbacks.len() != replacement.regions().len()
                || plan
                    .graph
                    .regions()
                    .iter()
                    .zip(replacement.regions())
                    .any(|(old, new)| old.block() != new.block())
            {
                return Err(invalid_module());
            }
        }
        let next_epoch =
            self.plan_epoch.checked_add(1).ok_or_else(invalid_module)?;
        let mut availability =
            probe_candidate_records(&self.regions, &replacements)?;
        let mut portable_bootstrap = enable_incomplete_telemetry_bootstrap(
            &replacements,
            &mut availability,
        )?;
        let mut rejected_candidates = 0_usize;
        let mut initial_search = None;
        let selected = loop {
            let selected = match GuestPlacementPlanner
                .reselect_graphs_with_demand(
                    &mut replacements,
                    &availability,
                    self.placement_evidence.entry,
                    equation,
                    workload,
                    demand,
                ) {
                Ok(selected) => selected,
                Err(error)
                    if error.kind() == CompilerErrorKind::TargetIneligible
                        && !portable_bootstrap =>
                {
                    if !enable_portable_bootstrap(
                        &replacements,
                        &mut availability,
                    )? {
                        return Err(invalid_module());
                    }
                    portable_bootstrap = true;
                    continue;
                }
                Err(_) => return Err(invalid_module()),
            };
            initial_search.get_or_insert((
                selected.states_examined,
                selected.candidate_evaluations,
            ));
            let active = demanded_regions(&replacements);
            if let Err(error) = self.regions.begin_plan_update_for(&active) {
                self.regions.rollback_plan_update();
                return Err(error);
            }
            match prepare_selected_records(
                &mut self.regions,
                &replacements,
                &mut availability,
                self.memory_layout.pages(),
            ) {
                Ok(true) => break selected,
                Ok(false) => {
                    self.regions.rollback_plan_update();
                    rejected_candidates = rejected_candidates
                        .checked_add(1)
                        .ok_or_else(invalid_module)?;
                    if rejected_candidates > availability.len() {
                        return Err(invalid_module());
                    }
                }
                Err(error) => {
                    self.regions.rollback_plan_update();
                    return Err(error);
                }
            }
        };
        let (initial_states_examined, initial_candidate_evaluations) =
            initial_search.ok_or_else(invalid_module)?;
        let staged = (|| {
            let active = demanded_regions(&replacements);
            self.regions.retain_plan_regions(&active)?;
            let mut preparations = Vec::new();
            let mut prepared = Vec::new();
            let mut region_sequence = 0_u64;
            for (function, graph) in replacements.iter().enumerate() {
                let mut function_prepared = Vec::new();
                for region in graph.regions() {
                    let target = region.placement().target.clone();
                    let demanded = region.visits() != 0;
                    let scope = demanded.then(|| execution_scope(region));
                    let ready = demanded
                        && (target == Target::Wasm
                            || availability.iter().any(|candidate| {
                                candidate.function == function as u32
                                    && candidate.block == region.block()
                                    && candidate.activation
                                        == region.placement().activation
                                    && candidate.available
                            }));
                    function_prepared.push(ready);
                    preparations.push(RegionPreparation {
                        activation: region.placement().activation.clone(),
                        block: region.block(),
                        candidates: ::alloc::sync::Arc::from(
                            region.candidates(),
                        ),
                        device: region.placement().device.clone(),
                        function: function as u32,
                        identity: ExecutionIdentity {
                            invocation_id: self.next_invocation_id,
                            plan_epoch: next_epoch,
                            region_sequence,
                        },
                        ready,
                        scope,
                        target,
                        visits: region.visits(),
                    });
                    region_sequence = region_sequence
                        .checked_add(1)
                        .ok_or_else(invalid_module)?;
                }
                prepared.push(function_prepared);
            }
            Ok((availability, preparations, prepared))
        })();
        let (availability, preparations, prepared) = match staged {
            Ok(staged) => {
                self.regions.commit_plan_update();
                staged
            }
            Err(error) => {
                self.regions.rollback_plan_update();
                return Err(error);
            }
        };
        let invalidated = self
            .plans
            .iter()
            .zip(&replacements)
            .filter(|(old, new)| old.graph != **new)
            .map(|(old, _)| old.graph.regions().len())
            .sum();
        for ((plan, graph), prepared) in
            self.plans.iter_mut().zip(replacements).zip(prepared)
        {
            plan.graph = graph;
            plan.prepared = prepared;
        }
        self.candidate_availability = availability.into();
        self.executions.clear();
        self.last_invocation_complete = false;
        self.last_invocation_function = None;
        self.last_invocation_regions_complete = false;
        self.measured_counters = measured_counters;
        self.preparation_slots = crate::hybrid::build_slots(
            self.plans.len(),
            &preparations,
            |preparation| (preparation.function, preparation.block),
        );
        let (counter_template, counter_slots) = counter_index(&self.plans);
        self.counter_template = counter_template;
        self.counter_slots = counter_slots;
        self.preparations = preparations.into();
        self.plan_epoch = next_epoch;
        self.placement_evidence.activation_cost_ns =
            selected.activation_cost_ns;
        self.placement_evidence.activation_setup_ns =
            selected.activation_setup_ns;
        self.placement_evidence.activation_variable_ns =
            selected.activation_variable_ns;
        self.placement_evidence.candidate_evaluations =
            selected.candidate_evaluations;
        self.placement_evidence.demand = selected.demand;
        self.placement_evidence.demand_roots = demand_roots;
        self.placement_evidence.equation = equation;
        self.placement_evidence.optimal =
            selected.optimal && !portable_bootstrap;
        self.placement_evidence.initial_candidate_evaluations =
            initial_candidate_evaluations;
        self.placement_evidence.initial_states_examined =
            initial_states_examined;
        self.placement_evidence.objective_ns = selected.objective_ns;
        self.placement_evidence.paper = if portable_bootstrap {
            None
        } else {
            selected.paper
        };
        self.placement_evidence.plan_fingerprint = selected.plan_fingerprint;
        self.placement_evidence.proof = if portable_bootstrap {
            ::polytime_compiler::GlobalPlacementProof::PortableBootstrap
        } else {
            selected.proof
        };
        self.placement_evidence.region_cost_ns = selected.region_cost_ns;
        self.placement_evidence.states_examined = selected.states_examined;
        self.placement_evidence.workload = workload;
        self.workload_geometry = workload_geometry;
        Ok(invalidated)
    }
}

fn probe_candidate_records<R>(
    regions: &R,
    graphs: &[GraphPlan],
) -> Result<Vec<CandidateAvailability>>
where
    R: RegionExecutor,
{
    let mut availability = Vec::new();
    for (function, graph) in graphs.iter().enumerate() {
        let function = u32::try_from(function).map_err(|_| invalid_module())?;
        for region in graph.regions() {
            for candidate_index in 0..region.candidates().len() {
                let candidate = &region.candidates()[candidate_index];
                let selected = region
                    .with_candidate(candidate_index)
                    .map_err(|_| invalid_module())?;
                let reason = if !candidate.environment_available {
                    CandidateAvailabilityReason::EnvironmentUnavailable
                } else if region.visits() == 0
                    && candidate.reference_only
                    && candidate.target == Target::Wasm
                {
                    CandidateAvailabilityReason::PortableBootstrap
                } else if candidate.reference_only {
                    CandidateAvailabilityReason::BootstrapDeferred
                } else if region.visits() == 0
                    && !candidate.region_telemetry_available
                {
                    CandidateAvailabilityReason::MissingTelemetry
                } else {
                    regions
                        .probe_candidate(execution_scope(&selected), &selected)
                };
                availability.push(CandidateAvailability {
                    activation: selected.placement().activation.clone(),
                    available: matches!(
                        reason,
                        CandidateAvailabilityReason::InternalWasm
                            | CandidateAvailabilityReason::PortableBootstrap
                            | CandidateAvailabilityReason::Ready
                    ),
                    block: selected.block(),
                    function,
                    reason,
                });
            }
        }
    }
    Ok(availability)
}

struct CandidateRecordCursor<'a> {
    next: usize,
    records: &'a [CandidateAvailability],
}

impl<'a> CandidateRecordCursor<'a> {
    #[inline]
    const fn new(records: &'a [CandidateAvailability]) -> Self {
        Self { next: 0, records }
    }

    #[inline]
    fn finish(self) -> Result<()> {
        if self.next != self.records.len() {
            return Err(invalid_module());
        }
        Ok(())
    }

    fn take(
        &mut self,
        function: u32,
        region: &Region,
        candidate: &PlacementCandidate,
    ) -> Result<(usize, &'a CandidateAvailability)> {
        let index = self.next;
        let record = self.records.get(index).ok_or_else(invalid_module)?;
        self.next = self.next.checked_add(1).ok_or_else(invalid_module)?;
        if record.function != function
            || record.block != region.block()
            || record.activation != candidate.activation
        {
            return Err(invalid_module());
        }
        Ok((index, record))
    }
}

fn enable_portable_bootstrap(
    graphs: &[GraphPlan],
    availability: &mut [CandidateAvailability],
) -> Result<bool> {
    let mut enabled = Vec::new();
    let mut already_enabled = false;
    let mut environment_unavailable = false;
    let mut records = CandidateRecordCursor::new(availability);
    for (function, graph) in graphs.iter().enumerate() {
        let function = u32::try_from(function).map_err(|_| invalid_module())?;
        for region in graph.regions() {
            let mut portable_reference = false;
            for candidate in region.candidates() {
                let (record_index, record) =
                    records.take(function, region, candidate)?;
                if !candidate.reference_only || candidate.target != Target::Wasm
                {
                    continue;
                }
                if portable_reference {
                    return Err(invalid_module());
                }
                portable_reference = true;
                if !candidate.environment_available {
                    environment_unavailable = true;
                } else if region.visits() == 0
                    && record.available
                    && record.reason
                        == CandidateAvailabilityReason::PortableBootstrap
                {
                    already_enabled = true;
                } else if record.available
                    || record.reason
                        != CandidateAvailabilityReason::BootstrapDeferred
                {
                    return Err(invalid_module());
                } else {
                    enabled.push(record_index);
                }
            }
            if !portable_reference {
                return Err(invalid_module());
            }
        }
    }
    records.finish()?;
    if environment_unavailable {
        return Ok(false);
    }
    for record in &enabled {
        availability[*record].available = true;
        availability[*record].reason =
            CandidateAvailabilityReason::PortableBootstrap;
    }
    Ok(already_enabled || !enabled.is_empty())
}

fn enable_incomplete_telemetry_bootstrap(
    graphs: &[GraphPlan],
    availability: &mut [CandidateAvailability],
) -> Result<bool> {
    let mut incomplete = false;
    let mut records = CandidateRecordCursor::new(availability);
    for (function, graph) in graphs.iter().enumerate() {
        let function = u32::try_from(function).map_err(|_| invalid_module())?;
        for region in graph.regions() {
            for candidate in region.candidates() {
                let (_, record) = records.take(function, region, candidate)?;
                // An attested runtime generation was claimed for this process
                // from above, so an exact optimum may not silently drop it:
                // the snapshot stays incomplete until that claim is priced.
                // A runtime the executor reached and which then refused this
                // exact region is the one exception: that refusal is the
                // claim's own final answer, so no probe of this process will
                // ever price the region on that lane. An absent or
                // non-transactional runtime leaves the claim unanswered.
                incomplete |= region.visits() != 0
                    && !candidate.reference_only
                    && candidate.environment_available
                    && !candidate.region_telemetry_available
                    && (matches!(
                        record.reason,
                        CandidateAvailabilityReason::InternalWasm
                            | CandidateAvailabilityReason::Ready
                    ) || (candidate
                        .activation
                        .runtime_fingerprint
                        .is_some()
                        && record.reason
                            != CandidateAvailabilityReason::PrepareRejected));
            }
        }
    }
    records.finish()?;
    if !incomplete {
        return Ok(false);
    }
    let mut record = 0_usize;
    for graph in graphs {
        for region in graph.regions() {
            for candidate in region.candidates() {
                if !candidate.reference_only && availability[record].available {
                    availability[record].available = false;
                    availability[record].reason =
                        CandidateAvailabilityReason::BootstrapDeferred;
                } else if !candidate.reference_only
                    && candidate.environment_available
                    && !candidate.region_telemetry_available
                    && candidate.activation.runtime_fingerprint.is_some()
                    && availability[record].reason
                        != CandidateAvailabilityReason::PrepareRejected
                {
                    // An attested runtime this process cannot measure is
                    // never priced by any probe, so its deferred record keeps
                    // the first fail-closed static reason. Every other lane,
                    // a runtime that refused this exact region included,
                    // still reports the outcome the executor observed.
                    availability[record].reason =
                        CandidateAvailabilityReason::MissingTelemetry;
                }
                record += 1;
            }
        }
    }
    enable_portable_bootstrap(graphs, availability)
}

fn prepare_selected_records<R>(
    regions: &mut R,
    graphs: &[GraphPlan],
    availability: &mut [CandidateAvailability],
    memory_pages: u32,
) -> Result<bool>
where
    R: RegionExecutor,
{
    for (function, graph) in graphs.iter().enumerate() {
        let function = u32::try_from(function).map_err(|_| invalid_module())?;
        for region in graph.regions() {
            if region.visits() == 0 || region.placement().target == Target::Wasm
            {
                continue;
            }
            let scope = execution_scope(region);
            if !regions.prepare(function, scope, region, memory_pages)? {
                let reason =
                    regions.candidate_unavailable_reason(scope, region);
                if matches!(
                    reason,
                    CandidateAvailabilityReason::InternalWasm
                        | CandidateAvailabilityReason::Ready
                ) {
                    return Err(invalid_module());
                }
                let record = availability
                    .iter_mut()
                    .find(|record| {
                        record.function == function
                            && record.block == region.block()
                            && record.activation
                                == region.placement().activation
                    })
                    .ok_or_else(invalid_module)?;
                if !record.available {
                    return Err(invalid_module());
                }
                record.available = false;
                record.reason = reason;
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn demanded_regions(graphs: &[GraphPlan]) -> Vec<Region> {
    graphs
        .iter()
        .flat_map(|graph| graph.regions())
        .filter(|region| region.visits() != 0)
        .cloned()
        .collect()
}

pub(super) fn region_fallback(
    module: &GraphModule,
    region: &Region,
) -> Result<Option<WasmArtifact>> {
    let block = &region.function().blocks[0];
    if matches!(block.terminator, Terminator::PortableFallback { .. })
        || matches!(
            block.instructions.as_slice(),
            [GraphInstruction::Call { .. }]
        )
    {
        return Ok(None);
    }
    let module = GraphModule {
        functions: vec![region.function().clone()],
        entry: Some(0),
        memory_pages: module.memory_pages,
        debug: None,
    };
    WasmArtifact::compile_graph(&module, 0).map(Some)
}

fn bootstrap_reachability_roots(
    module: &::polyasm::Module,
    workload: Workload,
    functions: &[u32],
) -> Result<Vec<DemandRoot>> {
    if functions.is_empty()
        || functions.windows(2).any(|pair| pair[0] >= pair[1])
        || functions
            .iter()
            .any(|function| *function as usize >= module.functions().len())
    {
        return Err(invalid_module());
    }
    Ok(functions
        .iter()
        .map(|function| {
            DemandRoot::enforced_upper_bound(
                *function,
                1,
                "polyasm-bootstrap-reachability-sentinel",
                1,
                workload.input_bytes_per_query,
                0,
                0,
                1,
            )
        })
        .collect())
}
