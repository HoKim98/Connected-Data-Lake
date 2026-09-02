extern crate alloc;

#[cfg(test)]
mod tests;

use alloc::{string::String, vec::Vec};

use crate::{
    capability::{Capability, CapabilityReport},
    cost::{
        ActivationIdentity, AdditiveCost, Cost, CostBreakdown, CostModel,
        ExecutionCost, LaneTargetCost, PaperEquationEvidence, PaperIndis2026,
        Placement, PlacementCandidate, PlacementPlanner,
        RegionalExecutionAccounting, TargetCost, TransferCost, TransferMode,
        Workload,
    },
    environment::{
        DeviceResource, PlacementEnvironment, RegionTelemetryIdentity,
    },
    error::{Error, ErrorKind, Result},
    feedback::ModuleId,
    target::Target,
};
use ::wasm_direct_core::primitive::{BigPrimitive, Primitive};

const NANOS_PER_SECOND: u128 = 1_000_000_000;

impl TransferCost {
    /// A target that does not transfer data.
    pub const LOCAL: Self = Self {
        mode: TransferMode::Local,
        setup_ns: 0,
        bandwidth_bytes_per_second: None,
        latency_ns_per_query: 0,
    };

    /// Creates a remote transfer contract.
    #[inline]
    pub const fn remote(
        setup_ns: u64,
        bandwidth_bytes_per_second: Option<u64>,
        latency_ns_per_query: u64,
    ) -> Self {
        Self {
            mode: TransferMode::Remote,
            setup_ns,
            bandwidth_bytes_per_second,
            latency_ns_per_query,
        }
    }

    pub(crate) fn evaluate(&self, workload: Workload) -> Result<u128> {
        let variable = self.variable(workload)?;
        u128::from(self.setup_ns)
            .checked_add(
                u128::from(workload.queries)
                    .checked_mul(variable)
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?,
            )
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))
    }

    pub(super) fn variable(&self, workload: Workload) -> Result<u128> {
        let payload = match (
            self.mode,
            workload.bytes_per_query(),
            self.bandwidth_bytes_per_second,
        ) {
            (TransferMode::Local, _, _) => 0,
            (TransferMode::Remote, 0, _) => 0,
            (TransferMode::Remote, bytes, Some(bandwidth))
                if bandwidth != 0 =>
            {
                ceil_div(
                    bytes
                        .checked_mul(NANOS_PER_SECOND)
                        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?,
                    u128::from(bandwidth),
                )?
            }
            _ => return Err(Error::new(ErrorKind::InvalidMemory)),
        };
        u128::from(self.latency_ns_per_query)
            .checked_add(payload)
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))
    }
}

impl ExecutionCost {
    fn evaluate(&self, queries: u64) -> Result<u128> {
        u128::from(queries)
            .checked_mul(u128::from(self.ns_per_query))
            .and_then(|value| value.checked_add(u128::from(self.setup_ns)))
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))
    }
}

impl TargetCost {
    /// Evaluates with the default [`PaperIndis2026`] equation.
    #[inline]
    pub fn evaluate(&self, workload: Workload) -> Result<CostBreakdown> {
        PaperIndis2026.evaluate(self, workload)
    }

    pub(super) fn evaluate_components(
        &self,
        workload: Workload,
        include_setup: bool,
    ) -> Result<CostBreakdown> {
        let transfer_ns = self.transfer.evaluate(workload)?;
        let execute_ns = self.execute.evaluate(workload.queries)?;
        let (transfer_ns, execute_ns) = if include_setup {
            (transfer_ns, execute_ns)
        } else {
            (
                transfer_ns.saturating_sub(u128::from(self.transfer.setup_ns)),
                execute_ns.saturating_sub(u128::from(self.execute.setup_ns)),
            )
        };
        let total_ns = transfer_ns
            .checked_add(execute_ns)
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        Ok(CostBreakdown {
            transfer_ns,
            execute_ns,
            total_ns,
        })
    }

    pub(super) fn additive(&self, workload: Workload) -> Result<AdditiveCost> {
        Ok(AdditiveCost {
            activation_setup_ns: u128::from(self.transfer.setup_ns)
                .checked_add(u128::from(self.execute.setup_ns))
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?,
            activation_variable_ns_per_query: 0,
            region_setup_ns: 0,
            variable_ns_per_visit: self
                .transfer
                .variable(workload)?
                .checked_add(u128::from(self.execute.ns_per_query))
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?,
        })
    }
}

impl LaneTargetCost {
    /// Creates one lane cost with an explicit stable activation identity.
    pub fn new(
        lane: crate::placement::ExecutionLane,
        target: TargetCost,
        runtime_generation: u64,
        transport: impl Into<String>,
    ) -> Self {
        Self {
            activation_execution: false,
            abi_bytes_per_visit: 0,
            guest_path_boundary: false,
            lane,
            reference_only: false,
            regional_execution_accounting:
                RegionalExecutionAccounting::Configured,
            region_setup_ns: 0,
            requires_region_telemetry: false,
            runtime_generation,
            target,
            transport: transport.into(),
        }
    }

    /// Shares the resolved execution interval across every region using this
    /// activation and charges it exactly once per workload query.
    ///
    /// A closed region's `StaticClock` schedule cannot replace this complete
    /// guest-path interval. Activation- or target-scoped telemetry may still
    /// resolve it; the final interval is then charged once per workload query
    /// in the global activation objective. This is not intended for
    /// instruction- or region-local compute.
    #[inline]
    pub const fn with_activation_execution(mut self) -> Self {
        self.activation_execution = true;
        self
    }

    /// Charges a fixed lane ABI payload on every reached region invocation.
    ///
    /// This is distinct from guest workload transport. For example the current
    /// kernel eBPF runner submits one fixed 64-byte packet regardless of guest
    /// path input size.
    #[inline]
    pub const fn with_abi_bytes_per_visit(mut self, bytes: u64) -> Self {
        self.abi_bytes_per_visit = bytes;
        self
    }

    /// Adds a non-shareable preparation cost for every reached region.
    #[inline]
    pub const fn with_region_setup(mut self, region_setup_ns: u64) -> Self {
        self.region_setup_ns = region_setup_ns;
        self
    }

    /// Charges this activation's workload payload once for the guest path,
    /// independently of how many graph regions share the activation.
    #[inline]
    pub const fn with_guest_path_boundary(mut self) -> Self {
        self.guest_path_boundary = true;
        self
    }

    /// Requires exact host-bound setup and artifact/function/block/workload
    /// execution observations.
    ///
    /// The candidate remains auditable but unavailable until telemetry binds
    /// its activation to exact code and demand identity. This prevents one
    /// region's measurement from contaminating another region's cost.
    #[inline]
    pub const fn requiring_region_telemetry(mut self) -> Self {
        self.requires_region_telemetry = true;
        self.regional_execution_accounting =
            RegionalExecutionAccounting::ExactPerVisitInclusive;
        self
    }

    /// Applies [`Self::requiring_region_telemetry`] only when `required`.
    ///
    /// Whether a lane must show telemetry before it may be placed on is a
    /// property of the comparison being run, not of the lane: an engine
    /// compared against one that compiles unconditionally cannot be the only
    /// side asked to prove it measured first. The choice therefore reaches
    /// each lane from the caller instead of being fixed at the definition.
    #[inline]
    pub const fn requiring_region_telemetry_when(self, required: bool) -> Self {
        if required {
            self.requiring_region_telemetry()
        } else {
            self
        }
    }

    /// Retains a configured equation input as auditable reference evidence.
    ///
    /// Reference-only candidates are never part of an optimal production
    /// search. An executor may use the internal Wasm reference only as an
    /// explicitly non-optimal portable bootstrap. Their configured terms are
    /// immutable and never consume broad, activation, or regional telemetry.
    #[inline]
    pub const fn as_reference_only(mut self) -> Self {
        self.reference_only = true;
        self
    }
}

impl CostModel {
    /// Creates a model with a mandatory Wasm fallback.
    pub fn new(wasm: TargetCost) -> Result<Self> {
        if wasm.target != Target::Wasm {
            return Err(Error::new(ErrorKind::MissingTargetCost));
        }
        Ok(Self {
            costs: ::alloc::vec![wasm],
            lanes: Vec::new(),
        })
    }

    /// Adds or replaces a target cost.
    pub fn insert(&mut self, cost: TargetCost) {
        if let Some(existing) = self
            .costs
            .iter_mut()
            .find(|existing| existing.target == cost.target)
        {
            *existing = cost;
        } else {
            self.costs.push(cost);
        }
        self.costs.sort_by(|lhs, rhs| lhs.target.cmp(&rhs.target));
    }

    /// Adds or replaces one independent lane/runtime activation cost.
    pub fn insert_lane(&mut self, cost: LaneTargetCost) {
        if let Some(existing) = self.lanes.iter_mut().find(|existing| {
            existing.target.target == cost.target.target
                && existing.lane == cost.lane
                && existing.runtime_generation == cost.runtime_generation
                && existing.transport == cost.transport
        }) {
            *existing = cost;
        } else {
            self.lanes.push(cost);
        }
        self.lanes.sort_by(|lhs, rhs| {
            (
                &lhs.target.target,
                lhs.lane,
                lhs.runtime_generation,
                &lhs.transport,
            )
                .cmp(&(
                    &rhs.target.target,
                    rhs.lane,
                    rhs.runtime_generation,
                    &rhs.transport,
                ))
        });
    }

    /// Returns all configured target costs in deterministic target order.
    #[inline]
    pub fn targets(&self) -> &[TargetCost] {
        &self.costs
    }

    /// Returns every explicit lane/runtime cost in stable activation order.
    #[inline]
    pub fn lanes(&self) -> &[LaneTargetCost] {
        &self.lanes
    }

    /// Returns an explicitly configured paper reference before telemetry,
    /// region demand, executor availability, or global selection is applied.
    ///
    /// Only reference-only complete-path lane records participate. Regional
    /// target anchors and measured candidates can therefore never rewrite the
    /// paper's `S`, `L`, or `Eoffload` evidence. Plan evidence must instead use
    /// the resolved candidate terms emitted by the global placement planner.
    pub fn configured_base_paper_reference(
        &self,
        workload: Workload,
    ) -> Result<Option<PaperEquationEvidence>> {
        let Some(sync) = self.lanes.iter().find(|lane| {
            lane.reference_only
                && lane.activation_execution
                && lane.abi_bytes_per_visit == 0
                && !lane.guest_path_boundary
                && lane.target.target == Target::Wasm
        }) else {
            return Ok(None);
        };
        let sync_additive = sync.target.additive(workload)?;
        let mut offload_elapsed_ns = None;
        for lane in self.lanes.iter().filter(|lane| {
            lane.reference_only
                && lane.activation_execution
                && lane.abi_bytes_per_visit == 0
                && !lane.guest_path_boundary
                && lane.target.target != Target::Wasm
        }) {
            let additive = lane.target.additive(workload)?;
            if additive.activation_setup_ns != 0
                || additive.region_setup_ns != 0
            {
                continue;
            }
            let elapsed = additive
                .activation_variable_ns_per_query
                .checked_add(additive.variable_ns_per_visit)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            offload_elapsed_ns = Some(
                offload_elapsed_ns
                    .map_or(elapsed, |current: u128| current.min(elapsed)),
            );
        }
        let Some(offload_elapsed_ns) = offload_elapsed_ns else {
            return Ok(None);
        };
        let queries = u128::from(workload.queries);
        let sync_setup_ns = sync_additive
            .activation_setup_ns
            .checked_add(sync_additive.region_setup_ns)
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        let sync_latency_ns = sync_additive
            .activation_variable_ns_per_query
            .checked_add(sync_additive.variable_ns_per_visit)
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        let sync_total_ns = queries
            .checked_mul(sync_latency_ns)
            .and_then(|value| value.checked_add(sync_setup_ns))
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        let offload_total_ns = queries
            .checked_mul(offload_elapsed_ns)
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        Ok(Some(PaperEquationEvidence {
            equation_name: PaperIndis2026::NAME,
            equation_version: PaperIndis2026::VERSION,
            sync_setup_ns,
            sync_latency_ns,
            offload_elapsed_ns,
            sync_total_ns,
            offload_total_ns,
            workload,
        }))
    }
}

impl PlacementCandidate {
    /// Materializes this exact candidate as a selected placement.
    pub fn placement(&self) -> Placement {
        Placement {
            activation_execution: self.activation_execution,
            additive: self.additive,
            abi_bytes_per_visit: self.abi_bytes_per_visit,
            activation: self.activation.clone(),
            cost: self.cost,
            device: self.device.clone(),
            guest_path_boundary: self.guest_path_boundary,
            lane: self.lane,
            region_telemetry: self.region_telemetry.clone(),
            regional_execution_accounting: self.regional_execution_accounting,
            target: self.target.clone(),
            used_wasm_fallback: self.target == Target::Wasm,
        }
    }
}

impl PlacementPlanner {
    /// Plans one function placement. Ineligible targets are never costed.
    pub fn plan(
        &self,
        report: &CapabilityReport,
        model: &CostModel,
        workload: Workload,
    ) -> Result<Placement> {
        self.plan_with_cost(report, model, workload, &PaperIndis2026)
    }

    /// Plans one placement with a caller-selected cost equation.
    pub fn plan_with_cost<C>(
        &self,
        report: &CapabilityReport,
        model: &CostModel,
        workload: Workload,
        cost: &C,
    ) -> Result<Placement>
    where
        C: Cost + ?Sized,
    {
        self.plan_with_environment_and_cost(
            report,
            model,
            workload,
            &PlacementEnvironment::local(),
            cost,
        )
    }

    /// Plans against protocol-neutral telemetry and a DRA-aware inventory.
    pub fn plan_with_environment(
        &self,
        report: &CapabilityReport,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
    ) -> Result<Placement> {
        self.plan_with_environment_and_cost(
            report,
            model,
            workload,
            environment,
            &PaperIndis2026,
        )
    }

    /// Plans against one environment with a caller-selected cost equation.
    pub fn plan_with_environment_and_cost<C>(
        &self,
        report: &CapabilityReport,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
    ) -> Result<Placement>
    where
        C: Cost + ?Sized,
    {
        self.plan_with_candidates_and_environment_and_cost(
            report,
            model,
            workload,
            environment,
            cost,
        )
        .map(|(placement, _)| placement)
    }

    /// Plans and retains the complete compared candidate-cost set.
    pub fn plan_with_candidates_and_environment_and_cost<C>(
        &self,
        report: &CapabilityReport,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
    ) -> Result<(Placement, Vec<PlacementCandidate>)>
    where
        C: Cost + ?Sized,
    {
        let candidates = self.candidates_with_environment_and_cost(
            report,
            model,
            workload,
            environment,
            cost,
        )?;
        let best = candidates
            .iter()
            .filter(|candidate| {
                !candidate.reference_only
                    && candidate.environment_available
                    && candidate.region_telemetry_available
            })
            .min_by(|lhs, rhs| compare_candidates(lhs, rhs))
            .ok_or(Error::new(ErrorKind::TargetIneligible))?;
        let placement = best.placement();
        Ok((placement, candidates))
    }

    /// Returns every eligible, available target/device cost in stable order.
    pub fn candidates_with_environment_and_cost<C>(
        &self,
        report: &CapabilityReport,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
    ) -> Result<Vec<PlacementCandidate>>
    where
        C: Cost + ?Sized,
    {
        self.candidates_with_region_context(
            report,
            model,
            workload,
            environment,
            cost,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg(test)]
    pub(crate) fn plan_region_with_candidates_and_cost<C>(
        &self,
        report: &CapabilityReport,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
        artifact: ModuleId,
        function: u32,
        block: u32,
    ) -> Result<(Placement, Vec<PlacementCandidate>)>
    where
        C: Cost + ?Sized,
    {
        let candidates = self.candidates_with_region_context(
            report,
            model,
            workload,
            environment,
            cost,
            Some(RegionCostContext {
                artifact,
                block,
                function,
            }),
        )?;
        let best = candidates
            .iter()
            .filter(|candidate| {
                !candidate.reference_only
                    && candidate.environment_available
                    && candidate.region_telemetry_available
            })
            .min_by(|lhs, rhs| compare_candidates(lhs, rhs))
            .ok_or(Error::new(ErrorKind::TargetIneligible))?;
        Ok((best.placement(), candidates))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn plan_region_candidates_for_reselection<C>(
        &self,
        report: &CapabilityReport,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
        artifact: ModuleId,
        function: u32,
        block: u32,
    ) -> Result<(Placement, Vec<PlacementCandidate>)>
    where
        C: Cost + ?Sized,
    {
        let candidates = self.candidates_with_region_context(
            report,
            model,
            workload,
            environment,
            cost,
            Some(RegionCostContext {
                artifact,
                block,
                function,
            }),
        )?;
        let best = candidates
            .iter()
            .filter(|candidate| {
                !candidate.reference_only
                    && candidate.environment_available
                    && candidate.region_telemetry_available
            })
            .min_by(|lhs, rhs| compare_candidates(lhs, rhs))
            .or_else(|| {
                candidates
                    .iter()
                    .filter(|candidate| {
                        candidate.reference_only
                            && candidate.target == Target::Wasm
                            && candidate.environment_available
                    })
                    .min_by(|lhs, rhs| compare_candidates(lhs, rhs))
            })
            .or_else(|| candidates.first())
            .ok_or(Error::new(ErrorKind::TargetIneligible))?;
        Ok((best.placement(), candidates))
    }

    #[allow(clippy::too_many_arguments)]
    fn candidates_with_region_context<C>(
        &self,
        report: &CapabilityReport,
        model: &CostModel,
        workload: Workload,
        environment: &PlacementEnvironment,
        cost: &C,
        region: Option<RegionCostContext>,
    ) -> Result<Vec<PlacementCandidate>>
    where
        C: Cost + ?Sized,
    {
        let mut candidates = Vec::new();
        for base in model.targets() {
            if !report.supports_target(&base.target) {
                continue;
            }
            for device in environment.candidates(&base.target) {
                for lane in
                    candidate_lanes(report, &base.target, device, environment)
                {
                    let explicit = model.lanes().iter().filter(|candidate| {
                        candidate.target.target == base.target
                            && candidate.lane == lane
                    });
                    let mut found = false;
                    for configured in explicit {
                        found = true;
                        push_candidate(
                            &mut candidates,
                            report,
                            configured,
                            workload,
                            environment,
                            device,
                            cost,
                            region,
                        )?;
                    }
                    if !found {
                        let mut configured = LaneTargetCost::new(
                            lane,
                            base.clone(),
                            0,
                            default_transport(base.transfer.mode),
                        );
                        if base.transfer.mode == TransferMode::Remote {
                            configured = configured.with_guest_path_boundary();
                        }
                        push_candidate(
                            &mut candidates,
                            report,
                            &configured,
                            workload,
                            environment,
                            device,
                            cost,
                            region,
                        )?;
                    }
                }
            }
        }
        candidates.sort_by(compare_candidates);
        Ok(candidates)
    }
}

#[derive(Copy, Clone)]
struct RegionCostContext {
    artifact: ModuleId,
    block: u32,
    function: u32,
}

#[allow(clippy::too_many_arguments)]
fn push_candidate<C>(
    candidates: &mut Vec<PlacementCandidate>,
    report: &CapabilityReport,
    configured: &LaneTargetCost,
    workload: Workload,
    environment: &PlacementEnvironment,
    device: Option<&str>,
    equation: &C,
    region: Option<RegionCostContext>,
) -> Result<()>
where
    C: Cost + ?Sized,
{
    if configured.reference_only && configured.requires_region_telemetry {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    if configured.guest_path_boundary && configured.abi_bytes_per_visit != 0 {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    if configured.requires_region_telemetry
        && (configured.runtime_generation < 2
            || configured.activation_execution
            || configured.regional_execution_accounting
                != RegionalExecutionAccounting::ExactPerVisitInclusive
            || configured.target.transfer != TransferCost::LOCAL
            || configured.target.execute.setup_ns != 0
            || configured.target.execute.ns_per_query != 0
            || configured.region_setup_ns != 0)
    {
        return Err(Error::new(ErrorKind::UnmodeledGlobalConstraint));
    }
    let predicted = if configured.activation_execution {
        // This target interval measures one complete guest-path activation.
        // A closed region's static schedule has a different scope and cannot
        // replace it without making one activation identity carry a distinct
        // cost in every region.
        configured.target.clone()
    } else {
        static_clock_prediction(report, &configured.target)?
    };
    let device = device.map(String::from);
    let runtime_fingerprint =
        match (configured.runtime_generation >= 2, device.as_deref()) {
            (false, _) => None,
            (true, Some(device)) => environment
                .devices
                .resource(device)
                .and_then(DeviceResource::runtime_fingerprint),
            (true, None)
                if configured.lane == crate::ExecutionLane::EbpfKernel =>
            {
                environment.kernel_runtime_fingerprint
            }
            (true, None) => None,
        };
    let activation = ActivationIdentity {
        device: device.clone(),
        lane: configured.lane,
        runtime_fingerprint,
        runtime_generation: configured.runtime_generation,
        target: predicted.target.clone(),
        transport: configured.transport.clone(),
    };
    let environment_available = environment.activation_available(&activation);
    let region_telemetry = if configured.reference_only {
        None
    } else {
        region.and_then(|region| {
            environment
                .host_identity
                .filter(|host| *host != ModuleId::NONE)
                .map(|host| RegionTelemetryIdentity {
                    activation: activation.clone(),
                    artifact: region.artifact,
                    block: region.block,
                    function: region.function,
                    host,
                    workload,
                })
        })
    };
    let region_telemetry_available = !configured.requires_region_telemetry
        || region_telemetry.as_ref().is_some_and(|region| {
            environment
                .telemetry
                .has_exact_region_execution_observation(region)
                && environment
                    .telemetry
                    .has_exact_region_preparation_observation(region)
                && environment
                    .telemetry
                    .has_exact_activation_setup_observation(
                        &region.activation,
                        region.host,
                    )
        });
    let mut resolved = if configured.reference_only {
        // Generation-1 paper terms are configured complete-path evidence,
        // not measurements of this arbitrary closed graph region.
        predicted.clone()
    } else if configured.requires_region_telemetry {
        // Exact regional telemetry already includes every per-visit transfer,
        // dispatch, and execution term. Target- or activation-wide transfer
        // observations have a different identity and would either double
        // charge remote lanes or contaminate this exact region.
        predicted.clone()
    } else if region.is_some() && !configured.activation_execution {
        environment.telemetry.overlay_activation_transfer(
            &predicted,
            &activation,
            report.runtime_hints(),
        )
    } else {
        environment.telemetry.overlay_activation(
            &predicted,
            &activation,
            report.runtime_hints(),
        )
    };
    if let Some(region) = &region_telemetry {
        environment
            .telemetry
            .overlay_region_execution(&mut resolved, region);
        environment.telemetry.overlay_exact_activation_setup(
            &mut resolved,
            &region.activation,
            region.host,
        );
    }
    let region_setup_ns = region_telemetry
        .as_ref()
        .and_then(|region| environment.telemetry.region_preparation_ns(region))
        .unwrap_or(configured.region_setup_ns);
    let cost_workload = if configured.abi_bytes_per_visit == 0 {
        workload
    } else {
        Workload {
            queries: workload.queries,
            input_bytes_per_query: configured.abi_bytes_per_visit,
            output_bytes_per_query: 0,
        }
    };
    let cost = equation.evaluate(&resolved, cost_workload)?;
    let additive = if resolved.transfer.mode == TransferMode::Remote
        && !configured.guest_path_boundary
        && configured.abi_bytes_per_visit == 0
    {
        None
    } else {
        equation.additive(&resolved, cost_workload)?
    }
    .map(|mut additive| {
        if configured.activation_execution {
            let execution = u128::from(resolved.execute.ns_per_query);
            additive.variable_ns_per_visit = additive
                .variable_ns_per_visit
                .checked_sub(execution)
                .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
            additive.activation_variable_ns_per_query = additive
                .activation_variable_ns_per_query
                .checked_add(execution)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        if configured.guest_path_boundary {
            let payload = resolved.transfer.variable(workload)?;
            additive.variable_ns_per_visit = additive
                .variable_ns_per_visit
                .checked_sub(payload)
                .ok_or(Error::new(ErrorKind::UnmodeledGlobalConstraint))?;
            additive.activation_variable_ns_per_query = additive
                .activation_variable_ns_per_query
                .checked_add(payload)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        additive.region_setup_ns = additive
            .region_setup_ns
            .checked_add(u128::from(region_setup_ns))
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        Ok(additive)
    })
    .transpose()?;
    candidates.push(PlacementCandidate {
        activation_execution: configured.activation_execution,
        abi_bytes_per_visit: configured.abi_bytes_per_visit,
        activation,
        additive,
        cost,
        device,
        environment_available,
        region_telemetry,
        region_telemetry_available,
        guest_path_boundary: configured.guest_path_boundary,
        lane: configured.lane,
        reference_only: configured.reference_only,
        regional_execution_accounting: configured.regional_execution_accounting,
        target: resolved.target,
    });
    Ok(())
}

fn candidate_lanes(
    report: &CapabilityReport,
    target: &Target,
    device: Option<&str>,
    environment: &PlacementEnvironment,
) -> Vec<crate::placement::ExecutionLane> {
    use crate::placement::ExecutionLane;

    match target {
        Target::Ebpf if device.is_some() => {
            ::alloc::vec![ExecutionLane::OtherDevice]
        }
        Target::Ebpf => {
            let mut lanes = Vec::new();
            if report.proves(Capability::LinuxSafe) {
                lanes.push(ExecutionLane::EbpfKernel);
            }
            lanes.push(ExecutionLane::EbpfUser);
            lanes
        }
        Target::Xdp
            if device.is_some() && report.proves(Capability::LinuxSafe) =>
        {
            ::alloc::vec![ExecutionLane::OtherDevice]
        }
        Target::Xdp if report.proves(Capability::LinuxSafe) => {
            ::alloc::vec![ExecutionLane::EbpfKernel]
        }
        Target::Xdp => Vec::new(),
        Target::Verilog(_) => ::alloc::vec![
            device
                .and_then(|device| environment.devices.resource(device))
                .map_or(ExecutionLane::VerilogDevice, |resource| {
                    if resource.is_internal_verilog_emulator_for(target) {
                        ExecutionLane::VerilogEmulator
                    } else {
                        ExecutionLane::VerilogDevice
                    }
                })
        ],
        Target::Wasm if device.is_none() => {
            ::alloc::vec![ExecutionLane::Wasm]
        }
        Target::Wasm => Vec::new(),
        Target::Rust
        | Target::Cxl
        | Target::Cuda
        | Target::Dpa
        | Target::Ptx
        | Target::P4
        | Target::LlvmBridge => ::alloc::vec![ExecutionLane::OtherDevice],
        Target::Native(_) if device.is_none() => {
            ::alloc::vec![ExecutionLane::OtherDevice]
        }
        Target::Native(_) => Vec::new(),
    }
}

fn default_transport(mode: TransferMode) -> &'static str {
    match mode {
        TransferMode::Local => "local-fixed-memory",
        TransferMode::Remote => "remote-link",
    }
}

fn compare_candidates(
    lhs: &PlacementCandidate,
    rhs: &PlacementCandidate,
) -> ::core::cmp::Ordering {
    lhs.cost
        .total_ns
        .cmp(&rhs.cost.total_ns)
        .then_with(|| {
            (lhs.target.preference(), &lhs.target)
                .cmp(&(rhs.target.preference(), &rhs.target))
        })
        .then_with(|| lhs.lane.cmp(&rhs.lane))
        .then_with(|| lhs.device.cmp(&rhs.device))
        .then_with(|| {
            lhs.activation
                .runtime_generation
                .cmp(&rhs.activation.runtime_generation)
        })
        .then_with(|| lhs.activation.transport.cmp(&rhs.activation.transport))
        .then_with(|| lhs.abi_bytes_per_visit.cmp(&rhs.abi_bytes_per_visit))
}

fn static_clock_prediction(
    report: &CapabilityReport,
    target: &TargetCost,
) -> Result<TargetCost> {
    let mut predicted = target.clone();
    if !matches!(target.target, Target::Verilog(_)) {
        return Ok(predicted);
    }
    let Some(schedule) = report.static_clock_schedule() else {
        return Ok(predicted);
    };
    let Some(nanoseconds) = schedule.nanoseconds_ceil() else {
        return Err(Error::new(ErrorKind::ArithmeticOverflow));
    };
    let Some(nanoseconds) = nanoseconds.try_to_usize().map(u64::from_usize)
    else {
        return Err(Error::new(ErrorKind::ArithmeticOverflow));
    };
    predicted.execute.ns_per_query = nanoseconds;
    Ok(predicted)
}

fn ceil_div(numerator: u128, denominator: u128) -> Result<u128> {
    if denominator == 0 {
        return Err(Error::new(ErrorKind::ArithmeticOverflow));
    }
    let quotient = numerator / denominator;
    let remainder = numerator % denominator;
    quotient
        .checked_add(u128::from(remainder != 0))
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))
}
