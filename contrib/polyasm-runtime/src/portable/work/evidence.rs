//! Exact preparation, route, backend, and global-plan evidence joins.

use super::*;

/// Actual target activity accumulated by one work lifecycle.
#[cfg(feature = "compiler")]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WorkExecutionEvidence {
    pub(super) backend: Vec<BackendExecution>,
    pub(super) executions: Vec<RegionExecution>,
    pub(super) invocations: Vec<WorkInvocationEvidence>,
}

/// One immutable preparation/execution/backend epoch for a role invocation.
#[cfg(feature = "compiler")]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WorkInvocationEvidence {
    pub(super) backend: Vec<BackendExecution>,
    pub(super) candidate_availability: Vec<CandidateAvailability>,
    pub(super) demand_roots: Vec<DemandRoot>,
    pub(super) executions: Vec<RegionExecution>,
    pub(super) function: u32,
    pub(super) placement: Option<GlobalPlacementEvidence>,
    pub(super) plan_epoch: u64,
    pub(super) preparations: Vec<RegionPreparation>,
}

/// Actual selected-plan completion counts accumulated by one work lifecycle.
#[cfg(feature = "compiler")]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct WorkExecutionSummary {
    /// Completed Linux-kernel eBPF/XDP regions.
    pub ebpf_kernel: usize,
    /// Completed user-space eBPF/XDP regions.
    pub ebpf_user: usize,
    /// Completed internal Verilog-emulator regions.
    pub verilog: usize,
    /// Completed directly selected internal-Wasm regions.
    pub wasm: usize,
}

#[cfg(feature = "compiler")]
impl fmt::Display for WorkExecutionSummary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "ebpf_kernel_completed={} ebpf_user_completed={} verilog_emulator_completed={} wasm_completed={}",
            self.ebpf_kernel, self.ebpf_user, self.verilog, self.wasm,
        )
    }
}

#[cfg(feature = "compiler")]
impl WorkExecutionEvidence {
    /// Returns actual target invocations accumulated by completed role calls.
    #[inline]
    pub fn backend_executions(&self) -> &[BackendExecution] {
        &self.backend
    }

    /// Returns reached graph regions accumulated by completed role calls.
    #[inline]
    pub fn region_executions(&self) -> &[RegionExecution] {
        &self.executions
    }

    /// Returns immutable role-invocation evidence in lifecycle order.
    #[inline]
    pub fn invocations(&self) -> &[WorkInvocationEvidence] {
        &self.invocations
    }

    pub(super) fn verify(&self) -> Result<WorkExecutionSummary> {
        let summary = self.verify_integrity()?;
        if summary.ebpf_kernel == 0
            || summary.ebpf_user == 0
            || summary.verilog == 0
            || summary.wasm == 0
        {
            return Err(invalid());
        }
        Ok(summary)
    }

    pub(super) fn verify_integrity(&self) -> Result<WorkExecutionSummary> {
        if self.backend.is_empty()
            || self.executions.is_empty()
            || self.invocations.is_empty()
        {
            return Err(invalid());
        }
        let mut backend_count = 0_usize;
        let mut execution_count = 0_usize;
        let mut previous_invocation_id = 0_u64;
        for invocation in &self.invocations {
            invocation.verify()?;
            let invocation_id = invocation.executions[0].invocation_id;
            if invocation_id <= previous_invocation_id {
                return Err(invalid());
            }
            previous_invocation_id = invocation_id;
            backend_count = backend_count
                .checked_add(invocation.backend.len())
                .ok_or_else(invalid)?;
            execution_count = execution_count
                .checked_add(invocation.executions.len())
                .ok_or_else(invalid)?;
        }
        if backend_count != self.backend.len()
            || execution_count != self.executions.len()
            || !self
                .invocations
                .iter()
                .flat_map(|invocation| &invocation.backend)
                .eq(self.backend.iter())
            || !self
                .invocations
                .iter()
                .flat_map(|invocation| &invocation.executions)
                .eq(self.executions.iter())
        {
            return Err(invalid());
        }

        let completed = |target: &Target, scope: ExecutionScope| {
            self.backend
                .iter()
                .filter(|event| {
                    event.completed
                        && &event.target == target
                        && event.scope == scope
                })
                .count()
        };
        let ebpf_kernel = [Target::Ebpf, Target::Xdp]
            .iter()
            .map(|target| completed(target, ExecutionScope::LinuxKernel))
            .sum();
        let ebpf_user = [Target::Ebpf, Target::Xdp]
            .iter()
            .map(|target| completed(target, ExecutionScope::UserSpace))
            .sum();
        let verilog = self
            .backend
            .iter()
            .filter(|event| {
                event.completed
                    && event.activation.lane == ExecutionLane::VerilogEmulator
                    && matches!(event.target, Target::Verilog(_))
            })
            .count();
        let wasm = self
            .executions
            .iter()
            .filter(|execution| {
                execution.prepared
                    && execution.fallback_completed
                    && execution.target == Target::Wasm
            })
            .count();
        let summary = WorkExecutionSummary {
            ebpf_kernel,
            ebpf_user,
            verilog,
            wasm,
        };
        Ok(summary)
    }
}

#[cfg(feature = "compiler")]
impl WorkInvocationEvidence {
    /// Returns target invocations belonging exclusively to this role call.
    #[inline]
    pub fn backend_executions(&self) -> &[BackendExecution] {
        &self.backend
    }

    /// Returns executor-authoritative availability for every costed candidate.
    #[inline]
    pub fn candidate_availability(&self) -> &[CandidateAvailability] {
        &self.candidate_availability
    }

    /// Returns the exact sorted lifecycle roots charged by global placement.
    #[inline]
    pub fn demand_roots(&self) -> &[DemandRoot] {
        &self.demand_roots
    }

    /// Returns the numeric lifecycle function invoked for this epoch.
    #[inline]
    pub const fn function(&self) -> u32 {
        self.function
    }

    /// Returns exact objective, equation, workload, and selected-plan evidence.
    #[inline]
    pub const fn placement_evidence(&self) -> Option<&GlobalPlacementEvidence> {
        self.placement.as_ref()
    }

    /// Returns the committed guest-plan epoch used by this invocation.
    #[inline]
    pub const fn plan_epoch(&self) -> u64 {
        self.plan_epoch
    }

    /// Returns preparation identities committed for this role invocation.
    #[inline]
    pub fn preparations(&self) -> &[RegionPreparation] {
        &self.preparations
    }

    /// Returns reached graph regions belonging exclusively to this role call.
    #[inline]
    pub fn region_executions(&self) -> &[RegionExecution] {
        &self.executions
    }

    pub(super) fn verify(&self) -> Result<()> {
        let Some(placement) = self.placement.as_ref() else {
            return Err(invalid());
        };
        let proved_plan = matches!(
            (
                placement.optimal,
                placement.proof,
                placement.paper.is_none()
            ),
            (true, GlobalPlacementProof::ExhaustiveFixedCharge, _,)
                | (false, GlobalPlacementProof::PortableBootstrap, true,)
        );
        if self.candidate_availability.is_empty()
            || self.executions.is_empty()
            || self.plan_epoch == 0
            || !proved_plan
            || placement.equation.name != PaperIndis2026::NAME
            || placement.equation.version != PaperIndis2026::VERSION
            || placement.workload.queries == 0
            || self.demand_roots.is_empty()
            || !self.demand_roots.iter().any(|root| {
                root.function == self.function
                    && root.invocations_per_query != 0
            })
            || placement.demand_roots != self.demand_roots
            || !demand_evidence_matches(
                placement,
                &self.demand_roots,
                self.plan_epoch,
            )
            || placement.regions as usize != self.preparations.len()
            || placement.initial_states_examined == 0
            || placement.states_examined == 0
            || placement.initial_candidate_evaluations == 0
            || placement.candidate_evaluations == 0
            || placement
                .activation_setup_ns
                .checked_add(placement.activation_variable_ns)
                != Some(placement.activation_cost_ns)
            || placement
                .activation_cost_ns
                .checked_add(placement.region_cost_ns)
                != Some(placement.objective_ns)
        {
            return Err(invalid());
        }
        let mut consumed_backend = alloc::vec![false; self.backend.len()];
        if self
            .preparations
            .iter()
            .enumerate()
            .any(|(index, prepared)| {
                self.preparations[index + 1..].iter().any(|candidate| {
                    prepared.region_sequence == candidate.region_sequence
                })
            })
        {
            return Err(invalid());
        }
        let invocation_id = self.executions[0].invocation_id;
        let plan_epoch = self.executions[0].plan_epoch;
        if invocation_id == 0
            || plan_epoch != self.plan_epoch
            || self.executions.iter().any(|execution| {
                execution.invocation_id != invocation_id
                    || execution.plan_epoch != plan_epoch
            })
            || self.backend.iter().any(|event| {
                event.invocation_id != invocation_id
                    || event.plan_epoch != plan_epoch
            })
            || self.preparations.iter().any(|prepared| {
                prepared.invocation_id != invocation_id
                    || prepared.plan_epoch != plan_epoch
            })
            || !self
                .executions
                .iter()
                .any(|execution| execution.function == self.function)
        {
            return Err(invalid());
        }
        let mut consumed_availability =
            alloc::vec![false; self.candidate_availability.len()];
        for prepared in &self.preparations {
            for candidate in &prepared.candidates {
                if prepared
                    .candidates
                    .iter()
                    .filter(|other| other.activation == candidate.activation)
                    .count()
                    != 1
                {
                    return Err(invalid());
                }
                let Some(index) =
                    self.candidate_availability.iter().enumerate().position(
                        |(index, available)| {
                            !consumed_availability[index]
                                && available.function == prepared.function
                                && available.block == prepared.block
                                && available.activation == candidate.activation
                        },
                    )
                else {
                    return Err(invalid());
                };
                let available = &self.candidate_availability[index];
                let static_reason =
                    CandidateAvailabilityReason::static_unavailable(candidate);
                let static_reason_matches = static_reason.map_or_else(
                    || {
                        !matches!(
                            available.reason,
                            CandidateAvailabilityReason::EnvironmentUnavailable
                                | CandidateAvailabilityReason::MissingTelemetry
                        )
                    },
                    |reason| available.reason == reason,
                );
                if availability_reason_matches(available).is_none()
                    || !static_reason_matches
                {
                    return Err(invalid());
                }
                consumed_availability[index] = true;
            }
            let mut matching_selected =
                self.candidate_availability.iter().filter(|available| {
                    available.function == prepared.function
                        && available.block == prepared.block
                        && available.activation == prepared.activation
                });
            let Some(selected) = matching_selected.next() else {
                return Err(invalid());
            };
            let deferred = prepared.visits == 0;
            if matching_selected.next().is_some()
                || !selected.available
                || prepared.activation.target != prepared.target
                || prepared.activation.device != prepared.device
                || (deferred && (prepared.ready || prepared.scope.is_some()))
                || (!deferred
                    && (!prepared.ready
                        || Some(lane_scope(
                            prepared.activation.lane,
                            &prepared.activation.target,
                        )) != prepared.scope))
            {
                return Err(invalid());
            }
        }
        if consumed_availability.iter().any(|consumed| !consumed) {
            return Err(invalid());
        }
        let assignments = self
            .preparations
            .iter()
            .map(|prepared| {
                let mut selected =
                    prepared.candidates.iter().filter(|candidate| {
                        candidate.activation == prepared.activation
                    });
                let candidate = selected.next().ok_or_else(invalid)?;
                if selected.next().is_some() {
                    return Err(invalid());
                }
                Ok(RegionAssignment {
                    block: prepared.block,
                    function: prepared.function,
                    lane: prepared.activation.lane,
                    placement: candidate.placement(),
                    visits: prepared.visits,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if !placement.matches_assignments(&assignments) {
            return Err(invalid());
        }
        if let Some(paper) = placement.paper.as_ref()
            && (paper.equation_name != placement.equation.name
                || paper.equation_version != placement.equation.version
                || paper.workload != placement.workload
                || u128::from(paper.workload.queries)
                    .checked_mul(paper.sync_latency_ns)
                    .and_then(|value| value.checked_add(paper.sync_setup_ns))
                    != Some(paper.sync_total_ns)
                || u128::from(paper.workload.queries)
                    .checked_mul(paper.offload_elapsed_ns)
                    != Some(paper.offload_total_ns))
        {
            return Err(invalid());
        }
        for execution in &self.executions {
            let mut matching_preparations = self
                .preparations
                .iter()
                .filter(|prepared| preparation_matches(prepared, execution));
            let Some(prepared) = matching_preparations.next() else {
                return Err(invalid());
            };
            if matching_preparations.next().is_some()
                || prepared.visits == 0
                || (execution.offload_completed
                    && (!execution.prepared || !execution.offload_attempted))
                || (execution.offload_completed && execution.fallback_completed)
                || (execution.offload_attempted && !execution.prepared)
            {
                return Err(invalid());
            }
            match execution.route {
                RegionRoute::Call | RegionRoute::Control => {
                    if execution.offload_attempted
                        || execution.offload_completed
                        || execution.fallback_completed
                    {
                        return Err(invalid());
                    }
                }
                RegionRoute::Backend => {
                    if !execution.offload_completed
                        && !execution.fallback_completed
                    {
                        return Err(invalid());
                    }
                    if execution.offload_attempted
                        && !consume_backend(
                            &self.backend,
                            &mut consumed_backend,
                            |event| backend_matches(event, execution, prepared),
                        )
                    {
                        return Err(invalid());
                    }
                    if execution.fallback_completed
                        && !consume_backend(
                            &self.backend,
                            &mut consumed_backend,
                            |event| fallback_matches(event, execution),
                        )
                    {
                        return Err(invalid());
                    }
                }
            }
        }
        if consumed_backend.iter().any(|consumed| !consumed) {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(feature = "compiler")]
fn demand_evidence_matches(
    placement: &GlobalPlacementEvidence,
    roots: &[DemandRoot],
    plan_epoch: u64,
) -> bool {
    if roots.is_empty()
        || roots.iter().any(|root| root.invocations_per_query == 0)
        || roots
            .windows(2)
            .any(|pair| pair[0].function >= pair[1].function)
    {
        return false;
    }
    let digest = demand_root_digest(roots);
    match placement.demand {
        DemandEvidence::Conservative {
            derivation,
            root_multiset_digest,
            version,
        } => {
            derivation == "rooted-cfg-natural-loop-path-bound"
                && version == 3
                && root_multiset_digest == digest
                && roots.iter().all(|root| match root.provenance {
                    // `EntryOnce` belongs only to the ordinary module entry.
                    // A numeric Work lifecycle has multiple explicit roots;
                    // every conservative root must carry its enforced bound.
                    DemandRootProvenance::EntryOnce => false,
                    DemandRootProvenance::EnforcedUpperBound {
                        calls_per_unit,
                        equation_name,
                        equation_version,
                        fixed_calls,
                        input_units,
                        workload_input_bytes_per_query,
                    } => {
                        !equation_name.is_empty()
                            && equation_version != 0
                            && workload_input_bytes_per_query
                                == placement.workload.input_bytes_per_query
                            && input_units.checked_mul(calls_per_unit).and_then(
                                |calls| calls.checked_add(fixed_calls),
                            ) == Some(root.invocations_per_query)
                    }
                    DemandRootProvenance::MeasuredComplete => false,
                })
        }
        DemandEvidence::Measured {
            counter_multiset_digest,
            geometry_digest,
            module_digest,
            root_multiset_digest,
            source_plan_epoch,
        } => {
            source_plan_epoch != 0
                && source_plan_epoch < plan_epoch
                && counter_multiset_digest != ModuleDigest::ZERO
                && geometry_digest != ModuleDigest::ZERO
                && module_digest != ModuleDigest::ZERO
                && root_multiset_digest == digest
                && roots.iter().all(|root| {
                    root.provenance == DemandRootProvenance::MeasuredComplete
                })
        }
        DemandEvidence::Bootstrap { .. } => false,
    }
}

#[cfg(feature = "compiler")]
pub(super) fn demand_root_digest(roots: &[DemandRoot]) -> ModuleDigest {
    let mut roots = roots.to_vec();
    roots.sort_unstable();
    let mut bytes = Vec::with_capacity(roots.len().saturating_mul(64));
    for root in roots {
        bytes.extend_from_slice(&root.function.to_le_bytes());
        bytes.extend_from_slice(&root.invocations_per_query.to_le_bytes());
        match root.provenance {
            DemandRootProvenance::EntryOnce => bytes.push(0),
            DemandRootProvenance::EnforcedUpperBound {
                calls_per_unit,
                equation_name,
                equation_version,
                fixed_calls,
                input_units,
                workload_input_bytes_per_query,
            } => {
                bytes.push(1);
                bytes.extend_from_slice(
                    &(equation_name.len() as u64).to_le_bytes(),
                );
                bytes.extend_from_slice(equation_name.as_bytes());
                bytes.extend_from_slice(&equation_version.to_le_bytes());
                bytes.extend_from_slice(
                    &workload_input_bytes_per_query.to_le_bytes(),
                );
                bytes.extend_from_slice(&input_units.to_le_bytes());
                bytes.extend_from_slice(&calls_per_unit.to_le_bytes());
                bytes.extend_from_slice(&fixed_calls.to_le_bytes());
            }
            DemandRootProvenance::MeasuredComplete => bytes.push(2),
        }
    }
    ModuleDigest::from_bytes(&bytes)
}

#[cfg(feature = "compiler")]
fn availability_reason_matches(
    candidate: &CandidateAvailability,
) -> Option<()> {
    match (candidate.available, candidate.reason) {
        (true, CandidateAvailabilityReason::InternalWasm)
            if matches!(candidate.activation.lane, ExecutionLane::Wasm)
                && matches!(&candidate.activation.target, Target::Wasm) =>
        {
            Some(())
        }
        (true, CandidateAvailabilityReason::PortableBootstrap)
            if matches!(candidate.activation.lane, ExecutionLane::Wasm)
                && matches!(&candidate.activation.target, Target::Wasm) =>
        {
            Some(())
        }
        (true, CandidateAvailabilityReason::Ready)
            if !matches!(candidate.activation.lane, ExecutionLane::Wasm)
                && !matches!(&candidate.activation.target, Target::Wasm) =>
        {
            Some(())
        }
        (
            false,
            CandidateAvailabilityReason::BootstrapDeferred
            | CandidateAvailabilityReason::MissingTelemetry,
        ) => Some(()),
        (
            false,
            CandidateAvailabilityReason::MissingRuntime
            | CandidateAvailabilityReason::NonTransactionalRuntime
            | CandidateAvailabilityReason::PrepareRejected
            | CandidateAvailabilityReason::EnvironmentUnavailable,
        ) if !matches!(candidate.activation.lane, ExecutionLane::Wasm)
            && !matches!(&candidate.activation.target, Target::Wasm) =>
        {
            Some(())
        }
        _ => None,
    }
}

#[cfg(feature = "compiler")]
const fn lane_scope(lane: ExecutionLane, target: &Target) -> ExecutionScope {
    match lane {
        ExecutionLane::EbpfKernel => ExecutionScope::LinuxKernel,
        ExecutionLane::EbpfUser | ExecutionLane::Wasm => {
            ExecutionScope::UserSpace
        }
        ExecutionLane::OtherDevice if matches!(target, Target::Native(_)) => {
            ExecutionScope::Native
        }
        ExecutionLane::OtherDevice
        | ExecutionLane::VerilogDevice
        | ExecutionLane::VerilogEmulator => ExecutionScope::Device,
    }
}

#[cfg(feature = "compiler")]
fn preparation_matches(
    prepared: &RegionPreparation,
    execution: &RegionExecution,
) -> bool {
    prepared.activation == execution.activation
        && prepared.block == execution.block
        && prepared.device == execution.device
        && prepared.function == execution.function
        && prepared.invocation_id == execution.invocation_id
        && prepared.plan_epoch == execution.plan_epoch
        && prepared.ready == execution.prepared
        && prepared.region_sequence == execution.region_sequence
        && prepared.scope == execution.scope
        && prepared.target == execution.target
}

#[cfg(feature = "compiler")]
fn backend_matches(
    event: &BackendExecution,
    execution: &RegionExecution,
    prepared: &RegionPreparation,
) -> bool {
    event.activation == execution.activation
        && event.activation == prepared.activation
        && event.block == execution.block
        && event.completed == execution.offload_completed
        && event.device == prepared.device
        && event.function_index == execution.function
        && event.invocation_id == execution.invocation_id
        && event.plan_epoch == execution.plan_epoch
        && event.region_sequence == execution.region_sequence
        && Some(event.scope) == execution.scope
        && event.target == execution.target
}

#[cfg(feature = "compiler")]
fn fallback_matches(
    event: &BackendExecution,
    execution: &RegionExecution,
) -> bool {
    event.activation == execution.activation
        && event.block == execution.block
        && event.completed
        && event.device.is_none()
        && event.function_index == execution.function
        && event.invocation_id == execution.invocation_id
        && event.plan_epoch == execution.plan_epoch
        && event.region_sequence == execution.region_sequence
        && event.scope == ExecutionScope::UserSpace
        && event.target == Target::Wasm
}

#[cfg(feature = "compiler")]
fn consume_backend(
    backend: &[BackendExecution],
    consumed: &mut [bool],
    mut matches: impl FnMut(&BackendExecution) -> bool,
) -> bool {
    let Some(index) = backend
        .iter()
        .enumerate()
        .position(|(index, event)| !consumed[index] && matches(event))
    else {
        return false;
    };
    consumed[index] = true;
    true
}
