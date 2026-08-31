//! Exact preparation, route, backend, and global-plan evidence joins.

#[cfg(feature = "compiler-graph")]
use crate::ExecutionIdentity;

use crate::portable::work::{
    Arc, BTreeMap, BackendExecution, BuiltinCost, CandidateAvailability,
    CandidateAvailabilityReason, Cost, DemandEvidence, DemandRoot,
    DemandRootProvenance, ExecutionLane, ExecutionScope,
    GlobalPlacementEvidence, GlobalPlacementProof, ModuleId, RegionAssignment,
    RegionExecution, RegionPreparation, RegionRoute, Result, Target, Vec, fmt,
    invalid,
};

/// Actual target activity accumulated by one work lifecycle.
#[cfg(feature = "compiler-graph")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkExecutionEvidence {
    pub(crate) backend: Vec<BackendExecution>,
    pub(crate) executions: Vec<RegionExecution>,
    pub(crate) invocations: Vec<WorkInvocationEvidence>,
    pub(crate) module_id: ModuleId,
}

/// One immutable preparation/execution/backend epoch for a role invocation.
#[cfg(feature = "compiler-graph")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkInvocationEvidence {
    pub(crate) backend: Vec<BackendExecution>,
    pub(crate) candidate_availability: Arc<[CandidateAvailability]>,
    pub(crate) demand_roots: Vec<DemandRoot>,
    pub(crate) executions: Vec<RegionExecution>,
    pub(crate) function: u32,
    pub(crate) module_id: ModuleId,
    pub(crate) placement: Option<GlobalPlacementEvidence>,
    pub(crate) plan_epoch: u64,
    pub(crate) preparations: Arc<[RegionPreparation]>,
}

/// Actual selected-plan completion counts accumulated by one work lifecycle.
#[cfg(feature = "compiler-graph")]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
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

/// Maximum bytes in one exact host-visible workload result.
#[cfg(feature = "compiler-graph")]
pub const MAX_WORK_OUTPUT_BYTES: usize = 32;

/// Typed exact identity of one host-visible workload result.
///
/// The result value itself is the identity: nothing is summarized, so two
/// results join only when their type and every byte are equal.
#[cfg(feature = "compiler-graph")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WorkOutputIdentity {
    kind: WorkOutputKind,
    length: u8,
    value: [u8; MAX_WORK_OUTPUT_BYTES],
}

/// Domain tag preventing equal bytes with different result types from joining.
#[cfg(feature = "compiler-graph")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WorkOutputKind {
    Bytes,
    I64,
    U64,
    Unit,
}

/// One actual completed lane joined to its coordinator identity.
#[cfg(feature = "compiler-graph")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WorkLaneReceipt {
    identity: ExecutionIdentity,
    lane: ExecutionLane,
}

/// Verified same-artifact, four-lane workload output/oracle join.
#[cfg(feature = "compiler-graph")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkOutputReceipt {
    lanes: Vec<WorkLaneReceipt>,
    module_id: ModuleId,
    oracle: WorkOutputIdentity,
    output: WorkOutputIdentity,
    summary: WorkExecutionSummary,
}

/// Verified same-artifact output/oracle join over one selected production plan.
#[cfg(feature = "compiler-graph")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkSelectedOutputReceipt {
    executions: Vec<WorkSelectedExecutionReceipt>,
    module_id: ModuleId,
    oracle: WorkOutputIdentity,
    output: WorkOutputIdentity,
}

/// Runtime-owned engine classification for one selected completion.
#[cfg(feature = "compiler-graph")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WorkSelectedExecutionEngine {
    EbpfKernel,
    EbpfUser,
    VerilogEmulator,
    InternalWasm,
    PolytimeMachine,
    Native,
}

/// One completed selected backend event in canonical receipt order.
#[cfg(feature = "compiler-graph")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkSelectedExecutionReceipt {
    pub(crate) completion_sequence: u64,
    pub(crate) engine: WorkSelectedExecutionEngine,
    pub(crate) event: BackendExecution,
}

#[cfg(feature = "compiler-graph")]
impl Default for WorkExecutionEvidence {
    fn default() -> Self {
        Self {
            backend: Vec::new(),
            executions: Vec::new(),
            invocations: Vec::new(),
            module_id: ModuleId::NONE,
        }
    }
}

#[cfg(feature = "compiler-graph")]
impl Default for WorkInvocationEvidence {
    fn default() -> Self {
        Self {
            backend: Vec::new(),
            candidate_availability: Arc::from([]),
            demand_roots: Vec::new(),
            executions: Vec::new(),
            function: 0,
            module_id: ModuleId::NONE,
            placement: None,
            plan_epoch: 0,
            preparations: Arc::from([]),
        }
    }
}

#[cfg(feature = "compiler-graph")]
impl fmt::Display for WorkExecutionSummary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "ebpf_kernel_completed={} ebpf_user_completed={} verilog_emulator_completed={} wasm_completed={}",
            self.ebpf_kernel, self.ebpf_user, self.verilog, self.wasm,
        )
    }
}

#[cfg(feature = "compiler-graph")]
impl WorkOutputIdentity {
    fn typed(kind: WorkOutputKind, bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_WORK_OUTPUT_BYTES {
            return None;
        }
        let mut value = [0; MAX_WORK_OUTPUT_BYTES];
        value[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            kind,
            length: bytes.len() as u8,
            value,
        })
    }

    fn word(kind: WorkOutputKind, bytes: [u8; 8]) -> Self {
        let mut value = [0; MAX_WORK_OUTPUT_BYTES];
        value[..8].copy_from_slice(&bytes);
        Self {
            kind,
            length: 8,
            value,
        }
    }

    /// Identifies an exact byte result of at most
    /// [`MAX_WORK_OUTPUT_BYTES`] bytes.
    #[inline]
    pub fn bytes(bytes: &[u8]) -> Option<Self> {
        Self::typed(WorkOutputKind::Bytes, bytes)
    }

    /// Identifies one signed 64-bit result without textual conversion.
    #[inline]
    pub fn i64(value: i64) -> Self {
        Self::word(WorkOutputKind::I64, value.to_le_bytes())
    }

    /// Identifies one unsigned 64-bit result without textual conversion.
    #[inline]
    pub fn u64(value: u64) -> Self {
        Self::word(WorkOutputKind::U64, value.to_le_bytes())
    }

    /// Identifies a successful result with no returned bytes.
    #[inline]
    pub fn unit() -> Self {
        Self {
            kind: WorkOutputKind::Unit,
            length: 0,
            value: [0; MAX_WORK_OUTPUT_BYTES],
        }
    }

    #[inline]
    pub const fn kind(self) -> WorkOutputKind {
        self.kind
    }

    /// Returns the exact little-endian result bytes this identity carries.
    #[inline]
    pub fn value(&self) -> &[u8] {
        &self.value[..self.length as usize]
    }
}

#[cfg(feature = "compiler-graph")]
impl fmt::Display for WorkOutputIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            WorkOutputKind::Bytes => "bytes",
            WorkOutputKind::I64 => "i64",
            WorkOutputKind::U64 => "u64",
            WorkOutputKind::Unit => "unit",
        };
        write!(formatter, "{kind}:")?;
        for byte in self.value() {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[cfg(feature = "compiler-graph")]
impl WorkLaneReceipt {
    #[inline]
    pub const fn identity(self) -> ExecutionIdentity {
        self.identity
    }

    #[inline]
    pub const fn lane(self) -> ExecutionLane {
        self.lane
    }
}

#[cfg(feature = "compiler-graph")]
impl WorkOutputReceipt {
    #[inline]
    pub fn lanes(&self) -> &[WorkLaneReceipt] {
        &self.lanes
    }

    #[inline]
    pub const fn module_id(&self) -> ModuleId {
        self.module_id
    }

    #[inline]
    pub const fn oracle(&self) -> WorkOutputIdentity {
        self.oracle
    }

    #[inline]
    pub const fn output(&self) -> WorkOutputIdentity {
        self.output
    }

    #[inline]
    pub const fn summary(&self) -> WorkExecutionSummary {
        self.summary
    }
}

#[cfg(feature = "compiler-graph")]
impl WorkSelectedOutputReceipt {
    /// Returns every completed backend event in canonical receipt order.
    #[inline]
    pub fn executions(&self) -> &[WorkSelectedExecutionReceipt] {
        &self.executions
    }

    #[inline]
    pub const fn module_id(&self) -> ModuleId {
        self.module_id
    }

    #[inline]
    pub const fn oracle(&self) -> WorkOutputIdentity {
        self.oracle
    }

    #[inline]
    pub const fn output(&self) -> WorkOutputIdentity {
        self.output
    }
}

#[cfg(feature = "compiler-graph")]
impl WorkSelectedExecutionReceipt {
    /// Returns the runtime-owned order among completed backend events.
    #[inline]
    pub const fn completion_sequence(&self) -> u64 {
        self.completion_sequence
    }

    /// Returns the runtime-owned closed classification of the actual engine.
    #[inline]
    pub const fn engine(&self) -> WorkSelectedExecutionEngine {
        self.engine
    }

    /// Returns the completed backend event with unchanged provenance.
    #[inline]
    pub const fn event(&self) -> &BackendExecution {
        &self.event
    }

    /// Returns the coordinator identity; loop visits may repeat it.
    #[inline]
    pub const fn identity(&self) -> ExecutionIdentity {
        self.event.identity
    }
}

#[cfg(feature = "compiler-graph")]
impl WorkExecutionEvidence {
    /// Returns actual target invocations accumulated by completed role calls.
    #[inline]
    pub fn backend_executions(&self) -> &[BackendExecution] {
        &self.backend
    }

    /// Returns immutable role-invocation evidence in lifecycle order.
    #[inline]
    pub fn invocations(&self) -> &[WorkInvocationEvidence] {
        &self.invocations
    }

    /// Returns the content identity of the exact loaded `.poly` bytes.
    #[inline]
    pub const fn module_id(&self) -> ModuleId {
        self.module_id
    }

    /// Returns reached graph regions accumulated by completed role calls.
    #[inline]
    pub fn region_executions(&self) -> &[RegionExecution] {
        &self.executions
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
            || self.module_id == ModuleId::NONE
        {
            return Err(invalid());
        }
        let mut backend_count = 0_usize;
        let mut execution_count = 0_usize;
        let mut expected_invocation_id = 0_u64;
        for (index, invocation) in self.invocations.iter().enumerate() {
            invocation.verify()?;
            if invocation.module_id != self.module_id {
                return Err(invalid());
            }
            let invocation_id = invocation.executions[0].identity.invocation_id;
            if index == 0 {
                expected_invocation_id = invocation_id;
            }
            if invocation_id == 0 || invocation_id != expected_invocation_id {
                return Err(invalid());
            }
            expected_invocation_id =
                expected_invocation_id.checked_add(1).ok_or_else(invalid)?;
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
                    && execution.fallback_engine
                        == Some(crate::FallbackEngine::InternalWasm)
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

    /// Joins independently derived actual and oracle results to exact lanes.
    pub fn verify_output_oracle(
        &self,
        output: WorkOutputIdentity,
        oracle: WorkOutputIdentity,
    ) -> Result<WorkOutputReceipt> {
        if output != oracle {
            return Err(invalid());
        }
        let summary = self.verify()?;
        let lanes = self
            .backend
            .iter()
            .filter_map(completed_lane_receipt)
            .collect::<Vec<_>>();
        let counts = [
            ExecutionLane::EbpfKernel,
            ExecutionLane::EbpfUser,
            ExecutionLane::VerilogEmulator,
            ExecutionLane::Wasm,
        ]
        .map(|lane| {
            lanes.iter().filter(|receipt| receipt.lane == lane).count()
        });
        if counts
            != [
                summary.ebpf_kernel,
                summary.ebpf_user,
                summary.verilog,
                summary.wasm,
            ]
            || lanes.iter().enumerate().any(|(index, receipt)| {
                lanes[..index]
                    .iter()
                    .any(|prior| prior.identity == receipt.identity)
            })
        {
            return Err(invalid());
        }
        Ok(WorkOutputReceipt {
            lanes,
            module_id: self.module_id,
            oracle,
            output,
            summary,
        })
    }

    /// Joins a typed output and oracle to every completed backend event from
    /// one integrity-verified selected production plan.
    pub fn verify_selected_output_oracle(
        &self,
        output: WorkOutputIdentity,
        oracle: WorkOutputIdentity,
    ) -> Result<WorkSelectedOutputReceipt> {
        if output != oracle {
            return Err(invalid());
        }
        self.verify_integrity()?;
        self.verify_selected_plan()?;
        let executions = selected_execution_receipts(&self.backend)?;
        Ok(WorkSelectedOutputReceipt {
            executions,
            module_id: self.module_id,
            oracle,
            output,
        })
    }

    fn verify_selected_plan(&self) -> Result<()> {
        let first = self.invocations.first().ok_or_else(invalid)?;
        let placement = first.placement.as_ref().ok_or_else(invalid)?;
        if !placement.optimal
            || placement.proof != GlobalPlacementProof::ExhaustiveFixedCharge
            || self.invocations.iter().any(|invocation| {
                invocation.plan_epoch != first.plan_epoch
                    || invocation.placement.as_ref() != Some(placement)
            })
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(feature = "compiler-graph")]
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

    /// Returns the content identity of the exact loaded `.poly` bytes.
    #[inline]
    pub const fn module_id(&self) -> ModuleId {
        self.module_id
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
            || self.module_id == ModuleId::NONE
            || self.plan_epoch == 0
            || !proved_plan
            || BuiltinCost::from_name(placement.equation.name)
                .and_then(|cost| cost.equation())
                != Some(placement.equation)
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
        let mut backend_cursor = 0_usize;
        if self
            .preparations
            .iter()
            .enumerate()
            .any(|(index, prepared)| {
                prepared.identity.region_sequence != index as u64
            })
        {
            return Err(invalid());
        }
        let invocation_id = self.executions[0].identity.invocation_id;
        let plan_epoch = self.executions[0].identity.plan_epoch;
        if invocation_id == 0
            || plan_epoch != self.plan_epoch
            || self.executions.iter().any(|execution| {
                execution.identity.invocation_id != invocation_id
                    || execution.identity.plan_epoch != plan_epoch
            })
            || self.backend.iter().any(|event| {
                event.identity.invocation_id != invocation_id
                    || event.identity.plan_epoch != plan_epoch
            })
            || self.preparations.iter().any(|prepared| {
                prepared.identity.invocation_id != invocation_id
                    || prepared.identity.plan_epoch != plan_epoch
            })
            || self.executions[0].function != self.function
        {
            return Err(invalid());
        }
        let mut availability = BTreeMap::new();
        for available in self.candidate_availability.iter() {
            if availability
                .insert(
                    (
                        available.function,
                        available.block,
                        &available.activation,
                    ),
                    available,
                )
                .is_some()
            {
                return Err(invalid());
            }
        }
        let mut selected_portable_references =
            Vec::with_capacity(self.preparations.len());
        let mut incomplete_telemetry_bootstrap = false;
        for prepared in self.preparations.iter() {
            let selected_portable_reference = prepared
                .candidates
                .iter()
                .filter(|candidate| {
                    candidate.reference_only
                        && candidate.environment_available
                        && candidate.target == Target::Wasm
                        && candidate.activation == prepared.activation
                        && availability
                            .get(&(
                                prepared.function,
                                prepared.block,
                                &candidate.activation,
                            ))
                            .is_some_and(|available| {
                                available.available
                                    && available.reason
                                        == CandidateAvailabilityReason::PortableBootstrap
                            })
                })
                .count()
                == 1;
            incomplete_telemetry_bootstrap |= !placement.optimal
                && placement.proof
                    == GlobalPlacementProof::PortableBootstrap
                && placement.paper.is_none()
                && prepared.visits != 0
                && selected_portable_reference
                && prepared.candidates.iter().any(|candidate| {
                    !candidate.reference_only
                        && candidate.environment_available
                        && !candidate.region_telemetry_available
                        && availability
                            .get(&(
                                prepared.function,
                                prepared.block,
                                &candidate.activation,
                            ))
                            .is_some_and(|available| {
                                !available.available
                                    && matches!(
                                        available.reason,
                                        CandidateAvailabilityReason::BootstrapDeferred
                                            | CandidateAvailabilityReason::MissingTelemetry
                                    )
                            })
                });
            selected_portable_references.push(selected_portable_reference);
        }
        let mut demanded_portable_reference_selected = false;
        for (prepared, selected_portable_reference) in
            self.preparations.iter().zip(selected_portable_references)
        {
            let mut selected = None;
            for candidate in prepared.candidates.iter() {
                let Some(available) = availability.remove(&(
                    prepared.function,
                    prepared.block,
                    &candidate.activation,
                )) else {
                    return Err(invalid());
                };
                if candidate.activation == prepared.activation
                    && selected.replace(available).is_some()
                {
                    return Err(invalid());
                }
                if incomplete_telemetry_bootstrap
                    && !candidate.reference_only
                    && available.available
                {
                    return Err(invalid());
                }
                let static_reason =
                    CandidateAvailabilityReason::static_unavailable(candidate);
                let executor_negative_without_telemetry = static_reason
                    == Some(CandidateAvailabilityReason::MissingTelemetry)
                    && prepared.visits != 0
                    && !available.available
                    && available.reason.is_capability_gap();
                let bootstrap_deferred = !candidate.reference_only
                    && candidate.environment_available
                    && !available.available
                    && available.reason
                        == CandidateAvailabilityReason::BootstrapDeferred
                    && incomplete_telemetry_bootstrap
                    && selected_portable_reference
                    && (prepared.visits != 0
                        || candidate.region_telemetry_available);
                let static_reason_matches = match static_reason {
                    Some(CandidateAvailabilityReason::EnvironmentUnavailable) => {
                        available.reason
                            == CandidateAvailabilityReason::EnvironmentUnavailable
                    }
                    _ if candidate.reference_only => {
                        (!available.available
                            && available.reason
                                == CandidateAvailabilityReason::BootstrapDeferred)
                            || (candidate.target == Target::Wasm
                                && available.available
                                    && available.reason
                                        == CandidateAvailabilityReason::PortableBootstrap)
                    }
                    Some(CandidateAvailabilityReason::MissingTelemetry) => {
                        (prepared.visits == 0
                            && available.reason
                                == CandidateAvailabilityReason::MissingTelemetry)
                            || executor_negative_without_telemetry
                            || bootstrap_deferred
                    }
                    Some(reason) => available.reason == reason,
                    None => {
                        !matches!(
                            available.reason,
                            CandidateAvailabilityReason::EnvironmentUnavailable
                                | CandidateAvailabilityReason::MissingTelemetry
                                | CandidateAvailabilityReason::PortableBootstrap
                        ) && (available.reason
                            != CandidateAvailabilityReason::BootstrapDeferred
                            || bootstrap_deferred)
                    }
                };
                if availability_reason_matches(available).is_none()
                    || !static_reason_matches
                {
                    return Err(invalid());
                }
            }
            let Some(selected) = selected else {
                return Err(invalid());
            };
            demanded_portable_reference_selected |=
                prepared.visits != 0 && selected_portable_reference;
            let deferred = prepared.visits == 0;
            if !selected.available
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
        if !availability.is_empty() {
            return Err(invalid());
        }
        if demanded_portable_reference_selected
            != (placement.proof == GlobalPlacementProof::PortableBootstrap)
        {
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
        let mut reached = ::alloc::vec![0_u64; self.preparations.len()];
        for execution in &self.executions {
            let mut matching_preparations = self
                .preparations
                .iter()
                .enumerate()
                .filter(|(_, prepared)| {
                    preparation_matches(prepared, execution)
                });
            let Some((prepared_index, prepared)) = matching_preparations.next()
            else {
                return Err(invalid());
            };
            if matching_preparations.next().is_some()
                || prepared.visits == 0
                || (execution.offload_completed
                    && (!execution.prepared || !execution.offload_attempted))
                || (execution.offload_completed && execution.fallback_completed)
                || (execution.offload_completed
                    && execution.fallback_engine.is_some())
                || (execution.offload_attempted && !execution.prepared)
                || (execution.fallback_completed
                    && execution.fallback_engine.is_none())
                || (execution.fallback_engine.is_some()
                    && execution.route != RegionRoute::Backend)
            {
                return Err(invalid());
            }
            reached[prepared_index] =
                reached[prepared_index].checked_add(1).ok_or_else(invalid)?;
            if u128::from(reached[prepared_index]) > prepared.visits {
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
                            &mut backend_cursor,
                            |event| backend_matches(event, execution, prepared),
                        )
                    {
                        return Err(invalid());
                    }
                    if execution.fallback_completed
                        && !consume_backend(
                            &self.backend,
                            &mut backend_cursor,
                            |event| fallback_matches(event, execution),
                        )
                    {
                        return Err(invalid());
                    }
                }
            }
        }
        if backend_cursor != self.backend.len() {
            return Err(invalid());
        }
        Ok(())
    }
}

#[cfg(feature = "compiler-graph")]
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
    match placement.demand {
        DemandEvidence::Conservative {
            derivation,
            version,
        } => {
            derivation == "rooted-cfg-natural-loop-path-bound"
                && version == 3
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
            geometry,
            measured_regions,
            measured_visits,
            module_id,
            source_plan_epoch,
        } => {
            source_plan_epoch != 0
                && source_plan_epoch < plan_epoch
                && measured_regions != 0
                && measured_visits != 0
                && geometry != ModuleId::NONE
                && module_id != ModuleId::NONE
                && roots.iter().all(|root| {
                    root.provenance == DemandRootProvenance::MeasuredComplete
                })
        }
        DemandEvidence::Bootstrap { .. } => false,
    }
}

#[cfg(feature = "compiler-graph")]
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
        (false, CandidateAvailabilityReason::EnvironmentUnavailable) => {
            Some(())
        }
        (
            false,
            CandidateAvailabilityReason::MissingRuntime
            | CandidateAvailabilityReason::NonTransactionalRuntime
            | CandidateAvailabilityReason::PrepareRejected,
        ) if !matches!(candidate.activation.lane, ExecutionLane::Wasm)
            && !matches!(&candidate.activation.target, Target::Wasm) =>
        {
            Some(())
        }
        _ => None,
    }
}

#[cfg(feature = "compiler-graph")]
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

#[cfg(feature = "compiler-graph")]
fn preparation_matches(
    prepared: &RegionPreparation,
    execution: &RegionExecution,
) -> bool {
    prepared.activation == execution.activation
        && prepared.block == execution.block
        && prepared.device == execution.device
        && prepared.function == execution.function
        && prepared.identity == execution.identity
        && prepared.ready == execution.prepared
        && prepared.scope == execution.scope
        && prepared.target == execution.target
}

#[cfg(feature = "compiler-graph")]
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
        && event.fallback_engine.is_none()
        && event.function_index == execution.function
        && event.identity == execution.identity
        && event.receipt_cycles_are_valid()
        && Some(event.scope) == execution.scope
        && event.target == execution.target
}

#[cfg(feature = "compiler-graph")]
fn fallback_matches(
    event: &BackendExecution,
    execution: &RegionExecution,
) -> bool {
    matches!(
        execution.fallback_engine,
        Some(
            crate::FallbackEngine::InternalWasm
                | crate::FallbackEngine::PolytimeMachine
        )
    ) && event.activation == execution.activation
        && event.block == execution.block
        && event.completed
        && event.cycles.is_none()
        && event.device.is_none()
        && event.fallback_engine == execution.fallback_engine
        && event.function_index == execution.function
        && event.identity == execution.identity
        && event.scope == ExecutionScope::UserSpace
        && event.target == Target::Wasm
}

#[cfg(feature = "compiler-graph")]
fn consume_backend(
    backend: &[BackendExecution],
    cursor: &mut usize,
    mut matches: impl FnMut(&BackendExecution) -> bool,
) -> bool {
    let Some(event) = backend.get(*cursor) else {
        return false;
    };
    if !matches(event) {
        return false;
    }
    *cursor += 1;
    true
}

#[cfg(feature = "compiler-graph")]
fn completed_lane_receipt(event: &BackendExecution) -> Option<WorkLaneReceipt> {
    if !event.completed {
        return None;
    }
    let lane = match (&event.target, event.scope, event.activation.lane) {
        (Target::Ebpf | Target::Xdp, ExecutionScope::LinuxKernel, _) => {
            ExecutionLane::EbpfKernel
        }
        (Target::Ebpf | Target::Xdp, ExecutionScope::UserSpace, _) => {
            ExecutionLane::EbpfUser
        }
        (Target::Verilog(_), _, ExecutionLane::VerilogEmulator) => {
            ExecutionLane::VerilogEmulator
        }
        (Target::Wasm, ExecutionScope::UserSpace, ExecutionLane::Wasm)
            if event.fallback_engine
                == Some(crate::FallbackEngine::InternalWasm) =>
        {
            ExecutionLane::Wasm
        }
        _ => return None,
    };
    Some(WorkLaneReceipt {
        identity: event.identity,
        lane,
    })
}

pub(super) fn selected_execution_receipts(
    backend: &[BackendExecution],
) -> Result<Vec<WorkSelectedExecutionReceipt>> {
    let executions = backend
        .iter()
        .filter(|event| event.completed)
        .enumerate()
        .map(|(index, event)| {
            Ok(WorkSelectedExecutionReceipt {
                completion_sequence: completion_sequence(index as u128)?,
                engine: selected_execution_engine(event)?,
                event: event.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    verify_selected_completion_sequence(&executions)?;
    Ok(executions)
}

pub(super) fn verify_selected_completion_sequence(
    executions: &[WorkSelectedExecutionReceipt],
) -> Result<()> {
    if executions.is_empty()
        || executions.iter().enumerate().any(|(index, execution)| {
            completion_sequence(index as u128).map_or(true, |expected| {
                execution.completion_sequence != expected
            })
        })
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn completion_sequence(index: u128) -> Result<u64> {
    u64::try_from(index).map_err(|_| invalid())
}

#[cfg(feature = "compiler-graph")]
fn selected_execution_engine(
    event: &BackendExecution,
) -> Result<WorkSelectedExecutionEngine> {
    if !event.completed {
        return Err(invalid());
    }

    let activation_scope = match (
        event.activation.lane,
        &event.activation.target,
        event.activation.device.as_deref(),
    ) {
        (ExecutionLane::EbpfKernel, Target::Ebpf | Target::Xdp, None) => {
            ExecutionScope::LinuxKernel
        }
        (ExecutionLane::EbpfUser, Target::Ebpf, None)
        | (ExecutionLane::Wasm, Target::Wasm, None) => {
            ExecutionScope::UserSpace
        }
        (
            ExecutionLane::VerilogEmulator,
            Target::Verilog(board),
            Some(crate::AUTO_VERILOG_EMULATOR_DEVICE),
        ) if board == crate::AUTO_FPGA_TARGET => ExecutionScope::Device,
        (ExecutionLane::OtherDevice, Target::Native(_), None) => {
            ExecutionScope::Native
        }
        _ => return Err(invalid()),
    };

    match event.fallback_engine {
        Some(engine) => {
            if !matches!(&event.target, Target::Wasm)
                || event.scope != ExecutionScope::UserSpace
                || event.cycles.is_some()
                || event.device.is_some()
            {
                return Err(invalid());
            }
            match engine {
                crate::FallbackEngine::InternalWasm => {
                    Ok(WorkSelectedExecutionEngine::InternalWasm)
                }
                crate::FallbackEngine::PolytimeMachine => {
                    Ok(WorkSelectedExecutionEngine::PolytimeMachine)
                }
            }
        }
        None => {
            if !event.receipt_cycles_are_valid()
                || &event.target != &event.activation.target
                || event.scope != activation_scope
                || event.device.as_deref() != event.activation.device.as_deref()
            {
                return Err(invalid());
            }
            match event.activation.lane {
                ExecutionLane::EbpfKernel => {
                    Ok(WorkSelectedExecutionEngine::EbpfKernel)
                }
                ExecutionLane::EbpfUser => {
                    Ok(WorkSelectedExecutionEngine::EbpfUser)
                }
                ExecutionLane::VerilogEmulator => {
                    Ok(WorkSelectedExecutionEngine::VerilogEmulator)
                }
                ExecutionLane::OtherDevice => {
                    Ok(WorkSelectedExecutionEngine::Native)
                }
                ExecutionLane::Wasm | ExecutionLane::VerilogDevice => {
                    Err(invalid())
                }
            }
        }
    }
}
