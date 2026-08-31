extern crate alloc;

pub(crate) mod execution;
mod lane_measurement;
mod measured;
mod plan_transaction;
#[cfg(test)]
mod test_support;

use alloc::{string::String, vec::Vec};

use polytime_compiler::{
    CandidateAvailability, CandidateAvailabilityReason, DemandEvidence,
    DemandRoot, GlobalPlacementEvidence, GraphPlan, PlacementCandidate, Region,
    cost::{CostEquation, Workload},
    feedback::{MeasuredRegionCounter, ModuleId, WorkloadGeometry},
    graph::{
        Function as GraphFunction, Instruction as GraphInstruction,
        Module as GraphModule,
    },
    target::Target,
};

use crate::{
    error::{Error, ErrorKind, Result},
    limits::Limits,
    memory::{DefaultMemory, GuestMemory, MemoryLayout},
    portable::{DomainMemory, PortableArtifact, PortableLane},
    syscall::{Host, UnsupportedHost},
    value::Value,
    wasm::WasmArtifact,
};

pub use self::lane_measurement::{
    LaneMeasurement, LaneMeasurements, MonotonicClock,
    publish_lane_measurements,
};

/// One replanning result produced from a measured telemetry epoch.
pub(crate) struct RuntimePlanReplacement {
    pub(crate) demand: DemandEvidence,
    pub(crate) demand_roots: Vec<DemandRoot>,
    pub(crate) equation: CostEquation,
    pub(crate) measured_counters: Option<Vec<MeasuredRegionCounter>>,
    pub(crate) plans: Vec<GraphPlan>,
    pub(crate) workload: Workload,
    pub(crate) workload_geometry: WorkloadGeometry,
}

/// The trust boundary selected for one offloaded graph region.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExecutionScope {
    /// A DRA-managed accelerator or other external device.
    Device,
    /// An eBPF/XDP region proven `Always<LinuxSafe>`.
    LinuxKernel,
    /// A local Cranelift native-code region.
    Native,
    /// An eBPF/XDP region without a `LinuxSafe` proof.
    UserSpace,
}

/// Shared fixed memory and eDMA/ePipe ABI passed to a region executor.
pub struct RegionContext<'context> {
    /// The execution-authoritative function index containing this region.
    pub function: u32,
    /// The canonical syscall provider.
    pub host: &'context mut dyn Host,
    /// The same fixed guest memory used by the Wasm fallback.
    pub memory: &'context mut dyn GuestMemory,
}

/// Exact coordinator identity assigned before one backend/fallback attempt.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ExecutionIdentity {
    pub invocation_id: u64,
    pub plan_epoch: u64,
    pub region_sequence: u64,
}

/// Recovery allowed after one target-specific region invocation fails.
///
/// The policy covers both executor errors and invalid output shapes. It is
/// selected before invocation, so the hybrid coordinator never guesses
/// whether an external operation committed after an error was returned.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RegionFailurePolicy {
    /// Propagates the error without executing the region again in Wasm.
    ///
    /// Executors must select this for eDMA, ePipe, or another operation whose
    /// externally visible commit state cannot be rolled back by guest memory.
    FailClosed,
    /// Executes the exact Wasm region after an error without restoring memory.
    ///
    /// The executor guarantees that an error leaves both the host and guest
    /// memory unchanged. Pure and read-only regions use this snapshot-free
    /// path.
    Fallback,
    /// Restores fixed guest memory, then executes the exact Wasm region.
    ///
    /// The executor may mutate guest memory before returning an error, but it
    /// guarantees that no externally visible host or device effect occurs.
    RollbackGuestMemory,
}

impl RegionFailurePolicy {
    /// Conservatively classifies effects visible in one closed region.
    ///
    /// A target executor may choose a stricter policy, but may weaken this
    /// result only when its own transactional boundary proves the guarantee
    /// documented by the selected variant.
    pub fn for_function(function: &GraphFunction) -> Self {
        let mut guest_memory_write = false;
        for instruction in
            function.blocks.iter().flat_map(|block| &block.instructions)
        {
            match instruction {
                GraphInstruction::Call { .. }
                | GraphInstruction::Syscall { .. } => {
                    return Self::FailClosed;
                }
                GraphInstruction::Atomic { .. }
                | GraphInstruction::HeapAlloc { .. }
                | GraphInstruction::MemoryGrow { .. }
                | GraphInstruction::Store { .. } => {
                    guest_memory_write = true;
                }
                GraphInstruction::Binary { .. }
                | GraphInstruction::Compare { .. }
                | GraphInstruction::Const { .. }
                | GraphInstruction::Load { .. }
                | GraphInstruction::MemorySize { .. }
                | GraphInstruction::Move { .. }
                | GraphInstruction::Nop
                | GraphInstruction::Select { .. }
                | GraphInstruction::Unary { .. } => {}
            }
        }
        if guest_memory_write {
            Self::RollbackGuestMemory
        } else {
            Self::Fallback
        }
    }
}

/// Executes a target-specific region selected by the graph cost planner.
pub trait RegionExecutor {
    /// Begins an all-or-nothing guest-plan preparation transaction.
    ///
    /// The default refuses the transaction. Executors that participate in
    /// runtime replanning must stage every subsequent `prepare` until commit.
    /// A failed begin is followed by rollback, so partial initialization must
    /// be reversible as well.
    #[inline]
    fn begin_plan_update(&mut self) -> Result<()> {
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            u32::MAX,
        ))
    }

    /// Begins a transaction for exactly the selected region set.
    ///
    /// Composite executors use this to avoid touching unselected external
    /// devices. Simple executors may share the ordinary transaction boundary.
    #[inline]
    fn begin_plan_update_for(&mut self, _regions: &[Region]) -> Result<()> {
        self.begin_plan_update()
    }

    /// Atomically publishes every staged preparation.
    #[inline]
    fn commit_plan_update(&mut self) {}

    /// Discards every staged preparation without changing committed state.
    #[inline]
    fn rollback_plan_update(&mut self) {}

    /// Prepares one positive-demand selected region before invocation.
    ///
    /// `true` means the target artifact is immediately available. `false`
    /// keeps the already-compiled Wasm fallback ready without pretending the
    /// requested external target is present.
    #[inline]
    fn prepare(
        &mut self,
        _function: u32,
        _scope: ExecutionScope,
        _region: &Region,
        _memory_pages: u32,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Explains why the immediately preceding candidate preparation failed.
    #[inline]
    fn candidate_unavailable_reason(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> CandidateAvailabilityReason {
        CandidateAvailabilityReason::PrepareRejected
    }

    /// Probes availability without compiling, loading, or changing runtime
    /// state. A `Ready` result authorizes the candidate for the next exact
    /// solve; only selected candidates are subsequently prepared.
    #[inline]
    fn probe_candidate(
        &self,
        _scope: ExecutionScope,
        region: &Region,
    ) -> CandidateAvailabilityReason {
        if region.placement().target == Target::Wasm {
            CandidateAvailabilityReason::InternalWasm
        } else {
            CandidateAvailabilityReason::PrepareRejected
        }
    }

    /// Supplies the exact identity for the immediately following attempt.
    #[inline]
    fn set_execution_identity(&mut self, _identity: ExecutionIdentity) {}

    /// Retains exactly the artifacts reachable from the staged guest plan.
    ///
    /// This runs inside the same transaction as preparation, after every
    /// selected region is ready and before commit. A rollback must therefore
    /// restore all removed and appended artifacts byte-identically.
    #[inline]
    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            u32::MAX,
        ))
    }

    /// Observes one exact internal Wasm or linked portable fallback attempt.
    ///
    /// The coordinator calls this only after rollback, when applicable, and
    /// reports success from the actual fallback result rather than selection.
    #[inline]
    fn observe_wasm(
        &mut self,
        _function: u32,
        _name: &str,
        _block: u32,
        _completed: bool,
        _fallback_engine: FallbackEngine,
        _activation: &::polytime_compiler::ActivationIdentity,
    ) -> Result<()> {
        Ok(())
    }

    /// Declares the only recovery action allowed after this region fails.
    fn failure_policy(
        &self,
        scope: ExecutionScope,
        region: &Region,
    ) -> RegionFailurePolicy;

    /// Executes one closed region or returns an error handled by its policy.
    fn invoke(
        &mut self,
        scope: ExecutionScope,
        region: &Region,
        inputs: &[Value],
        context: RegionContext<'_>,
        out: &mut [Value],
    ) -> Result<usize>;
}

/// A fallback-only executor that never starts target-specific work.
#[derive(Copy, Clone, Debug, Default)]
pub struct UnsupportedRegionExecutor;

impl RegionExecutor for UnsupportedRegionExecutor {
    #[inline]
    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn commit_plan_update(&mut self) {}

    #[inline]
    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }
    #[inline]
    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::Fallback
    }

    fn invoke(
        &mut self,
        _scope: ExecutionScope,
        region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
        _out: &mut [Value],
    ) -> Result<usize> {
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            region.block(),
        ))
    }
}

/// Counters from the most recent hybrid invocation.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecutionStats {
    /// Empty control-flow regions advanced without entering an engine.
    pub control_dispatches: u64,
    pub fallback_regions: u64,
    /// Function-call regions dispatched into the callee's independent plan.
    pub function_dispatches: u64,
    pub offload_attempts: u64,
    pub offloaded_regions: u64,
    pub regions: u64,
    /// Guest-memory bytes copied solely for rollback recovery.
    pub rollback_snapshot_bytes: u64,
    /// Guest-memory snapshots taken solely for rollback recovery.
    pub rollback_snapshots: u64,
}

/// Committed availability of one region in one complete guest process.
///
/// A selected zero-demand region remains in the exact plan identity with
/// `ready == false` and `scope == None`. It is neither prepared nor executable
/// until a later demand-authoritative replan selects it with positive demand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionPreparation {
    pub activation: ::polytime_compiler::ActivationIdentity,
    pub block: u32,
    /// Every candidate the optimizer priced for this region.
    ///
    /// Shared rather than owned: the candidates belong to the committed plan
    /// and never change inside one epoch, while a preparation is cloned once
    /// per invocation because `begin_invocation` restamps its identity. An
    /// owned vector made that restamping deep-copy every priced candidate of
    /// every region on every guest invocation.
    pub candidates: ::alloc::sync::Arc<[PlacementCandidate]>,
    pub device: Option<String>,
    pub function: u32,
    pub identity: ExecutionIdentity,
    pub ready: bool,
    pub scope: Option<ExecutionScope>,
    pub target: Target,
    /// Optimizer-authoritative conservative demand for this selected region.
    pub visits: u128,
}

/// Execution-authoritative evidence for one reached graph region.
///
/// A selected external target is invoked only when its matching preparation
/// record was ready. The remaining fields distinguish a completed offload
/// from the exact fallback engine that received an invocation, including
/// unavailable-target and post-failure fallback paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionExecution {
    pub activation: ::polytime_compiler::ActivationIdentity,
    pub block: u32,
    pub device: Option<String>,
    pub fallback_completed: bool,
    pub fallback_engine: Option<FallbackEngine>,
    pub function: u32,
    pub identity: ExecutionIdentity,
    pub offload_attempted: bool,
    pub offload_completed: bool,
    pub prepared: bool,
    pub route: RegionRoute,
    pub scope: Option<ExecutionScope>,
    pub target: Target,
}

/// Engine that authoritatively received a fallback invocation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FallbackEngine {
    InternalWasm,
    PolytimeMachine,
}

/// Coordinator action used for one reached graph region.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RegionRoute {
    Backend,
    Call,
    Control,
}

/// A graph-unit executor with an internal, import-free Wasm fallback.
pub struct HybridExecutor<
    H = UnsupportedHost,
    M = DefaultMemory,
    R = UnsupportedRegionExecutor,
> {
    execution_evidence: bool,
    executions: Vec<RegionExecution>,
    fallback: Option<WasmArtifact>,
    graph: GraphModule,
    host: H,
    last_invocation_complete: bool,
    last_invocation_function: Option<u32>,
    last_invocation_regions_complete: bool,
    last_stats: ExecutionStats,
    limits: Limits,
    memory: DomainMemory<M>,
    memory_layout: MemoryLayout,
    measured_counters: Option<Vec<MeasuredRegionCounter>>,
    measurement: Option<lane_measurement::LaneMeasurementPass>,
    module_id: ModuleId,
    workload_geometry: WorkloadGeometry,
    candidate_availability: ::alloc::sync::Arc<[CandidateAvailability]>,
    next_invocation_id: u64,
    placement_evidence: GlobalPlacementEvidence,
    plan_epoch: u64,
    plans: Vec<FunctionPlan>,
    portable: Option<PortableArtifact>,
    preparations: ::alloc::sync::Arc<[RegionPreparation]>,
    rollback_buffer: Vec<u8>,
    /// `(function, block)` to preparation index, replacing a linear scan.
    preparation_slots: Vec<Vec<u32>>,
    portable_host_validated: bool,
    #[cfg(feature = "runtime-jit")]
    portable_frame: ::polytime_jit::portable::native::Frame,
    #[cfg(feature = "runtime-jit")]
    portable_entries: Vec<Option<::polytime_jit::portable::native::Entry>>,
    /// Per-function memo of [`execution::source_call_depth`].
    ///
    /// The outer option is "not yet computed"; the inner is "the source and
    /// execution graphs agree, so no source-call execution can be required".
    source_call_memo: Vec<Option<Option<u32>>>,
    /// Register frames and block visit counters reused across invocations.
    frame_pool: Vec<Vec<Value>>,
    visit_pool: Vec<Vec<u64>>,
    /// Zeroed measured-demand counters and their `(function, block)` index.
    counter_template: Vec<MeasuredRegionCounter>,
    counter_slots: Vec<Vec<u32>>,
    regions: R,
    source_graph: GraphModule,
}

/// Builds a `(function, block)` lookup table over one region-keyed sequence.
fn build_slots<T>(
    functions: usize,
    items: &[T],
    key: impl Fn(&T) -> (u32, u32),
) -> Vec<Vec<u32>> {
    let mut slots = ::alloc::vec![Vec::new(); functions];
    for (index, item) in items.iter().enumerate() {
        let (function, block) = key(item);
        let Some(row) = slots.get_mut(function as usize) else {
            continue;
        };
        let block = block as usize;
        if row.len() <= block {
            row.resize(block + 1, u32::MAX);
        }
        row[block] = index as u32;
    }
    slots
}

fn slot_of(slots: &[Vec<u32>], function: u32, block: u32) -> Option<usize> {
    let index = *slots
        .get(function as usize)?
        .get(block as usize)
        .filter(|index| **index != u32::MAX)?;
    Some(index as usize)
}

struct FunctionPlan {
    fallbacks: Vec<Option<WasmArtifact>>,
    graph: GraphPlan,
    prepared: Vec<bool>,
}

fn execution_scope(region: &Region) -> ExecutionScope {
    match region.placement().lane {
        ::polytime_compiler::ExecutionLane::EbpfKernel => {
            ExecutionScope::LinuxKernel
        }
        ::polytime_compiler::ExecutionLane::EbpfUser
        | ::polytime_compiler::ExecutionLane::Wasm => ExecutionScope::UserSpace,
        ::polytime_compiler::ExecutionLane::OtherDevice
            if region.placement().device.is_none()
                && matches!(region.placement().target, Target::Native(_)) =>
        {
            ExecutionScope::Native
        }
        ::polytime_compiler::ExecutionLane::OtherDevice
        | ::polytime_compiler::ExecutionLane::VerilogDevice
        | ::polytime_compiler::ExecutionLane::VerilogEmulator => {
            ExecutionScope::Device
        }
    }
}

impl<H, M, R> HybridExecutor<H, M, R>
where
    H: Host,
    M: GuestMemory,
    R: RegionExecutor,
{
    pub(crate) fn set_execution_evidence(&mut self, enabled: bool) {
        self.execution_evidence = enabled;
    }

    /// Returns every retained candidate's executor-authoritative availability.
    #[inline]
    pub fn candidate_availability(&self) -> &[CandidateAvailability] {
        &self.candidate_availability
    }

    #[inline]
    pub(crate) fn candidate_availability_arc(
        &self,
    ) -> &::alloc::sync::Arc<[CandidateAvailability]> {
        &self.candidate_availability
    }

    /// Returns the retained Wasm artifact when no linked portable image exists.
    #[inline]
    pub const fn fallback(&self) -> Option<&WasmArtifact> {
        self.fallback.as_ref()
    }

    /// Returns the eDMA/ePipe host provider.
    #[inline]
    pub fn host_mut(&mut self) -> &mut H {
        &mut self.host
    }

    /// Returns counters from the most recent graph invocation.
    #[inline]
    pub const fn last_stats(&self) -> ExecutionStats {
        self.last_stats
    }

    /// Marks a caller-selected backend as execution policy, not a measured
    /// optimum over heterogeneous alternatives.
    pub(crate) fn mark_forced_execution(&mut self) {
        self.placement_evidence.optimal = false;
        self.placement_evidence.paper = None;
        self.placement_evidence.proof =
            ::polytime_compiler::GlobalPlacementProof::ForcedExecution;
    }

    /// Returns the complete counter multiset committed by measured replanning.
    /// Static and bootstrap plans return `None`.
    #[inline]
    pub fn measured_counters(&self) -> Option<&[MeasuredRegionCounter]> {
        self.measured_counters.as_deref()
    }

    /// Returns the fixed guest memory shared by all placements.
    #[inline]
    pub fn memory(&self) -> &M {
        self.memory.linear()
    }

    /// Returns the immutable page count and allocation identity.
    #[inline]
    pub const fn memory_layout(&self) -> MemoryLayout {
        self.memory_layout
    }

    /// Returns mutable fixed guest memory shared by all placements.
    #[inline]
    pub fn memory_mut(&mut self) -> &mut M {
        self.memory.linear_mut()
    }

    /// Returns the exact declared name of the module held by this guest.
    #[inline]
    pub const fn module_id(&self) -> ModuleId {
        self.module_id
    }

    /// Returns exact compiler evidence for the currently committed guest plan.
    #[inline]
    pub const fn placement_evidence(&self) -> &GlobalPlacementEvidence {
        &self.placement_evidence
    }

    /// Returns the committed availability-filtered graph for one function.
    #[inline]
    pub fn placement_plan(&self, function: u32) -> Option<&GraphPlan> {
        self.plans.get(function as usize).map(|plan| &plan.graph)
    }

    /// Returns the monotonically increasing committed plan epoch.
    #[inline]
    pub const fn plan_epoch(&self) -> u64 {
        self.plan_epoch
    }

    /// Returns the mutable portable host shared by every selected region.
    #[inline]
    pub(crate) fn portable_host_mut(&mut self) -> &mut H {
        &mut self.host
    }

    #[inline]
    pub(crate) fn portable_memory(&self) -> &dyn crate::PortableGuestMemory {
        &self.memory
    }

    pub(crate) fn portable_memory_mut(
        &mut self,
    ) -> &mut dyn crate::PortableGuestMemory {
        &mut self.memory
    }

    /// Returns committed target availability for every function and region.
    ///
    /// Zero-demand selections remain visible but deferred with
    /// `ready == false` and `scope == None`.
    #[inline]
    pub fn preparations(&self) -> &[RegionPreparation] {
        &self.preparations
    }

    #[inline]
    pub(crate) fn preparations_arc(
        &self,
    ) -> &::alloc::sync::Arc<[RegionPreparation]> {
        &self.preparations
    }

    /// Returns reached-region evidence from the most recent invocation.
    #[inline]
    pub fn region_executions(&self) -> &[RegionExecution] {
        &self.executions
    }

    /// Returns the target-specific region executor and its compiled state.
    #[inline]
    pub const fn region_executor(&self) -> &R {
        &self.regions
    }

    /// Returns the mutable target-specific region executor.
    #[inline]
    pub fn region_executor_mut(&mut self) -> &mut R {
        &mut self.regions
    }

    /// Replaces the invocation limits.
    #[inline]
    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = limits;
    }

    /// Names the lane every PolyASM fallback of this guest retires on.
    ///
    /// This executor derives its own artifact from the domain module, so a
    /// lane named on the artifact the caller holds does not reach it: the
    /// derived one takes the default, which in a build carrying both lanes is
    /// the switch loop. An engine that offers the choice must name it here
    /// too, or every fallback it measures is measured on the other lane and
    /// reported under this one's name.
    pub fn set_portable_lane(&mut self, lane: PortableLane) -> Result<()> {
        let lane = lane.compiled()?;
        match self.portable.as_mut() {
            Some(portable) => portable.set_lane(lane),
            None => Ok(()),
        }
    }

    /// Returns the lane a PolyASM fallback of this guest retires on.
    #[inline]
    pub fn portable_lane(&self) -> Option<PortableLane> {
        self.portable.as_ref().map(PortableArtifact::lane)
    }

    /// Compiles every declared entry point of the PolyASM fallback.
    ///
    /// Called once, when the guest is instantiated, so that no later call
    /// compiles anything. The entry points are the lifecycle roles the caller
    /// will invoke, and a role that fails to compile keeps its refusal until
    /// that role is actually called.
    #[cfg(feature = "runtime-jit")]
    pub fn prepare_portable(
        &mut self,
        entries: &[u32],
        limits: Limits,
    ) -> Result<()> {
        match self.portable.as_mut() {
            Some(portable) => {
                // `invoke_domain_record` is reached with `Memory<M>`, so the
                // shims are monomorphized on `M` itself. Naming the wrapper
                // here would key the preparation on a type no call ever uses
                // and leave every one of them uncached and silent about it.
                portable.prepare_domain_lane::<M, H>(entries, limits)
            }
            None => Ok(()),
        }
    }

    #[cfg(feature = "runtime-jit")]
    pub(crate) fn fast_role_entry(
        &mut self,
        function: u32,
        frame: &mut ::polytime_jit::portable::native::Frame,
        limits: Limits,
    ) -> Option<::polytime_jit::portable::native::Entry> {
        if self.execution_evidence
            || self.measurement.is_some()
            || self.measured_counters.is_some()
        {
            return None;
        }
        let source = self.graph.functions.get(function as usize)?;
        if source.signature.returns.len() > 1 || source.blocks.len() != 1 {
            return None;
        }
        let block = source.blocks.first()?;
        if !block.instructions.is_empty() {
            return None;
        }
        let record = match block.terminator {
            ::polytime_compiler::graph::Terminator::PortableFallback {
                record,
            } => record,
            _ => return None,
        };
        if record != function || self.requires_source_call_execution(function).ok()? {
            return None;
        }
        self.ensure_function_demanded(function).ok()?;
        let portable = self.portable.as_ref()?;
        let (entry, enforced) =
            portable.fast_domain_entry::<M, H>(record, limits)?;
        frame.bind(&mut self.memory, enforced, limits).ok()?;
        Some(entry)
    }

    #[cfg(feature = "runtime-jit")]
    pub(crate) fn direct_role_entry(
        &mut self,
        function: u32,
        frame: &mut ::polytime_jit::portable::native::Frame,
        limits: Limits,
        host_slot: *mut *mut (),
    ) -> Option<::polytime_jit::portable::native::Direct> {
        let entry = self.fast_role_entry(function, frame, limits)?;
        let host = (&raw mut self.host).cast::<()>();
        Some(unsafe {
            ::polytime_jit::portable::native::Direct::bind(
                entry,
                frame,
                &mut self.memory,
                host,
                host_slot,
                limits.fuel,
            )
        })
    }

    #[cfg(all(test, feature = "runtime-jit"))]
    pub(crate) fn compiled_fallback_entries(&self) -> usize {
        self.portable_entries.iter().filter(|held| held.is_some()).count()
    }

    #[cfg(feature = "runtime-jit")]
    #[inline(always)]
    pub(crate) fn dispatch_fallback(
        &mut self,
        record: u32,
        args: &[u64],
        limits: Limits,
    ) -> Option<Result<(u64, u64)>> {
        let slot = record as usize;
        if self.portable_entries.len() <= slot {
            self.portable_entries.resize(slot + 1, None);
        }
        let entry = match self.portable_entries[slot] {
            Some(entry) => entry,
            None => {
                let portable = self.portable.as_ref()?;
                let (entry, enforced) =
                    portable.fast_domain_entry::<M, H>(record, limits)?;
                self.portable_frame
                    .bind(&mut self.memory, enforced, limits)
                    .ok()?;
                self.portable_entries[slot] = Some(entry);
                entry
            }
        };
        if args.len() > ::polytime_jit::portable::native::MAX_ENTRY_ARGUMENTS {
            return None;
        }
        let mut slots =
            [0_u64; ::polytime_jit::portable::native::MAX_ENTRY_ARGUMENTS];
        slots[..args.len()].copy_from_slice(args);
        let mut host = crate::portable::HostAdapter::new(&mut self.host);
        Some(unsafe {
            ::polytime_jit::portable::native::call(
                &mut self.portable_frame,
                entry,
                &mut self.memory,
                &mut host,
                &slots,
                limits.fuel,
            )
        })
    }

    #[cfg(feature = "runtime-jit")]
    #[inline(always)]
    pub(crate) fn invoke_fast(
        &mut self,
        entry: ::polytime_jit::portable::native::Entry,
        frame: &mut ::polytime_jit::portable::native::Frame,
        args: &[u64; ::polytime_jit::portable::native::MAX_ENTRY_ARGUMENTS],
    ) -> Result<u64> {
        let mut host = crate::portable::HostAdapter::new(&mut self.host);
        let outcome = unsafe {
            ::polytime_jit::portable::native::call(
                frame,
                entry,
                &mut self.memory,
                &mut host,
                args,
                self.limits.fuel,
            )
        };
        outcome.map(|(bits, _)| bits)
    }

    #[inline]
    pub(crate) const fn source_graph_module(&self) -> &GraphModule {
        &self.source_graph
    }

    /// Returns the exact workload and opaque dimensions bound to profiles.
    #[inline]
    pub const fn workload_geometry(&self) -> WorkloadGeometry {
        self.workload_geometry
    }
}

#[inline]
const fn invalid_module() -> Error {
    Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
}

/// Validates the values one backend returned before completion is recorded.
pub(crate) fn place_outputs(
    values: &[Value],
    out: &mut [Value],
    block: u32,
) -> Result<usize> {
    if values.len() > out.len() {
        return Err(Error::new(ErrorKind::InvalidArgument, u32::MAX, block));
    }
    out[..values.len()].copy_from_slice(values);
    Ok(values.len())
}

pub(crate) fn validate_outputs(
    region: &Region,
    output: &[Value],
) -> Result<()> {
    if output.len() != region.outputs().len()
        || output
            .iter()
            .zip(&region.function().signature.returns)
            .any(|(value, ty)| value.ty() != crate::wasm::value_type(*ty))
    {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            u32::MAX,
            region.block(),
        ));
    }
    Ok(())
}
