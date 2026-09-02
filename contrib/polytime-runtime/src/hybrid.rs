extern crate alloc;

pub(crate) mod execution;
mod lane_measurement;
mod measured;
mod plan_transaction;
#[cfg(test)]
mod test_support;

use alloc::{string::String, vec::Vec};
use core::num::NonZeroU32;

use ::polytime_portable::limits::Limits;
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

pub use self::lane_measurement::{
    LaneMeasurement, LaneMeasurements, MonotonicClock,
    publish_lane_measurements,
};
use crate::{
    error::{Error, ErrorKind, Result},
    memory::{DefaultMemory, GuestMemory, MemoryLayout},
    portable::{PortableArtifact, PortableLane, memory::Memory},
    syscall::{Host, UnsupportedHost},
    value::Value,
    wasm::WasmArtifact,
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
    /// Succeeds with nothing to do: this executor holds no compiled state, so
    /// there is nothing a transaction could protect.
    #[inline]
    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    /// Empty for the same reason as the begin above.
    #[inline]
    fn commit_plan_update(&mut self) {}

    /// Accepts any region set without recording it, since no region was ever
    /// prepared and none can be dropped.
    #[inline]
    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

    /// Always `Fallback`: this executor never starts target work, so every
    /// region reaching it must be run by the fallback lane rather than
    /// failed.
    #[inline]
    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::Fallback
    }

    /// Always fails, which is what makes this executor a pure fallback.
    ///
    /// The failure is what the caller's `Fallback` policy above turns into a
    /// fallback execution; answering `Ok(0)` instead would report a region as
    /// having run and produced nothing.
    #[inline]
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
    /// The budget this instance spends from, and what is left of it.
    ///
    /// Instance state rather than a per-call argument, because fuel is
    /// *spent*: a budget handed in fresh on every call would be refilled on
    /// every call, so a guest that exhausts it across many small invocations
    /// would never trip the guard and the guard could not fire at all.
    /// `PortableInstance` holds it the same way for the same reason.
    ///
    /// Every lane that consumes fuel reads it here and writes the remainder
    /// back, which is what keeps two lanes running one guest from reporting
    /// different remainders.
    ///
    /// Built unmetered with an unreachable call depth, so a build carrying the
    /// fuel or call-depth guards behaves identically to one without them until
    /// a caller arms a real ceiling through
    /// [`set_limits`](HybridExecutor::set_limits). Starting from a default
    /// budget would trip a guard nobody asked for.
    limits: Limits,
    memory: Memory<M>,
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
    preparation_slots: Vec<Vec<Option<NonZeroU32>>>,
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
    counter_slots: Vec<Vec<Option<NonZeroU32>>>,
    regions: R,
    source_graph: GraphModule,
}

/// Builds a `(function, block)` lookup table over one region-keyed sequence.
///
/// A slot holds its index **counted from one**, so that the absent slot is
/// the niche `None` of a [`NonZeroU32`] rather than a reserved number. That
/// keeps a row at four bytes per block -- which is what matters here, since
/// these tables are read on the invocation path and are sized by the module's
/// largest block ordinal rather than by the number of regions -- while making
/// the absent case one the type carries instead of one every reader has to
/// remember to compare for.
fn build_slots<T>(
    functions: usize,
    items: &[T],
    key: impl Fn(&T) -> (u32, u32),
) -> Vec<Vec<Option<NonZeroU32>>> {
    let mut slots = ::alloc::vec![Vec::new(); functions];
    for (index, item) in items.iter().enumerate() {
        let (function, block) = key(item);
        let Some(row) = slots.get_mut(function as usize) else {
            continue;
        };
        let Ok(index) = u32::try_from(index) else {
            continue;
        };
        let Some(counted) = index.checked_add(1).and_then(NonZeroU32::new)
        else {
            continue;
        };
        let block = block as usize;
        if row.len() <= block {
            row.resize(block + 1, None);
        }
        let Some(slot) = row.get_mut(block) else {
            continue;
        };
        *slot = Some(counted);
    }
    slots
}

/// Reads back a `(function, block)` slot built by [`build_slots`].
///
/// The stored value is counted from one, so this is where it becomes the
/// index the caller wanted. A row that was never widened to this block, and a
/// block no region claimed, both answer `None` -- and neither can be
/// confused with region zero, which is what a reserved number here could not
/// promise.
fn slot_of(
    slots: &[Vec<Option<NonZeroU32>>],
    function: u32,
    block: u32,
) -> Option<usize> {
    let counted = (*slots.get(function as usize)?.get(block as usize)?)?;
    Some(counted.get() as usize - 1)
}

/// One function's planned regions, their wasm fallbacks, and whether each was
/// prepared.
///
/// The three run in lockstep by index rather than being folded into one vector
/// of structs because `prepared` is rewritten on every plan update while the
/// other two are not; keeping them apart means a preparation pass touches one
/// contiguous array of flags.
struct FunctionPlan {
    fallbacks: Vec<Option<WasmArtifact>>,
    graph: GraphPlan,
    prepared: Vec<bool>,
}

/// Derives where a region will actually run from the lane the planner chose.
///
/// Lane and scope are not the same axis, which is why this cannot be a field
/// read: `OtherDevice` means native scope when no device was named and the
/// target is a native architecture, and device scope otherwise. Collapsing the
/// two would send a region planned for this process to a device executor that
/// has nothing to run it on.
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
    /// Turns per-invocation evidence collection on or off.
    ///
    /// Crate-private because evidence is not free -- it disables the fast entry
    /// path in [`fast_role_entry`](Self::fast_role_entry) -- so a measurement
    /// run and a production run must be distinguishable, and only the
    /// runtime that knows which one it is may set it.
    #[inline]
    pub(crate) fn set_execution_evidence(&mut self, enabled: bool) {
        self.execution_evidence = enabled;
    }

    /// Returns every retained candidate's executor-authoritative availability.
    #[inline]
    pub fn candidate_availability(&self) -> &[CandidateAvailability] {
        &self.candidate_availability
    }

    /// Hands out the shared handle rather than the slice.
    ///
    /// A replan publishes a new `Arc` instead of mutating this one, so a holder
    /// of the handle keeps a consistent view of the plan it was taken from.
    /// Callers that only read this invocation take the slice through
    /// [`candidate_availability`](Self::candidate_availability) instead.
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
    #[inline]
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

    /// The guest memory as the portable lane sees it.
    #[inline]
    pub(crate) fn portable_memory(&self) -> &dyn crate::PortableGuestMemory {
        &self.memory
    }

    /// The same memory under an exclusive borrow, for the portable lane's
    /// stores.
    #[inline]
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

    /// The shared handle behind [`preparations`](Self::preparations), published
    /// anew on each plan update for the same reason as the availability handle:
    /// a holder must not observe a plan half-replaced.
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
    #[inline]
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
    ///
    /// The lane is prepared at `M` itself and not at the `Memory<M>` wrapper.
    /// `invoke_domain_record` is reached with `Memory<M>`, so the shims are
    /// monomorphised on `M`; naming the wrapper here would key the preparation
    /// on a type no call ever uses, leaving every one of them uncached and
    /// silent about it.
    #[cfg(feature = "runtime-jit")]
    pub fn prepare_portable(&mut self, entries: &[u32]) -> Result<()> {
        match self.portable.as_mut() {
            Some(portable) => portable.prepare_domain_lane::<M, H>(entries),
            None => Ok(()),
        }
    }

    /// Resolves the direct JIT entry for a function that is nothing but a
    /// portable fallback, or declines.
    ///
    /// Every condition here exists to make the entry safe to take without going
    /// through the invocation machinery. Evidence, measurement, and measured
    /// counters each require that machinery to observe the call, so any of them
    /// present declines. The body must be a single empty block whose terminator
    /// is a `PortableFallback` naming this very function -- anything else
    /// means the region has work of its own that the direct entry would
    /// skip.
    ///
    /// Declining costs one slow invocation; taking it wrongly executes the
    /// wrong code, which is why every check fails closed.
    #[cfg(feature = "runtime-jit")]
    pub(crate) fn fast_role_entry(
        &mut self,
        function: u32,
        frame: &mut ::polytime_jit::portable::native::Frame,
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
        if record != function
            || self.requires_source_call_execution(function).ok()?
        {
            return None;
        }
        self.ensure_function_demanded(function).ok()?;
        let portable = self.portable.as_ref()?;
        let (entry, enforced) = portable.fast_domain_entry::<M, H>(record)?;
        frame.bind(&mut self.memory, enforced).ok()?;
        Some(entry)
    }

    /// The same entry, bound together with the host pointer so the caller can
    /// hold one value across many calls.
    ///
    /// The host is passed as a raw pointer through a slot the caller owns
    /// because the compiled code reaches it without a Rust borrow; taking
    /// `&mut self.host` here as well would alias that access.
    #[cfg(feature = "runtime-jit")]
    pub(crate) fn direct_role_entry(
        &mut self,
        function: u32,
        frame: &mut ::polytime_jit::portable::native::Frame,
        host_slot: *mut *mut (),
    ) -> Option<::polytime_jit::portable::native::Direct> {
        let entry = self.fast_role_entry(function, frame)?;
        let host = (&raw mut self.host).cast::<()>();
        // SAFETY: `host` is a raw pointer taken with `&raw mut`, so no `&mut`
        // to `self.host` is created and it cannot alias the `&mut self.memory`
        // passed beside it -- the two name disjoint fields of `self`, and both
        // live as long as `self` does. `host_slot` is the caller's own slot
        // and this is its only writer. `frame` and `self.memory` are
        // exclusively borrowed for the call, so nothing else reaches the
        // register file or the memory while `bind` records pointers to them.
        // The returned `Direct` carries no lifetime, so keeping it valid is
        // the caller's obligation: it must not outlive `frame`, this
        // executor's memory, or the slot, and it is held only for the
        // invocation these were resolved for.
        Some(unsafe {
            ::polytime_jit::portable::native::Direct::bind(
                entry,
                frame,
                &mut self.memory,
                host,
                host_slot,
                self.limits.fuel,
            )
        })
    }

    /// Counts the fallback entries that have actually been resolved.
    ///
    /// Test-only: the number is evidence that resolution is memoized rather
    /// than repeated per call, and nothing in production has a reason to
    /// ask.
    #[cfg(all(test, feature = "runtime-jit"))]
    #[inline]
    pub(crate) fn compiled_fallback_entries(&self) -> usize {
        self.portable_entries
            .iter()
            .filter(|held| held.is_some())
            .count()
    }

    /// Enters a portable record from compiled code, resolving and memoizing its
    /// entry on first use.
    ///
    /// The memo table is grown to the record ordinal rather than pre-sized,
    /// because the ordinals a run actually reaches are usually a small
    /// prefix and the table is on the call path. Arguments are copied into
    /// a fixed array rather than passed as a slice so the callee sees the
    /// ABI's own layout; more arguments than `MAX_ENTRY_ARGUMENTS` declines
    /// instead of truncating, since a truncated call would run with
    /// uninitialized parameters.
    #[cfg(feature = "runtime-jit")]
    #[inline(always)]
    pub(crate) fn dispatch_fallback(
        &mut self,
        record: u32,
        args: &[u64],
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
                    portable.fast_domain_entry::<M, H>(record)?;
                self.portable_frame.bind(&mut self.memory, enforced).ok()?;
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
                #[cfg(feature = "guard-fuel")]
                self.limits.fuel,
            )
        })
    }

    /// Calls a resolved entry directly, with no dispatch and no bookkeeping
    /// except fuel.
    ///
    /// This is the shortest path into compiled code that exists here, which is
    /// why the arguments arrive already laid out in the ABI array --
    /// building it inside would put an array write between the caller and
    /// the call.
    ///
    /// The fuel remainder is written back rather than discarded: this lane
    /// spends from the same instance budget every other one does, so dropping
    /// it would refill the ceiling on each call and the guard could never
    /// trip.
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
                #[cfg(feature = "guard-fuel")]
                self.limits.fuel,
            )
        };
        #[cfg(feature = "guard-fuel")]
        if let Ok((_, remaining)) = &outcome {
            self.limits.fuel = *remaining;
        }
        outcome.map(|(bits, _)| bits)
    }

    /// The graph as it was lowered, before any placement was applied.
    ///
    /// Replanning starts from this rather than from the current plan, so that a
    /// sequence of replans cannot accumulate the effects of the plans in
    /// between.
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

/// The refusal for executor state that cannot be true, with `u32::MAX`
/// coordinates because none of those failures is about a point in the guest.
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

/// Checks a backend's results against the region's declared signature before
/// the execution is recorded as complete.
///
/// Both the count and every value's type are checked. A backend that returned
/// the right number of values with the wrong types would otherwise write them
/// into the caller's slots and be recorded as a success, and the guest would
/// read a float as an integer with nothing pointing at the device that did it.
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
