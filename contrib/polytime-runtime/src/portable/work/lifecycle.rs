#[cfg(feature = "compiler-graph")]
use crate::portable::work::{
    AdaptiveError, AdaptiveUpdate, BackendExecution, CandidateAvailability,
    DemandRootProvenance, ExecutionStats, GlobalPlacementEvidence,
    LaneMeasurements, MeasuredDemandSnapshot, MetricStream, ModuleId,
    RegionExecution, RegionPreparation, WorkExecutionEvidence,
    WorkExecutionSummary, WorkInvocationEvidence, Workload,
    missing_demand_bounds,
};
use crate::portable::work::{
    Error, ErrorKind, GUEST_LAYOUT_ALIGN, GUEST_LAYOUT_BYTES,
    GuestFutureLayout, GuestPoll, GuestWorkHandle, Layout, NO_LOCATION, Result,
    Role, Vec, Work, WorkEngine, WorkHost, c_void, invalid, numeric_overflow,
    ptr,
};
use ::wasm_direct_core::primitive::Primitive;

/// One allocated fixed-memory guest work implementing `GuestWorkHandle`.
pub struct PolytimeWork<H>
where
    H: WorkHost,
{
    deallocated: bool,
    heap_alloc: u32,
    #[cfg(feature = "compiler-graph")]
    heap_dealloc: u32,
    host_finalized: bool,
    instance: WorkEngine<H>,
    layout: GuestFutureLayout,
    lifecycle: Lifecycle,
    manifest: Vec<u8>,
    state_phy: *mut c_void,
    state_virt: u32,
    /// The exact failure that produced the current `Trapped` lifecycle.
    trap: Option<Error>,
    work: Work,
    #[cfg(feature = "compiler-graph")]
    evidence_recording: bool,
    #[cfg(feature = "compiler-graph")]
    evidence: WorkExecutionEvidence,
    #[cfg(feature = "runtime-jit")]
    frame: ::polytime_jit::portable::native::Frame,
    #[cfg(feature = "runtime-jit")]
    fast: [Option<Option<::polytime_jit::portable::native::Entry>>; 5],
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Lifecycle {
    Unstarted,
    Pending,
    Ready,
    Trapped { live: bool },
}

#[cfg(feature = "compiler-graph")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CompletionDemand {
    Conservative,
    Measured,
}

#[cfg(feature = "compiler-graph")]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CompletionRequirement {
    ConservativeOrMeasured,
    Measured,
}

impl Lifecycle {
    #[inline]
    const fn is_live(self) -> bool {
        matches!(self, Self::Pending | Self::Trapped { live: true })
    }
}

impl<H> PolytimeWork<H>
where
    H: WorkHost,
{
    pub(super) fn instantiate(
        mut instance: WorkEngine<H>,
        heap_alloc: u32,
        heap_dealloc: u32,
        work: Work,
    ) -> Result<Self> {
        // Every entry point this guest will ever be called at is declared by
        // the lifecycle table, so all of them are compiled here, before the
        // first one runs. A role a run never reaches is still a declared
        // entry point rather than dead code, and one that fails to compile
        // keeps its refusal until it is actually called.
        #[cfg(feature = "runtime-jit")]
        instance.prepare_lane(&[
            heap_alloc,
            heap_dealloc,
            work.function(Role::Alloc),
            work.function(Role::Start),
            work.function(Role::Poll),
            work.function(Role::Drop),
            work.function(Role::Dealloc),
        ])?;
        let wire_layout =
            Layout::from_size_align(GUEST_LAYOUT_BYTES, GUEST_LAYOUT_ALIGN)
                .map_err(|_| invalid())?;
        let (layout_virt, _) =
            allocate(&mut instance, heap_alloc, wire_layout)?;
        let state = instance.invoke_record(
            work.function(Role::Alloc),
            &[u64::from(layout_virt)],
        );
        let wire = read_layout(&instance, layout_virt);
        let released =
            deallocate(&mut instance, heap_dealloc, layout_virt, wire_layout);
        let state = state?;
        let state_virt = u32::try_from(state).map_err(|_| {
            Error::new(ErrorKind::NumericOverflow, NO_LOCATION, NO_LOCATION)
        })?;
        let prepared = (|| {
            let wire = wire?;
            released?;
            let layout = decode_layout(&wire)?;
            let allocation = layout.validate().map_err(|_| invalid())?;
            ensure_disjoint(state_virt, allocation, layout_virt, wire_layout)?;
            let state_phy = pointer(&mut instance, state_virt, allocation)?;
            Ok((layout, state_phy))
        })();
        let (layout, state_phy) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                let _ = instance.invoke_record(
                    work.function(Role::Dealloc),
                    &[u64::from(state_virt)],
                );
                return Err(error);
            }
        };
        Ok(Self {
            deallocated: false,
            heap_alloc,
            #[cfg(feature = "compiler-graph")]
            heap_dealloc,
            host_finalized: false,
            instance,
            layout,
            lifecycle: Lifecycle::Unstarted,
            manifest: work.manifest().to_vec(),
            state_phy,
            state_virt,
            trap: None,
            work,
            #[cfg(feature = "compiler-graph")]
            evidence_recording: true,
            #[cfg(feature = "compiler-graph")]
            evidence: WorkExecutionEvidence::default(),
            #[cfg(feature = "runtime-jit")]
            frame: ::polytime_jit::portable::native::Frame::new(),
            #[cfg(feature = "runtime-jit")]
            fast: [None; 5],
        })
    }

    #[cfg(feature = "compiler-graph")]
    pub fn set_execution_evidence(&mut self, enabled: bool) {
        self.evidence_recording = enabled;
        self.instance.set_execution_evidence(enabled);
        #[cfg(feature = "runtime-jit")]
        {
            self.fast = [None; 5];
        }
    }

    /// Allocates an uninitialized host-visible region through the guest heap.
    #[inline]
    pub fn alloc_raw(
        &mut self,
        size: u32,
        align: u32,
    ) -> Result<(u32, *mut c_void)> {
        let layout = Layout::from_size_align(size as usize, align as usize)
            .map_err(|_| invalid())?;
        let (virt, phy) =
            allocate(&mut self.instance, self.heap_alloc, layout)?;
        Ok((virt, phy.cast()))
    }

    /// Allocates an uninitialized host-visible object through the guest heap.
    pub fn alloc_uninit<V>(&mut self) -> Result<(u32, *mut V)> {
        let size =
            u32::try_from(size_of::<V>()).map_err(|_| numeric_overflow())?;
        let align =
            u32::try_from(align_of::<V>()).map_err(|_| numeric_overflow())?;
        let (virt, phy) = self.alloc_raw(size, align)?;
        Ok((virt, phy.cast()))
    }

    /// Returns the mutable numeric host provider for request-local policy.
    #[inline]
    pub fn host_mut(&mut self) -> &mut H {
        self.instance.host_mut()
    }

    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn last_stats(&self) -> Option<ExecutionStats> {
        self.instance.last_stats()
    }

    /// Returns actual target invocations made by this work instance.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn backend_executions(&self) -> &[BackendExecution] {
        self.evidence.backend_executions()
    }

    /// Returns the currently committed executor-authoritative candidates.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn candidate_availability(&self) -> &[CandidateAvailability] {
        self.instance.candidate_availability()
    }

    /// Returns the currently committed exact global-placement evidence.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn placement_evidence(&self) -> Option<&GlobalPlacementEvidence> {
        self.instance.placement_evidence()
    }

    /// Returns whether this work is the untimed portable profiling query.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn is_measured_bootstrap(&self) -> bool {
        self.instance.is_measured_bootstrap()
    }

    /// Returns the monotonically increasing committed guest-plan epoch.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn plan_epoch(&self) -> u64 {
        self.instance.plan_epoch()
    }

    /// Returns execution-authoritative graph-region records for this work.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn region_executions(&self) -> &[RegionExecution] {
        self.evidence.region_executions()
    }

    /// Returns committed target preparations, including zero-demand deferred
    /// selections with `ready == false`, `scope == None`, and `visits == 0`.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn region_preparations(&self) -> &[RegionPreparation] {
        self.instance.region_preparations()
    }

    /// Polls one bounded telemetry epoch and atomically updates the next plan.
    ///
    /// One source publishes all three boundaries of that epoch: the
    /// target-scoped series, the activation-scoped setup observations every
    /// generation-2 lane requires, and the closed-region observations bound
    /// to the exact identities [`Self::region_preparations`] publishes as
    /// each candidate's `region_telemetry`. A region no collector observed
    /// keeps its reference-only internal-Wasm candidate, so a lane changes
    /// only on measurements that actually arrived.
    #[cfg(feature = "compiler-graph")]
    pub fn refresh_placement<S>(
        &mut self,
        source: &mut S,
    ) -> ::core::result::Result<Option<AdaptiveUpdate>, AdaptiveError<S::Error>>
    where
        S: MetricStream,
    {
        if !matches!(self.lifecycle, Lifecycle::Unstarted | Lifecycle::Ready) {
            return Err(AdaptiveError::Runtime(invalid()));
        }
        let update = self.instance.refresh_placement(source)?;
        if update.is_some() {
            self.evidence = WorkExecutionEvidence::default();
        }
        Ok(update)
    }

    /// Atomically replans the complete guest for the next `Start` invocation.
    #[cfg(feature = "compiler-graph")]
    pub fn set_workload(
        &mut self,
        workload: Workload,
    ) -> Result<AdaptiveUpdate> {
        if !matches!(self.lifecycle, Lifecycle::Unstarted | Lifecycle::Ready) {
            return Err(invalid());
        }
        let update = self.instance.set_workload(workload)?;
        self.evidence = WorkExecutionEvidence::default();
        Ok(update)
    }

    /// Finalizes one conservative or measured Ready query with real Dealloc.
    ///
    /// The caller must copy the Ready return value before calling this method;
    /// Dealloc invalidates every pointer into the completed guest future.
    /// Measured work additionally proves that the complete observed snapshot
    /// exactly matches the geometry-bound bootstrap used by the solver. The
    /// returned summary includes the final Dealloc invocation evidence. A
    /// conservative single-query work is then reinitialized under the same
    /// plan with a fresh execution-enforced demand budget.
    #[cfg(feature = "compiler-graph")]
    #[cfg_attr(feature = "tracing-debug", ::tracing::instrument(
        name = "complete_execution",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    #[inline]
    pub fn complete_execution(&mut self) -> Result<WorkExecutionSummary> {
        self.complete_execution_inner(
            CompletionRequirement::ConservativeOrMeasured,
        )
    }

    /// Finalizes one disposable Ready query and returns its full lane epoch.
    ///
    /// Real guest Dealloc remains inside the measured lifecycle. This work is
    /// terminal afterwards and must be discarded before the caller publishes
    /// the epoch and constructs a fresh optimal instance.
    #[cfg(feature = "compiler-graph")]
    pub fn complete_lane_measurement(&mut self) -> Result<LaneMeasurements> {
        if self.lifecycle != Lifecycle::Ready
            || self.deallocated
            || !self.instance.is_lane_measurement_active()
        {
            return Err(missing_demand_bounds());
        }
        self.finalize_host(false)?;
        self.invoke(Role::Dealloc)?;
        self.deallocated = true;
        self.lifecycle = Lifecycle::Trapped { live: false };
        self.instance.finish_lane_measurement()
    }

    /// Completes one representative portable query and publishes its optimum.
    ///
    /// This method consumes the real Ready lifecycle state with `Dealloc`,
    /// merges every successful top-level call (including construction and
    /// external heap calls), commits measured replanning atomically, and then
    /// allocates a fresh Unstarted state under the measured plan. `Drop` is
    /// never fabricated for a successfully completed future.
    #[cfg(feature = "compiler-graph")]
    pub fn complete_measured_bootstrap(
        &mut self,
    ) -> Result<(AdaptiveUpdate, MeasuredDemandSnapshot)> {
        if self.lifecycle != Lifecycle::Ready
            || self.deallocated
            || !self.instance.is_measured_bootstrap()
        {
            return Err(missing_demand_bounds());
        }
        self.finalize_host(false)?;
        self.invoke(Role::Dealloc)?;
        self.deallocated = true;
        self.lifecycle = Lifecycle::Trapped { live: false };
        let work = self.work.clone();
        let completed = self.instance.complete_measured_bootstrap(
            self.heap_alloc,
            self.heap_dealloc,
            &work,
        )?;
        self.reinitialize()?;
        self.evidence = WorkExecutionEvidence::default();
        Ok(completed)
    }

    /// Finalizes one optimized query and proves its roots and region visits
    /// are exactly the complete bootstrap profile used by the solver.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn complete_measured_execution(&mut self) -> Result<()> {
        self.complete_execution_inner(CompletionRequirement::Measured)
            .map(|_| ())
    }

    /// Returns the exact workload used by the currently committed guest plan.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn workload(&self) -> Option<Workload> {
        self.instance.workload()
    }

    /// Returns the numeric function selected for one lifecycle role.
    #[inline]
    pub const fn role_function(&self, role: Role) -> u32 {
        self.work.function(role)
    }

    /// Returns whether this instance retained graph-unit tier-one placement.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub const fn is_hybrid(&self) -> bool {
        self.instance.is_hybrid()
    }

    /// Returns the exact failure that trapped this work, with its location.
    ///
    /// The `GuestWorkHandle` bridge can only report a category, so a caller
    /// that knows it is driving PolyASM reads the failing function and
    /// instruction here.
    #[inline]
    pub const fn trap(&self) -> Option<Error> {
        self.trap
    }

    /// Returns lifecycle-accumulated execution evidence detached from the work.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn execution_evidence(&self) -> WorkExecutionEvidence {
        self.evidence.clone()
    }

    /// Returns the content identity of the exact loaded `.poly` bytes.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn module_id(&self) -> ModuleId {
        self.instance.module_id()
    }

    /// Verifies the exact selected preparation, execution, backend, and
    /// global-placement joins accumulated by this work.
    ///
    /// Unlike [`Self::require_tier_one_execution`], this does not require an
    /// unselected tier-one lane to execute. A globally optimal plan may retain
    /// a candidate without selecting or preparing it.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn verify_execution_integrity(&self) -> Result<WorkExecutionSummary> {
        self.evidence.verify_integrity()
    }

    /// Fails closed unless this work actually completed every tier-one backend.
    #[cfg(feature = "compiler-graph")]
    #[inline]
    pub fn require_tier_one_execution(&self) -> Result<WorkExecutionSummary> {
        self.evidence.verify()
    }

    #[cfg(all(test, feature = "runtime-jit"))]
    #[inline]
    pub(crate) fn compiled_fallback_entries(&self) -> usize {
        self.instance.compiled_fallback_entries()
    }

    #[cfg(all(test, feature = "runtime-jit"))]
    #[inline]
    pub(crate) fn uses_compiled_role_entry(&mut self, role: Role) -> bool {
        let slot = role as u8 as usize;
        let function = self.work.function(role);
        let resolved = self.instance.fast_role(function, &mut self.frame);
        self.fast[slot] = Some(resolved);
        resolved.is_some()
    }

    #[cfg(all(test, feature = "runtime-jit"))]
    #[inline]
    pub(crate) fn entered_compiled_role(&self, role: Role) -> bool {
        matches!(self.fast[role as u8 as usize], Some(Some(_)))
    }

    pub(super) fn invoke(&mut self, role: Role) -> Result<u64> {
        #[cfg(feature = "runtime-jit")]
        {
            let slot = role as u8 as usize;
            #[cfg(not(feature = "guard-cost"))]
            let function = self.work.function(role);
            let cached = match self.fast[slot] {
                Some(cached) => cached,
                None => {
                    let resolved =
                        self.instance.fast_role(function, &mut self.frame);
                    self.fast[slot] = Some(resolved);
                    resolved
                }
            };
            if let Some(entry) = cached {
                let args = [u64::from(self.state_virt), 0, 0, 0];
                return self.instance.invoke_fast(
                    entry,
                    &mut self.frame,
                    #[cfg(feature = "guard-cost")]
                    function,
                    &args,
                );
            }
        }
        #[cfg(feature = "compiler-graph")]
        self.instance.validate_role(role)?;
        #[cfg(feature = "compiler-graph")]
        let backend_before = self.instance.backend_executions().len();
        let function = self.work.function(role);
        let result = self
            .instance
            .invoke_record(function, &[u64::from(self.state_virt)]);
        #[cfg(feature = "compiler-graph")]
        self.record_execution(function, backend_before);
        result
    }

    /// Runs `Drop` once for a live cancelled future outside success evidence.
    pub(super) fn cancel_live(&mut self) {
        if !self.lifecycle.is_live() {
            return;
        }
        self.lifecycle = Lifecycle::Trapped { live: false };
        let function = self.work.function(Role::Drop);
        let _ = self.instance.invoke_cancellation_record(
            function,
            &[u64::from(self.state_virt)],
        );
    }

    pub(super) fn finalize_host(&mut self, cancelled: bool) -> Result<()> {
        if self.host_finalized {
            return Ok(());
        }
        let result = self.instance.finalize_host_work(cancelled);
        if matches!(
            result,
            Err(error) if error.kind() == ErrorKind::TerminationPending
        ) {
            return result;
        }
        // Every non-pending result has revoked guest-memory authority, so it
        // is recorded exactly once even when it reports cleanup failure.
        self.host_finalized = true;
        result
    }

    #[cfg(feature = "compiler-graph")]
    fn complete_execution_inner(
        &mut self,
        requirement: CompletionRequirement,
    ) -> Result<WorkExecutionSummary> {
        if self.lifecycle != Lifecycle::Ready
            || self.deallocated
            || self.instance.is_measured_bootstrap()
        {
            return Err(missing_demand_bounds());
        }
        let demand = match requirement {
            CompletionRequirement::ConservativeOrMeasured => {
                Some(self.completion_demand()?)
            }
            CompletionRequirement::Measured => None,
        };
        let reusable_workload = if demand
            == Some(CompletionDemand::Conservative)
        {
            let workload =
                self.instance.workload().ok_or_else(missing_demand_bounds)?;
            if workload.queries != 1 {
                return Err(missing_demand_bounds());
            }
            Some(workload)
        } else {
            None
        };
        self.finalize_host(false)?;
        self.invoke(Role::Dealloc)?;
        self.deallocated = true;
        self.lifecycle = Lifecycle::Trapped { live: false };
        if demand != Some(CompletionDemand::Conservative) {
            self.instance.complete_measured_execution()?;
        }
        let summary = self.evidence.verify_integrity()?;
        if let Some(workload) = reusable_workload {
            self.reset_conservative_query(workload)?;
            self.reinitialize()?;
        }
        Ok(summary)
    }

    #[cfg(feature = "compiler-graph")]
    fn completion_demand(&self) -> Result<CompletionDemand> {
        let roots = self.instance.demand_roots();
        if roots.is_empty() {
            return Err(missing_demand_bounds());
        }
        if roots.iter().all(|root| {
            matches!(
                root.provenance,
                DemandRootProvenance::EnforcedUpperBound { .. }
            )
        }) {
            return Ok(CompletionDemand::Conservative);
        }
        if roots.iter().all(|root| {
            root.provenance == DemandRootProvenance::MeasuredComplete
        }) {
            return Ok(CompletionDemand::Measured);
        }
        Err(missing_demand_bounds())
    }

    #[cfg(feature = "compiler-graph")]
    fn reinitialize(&mut self) -> Result<()> {
        let wire_layout =
            Layout::from_size_align(GUEST_LAYOUT_BYTES, GUEST_LAYOUT_ALIGN)
                .map_err(|_| invalid())?;
        let (layout_virt, _) =
            allocate(&mut self.instance, self.heap_alloc, wire_layout)?;
        let state = self.instance.invoke_record(
            self.work.function(Role::Alloc),
            &[u64::from(layout_virt)],
        );
        let wire = read_layout(&self.instance, layout_virt);
        let released = deallocate(
            &mut self.instance,
            self.heap_dealloc,
            layout_virt,
            wire_layout,
        );
        let state_virt = u32::try_from(state?).map_err(|_| {
            Error::new(ErrorKind::NumericOverflow, NO_LOCATION, NO_LOCATION)
        })?;
        let prepared = (|| {
            let wire = wire?;
            released?;
            let layout = decode_layout(&wire)?;
            let allocation = layout.validate().map_err(|_| invalid())?;
            ensure_disjoint(state_virt, allocation, layout_virt, wire_layout)?;
            let state_phy =
                pointer(&mut self.instance, state_virt, allocation)?;
            Ok((layout, state_phy))
        })();
        let (layout, state_phy) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                let _ = self.instance.invoke_record(
                    self.work.function(Role::Dealloc),
                    &[u64::from(state_virt)],
                );
                return Err(error);
            }
        };
        self.deallocated = false;
        self.host_finalized = false;
        self.layout = layout;
        self.lifecycle = Lifecycle::Unstarted;
        self.state_phy = state_phy;
        self.state_virt = state_virt;
        Ok(())
    }

    #[cfg(feature = "compiler-graph")]
    fn reset_conservative_query(&mut self, workload: Workload) -> Result<()> {
        match &mut self.instance {
            WorkEngine::Hybrid(state) => {
                state.demand.reset_conservative_query(workload)
            }
            WorkEngine::Portable(_) => Err(missing_demand_bounds()),
        }
    }

    #[cfg(feature = "compiler-graph")]
    fn record_execution(&mut self, function: u32, backend_before: usize) {
        if !self.evidence_recording {
            return;
        }
        // Availability is the same value for every invocation of one
        // committed plan, and a poll loop records one invocation per `Poll`,
        // so materializing it per invocation grew the host heap without
        // bound. It is instead shared with the preceding invocation whenever
        // that one belongs to the same committed plan.
        //
        // The plan epoch is what makes that sharing exact rather than
        // hopeful: `plan_transaction` assigns `candidate_availability` and
        // `plan_epoch` together and in no other place, so two invocations
        // naming one epoch name one availability. Restating that by comparing
        // the slices element by element cost a deep equality over every
        // record on every recorded invocation and answered nothing the epoch
        // had not.
        //
        // Preparations cannot be shared the same way and were never in fact
        // shared: `begin_invocation` restamps every preparation's
        // `identity.invocation_id`, so the deep comparison that guarded the
        // sharing walked each region's whole candidate vector only to reach a
        // field that differs by construction on every invocation.
        let module_id = self.instance.module_id();
        let plan_epoch = self.instance.plan_epoch();
        let candidate_availability = self.instance.candidate_availability_arc();
        let preparations = self.instance.region_preparations_arc();
        let demand_roots = self.instance.demand_roots().to_vec();
        let placement = self.instance.placement_evidence().cloned();
        let backend = self.instance.backend_executions();
        let backend = if backend_before <= backend.len() {
            backend[backend_before..].to_vec()
        } else {
            Vec::new()
        };
        // HybridExecutor replaces this vector for each invocation. Its whole
        // current contents therefore belong to the invocation just completed;
        // slicing by the prior invocation's length would drop valid events.
        let executions = self.instance.region_executions().to_vec();
        self.evidence.backend.extend_from_slice(&backend);
        self.evidence.executions.extend_from_slice(&executions);
        self.evidence.module_id = module_id;
        self.evidence.invocations.push(WorkInvocationEvidence {
            backend,
            candidate_availability,
            demand_roots,
            executions,
            function,
            module_id,
            placement,
            plan_epoch,
            preparations,
        });
    }
}

#[cfg(feature = "compiler-graph")]
impl<H> AsRef<WorkExecutionEvidence> for PolytimeWork<H>
where
    H: WorkHost,
{
    #[inline]
    fn as_ref(&self) -> &WorkExecutionEvidence {
        &self.evidence
    }
}

impl<H> PolytimeWork<H>
where
    H: WorkHost,
{
    #[inline]
    pub const fn state(&self) -> *mut c_void {
        self.state_phy
    }

    #[inline]
    pub const fn state_argument(&self) -> u64 {
        self.state_virt as u64
    }

    #[cfg(feature = "runtime-jit")]
    pub unsafe fn direct_roles(
        &mut self,
        host_slot: *mut *mut (),
    ) -> Option<(
        ::polytime_jit::portable::native::Direct,
        ::polytime_jit::portable::native::Direct,
    )> {
        #[cfg(feature = "guard-cost")]
        let start = self.work.function(Role::Start);
        #[cfg(feature = "guard-cost")]
        let poll = self.work.function(Role::Poll);
        let start = self.instance.direct_role(
            #[cfg(feature = "guard-cost")]
            start,
            &mut self.frame,
            host_slot,
        )?;
        let poll = self.instance.direct_role(
            #[cfg(feature = "guard-cost")]
            poll,
            &mut self.frame,
            host_slot,
        )?;
        Some((start, poll))
    }

    #[cfg(feature = "runtime-jit")]
    #[inline]
    pub fn adopt_direct_lifecycle(&mut self, poll: GuestPoll) {
        self.lifecycle = match poll {
            GuestPoll::Pending => Lifecycle::Pending,
            GuestPoll::Ready => Lifecycle::Ready,
            GuestPoll::Trap => Lifecycle::Trapped { live: false },
        };
    }
}

impl<H> GuestWorkHandle for PolytimeWork<H>
where
    H: WorkHost,
{
    #[inline]
    fn layout(&self) -> &GuestFutureLayout {
        &self.layout
    }

    #[inline]
    fn params(&mut self) -> *mut c_void {
        // SAFETY: construction validates the layout and complete state range.
        unsafe { self.layout.params_unchecked(self.state_phy) }
    }

    #[inline]
    fn ret(&self) -> *const c_void {
        // SAFETY: construction validates the layout and complete state range.
        unsafe { self.layout.ret_unchecked(self.state_phy) }
    }

    fn start(&mut self) -> GuestPoll {
        match self.lifecycle {
            Lifecycle::Pending => GuestPoll::Pending,
            Lifecycle::Trapped { .. } => GuestPoll::Trap,
            Lifecycle::Unstarted | Lifecycle::Ready => {
                #[cfg(feature = "compiler-graph")]
                {
                    self.evidence = WorkExecutionEvidence::default();
                }
                self.lifecycle = Lifecycle::Trapped { live: true };
                match self.invoke(Role::Start) {
                    Ok(0) => {
                        self.lifecycle = Lifecycle::Pending;
                        GuestPoll::Pending
                    }
                    Ok(_) => {
                        self.lifecycle = Lifecycle::Ready;
                        GuestPoll::Ready
                    }
                    Err(error) => {
                        self.trap = Some(error);
                        GuestPoll::Trap
                    }
                }
            }
        }
    }

    fn poll(&mut self) -> GuestPoll {
        match self.lifecycle {
            Lifecycle::Unstarted => {
                self.lifecycle = Lifecycle::Trapped { live: false };
                GuestPoll::Trap
            }
            Lifecycle::Ready => GuestPoll::Ready,
            Lifecycle::Trapped { .. } => GuestPoll::Trap,
            Lifecycle::Pending => {
                self.lifecycle = Lifecycle::Trapped { live: true };
                match self.invoke(Role::Poll) {
                    Ok(0) => {
                        self.lifecycle = Lifecycle::Pending;
                        GuestPoll::Pending
                    }
                    Ok(_) => {
                        self.lifecycle = Lifecycle::Ready;
                        GuestPoll::Ready
                    }
                    Err(error) => {
                        self.trap = Some(error);
                        GuestPoll::Trap
                    }
                }
            }
        }
    }

    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        if self.manifest.is_empty() {
            ptr::null()
        } else {
            self.manifest.as_ptr()
        }
    }

    #[inline]
    fn manifest_len(&mut self) -> usize {
        self.manifest.len()
    }
}

impl<H> Drop for PolytimeWork<H>
where
    H: WorkHost,
{
    fn drop(&mut self) {
        let cancelled = self.lifecycle.is_live();
        self.cancel_live();
        let result = self.finalize_host(cancelled);
        if matches!(
            result,
            Err(error) if error.kind() == ErrorKind::TerminationPending
        ) {
            let _ = self.finalize_host(true);
        }
        if !self.host_finalized {
            // A contract-violating provider still retains authority. Skip the
            // guest Dealloc role so dropping the engine destroys its host and
            // cleanup token before the fixed memory allocation.
            return;
        }
        if !self.deallocated {
            self.deallocated = true;
            let _ = self.invoke(Role::Dealloc);
        }
    }
}

/// Returns the current contents, reusing `previous` when it already holds them.
///
/// Equality is the whole test, so the returned value is always exactly
/// `current`; sharing changes only how many allocations one lifecycle keeps.
fn allocate<H>(
    instance: &mut WorkEngine<H>,
    function: u32,
    layout: Layout,
) -> Result<(u32, *mut u8)>
where
    H: WorkHost,
{
    let size = u32::try_from(layout.size()).map_err(|_| numeric_overflow())?;
    let align =
        u32::try_from(layout.align()).map_err(|_| numeric_overflow())?;
    let virt = instance
        .invoke_record(function, &[u64::from(size), u64::from(align)])?;
    let virt = u32::try_from(virt).map_err(|_| numeric_overflow())?;
    let phy = pointer(instance, virt, layout)?.cast();
    Ok((virt, phy))
}

fn deallocate<H>(
    instance: &mut WorkEngine<H>,
    function: u32,
    virt: u32,
    layout: Layout,
) -> Result<()>
where
    H: WorkHost,
{
    let size = u32::try_from(layout.size()).map_err(|_| numeric_overflow())?;
    let align =
        u32::try_from(layout.align()).map_err(|_| numeric_overflow())?;
    instance.invoke_record(
        function,
        &[u64::from(virt), u64::from(size), u64::from(align)],
    )?;
    Ok(())
}

fn pointer<H>(
    instance: &mut WorkEngine<H>,
    virt: u32,
    layout: Layout,
) -> Result<*mut c_void>
where
    H: WorkHost,
{
    let address = usize::try_from(virt).map_err(|_| numeric_overflow())?;
    if !address.is_multiple_of(layout.align()) {
        return Err(invalid());
    }
    let bytes = instance.memory_mut().write(
        u64::from(virt),
        layout.size(),
        NO_LOCATION,
        NO_LOCATION,
    )?;
    Ok(bytes.as_mut_ptr().cast())
}

fn ensure_disjoint(
    first_virt: u32,
    first: Layout,
    second_virt: u32,
    second: Layout,
) -> Result<()> {
    let first_len =
        u64::try_from(first.size()).map_err(|_| numeric_overflow())?;
    let second_len =
        u64::try_from(second.size()).map_err(|_| numeric_overflow())?;
    let first_start = u64::from(first_virt);
    let second_start = u64::from(second_virt);
    let first_end = first_start
        .checked_add(first_len)
        .ok_or_else(numeric_overflow)?;
    let second_end = second_start
        .checked_add(second_len)
        .ok_or_else(numeric_overflow)?;
    if first_start < second_end && second_start < first_end {
        return Err(invalid());
    }
    Ok(())
}

fn read_layout<H>(
    instance: &WorkEngine<H>,
    virt: u32,
) -> Result<[u8; GUEST_LAYOUT_BYTES]>
where
    H: WorkHost,
{
    let bytes = instance.memory().read(
        u64::from(virt),
        GUEST_LAYOUT_BYTES,
        NO_LOCATION,
        NO_LOCATION,
    )?;
    bytes.try_into().map_err(|_| invalid())
}

pub(super) fn decode_layout(
    bytes: &[u8; GUEST_LAYOUT_BYTES],
) -> Result<GuestFutureLayout> {
    let field = |index: usize| -> Result<usize> {
        let start =
            index.checked_mul(size_of::<u32>()).ok_or_else(invalid)?;
        let end =
            start.checked_add(size_of::<u32>()).ok_or_else(invalid)?;
        let word: [u8; size_of::<u32>()] = bytes
            .get(start..end)
            .and_then(|window| window.try_into().ok())
            .ok_or_else(invalid)?;
        u32::from_le_bytes(word).try_to_usize().ok_or_else(invalid)
    };
    let future = Layout::from_size_align(field(0)?, field(1)?)
        .map_err(|_| invalid())?;
    let params = Layout::from_size_align(field(2)?, field(3)?)
        .map_err(|_| invalid())?;
    let ret = Layout::from_size_align(field(4)?, field(5)?)
        .map_err(|_| invalid())?;
    let layout = GuestFutureLayout::new(future, params, ret);
    let _ = layout.validate().map_err(|_| invalid())?;
    Ok(layout)
}
