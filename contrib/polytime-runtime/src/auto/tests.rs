use alloc::{rc::Rc, string::String, vec, vec::Vec};
use core::cell::{Cell, RefCell};

use polyasm::{
    ALWAYS_CAPABILITY_MASK, AlwaysScope, AlwaysScopeKind, Function,
    Instruction, Module, Opcode, Syscall, ValueType,
};
#[cfg(feature = "compiler-cranelift")]
use polytime_compiler::environment::TelemetrySample;
use polytime_compiler::{
    BuiltinCost, Capability, DemandRoot, ExecutionLane, GlobalPlacementProof,
    GuestPlacementPlanner, LaneTargetCost, ModuleId, PlacementCandidate,
    RegionTelemetrySample,
    environment::{
        ActivationTelemetrySample, DeviceClass, DeviceResource, MetricKind,
        MetricOrigin,
    },
    lower_module, specialize_closed_calls,
};

use super::*;
use crate::{
    FallbackEngine, HybridExecutor, LinearMemory, LoopbackHost, PAGE_SIZE,
    RegionExecutor, RuntimeOptimizer,
    consts::{
        DESELECTED_EXACT_NS, PAPER_OFFLOAD_ELAPSED_NS, PAPER_SYNC_LATENCY_NS,
        PAPER_SYNC_SETUP_NS,
    },
};

/// The one runtime identity every fake device in this file answers.
///
/// Placement matches a region to a device on the fingerprint as well as the
/// device name, so a fake that answered a different one would be skipped rather
/// than exercised -- and the test would pass by never running the lane it
/// claims to test.
fn test_device_runtime_fingerprint() -> ModuleId {
    ModuleId::new("auto-test-device-runtime").expect("valid runtime name")
}

/// Rewrites a function's proof scopes so every block asserts
/// `root_capabilities`.
///
/// The planner refuses to place anything it cannot prove, so a fixture built
/// without scopes would be declined for the wrong reason and the test would
/// observe nothing. Asserting the capabilities directly is what keeps these
/// tests about placement rather than about the analyzer.
///
/// The scopes are cleared first, so calling this twice replaces rather than
/// accumulates.
fn scope_explicit_function(function: &mut Function, root_capabilities: u32) {
    function.always_scopes_mut().clear();
    function.push_always_scope(AlwaysScope::new(
        AlwaysScopeKind::Function,
        u32::MAX,
        u32::MAX,
        root_capabilities,
    ));
    let starts = ::polyasm::always_block_starts(function)
        .expect("block starts must be representable");
    for (block, &start) in starts.iter().enumerate() {
        let end = starts
            .get(block + 1)
            .copied()
            .unwrap_or(function.code().len() as u32);
        let body_end = end
            - u32::from(
                end.checked_sub(1)
                    .and_then(|pc| function.code().get(pc as usize))
                    .is_some_and(|instruction| {
                        matches!(
                            instruction.opcode,
                            Opcode::Branch
                                | Opcode::BranchIf
                                | Opcode::PortableFallback
                                | Opcode::Return
                                | Opcode::Trap
                        )
                    }),
            );
        for pc in start..body_end {
            function.push_always_scope(AlwaysScope::new(
                AlwaysScopeKind::Statement,
                block as u32,
                pc - start,
                ALWAYS_CAPABILITY_MASK,
            ));
        }
    }
}

/// Builds a function with every capability already asserted on it, which is the
/// shape most fixtures here want.
fn explicit_function(
    name: &str,
    params: Vec<ValueType>,
    result: Option<ValueType>,
    registers: Vec<ValueType>,
    code: Vec<Instruction>,
) -> Function {
    let mut function = Function::new(name, params, result, registers, code);
    scope_explicit_function(&mut function, ALWAYS_CAPABILITY_MASK);
    function
}

/// Answers a measurement only for generation-two candidates.
///
/// A generation-one candidate has no bound runtime identity, so pricing one
/// would let a placement be chosen on evidence that does not name the runtime
/// it would run against. Candidates this declines fall to
/// `DESELECTED_EXACT_NS`, which is how a lane is priced out of the search
/// without being removed from it.
fn generation_two_exact(
    candidate: &PlacementCandidate,
    selected: Option<u64>,
) -> Option<u64> {
    (candidate.activation.runtime_generation == 2)
        .then_some(selected.unwrap_or(DESELECTED_EXACT_NS))
}

/// The general fixture: eight no-ops, then a branch over a small body.
///
/// The leading no-ops give the partitioner something to split, so the module
/// produces more than one region and a placement has an actual choice to make.
fn guest() -> Module {
    let mut code = vec![Instruction::nop(); 8];
    code.extend([
        Instruction::branch(9),
        Instruction::constant(ValueType::U64, 0, 1),
        Instruction::constant(ValueType::U64, 1, 0),
        Instruction::constant(ValueType::U64, 2, 0),
        Instruction::syscall(3, 0, Syscall::EpipeReceive),
        Instruction::branch(14),
        Instruction::constant(ValueType::U64, 4, 19),
        Instruction::constant(ValueType::U64, 5, 23),
        Instruction::binary(Opcode::Add, ValueType::U64, 6, 4, 5),
        Instruction::branch(18),
        Instruction::constant(ValueType::F32, 7, 0x3f80_0000),
        Instruction::return_(ValueType::U64, 6),
    ]);
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "auto_guest",
        vec![],
        Some(ValueType::U64),
        vec![
            ValueType::U64,
            ValueType::U64,
            ValueType::U64,
            ValueType::U64,
            ValueType::U64,
            ValueType::U64,
            ValueType::U64,
            ValueType::F32,
        ],
        code,
    ));
    module
}

/// A fixture small enough that the Verilog emitter accepts all of it.
///
/// Deliberately trivial -- a constant and a return -- so a failure in these
/// tests is about placement or about the device transaction, never about
/// whether the design could be emitted.
fn verilog_guest() -> Module {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "verilog_guest",
        vec![],
        Some(ValueType::U64),
        vec![ValueType::U64],
        vec![
            Instruction::constant(ValueType::U64, 0, 42),
            Instruction::return_(ValueType::U64, 0),
        ],
    ));
    module
}

/// A placement where a real FPGA device is registered and priced to win.
///
/// The numbers are the point: the device at one nanosecond, the emulator at
/// ninety, wasm at a thousand. That ordering is wide enough that a plan
/// choosing anything but the device is a real decision rather than a tie broken
/// differently, and it puts the emulator between the two so a fallback to it is
/// distinguishable from a fallback all the way to wasm.
fn prepared_fpga_placement() -> AutoPlacement {
    let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    let target = Target::Verilog(String::from(AUTO_FPGA_TARGET));
    placement.environment_mut().devices.insert(
        DeviceResource::new("fpga0", DeviceClass::Fpga, vec![target.clone()])
            .with_runtime_fingerprint(test_device_runtime_fingerprint())
            .unwrap(),
    );
    push_exact_region_measurements(
        &verilog_guest(),
        &mut placement,
        |candidate| {
            generation_two_exact(
                candidate,
                match candidate.activation.device.as_deref() {
                    Some("fpga0") => Some(1),
                    Some(AUTO_VERILOG_EMULATOR_DEVICE) => Some(90),
                    None if candidate.lane == ExecutionLane::Wasm => {
                        Some(1_000)
                    }
                    _ => None,
                },
            )
        },
    );
    placement
}

/// Prices every candidate the planner produced, through a caller's closure.
///
/// Measurements are pushed per candidate rather than per target because a
/// target reached through two different devices is two candidates, and pricing
/// by target alone could not tell them apart. The closure answers `None` for
/// candidates it does not wish to price, which leaves them unmeasured rather
/// than priced at zero.
fn push_exact_region_measurements<F>(
    module: &Module,
    placement: &mut AutoPlacement,
    value: F,
) where
    F: Fn(&PlacementCandidate) -> Option<u64>,
{
    placement.environment_mut().host_identity =
        Some(ModuleId::new("runtime-auto-test-host").unwrap());
    let samples = retained_candidates(module, placement)
        .iter()
        .filter_map(|candidate| {
            Some((candidate.region_telemetry.clone()?, value(candidate)?))
        })
        .collect::<Vec<_>>();
    let mut activations = Vec::new();
    for (region, _) in &samples {
        let identity = (region.activation.clone(), region.host);
        if !activations.contains(&identity) {
            activations.push(identity);
        }
    }
    let first_sequence = placement
        .environment()
        .telemetry
        .region_samples()
        .iter()
        .map(|sample| sample.sequence)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let mut sequence = first_sequence;
    for (activation, host) in activations {
        placement.environment_mut().telemetry.push_activation(
            ActivationTelemetrySample {
                activation,
                host: Some(host),
                kind: MetricKind::ExecutionSetupNs,
                origin: MetricOrigin::Runtime,
                sequence,
                value: 1,
            },
        );
        sequence = sequence.saturating_add(1);
    }
    for (region, value) in samples {
        placement.environment_mut().telemetry.push_region(
            RegionTelemetrySample {
                region: region.clone(),
                kind: MetricKind::RegionPreparationNs,
                origin: MetricOrigin::Runtime,
                sequence,
                value: 1,
            },
        );
        sequence = sequence.saturating_add(1);
        placement.environment_mut().telemetry.push_region(
            RegionTelemetrySample {
                region,
                kind: MetricKind::RegionExecutionNsPerVisit,
                origin: MetricOrigin::Runtime,
                sequence,
                value,
            },
        );
        sequence = sequence.saturating_add(1);
    }
}

/// Runs the real planner and collects every candidate it kept.
///
/// Goes through `specialize_closed_calls` and the real cost model rather than
/// reaching into the plan, so what these tests assert on is what the planner
/// actually produced. A candidate missing from this list was excluded by the
/// planner, which is usually the thing under test.
fn retained_candidates(
    module: &Module,
    placement: &AutoPlacement,
) -> Vec<PlacementCandidate> {
    let artifact = ::polytime_compiler::module_artifact_id(module).unwrap();
    let graph =
        specialize_closed_calls(&lower_module(module).unwrap()).unwrap();
    let entry = graph.entry.unwrap();
    let candidates = GuestPlacementPlanner
        .candidate_graphs_with_cost_and_roots_for_artifact(
            &graph,
            placement.hints(),
            placement.model(),
            placement.workload(),
            placement.environment(),
            &BuiltinCost::default(),
            &[DemandRoot::entry(entry)],
            artifact,
        )
        .unwrap();
    let (_, graphs, _, _) = candidates.into_parts();
    graphs
        .iter()
        .flat_map(|graph| graph.regions())
        .flat_map(|region| region.candidates())
        .cloned()
        .collect()
}

/// Asserts every capability except Verilog and native.
///
/// That leaves eBPF as the only accelerator a region can prove itself for, so a
/// test can watch the eBPF lane without the other two competing for the same
/// region and winning on cost.
fn exclude_non_ebpf_accelerators(function: &mut Function) {
    scope_explicit_function(
        function,
        ALWAYS_CAPABILITY_MASK
            & !Capability::Verilog.bit()
            & !Capability::Native.bit(),
    );
}

/// A registered device backed by the Verilog emulator, with each failure mode
/// switchable.
///
/// One type with flags rather than four fakes, because every one of them must
/// agree about device identity, fingerprint and target support -- three
/// separate fakes drifting on any of those would be skipped by placement rather
/// than exercised, and the test would still pass.
struct PreparedVerilogRuntime {
    device_id: String,
    emulator: VerilogEmulator,
    invalid_output: Option<Vec<Value>>,
    reject_prepare: bool,
    transactional: bool,
}

impl PreparedVerilogRuntime {
    /// The well-behaved device: transactional, prepares, and executes.
    fn new(device_id: &str, board: FpgaBoard) -> Self {
        Self {
            device_id: String::from(device_id),
            emulator: VerilogEmulator::new(board),
            invalid_output: None,
            reject_prepare: false,
            transactional: true,
        }
    }

    /// A device that cannot take part in a plan transaction, so placement must
    /// exclude it with `NonTransactionalRuntime` rather than begin one across
    /// it.
    fn nontransactional(device_id: &str, board: FpgaBoard) -> Self {
        Self {
            device_id: String::from(device_id),
            emulator: VerilogEmulator::new(board),
            invalid_output: None,
            reject_prepare: false,
            transactional: false,
        }
    }

    /// A device that transacts but declines to prepare, which is the case that
    /// must roll back and reselect rather than fail the plan.
    fn rejecting(device_id: &str, board: FpgaBoard) -> Self {
        Self {
            device_id: String::from(device_id),
            emulator: VerilogEmulator::new(board),
            invalid_output: None,
            reject_prepare: true,
            transactional: true,
        }
    }

    /// A device that runs and answers values its region's signature does not
    /// admit.
    ///
    /// The one failure that cannot be caught before execution: the output is
    /// only wrong once it exists, so this is what proves the runtime
    /// validates a device's answer rather than trusting it.
    fn with_invalid_output(
        device_id: &str,
        board: FpgaBoard,
        invalid_output: Vec<Value>,
    ) -> Self {
        Self {
            device_id: String::from(device_id),
            emulator: VerilogEmulator::new(board),
            invalid_output: Some(invalid_output),
            reject_prepare: false,
            transactional: true,
        }
    }
}

impl PreparedDeviceRuntime for PreparedVerilogRuntime {
    /// The name this fake was registered under, so a placement naming it finds
    /// it.
    fn device_id(&self) -> &str {
        &self.device_id
    }

    /// The shared test fingerprint, which is what makes a placement built
    /// against this device match it.
    fn runtime_fingerprint(&self) -> ModuleId {
        test_device_runtime_fingerprint()
    }

    /// Accepts only Verilog targets whose board matches the emulator's own, so
    /// a region emitted for another board is declined here rather than executed
    /// against the wrong design.
    fn supports(&self, target: &Target) -> bool {
        matches!(
            target,
            Target::Verilog(board)
                if board == self.emulator.board().target()
        )
    }

    /// Answers the configured flag, which is the single switch that turns this
    /// into the non-transactional fake.
    fn supports_plan_transactions(&self) -> bool {
        self.transactional
    }

    /// Succeeds without recording anything: this fake's transaction behaviour
    /// is exercised through the flag above, not through staged state.
    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    /// Nothing to commit, because nothing was staged.
    fn commit_plan_update(&mut self) {}

    /// Nothing to undo, for the same reason.
    fn rollback_plan_update(&mut self) {}

    /// Accepts any region set; narrowing is not what this fake is here to test.
    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

    /// Answers `Rejected` or `Ready` from the configured flag, which is how the
    /// reject-on-prepare case is reached without a real emitter failure.
    fn prepare(
        &mut self,
        _target: &Target,
        _region: &Region,
    ) -> Result<DevicePreparation> {
        Ok(if self.reject_prepare {
            DevicePreparation::Rejected
        } else {
            DevicePreparation::Ready
        })
    }

    /// Defers to the region's own function, so a failure here is judged the
    /// same way it would be on a real device.
    fn failure_policy(&self, region: &Region) -> RegionFailurePolicy {
        RegionFailurePolicy::for_function(region.function())
    }

    /// Runs the region on the real emulator, then substitutes the configured
    /// invalid output if one was set. Running for real first matters: the
    /// invalid-output case has to be a device that worked and answered wrongly,
    /// not one that never ran.
    fn invoke(
        &mut self,
        target: &Target,
        region: &Region,
        inputs: &[Value],
        context: RegionContext<'_>,
    ) -> Result<crate::DeviceExecution> {
        if !self.supports(target) {
            return Err(unsupported(region.block()));
        }
        if let Some(output) = &self.invalid_output {
            return Ok(crate::DeviceExecution::with_cycles(output.clone(), 1));
        }
        let execution =
            self.emulator
                .execute(region.function(), inputs, context.memory)?;
        let cycles = execution.cycles();
        Ok(crate::DeviceExecution::with_cycles(
            execution.into_outputs(),
            cycles,
        ))
    }
}

/// A registered device standing in for a kernel eBPF loader.
///
/// Separate from the Verilog fake because the two lanes are admitted
/// differently -- eBPF through loader and verifier readiness, Verilog through
/// board and emitter -- and a single fake would have to claim both.
struct PreparedEbpfRuntime {
    device_id: String,
    executor: EbpfUserSpaceExecutor,
}

impl PreparedEbpfRuntime {
    /// Wraps a real user-space eBPF executor under a device name.
    ///
    /// The executor is real rather than stubbed, so what these tests exercise
    /// is the eBPF lane's own compilation and caching reached through the
    /// device boundary.
    fn new(device_id: &str) -> Self {
        Self {
            device_id: String::from(device_id),
            executor: EbpfUserSpaceExecutor::new(),
        }
    }
}

impl PreparedDeviceRuntime for PreparedEbpfRuntime {
    /// The name this fake was registered under.
    fn device_id(&self) -> &str {
        &self.device_id
    }

    /// The shared test fingerprint, for the same reason as the Verilog fake.
    fn runtime_fingerprint(&self) -> ModuleId {
        test_device_runtime_fingerprint()
    }

    /// Accepts the eBPF targets, which is what routes a region planned for the
    /// kernel lane here.
    fn supports(&self, target: &Target) -> bool {
        *target == Target::Ebpf
    }

    /// Transactional, so this fake exercises the committed path rather than the
    /// exclusion path.
    fn supports_plan_transactions(&self) -> bool {
        true
    }

    /// Forwards to the real user-space eBPF executor, so the transaction being
    /// tested is the real one and not a stub of it.
    fn begin_plan_update(&mut self) -> Result<()> {
        self.executor.begin_plan_update()
    }

    /// Forwards to the real executor.
    fn commit_plan_update(&mut self) {
        self.executor.commit_plan_update();
    }

    /// Forwards to the real executor, so a rollback restores the real
    /// compiled-code cache.
    fn rollback_plan_update(&mut self) {
        self.executor.rollback_plan_update();
    }

    /// Forwards to the real executor, which is where retention actually evicts
    /// compiled regions.
    fn retain_plan_regions(&mut self, regions: &[Region]) -> Result<()> {
        self.executor.retain_plan_regions(regions)
    }

    /// Prepares through the real executor at user-space scope, so what is being
    /// tested is the executor's own admission rather than a fake's opinion of
    /// it.
    fn prepare(
        &mut self,
        _target: &Target,
        region: &Region,
    ) -> Result<DevicePreparation> {
        self.executor
            .prepare(0, ExecutionScope::UserSpace, region, 1)
            .map(|ready| {
                if ready {
                    DevicePreparation::Ready
                } else {
                    DevicePreparation::Rejected
                }
            })
    }

    /// Asks the real executor, so the policy is the one the eBPF lane would
    /// really apply.
    fn failure_policy(&self, region: &Region) -> RegionFailurePolicy {
        self.executor
            .failure_policy(ExecutionScope::UserSpace, region)
    }

    /// Runs the region on the real executor and copies out only the values it
    /// wrote. The output buffer is fixed-size, so the count the executor
    /// answers is what bounds the copy -- taking the whole buffer would return
    /// zeroed slots as results.
    fn invoke(
        &mut self,
        target: &Target,
        region: &Region,
        inputs: &[Value],
        context: RegionContext<'_>,
    ) -> Result<crate::DeviceExecution> {
        if !self.supports(target) {
            return Err(unsupported(region.block()));
        }
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        self.executor
            .invoke(
                ExecutionScope::UserSpace,
                region,
                inputs,
                context,
                &mut out,
            )
            .map(|count| crate::DeviceExecution::new(out[..count].to_vec()))
    }
}

/// What a fake device has committed and what it has staged but not yet
/// committed.
///
/// Held apart, because the whole point of a plan transaction is that a staged
/// set is not observable until commit and disappears on rollback. A single
/// field could not express a device that has staged nothing versus one that has
/// staged the empty set.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TransactionState {
    committed: Vec<u32>,
    staged: Option<Vec<u32>>,
}

/// A device whose `retain_plan_regions` can be made to fail on demand.
///
/// Retain is the last step before commit, so a failure there is the case that
/// must unwind a transaction that has already been begun and prepared across
/// every lane. The shared cells let a test flip the failure and then read how
/// many times retain was reached.
struct FailRetainRuntime {
    fail: Rc<Cell<bool>>,
    retain_count: Rc<Cell<u32>>,
    state: Rc<RefCell<TransactionState>>,
}

impl PreparedDeviceRuntime for FailRetainRuntime {
    /// A fixed name, since only one of these is ever registered at a time.
    fn device_id(&self) -> &str {
        "fpga0"
    }

    /// The shared test fingerprint.
    fn runtime_fingerprint(&self) -> ModuleId {
        test_device_runtime_fingerprint()
    }

    /// Accepts the target under test, so the region reaches this device and the
    /// retain failure is actually exercised.
    fn supports(&self, target: &Target) -> bool {
        matches!(target, Target::Verilog(_))
    }

    /// Transactional, which it must be: a device that could not transact would
    /// be excluded before retain was ever reached.
    fn supports_plan_transactions(&self) -> bool {
        true
    }

    /// Opens a staged set alongside the committed one, so a test can see that
    /// beginning alone changes nothing observable.
    fn begin_plan_update(&mut self) -> Result<()> {
        let mut state = self.state.borrow_mut();
        if state.staged.is_some() {
            return Err(invalid_module());
        }
        state.staged = Some(state.committed.clone());
        Ok(())
    }

    /// Promotes the staged set to committed, which is the only point at which a
    /// plan update becomes visible.
    fn commit_plan_update(&mut self) {
        let mut state = self.state.borrow_mut();
        if let Some(staged) = state.staged.take() {
            state.committed = staged;
        }
    }

    /// Drops the staged set and leaves the committed one untouched, which is
    /// the property a failed retain has to preserve.
    fn rollback_plan_update(&mut self) {
        self.state.borrow_mut().staged = None;
    }

    /// Counts the call and fails when the flag is set. The count is what
    /// distinguishes a retain that was never reached from one that was reached
    /// and refused -- two states a plan's contents cannot tell apart.
    fn retain_plan_regions(&mut self, regions: &[Region]) -> Result<()> {
        self.retain_count
            .set(self.retain_count.get().saturating_add(1));
        let mut state = self.state.borrow_mut();
        let staged = state.staged.as_mut().ok_or_else(invalid_module)?;
        staged.push(regions.len() as u32);
        if self.fail.get() {
            return Err(invalid_module());
        }
        Ok(())
    }

    /// Always ready, so nothing before retain can be the reason a test's plan
    /// failed.
    fn prepare(
        &mut self,
        _target: &Target,
        _region: &Region,
    ) -> Result<DevicePreparation> {
        Ok(DevicePreparation::Ready)
    }

    /// Refuses, because this fake exists to fail during planning and is never
    /// meant to execute a region.
    fn invoke(
        &mut self,
        _target: &Target,
        region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
    ) -> Result<crate::DeviceExecution> {
        Err(unsupported(region.block()))
    }
}

/// A device that counts how often it was begun and prepared.
///
/// Counting is the only way to observe what a plan update did *not* do: a test
/// that an unselected device is never begun cannot be written from the plan's
/// contents, only from the device having been left alone.
struct CountingRuntime {
    begin_count: Rc<Cell<u32>>,
    prepare_count: Rc<Cell<u32>>,
}

impl PreparedDeviceRuntime for CountingRuntime {
    /// A fixed name, since only one of these is registered at a time.
    fn device_id(&self) -> &str {
        "fpga0"
    }

    /// The shared test fingerprint.
    fn runtime_fingerprint(&self) -> ModuleId {
        test_device_runtime_fingerprint()
    }

    /// Accepts the target under test, so being left alone is a decision the
    /// planner made rather than a mismatch.
    fn supports(&self, target: &Target) -> bool {
        matches!(target, Target::Verilog(_))
    }

    /// Transactional, so exclusion cannot be the reason it went untouched.
    fn supports_plan_transactions(&self) -> bool {
        true
    }

    /// Counts the call. That an unselected device is never begun cannot be read
    /// from the resulting plan, only from this counter staying at zero.
    fn begin_plan_update(&mut self) -> Result<()> {
        self.begin_count.set(self.begin_count.get() + 1);
        Ok(())
    }

    /// Nothing to commit; the counters are the whole of this fake's state.
    fn commit_plan_update(&mut self) {}

    /// Nothing to undo.
    fn rollback_plan_update(&mut self) {}

    /// Accepts any region set, since retention is not what this fake observes.
    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

    /// Counts the call and answers ready, so a test can distinguish a device
    /// that was begun but never prepared from one that was both.
    fn prepare(
        &mut self,
        _target: &Target,
        _region: &Region,
    ) -> Result<DevicePreparation> {
        self.prepare_count.set(self.prepare_count.get() + 1);
        Ok(DevicePreparation::Ready)
    }

    /// Refuses: this fake measures what the planner touched, and is never
    /// selected to run.
    fn invoke(
        &mut self,
        _target: &Target,
        region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
    ) -> Result<crate::DeviceExecution> {
        Err(unsupported(region.block()))
    }
}

/// Whether this device staged anything, and how many times it was rolled back.
///
/// Both are needed: the staged flag shows the failing begin did leave state
/// behind, and the count shows that state was cleaned up. Either alone would
/// let a rollback that never happened look the same as one that had nothing to
/// do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct BeginFailureState {
    rollback_count: u32,
    staged: bool,
}

/// A device that stages state and then fails to begin a plan update.
///
/// The hardest unwind case: the failing runtime has already touched itself, so
/// rolling back only the runtimes whose begin succeeded would leave this one
/// holding tentative state that nothing later would clear.
struct BeginFailureRuntime {
    state: Rc<RefCell<BeginFailureState>>,
}

impl PreparedDeviceRuntime for BeginFailureRuntime {
    /// A fixed name, since only one of these is registered.
    fn device_id(&self) -> &str {
        "fpga0"
    }

    /// The shared test fingerprint, so a placement built for this device
    /// matches it.
    fn runtime_fingerprint(&self) -> ModuleId {
        test_device_runtime_fingerprint()
    }

    /// Accepts the target under test, so the failure happens because this
    /// device refused to begin and not because it was skipped.
    fn supports(&self, target: &Target) -> bool {
        matches!(target, Target::Verilog(_))
    }

    /// Transactional, which it must claim to be: a device that could not
    /// transact would be excluded before `begin_plan_update` was ever called.
    fn supports_plan_transactions(&self) -> bool {
        true
    }

    /// Marks itself staged and then fails. Staging first is the point -- a
    /// device that failed without leaving state behind would not test anything,
    /// and what must be shown is that the failing runtime is rolled back too,
    /// not only the ones that succeeded.
    fn begin_plan_update(&mut self) -> Result<()> {
        self.state.borrow_mut().staged = true;
        Err(invalid_module())
    }

    /// Never reached, because this device always fails to begin.
    fn commit_plan_update(&mut self) {}

    /// Counts the rollback and clears the staged mark. The count is the
    /// assertion: a failed begin must roll back the runtime that failed as well
    /// as every runtime already begun.
    fn rollback_plan_update(&mut self) {
        let mut state = self.state.borrow_mut();
        state.staged = false;
        state.rollback_count += 1;
    }

    /// Accepts, though it is never reached from a transaction this device is
    /// part of.
    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

    /// Refuses; this fake exists to fail during a plan update and never runs a
    /// region.
    fn invoke(
        &mut self,
        _target: &Target,
        region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
    ) -> Result<crate::DeviceExecution> {
        Err(unsupported(region.block()))
    }
}

/// How many times a device was begun, and its committed and staged region
/// counts.
///
/// The staged count is an `Option` so that a device which has begun but staged
/// nothing is distinguishable from one that never began -- the difference a
/// replan's correctness turns on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct TrackingState {
    begin_count: u32,
    committed_regions: usize,
    staged_regions: Option<usize>,
}

/// A device that records every step of a plan update it takes part in.
///
/// Several are registered at once, so each carries its own name: what these
/// tests assert is which devices a replan touched and which it left alone, and
/// that is only visible from the devices themselves.
struct TrackingRuntime {
    device_id: String,
    fail_retain: Rc<Cell<bool>>,
    state: Rc<RefCell<TrackingState>>,
}

impl PreparedDeviceRuntime for TrackingRuntime {
    /// The name this fake was registered under, so several can be registered at
    /// once and told apart.
    fn device_id(&self) -> &str {
        &self.device_id
    }

    /// The shared test fingerprint.
    fn runtime_fingerprint(&self) -> ModuleId {
        test_device_runtime_fingerprint()
    }

    /// Accepts the target under test.
    fn supports(&self, target: &Target) -> bool {
        matches!(target, Target::Verilog(_))
    }

    /// Transactional, so it takes part in the replan being observed.
    fn supports_plan_transactions(&self) -> bool {
        true
    }

    /// Counts the begin and opens a staged region set. The count is what shows
    /// a replan began across this device and not merely that it ended up in the
    /// result.
    fn begin_plan_update(&mut self) -> Result<()> {
        let mut state = self.state.borrow_mut();
        if state.staged_regions.is_some() {
            return Err(invalid_module());
        }
        state.begin_count += 1;
        state.staged_regions = Some(state.committed_regions);
        Ok(())
    }

    /// Promotes the staged region count to committed, which is the only moment
    /// a replan becomes observable from outside.
    fn commit_plan_update(&mut self) {
        let mut state = self.state.borrow_mut();
        if let Some(staged) = state.staged_regions.take() {
            state.committed_regions = staged;
        }
    }

    /// Drops the staged count and leaves the committed one alone, which is what
    /// a rolled-back replan has to look like.
    fn rollback_plan_update(&mut self) {
        self.state.borrow_mut().staged_regions = None;
    }

    /// Records how many regions survived, and fails when the flag is set.
    /// Recording the count rather than the regions is enough: what the tests
    /// ask is whether a device kept any regions at all, which is what decides
    /// if it stays in the committed set.
    fn retain_plan_regions(&mut self, regions: &[Region]) -> Result<()> {
        if self.fail_retain.get() {
            return Err(invalid_module());
        }
        let mut state = self.state.borrow_mut();
        *state.staged_regions.as_mut().ok_or_else(invalid_module)? =
            regions.len();
        Ok(())
    }

    /// Always ready, so a device dropping out of a plan is the planner's
    /// decision rather than this fake's.
    fn prepare(
        &mut self,
        _target: &Target,
        _region: &Region,
    ) -> Result<DevicePreparation> {
        Ok(DevicePreparation::Ready)
    }

    /// Refuses; this fake observes plan updates rather than executing regions.
    fn invoke(
        &mut self,
        _target: &Target,
        region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
    ) -> Result<crate::DeviceExecution> {
        Err(unsupported(region.block()))
    }
}

/// Choosing wasm must not narrow the plan to wasm.
///
/// Every other lane stays a retained candidate, because a later replan can only
/// move a region to a lane the plan still carries. A planner that pruned the
/// losers would make the first decision permanent.
#[test]
fn one_guest_selects_wasm_and_retains_every_auto_lane() {
    let module = guest();
    let placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    assert_eq!(
        placement
            .plan(&module, &BuiltinCost::default())
            .unwrap_err()
            .kind(),
        ::polytime_compiler::ErrorKind::TargetIneligible,
    );
    let executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        Tier1RegionExecutor::new(*placement.board()),
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();
    assert!(!executor.placement_evidence().optimal);
    assert!(executor.placement_evidence().paper.is_none());
    assert_eq!(
        executor.placement_evidence().proof,
        GlobalPlacementProof::PortableBootstrap,
    );
    assert!(executor.preparations().iter().all(|preparation| {
        preparation.activation.lane == ExecutionLane::Wasm
            && preparation.target == Target::Wasm
    }));

    for lane in [
        ExecutionLane::EbpfKernel,
        ExecutionLane::EbpfUser,
        ExecutionLane::VerilogEmulator,
        ExecutionLane::Wasm,
    ] {
        assert!(
            executor
                .preparations()
                .iter()
                .flat_map(|region| region.candidates.iter())
                .any(|candidate| candidate.lane == lane),
            "missing retained {lane:?} candidate",
        );
    }
}

/// A receipt handed in without an armed identity is refused rather than
/// attributed to whatever invocation happened to be current. Accepting it would
/// credit one invocation's work to another epoch's evidence.
#[test]
fn wasm_observation_without_coordinator_identity_fails_closed() {
    let placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    let mut regions = Tier1RegionExecutor::new(*placement.board());
    let activation = ::polytime_compiler::ActivationIdentity {
        device: None,
        lane: ExecutionLane::Wasm,
        runtime_fingerprint: None,
        runtime_generation: 0,
        target: Target::Wasm,
        transport: String::from("internal-wasm-region-v1"),
    };

    assert_eq!(
        regions
            .observe_wasm(
                0,
                "missing-identity",
                0,
                true,
                FallbackEngine::InternalWasm,
                &activation,
            )
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidModule,
    );
    assert!(regions.events().is_empty());
}

/// The kernel lane's cost is per packet, not per byte.
///
/// Pricing it by payload would make a large guest look expensive on a lane
/// whose actual cost does not move with payload size, and every crossover in
/// the model would shift with it.
#[test]
fn kernel_fixed_packet_cost_is_independent_of_guest_payload_bytes() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "body",
        vec![],
        Some(ValueType::U64),
        vec![ValueType::U64],
        vec![
            Instruction::constant(ValueType::U64, 0, 42),
            Instruction::return_(ValueType::U64, 0),
        ],
    ));
    let workload = |input_bytes_per_query| Workload {
        queries: 1,
        input_bytes_per_query,
        output_bytes_per_query: 0,
    };
    let mut placement = AutoPlacement::local(workload(256)).unwrap();
    exclude_non_ebpf_accelerators(&mut module.functions_mut()[0]);
    let small = retained_candidates(&module, &placement);
    placement.set_workload(workload(1_048_576)).unwrap();
    let large = retained_candidates(&module, &placement);
    let small_kernel = small
        .iter()
        .find(|candidate| {
            candidate.lane == ExecutionLane::EbpfKernel
                && candidate.activation.runtime_generation == 1
        })
        .unwrap();
    let large_kernel = large
        .iter()
        .find(|candidate| {
            candidate.lane == ExecutionLane::EbpfKernel
                && candidate.activation.runtime_generation == 1
        })
        .unwrap();
    assert!(small_kernel.reference_only);
    assert_eq!(small_kernel.abi_bytes_per_visit, 64);
    assert_eq!(small_kernel.cost.total_ns, PAPER_OFFLOAD_ELAPSED_NS as u128);
    assert_eq!(large_kernel.cost, small_kernel.cost);
    assert_eq!(
        small_kernel
            .additive
            .unwrap()
            .activation_variable_ns_per_query,
        u128::from(PAPER_OFFLOAD_ELAPSED_NS),
    );
}

/// The shipped default model must reproduce the published crossover exactly.
///
/// This is what stops the cost constants drifting: any edit to them that moves
/// the crossover fails here rather than silently changing every placement
/// decision the paper reported.
#[test]
fn production_default_reproduces_paper_six_seven_crossover() {
    let placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    let six = placement
        .model()
        .configured_base_paper_reference(Workload::queries(6))
        .unwrap()
        .unwrap();
    let seven = placement
        .model()
        .configured_base_paper_reference(Workload::queries(7))
        .unwrap()
        .unwrap();
    assert!(six.offload_total_ns < six.sync_total_ns);
    assert!(seven.sync_total_ns < seven.offload_total_ns);
    let evidence = six;
    assert_eq!(evidence.sync_setup_ns, 81_570_000_000);
    assert_eq!(evidence.sync_latency_ns, 6_148_000_000);
    assert_eq!(evidence.offload_elapsed_ns, 18_935_000_000);
}

/// Adding a native regional measurement must leave the published reference
/// untouched. A measurement that rewrote the anchor would make the baseline
/// move with the thing being measured against it.
#[cfg(feature = "compiler-cranelift")]
#[test]
fn native_regional_anchor_never_rewrites_the_paper_reference() {
    let placement = AutoPlacement::local(Workload::queries(6)).unwrap();
    assert!(placement.model().lanes().iter().any(|lane| {
        matches!(lane.target.target, Target::Native(_))
            && lane.requires_region_telemetry
            && !lane.reference_only
    }));
    let evidence = placement
        .model()
        .configured_base_paper_reference(Workload::queries(6))
        .unwrap()
        .unwrap();
    assert_eq!(evidence.sync_setup_ns, PAPER_SYNC_SETUP_NS as u128);
    assert_eq!(evidence.sync_latency_ns, PAPER_SYNC_LATENCY_NS as u128);
    assert_eq!(
        evidence.offload_elapsed_ns,
        PAPER_OFFLOAD_ELAPSED_NS as u128,
    );
}

/// A lane running in this process pays no transfer, and one across a link does.
///
/// Getting this backwards is not a small error: it inverts which side of every
/// offload decision wins, and nothing downstream would notice.
#[test]
fn local_and_remote_lane_transfer_costs_match_actual_boundaries() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "local_boundaries",
        vec![],
        Some(ValueType::U64),
        vec![ValueType::U64],
        vec![
            Instruction::constant(ValueType::U64, 0, 42),
            Instruction::return_(ValueType::U64, 0),
        ],
    ));
    let zero_placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    let zero = retained_candidates(&module, &zero_placement);
    let workload = Workload {
        queries: 1,
        input_bytes_per_query: 1024,
        output_bytes_per_query: 0,
    };
    let placement = AutoPlacement::local(workload).unwrap();
    let verilog_device = placement
        .model()
        .lanes()
        .iter()
        .find(|candidate| candidate.lane == ExecutionLane::VerilogDevice)
        .unwrap();
    assert!(verilog_device.activation_execution);
    assert!(verilog_device.guest_path_boundary);
    let candidates = retained_candidates(&module, &placement);
    let user = candidates
        .iter()
        .find(|candidate| {
            candidate.lane == ExecutionLane::EbpfUser
                && candidate.activation.runtime_generation == 1
        })
        .unwrap();
    let kernel = candidates
        .iter()
        .find(|candidate| {
            candidate.lane == ExecutionLane::EbpfKernel
                && candidate.activation.runtime_generation == 1
        })
        .unwrap();
    let emulator = candidates
        .iter()
        .find(|candidate| {
            candidate.lane == ExecutionLane::VerilogEmulator
                && candidate.activation.runtime_generation == 1
        })
        .unwrap();
    assert!(
        user.reference_only && kernel.reference_only && emulator.reference_only
    );
    assert_eq!(user.activation.transport, "internal-user-ebpf");
    assert_eq!(emulator.activation.transport, "internal-verilog-emulator");
    assert_eq!(kernel.activation.transport, "linux-kernel-raw-bpf-v1");
    assert!(emulator.activation_execution);
    assert_eq!(user.cost.transfer_ns, 0);
    assert_eq!(emulator.cost.transfer_ns, 0);
    assert_eq!(
        emulator.additive.unwrap().activation_variable_ns_per_query,
        u128::from(PAPER_OFFLOAD_ELAPSED_NS),
    );
    assert_eq!(emulator.additive.unwrap().variable_ns_per_visit, 0,);
    assert_eq!(kernel.abi_bytes_per_visit, 64);
    assert_eq!(kernel.cost.transfer_ns, 0);
    let zero_user = zero
        .iter()
        .find(|candidate| {
            candidate.lane == ExecutionLane::EbpfUser
                && candidate.activation.runtime_generation == 1
        })
        .unwrap();
    let zero_emulator = zero
        .iter()
        .find(|candidate| {
            candidate.lane == ExecutionLane::VerilogEmulator
                && candidate.activation.runtime_generation == 1
        })
        .unwrap();
    assert_eq!(user.cost.execute_ns, zero_user.cost.execute_ns);
    assert_eq!(emulator.cost.execute_ns, zero_emulator.cost.execute_ns);
}

/// Region pricing must not absorb telemetry taken over a whole activation.
///
/// An activation-wide sample covers work no single region did, so folding it
/// into a region's cost prices that region for its neighbours' time.
#[test]
fn regional_cost_ignores_broad_activation_execution_telemetry() {
    let mut module = Module::new(1);
    let mut function = explicit_function(
        "lane_cost",
        vec![],
        Some(ValueType::U64),
        vec![ValueType::U64],
        vec![
            Instruction::constant(ValueType::U64, 0, 42),
            Instruction::return_(ValueType::U64, 0),
        ],
    );
    exclude_non_ebpf_accelerators(&mut function);
    module.push_function(function);
    let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    placement.environment_mut().kernel_runtime_fingerprint =
        Some(test_device_runtime_fingerprint());
    placement.environment_mut().host_identity =
        Some(ModuleId::new("runtime-auto-test-host").unwrap());
    let kernel_fingerprint = placement.environment().kernel_runtime_fingerprint;
    let activation =
        |lane, transport: &str| ::polytime_compiler::ActivationIdentity {
            device: None,
            lane,
            runtime_fingerprint: (lane == ExecutionLane::EbpfKernel)
                .then_some(kernel_fingerprint.unwrap_or(ModuleId::NONE))
                .filter(|fingerprint| *fingerprint != ModuleId::NONE),
            runtime_generation: 2,
            target: Target::Ebpf,
            transport: String::from(transport),
        };
    for (sequence, lane, transport, value) in [
        (1, ExecutionLane::EbpfKernel, "linux-kernel-region-v1", 1),
        (
            2,
            ExecutionLane::EbpfUser,
            "internal-user-ebpf-region-v1",
            1,
        ),
    ] {
        placement.environment_mut().telemetry.push_activation(
            ActivationTelemetrySample {
                activation: activation(lane, transport),
                host: None,
                kind: MetricKind::ExecutionNsPerQuery,
                origin: MetricOrigin::Runtime,
                sequence,
                value,
            },
        );
    }
    assert_eq!(
        placement
            .plan(&module, &BuiltinCost::default())
            .unwrap_err()
            .kind(),
        ::polytime_compiler::ErrorKind::TargetIneligible,
    );
    push_exact_region_measurements(&module, &mut placement, |candidate| {
        generation_two_exact(
            candidate,
            match candidate.lane {
                ExecutionLane::EbpfKernel => Some(20),
                ExecutionLane::EbpfUser => Some(10),
                ExecutionLane::Wasm => Some(1_000),
                _ => None,
            },
        )
    });
    let user = placement.plan(&module, &BuiltinCost::default()).unwrap();
    assert_eq!(user.assignments()[0].lane, ExecutionLane::EbpfUser);
    push_exact_region_measurements(&module, &mut placement, |candidate| {
        generation_two_exact(
            candidate,
            match candidate.lane {
                ExecutionLane::EbpfKernel => Some(1),
                ExecutionLane::EbpfUser => Some(10),
                ExecutionLane::Wasm => Some(1_000),
                _ => None,
            },
        )
    });
    let kernel = placement.plan(&module, &BuiltinCost::default()).unwrap();
    assert_eq!(kernel.assignments()[0].lane, ExecutionLane::EbpfKernel);
}

/// A reachable region nobody visited stays an input to the solve without
/// forcing the plan back into bootstrap.
///
/// Zero visits is a measurement, not a missing one -- treating it as absent
/// would discard an exact plan every time a branch went untaken.
#[test]
fn zero_demand_regions_do_not_force_a_reached_exact_plan_to_bootstrap() {
    let mut module = verilog_guest();
    module.push_function(explicit_function(
        "unreachable",
        vec![],
        Some(ValueType::U64),
        vec![ValueType::U64],
        vec![
            Instruction::constant(ValueType::U64, 0, 7),
            Instruction::return_(ValueType::U64, 0),
        ],
    ));
    let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    push_exact_region_measurements(&module, &mut placement, |candidate| {
        let region = candidate.region_telemetry.as_ref()?;
        if region.function != 0 || candidate.activation.runtime_generation != 2
        {
            return None;
        }
        Some(if candidate.lane == ExecutionLane::Wasm {
            1
        } else {
            100
        })
    });
    let mut executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        Tier1RegionExecutor::new(*placement.board()),
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();
    assert!(executor.placement_evidence().optimal);
    assert_eq!(
        executor.placement_evidence().proof,
        GlobalPlacementProof::ExhaustiveFixedCharge,
    );
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::u64(42)]);
    }
    let unreachable = executor
        .preparations()
        .iter()
        .filter(|prepared| prepared.function == 1)
        .collect::<Vec<_>>();
    assert!(!unreachable.is_empty());
    assert!(unreachable.iter().all(|prepared| {
        prepared.visits == 0
            && !prepared.ready
            && prepared.scope.is_none()
            && prepared.target == Target::Wasm
    }));
}

/// Both inputs reach the same plan. Telemetry and device availability are
/// gathered separately, so a plan that responded to one and not the other would
/// look responsive while ignoring half of what it was told.
#[test]
fn telemetry_and_dra_change_the_shared_auto_plan() {
    let module = verilog_guest();
    let placement = prepared_fpga_placement();
    let plan = placement.plan(&module, &BuiltinCost::default()).unwrap();

    assert!(plan.uses(ExecutionLane::VerilogDevice));
    assert!(plan.assignments().iter().any(|assignment| {
        assignment.lane == ExecutionLane::VerilogDevice
            && assignment.placement.device.as_deref() == Some("fpga0")
    }));

    let mut executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        Tier1RegionExecutor::new(*placement.board()),
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::u64(42)]);
    }
    assert!(executor.candidate_availability().iter().any(|candidate| {
        !candidate.available
            && candidate.activation.device.as_deref() == Some("fpga0")
            && matches!(candidate.activation.target, Target::Verilog(_))
            && candidate.reason == CandidateAvailabilityReason::MissingRuntime
    }));
    assert!(executor.preparations().iter().all(|preparation| {
        preparation.device.as_deref() != Some("fpga0") && preparation.ready
    }));
    assert!(executor.region_executions().iter().all(|execution| {
        execution.device.as_deref() != Some("fpga0") && execution.prepared
    }));
}

/// A device name a caller may register must never be mistaken for the
/// runtime's own emulator.
///
/// The emulator is reached by a reserved identity; if a caller's device could
/// claim it, registering a device under the right name would silently redirect
/// regions into the runtime's internal lane.
#[test]
fn public_reserved_cpu_device_never_executes_as_the_internal_emulator() {
    let module = verilog_guest();
    let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    let target = Target::Verilog(String::from(AUTO_FPGA_TARGET));
    placement.environment_mut().devices.insert(
        DeviceResource::new(
            AUTO_VERILOG_EMULATOR_DEVICE,
            DeviceClass::Cpu,
            vec![target],
        )
        .with_runtime_fingerprint(test_device_runtime_fingerprint())
        .unwrap(),
    );
    push_exact_region_measurements(&module, &mut placement, |candidate| {
        generation_two_exact(
            candidate,
            match (candidate.activation.device.as_deref(), candidate.lane) {
                (
                    Some(AUTO_VERILOG_EMULATOR_DEVICE),
                    ExecutionLane::VerilogDevice,
                ) => Some(1),
                (None, ExecutionLane::Wasm) => Some(100),
                _ => None,
            },
        )
    });
    let mut executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        Tier1RegionExecutor::new(*placement.board()),
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();
    assert!(executor.candidate_availability().iter().any(|candidate| {
        !candidate.available
            && candidate.activation.device.as_deref()
                == Some(AUTO_VERILOG_EMULATOR_DEVICE)
            && candidate.activation.lane == ExecutionLane::VerilogDevice
            && candidate.reason == CandidateAvailabilityReason::MissingRuntime
    }));
    assert!(executor.preparations().iter().all(|preparation| {
        preparation.device.as_deref() != Some(AUTO_VERILOG_EMULATOR_DEVICE)
    }));
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::u64(42)]);
    }
    assert!(executor.region_executor().events().iter().all(|event| {
        event.device.as_deref() != Some(AUTO_VERILOG_EMULATOR_DEVICE)
    }));
}

/// A candidate with no registered runtime is kept out of the search entirely.
///
/// Not merely priced badly -- excluded, because an exhaustive solve over
/// candidates that cannot be prepared spends its budget on plans that will be
/// rejected at the last step.
#[test]
fn missing_dra_candidates_never_enter_the_exhaustive_search_domain() {
    let module = verilog_guest();
    let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    let target = Target::Verilog(String::from(AUTO_FPGA_TARGET));
    for index in 0..17 {
        placement.environment_mut().devices.insert(
            DeviceResource::new(
                ::alloc::format!("missing-{index:02}"),
                DeviceClass::Fpga,
                vec![target.clone()],
            )
            .with_runtime_fingerprint(test_device_runtime_fingerprint())
            .unwrap(),
        );
    }
    placement.model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::VerilogDevice,
            local_target_cost(target, 0),
            2,
            "test-missing-verilog-device",
        )
        .requiring_region_telemetry(),
    );
    push_exact_region_measurements(&module, &mut placement, |candidate| {
        generation_two_exact(
            candidate,
            match candidate.lane {
                ExecutionLane::VerilogDevice => Some(1),
                ExecutionLane::VerilogEmulator => Some(90),
                ExecutionLane::Wasm => Some(1_000),
                _ => None,
            },
        )
    });

    let executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        Tier1RegionExecutor::new(*placement.board()),
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();

    assert!(
        executor
            .candidate_availability()
            .iter()
            .filter(|candidate| {
                candidate.reason == CandidateAvailabilityReason::MissingRuntime
            })
            .count()
            >= 17
    );
    assert!(executor.placement_evidence().optimal);
    assert!(executor.preparations().iter().all(|preparation| {
        preparation.activation.device.as_deref().is_none()
            || preparation.activation.device.as_deref()
                == Some(AUTO_VERILOG_EMULATOR_DEVICE)
    }));
}

/// The end-to-end path: a registered device is selected, prepared, and actually
/// runs the region. Each step alone is testable; only together do they show a
/// placement decision reached the hardware.
#[test]
fn registered_prepared_dra_runtime_executes_the_selected_device() {
    let module = verilog_guest();
    let placement = prepared_fpga_placement();
    let mut regions = Tier1RegionExecutor::new(*placement.board());
    regions
        .register_device_runtime(PreparedVerilogRuntime::new(
            "fpga0",
            *placement.board(),
        ))
        .unwrap();
    assert_eq!(regions.registered_device_runtimes(), 1);

    let mut executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        regions,
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();

    let prepared = executor
        .preparations()
        .iter()
        .find(|prepared| {
            prepared.visits != 0 && prepared.device.as_deref() == Some("fpga0")
        })
        .unwrap();
    assert_eq!(prepared.activation.runtime_generation, 2);
    assert_eq!(
        prepared.activation.transport,
        "dra-verilog-region-inclusive-v1",
    );
    let selected = prepared
        .candidates
        .iter()
        .find(|candidate| candidate.activation == prepared.activation)
        .unwrap();
    assert_eq!(selected.cost.transfer_ns, 0);
    assert_eq!(
        selected.regional_execution_accounting,
        ::polytime_compiler::RegionalExecutionAccounting::ExactPerVisitInclusive,
    );
    assert_eq!(
        selected.additive,
        Some(::polytime_compiler::AdditiveCost {
            activation_setup_ns: 1,
            activation_variable_ns_per_query: 0,
            region_setup_ns: 1,
            variable_ns_per_visit: 1,
        }),
    );
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::u64(42)]);
    }
    let event = executor
        .region_executor()
        .events()
        .iter()
        .find(|event| {
            event.completed
                && event.scope == ExecutionScope::Device
                && event.device.as_deref() == Some("fpga0")
                && matches!(event.target, Target::Verilog(_))
        })
        .unwrap();
    assert_eq!(event.activation.lane, ExecutionLane::VerilogDevice);
    assert!(event.receipt_cycles_are_valid());
    let mut forged = event.clone();
    forged.cycles = Some(0);
    assert_eq!(forged.identity, event.identity);
    assert!(!forged.receipt_cycles_are_valid());
}

/// A device that answered values its region's signature does not admit must not
/// be recorded as having completed.
///
/// Recording it would feed a successful receipt into the evidence a later
/// replan trusts, so a broken device would keep winning placements.
#[test]
fn invalid_device_output_never_records_backend_completion() {
    for output in [vec![], vec![Value::f32(42.0)]] {
        let module = verilog_guest();
        let placement = prepared_fpga_placement();
        let mut regions = Tier1RegionExecutor::new(*placement.board());
        regions
            .register_device_runtime(
                PreparedVerilogRuntime::with_invalid_output(
                    "fpga0",
                    *placement.board(),
                    output,
                ),
            )
            .unwrap();
        let mut executor = HybridExecutor::with_parts_and_cost(
            &module,
            LinearMemory::new(1).unwrap(),
            LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
            regions,
            placement.model(),
            placement.workload(),
            placement.environment(),
            placement.hints(),
            &BuiltinCost::default(),
        )
        .unwrap();

        {
            let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
                crate::hybrid::execution::MAX_BOUNDARY_VALUES];
            let count = executor.invoke_entry(&[], &mut out).unwrap();
            assert_eq!(&out[..count], [Value::u64(42)]);
        }
        let backend = executor
            .region_executor()
            .events()
            .iter()
            .find(|event| event.device.as_deref() == Some("fpga0"))
            .unwrap();
        let execution = executor
            .region_executions()
            .iter()
            .find(|execution| execution.device.as_deref() == Some("fpga0"))
            .unwrap();
        assert!(!backend.completed);
        assert!(!execution.offload_completed);
        assert!(execution.fallback_completed);
    }
}

/// The eBPF device path end to end, and once only.
///
/// The transfer must not be counted twice -- a region reached through a device
/// boundary pays one crossing, and double-counting it would price the lane out
/// of decisions it should win.
#[test]
fn exact_dra_ebpf_lane_is_selected_prepared_and_executed_without_transfer_duplication()
 {
    let mut module = Module::new(1);
    let mut function = explicit_function(
        "dra_ebpf",
        vec![],
        Some(ValueType::U64),
        vec![ValueType::U64],
        vec![
            Instruction::constant(ValueType::U64, 0, 42),
            Instruction::return_(ValueType::U64, 0),
        ],
    );
    exclude_non_ebpf_accelerators(&mut function);
    module.push_function(function);
    let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    placement.environment_mut().devices.insert(
        DeviceResource::new("dpu0", DeviceClass::Dpu, vec![Target::Ebpf])
            .with_runtime_fingerprint(test_device_runtime_fingerprint())
            .unwrap(),
    );
    push_exact_region_measurements(&module, &mut placement, |candidate| {
        if candidate.activation.runtime_generation != 2 {
            return None;
        }
        Some(if candidate.activation.device.as_deref() == Some("dpu0") {
            1
        } else {
            100
        })
    });
    let mut regions = Tier1RegionExecutor::new(*placement.board());
    regions
        .register_device_runtime(PreparedEbpfRuntime::new("dpu0"))
        .unwrap();
    let mut executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        regions,
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();
    let prepared = executor
        .preparations()
        .iter()
        .find(|prepared| prepared.visits != 0)
        .unwrap();
    assert_eq!(prepared.device.as_deref(), Some("dpu0"));
    assert_eq!(prepared.activation.lane, ExecutionLane::OtherDevice);
    assert_eq!(
        prepared.activation.runtime_fingerprint,
        Some(test_device_runtime_fingerprint()),
    );
    assert_eq!(prepared.activation.runtime_generation, 2);
    assert_eq!(
        prepared.activation.transport,
        "dra-ebpf-region-inclusive-v1",
    );
    let selected = prepared
        .candidates
        .iter()
        .find(|candidate| candidate.activation == prepared.activation)
        .unwrap();
    assert!(selected.region_telemetry_available);
    assert_eq!(selected.cost.transfer_ns, 0);
    assert_eq!(
        selected.additive,
        Some(::polytime_compiler::AdditiveCost {
            activation_setup_ns: 1,
            activation_variable_ns_per_query: 0,
            region_setup_ns: 1,
            variable_ns_per_visit: 1,
        }),
    );
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::u64(42)]);
    }
    assert!(executor.region_executor().events().iter().any(|event| {
        event.completed
            && event.scope == ExecutionScope::Device
            && event.device.as_deref() == Some("dpu0")
            && event.target == Target::Ebpf
            && event.activation.runtime_fingerprint
                == Some(test_device_runtime_fingerprint())
    }));
}

/// A device that cannot transact is excluded, and the reason says so.
///
/// The exact reason matters because placement acts on the three cases
/// differently: a missing runtime, one that cannot transact, and one that
/// refused are not interchangeable.
#[test]
fn nontransactional_dra_runtime_is_excluded_with_exact_reason() {
    let module = verilog_guest();
    let placement = prepared_fpga_placement();
    let mut regions = Tier1RegionExecutor::new(*placement.board());
    regions
        .register_device_runtime(PreparedVerilogRuntime::nontransactional(
            "fpga0",
            *placement.board(),
        ))
        .unwrap();
    let executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        regions,
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();
    assert!(executor.candidate_availability().iter().any(|candidate| {
        !candidate.available
            && candidate.activation.device.as_deref() == Some("fpga0")
            && candidate.reason
                == CandidateAvailabilityReason::NonTransactionalRuntime
    }));
    assert!(
        executor
            .preparations()
            .iter()
            .all(|preparation| preparation.device.as_deref() != Some("fpga0"))
    );
}

/// A device the plan did not select must be left completely untouched.
///
/// Only the device's own counters can show this: the resulting plan looks
/// identical whether an unselected device was begun and rolled back or never
/// begun at all, and beginning one costs real work on real hardware.
#[test]
fn unselected_expensive_dra_is_never_begun_or_prepared() {
    let module = verilog_guest();
    let mut placement = prepared_fpga_placement();
    push_exact_region_measurements(&module, &mut placement, |candidate| {
        generation_two_exact(
            candidate,
            match candidate.activation.device.as_deref() {
                Some("fpga0") => Some(u64::MAX),
                Some(AUTO_VERILOG_EMULATOR_DEVICE) => Some(1),
                None if candidate.lane == ExecutionLane::Wasm => Some(1_000),
                _ => None,
            },
        )
    });
    let begin_count = Rc::new(Cell::new(0));
    let prepare_count = Rc::new(Cell::new(0));
    let mut regions = Tier1RegionExecutor::new(*placement.board());
    regions
        .register_device_runtime(CountingRuntime {
            begin_count: begin_count.clone(),
            prepare_count: prepare_count.clone(),
        })
        .unwrap();

    let mut executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        regions,
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();

    assert_eq!(begin_count.get(), 0);
    assert_eq!(prepare_count.get(), 0);
    assert!(executor.preparations().iter().all(|prepared| {
        prepared.activation.device.as_deref() != Some("fpga0")
    }));
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::u64(42)]);
    }
    let event = executor
        .region_executor()
        .events()
        .iter()
        .find(|event| event.activation.lane == ExecutionLane::VerilogEmulator)
        .unwrap();
    assert!(event.receipt_cycles_are_valid());
    for cycles in [None, Some(0)] {
        let mut forged = event.clone();
        forged.cycles = cycles;
        assert_eq!(forged.identity, event.identity);
        assert!(!forged.receipt_cycles_are_valid());
    }
}

/// The runtime whose begin failed is rolled back too, not just the ones that
/// succeeded before it.
///
/// A failing begin may already have staged state, and nothing later in the
/// plan update would reach it -- so skipping it leaves a device holding
/// tentative state permanently.
#[test]
fn failing_dra_transaction_begin_is_explicitly_rolled_back() {
    let module = verilog_guest();
    let placement = prepared_fpga_placement();
    let state = Rc::new(RefCell::new(BeginFailureState::default()));
    let mut regions = Tier1RegionExecutor::new(*placement.board());
    regions
        .register_device_runtime(BeginFailureRuntime {
            state: state.clone(),
        })
        .unwrap();

    assert!(
        HybridExecutor::with_parts_and_cost(
            &module,
            LinearMemory::new(1).unwrap(),
            LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
            regions,
            placement.model(),
            placement.workload(),
            placement.environment(),
            placement.hints(),
            &BuiltinCost::default(),
        )
        .is_err()
    );
    assert_eq!(
        *state.borrow(),
        BeginFailureState {
            rollback_count: 1,
            staged: false,
        }
    );
}

/// A replan must span the devices it is leaving as well as those it is moving
/// to, and nothing else.
///
/// The old ones need the transaction to release their regions; the new ones to
/// accept them. A device involved in neither must stay untouched, which is
/// what keeps a replan's cost proportional to the change rather than to the
/// inventory.
#[test]
fn replan_transactions_cover_old_and_new_but_never_unused_devices() {
    let module = verilog_guest();
    let target = Target::Verilog(String::from(AUTO_FPGA_TARGET));
    let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    for device in ["fpga-a", "fpga-b", "fpga-c"] {
        placement.environment_mut().devices.insert(
            DeviceResource::new(
                device,
                DeviceClass::Fpga,
                vec![target.clone()],
            )
            .with_runtime_fingerprint(test_device_runtime_fingerprint())
            .unwrap(),
        );
    }
    placement.model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::VerilogDevice,
            local_target_cost(target.clone(), 0),
            2,
            "test-tracked-verilog-device",
        )
        .requiring_region_telemetry(),
    );
    push_exact_region_measurements(&module, &mut placement, |candidate| {
        generation_two_exact(
            candidate,
            match candidate.activation.device.as_deref() {
                Some("fpga-a") => Some(1),
                Some("fpga-b") => Some(100),
                Some("fpga-c") => Some(200),
                Some(AUTO_VERILOG_EMULATOR_DEVICE) => Some(90),
                None if candidate.lane == ExecutionLane::Wasm => Some(1_000),
                _ => None,
            },
        )
    });
    let states = [
        Rc::new(RefCell::new(TrackingState::default())),
        Rc::new(RefCell::new(TrackingState::default())),
        Rc::new(RefCell::new(TrackingState::default())),
    ];
    let failures = [
        Rc::new(Cell::new(false)),
        Rc::new(Cell::new(false)),
        Rc::new(Cell::new(false)),
    ];
    let mut regions = Tier1RegionExecutor::new(*placement.board());
    for ((device_id, state), fail_retain) in ["fpga-a", "fpga-b", "fpga-c"]
        .into_iter()
        .zip(&states)
        .zip(&failures)
    {
        regions
            .register_device_runtime(TrackingRuntime {
                device_id: String::from(device_id),
                fail_retain: fail_retain.clone(),
                state: state.clone(),
            })
            .unwrap();
    }
    let mut executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        regions,
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();
    assert!(states[0].borrow().committed_regions != 0);
    assert_eq!(states[1].borrow().begin_count, 0);
    assert_eq!(states[2].borrow().begin_count, 0);
    let before_a = states[0].borrow().clone();

    let mut next_placement = placement.clone();
    push_exact_region_measurements(&module, &mut next_placement, |candidate| {
        generation_two_exact(
            candidate,
            match candidate.activation.device.as_deref() {
                Some("fpga-a") => Some(1_000),
                Some("fpga-b") => Some(1),
                Some("fpga-c") => Some(200),
                Some(AUTO_VERILOG_EMULATOR_DEVICE) => Some(90),
                None if candidate.lane == ExecutionLane::Wasm => Some(1_000),
                _ => None,
            },
        )
    });
    let next_environment = next_placement.environment().clone();
    failures[1].set(true);
    assert!(
        RuntimeOptimizer::new()
            .replan(
                &mut executor,
                placement.model(),
                placement.workload(),
                &next_environment,
                placement.hints(),
                &BuiltinCost::default(),
            )
            .is_err()
    );
    assert_eq!(
        states[0].borrow().committed_regions,
        before_a.committed_regions
    );
    assert_eq!(states[1].borrow().committed_regions, 0);
    assert_eq!(states[2].borrow().begin_count, 0);

    failures[1].set(false);
    RuntimeOptimizer::new()
        .replan(
            &mut executor,
            placement.model(),
            placement.workload(),
            &next_environment,
            placement.hints(),
            &BuiltinCost::default(),
        )
        .unwrap();
    assert_eq!(states[0].borrow().committed_regions, 0);
    assert!(states[1].borrow().committed_regions != 0);
    assert_eq!(states[2].borrow().begin_count, 0);
}

/// A device that refuses at prepare does not fail the plan -- it is rolled back
/// and another candidate is chosen.
///
/// That is the whole reason placement keeps losing candidates: a rejection at
/// the last step has to be survivable, or a device going offline would make the
/// guest unrunnable.
#[test]
fn selected_dra_rejection_rolls_back_and_reselects_an_alternative() {
    let module = verilog_guest();
    let placement = prepared_fpga_placement();
    let mut regions = Tier1RegionExecutor::new(*placement.board());
    regions
        .register_device_runtime(PreparedVerilogRuntime::rejecting(
            "fpga0",
            *placement.board(),
        ))
        .unwrap();
    let executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        regions,
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();

    assert!(executor.candidate_availability().iter().any(|candidate| {
        candidate.activation.device.as_deref() == Some("fpga0")
            && !candidate.available
            && candidate.reason == CandidateAvailabilityReason::PrepareRejected
    }));
    assert!(executor.preparations().iter().all(|preparation| {
        preparation.device.as_deref() != Some("fpga0") && preparation.ready
    }));
}

/// A failed replan restores both halves: the runtime's own caches and every
/// device's staged state.
///
/// Restoring one and not the other is the failure that leaves a device holding
/// a plan whose compiled code has already been evicted.
#[test]
fn tier_one_replan_failure_restores_internal_and_external_state() {
    let module = verilog_guest();
    let placement = prepared_fpga_placement();
    let fail = Rc::new(Cell::new(false));
    let retain_count = Rc::new(Cell::new(0));
    let state = Rc::new(RefCell::new(TransactionState {
        committed: vec![7],
        staged: None,
    }));
    let mut regions = Tier1RegionExecutor::new(*placement.board());
    regions
        .register_device_runtime(FailRetainRuntime {
            fail: fail.clone(),
            retain_count: retain_count.clone(),
            state: state.clone(),
        })
        .unwrap();
    let mut executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        regions,
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();
    let before_state = state.borrow().clone();
    let before_cache = executor.region_executor().ebpf.cache_snapshot();
    let before_kernel_cache =
        executor.region_executor().ebpf.kernel_cache_snapshot();
    let before_emissions = executor.region_executor().ebpf.emission_count();
    #[cfg(feature = "compiler-cranelift")]
    let before_native = executor.region_executor().native.cache_snapshot();
    #[cfg(feature = "compiler-cranelift")]
    let before_native_compiles =
        executor.region_executor().native.compile_count();
    let before_epoch = executor.plan_epoch();
    let before_evidence = executor.placement_evidence().clone();
    let before_preparations = executor.preparations().to_vec();
    let before_availability = executor.candidate_availability().to_vec();
    let before_retains = retain_count.get();

    let mut model = placement.model().clone();
    model.insert_lane(LaneTargetCost::new(
        ExecutionLane::EbpfUser,
        local_target_cost(Target::Ebpf, 1),
        99,
        "failure-injection-generation-99",
    ));
    #[cfg(feature = "compiler-cranelift")]
    if let Some(architecture) =
        ::polytime_compiler::target::NativeArchitecture::current()
    {
        model.insert_lane(LaneTargetCost::new(
            ExecutionLane::OtherDevice,
            local_target_cost(Target::Native(architecture), 1),
            99,
            "failure-injection-native-generation-99",
        ));
    }
    fail.set(true);
    assert!(
        RuntimeOptimizer::new()
            .replan(
                &mut executor,
                &model,
                Workload::queries(2),
                placement.environment(),
                placement.hints(),
                &BuiltinCost::default(),
            )
            .is_err()
    );
    assert_eq!(retain_count.get(), before_retains + 1);

    assert_eq!(*state.borrow(), before_state);
    assert_eq!(
        executor.region_executor().ebpf.cache_snapshot(),
        before_cache,
    );
    assert_eq!(
        executor.region_executor().ebpf.kernel_cache_snapshot(),
        before_kernel_cache,
    );
    assert_eq!(
        executor.region_executor().ebpf.emission_count(),
        before_emissions,
    );
    #[cfg(feature = "compiler-cranelift")]
    assert_eq!(
        executor.region_executor().native.cache_snapshot(),
        before_native,
    );
    #[cfg(feature = "compiler-cranelift")]
    assert_eq!(
        executor.region_executor().native.compile_count(),
        before_native_compiles,
    );
    assert_eq!(executor.plan_epoch(), before_epoch);
    assert_eq!(executor.placement_evidence(), &before_evidence);
    assert_eq!(executor.preparations(), before_preparations);
    assert_eq!(executor.candidate_availability(), before_availability,);
}

/// Bootstrap runs the guest without claiming the plan is optimal.
///
/// A first invocation has no measurements, so any plan it makes is a guess.
/// Recording it as an optimum would let a later replan see an exact plan where
/// none was ever measured.
#[test]
fn composite_executor_runs_portable_bootstrap_without_an_optimum_claim() {
    let module = guest();
    let placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    let mut executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        Tier1RegionExecutor::new(*placement.board()),
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();

    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::u64(42)]);
    }
    let events = executor.region_executor().events();
    assert!(executor.preparations().iter().all(|preparation| {
        preparation.activation.lane == ExecutionLane::Wasm
            && preparation.target == Target::Wasm
            && preparation.ready
    }));
    assert!(events.iter().all(|event| {
        event.completed
            && event.scope == ExecutionScope::UserSpace
            && event.target == Target::Wasm
    }));
    for lane in [
        ExecutionLane::EbpfKernel,
        ExecutionLane::EbpfUser,
        ExecutionLane::VerilogEmulator,
        ExecutionLane::Wasm,
    ] {
        assert!(
            executor
                .candidate_availability()
                .iter()
                .any(|candidate| { candidate.activation.lane == lane })
        );
    }
    assert!(!executor.placement_evidence().optimal);
    assert!(executor.placement_evidence().paper.is_none());
    assert_eq!(
        executor.placement_evidence().proof,
        GlobalPlacementProof::PortableBootstrap,
    );
    assert!(executor.last_stats().fallback_regions != 0);
}

/// The native lane is reachable from telemetry like any other.
///
/// It is the one lane that needs no device registration, so it is also the one
/// most easily left out of the selection path while every device lane works.
#[cfg(feature = "compiler-cranelift")]
#[test]
fn telemetry_can_select_and_execute_cranelift_native() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "native_answer",
        vec![],
        Some(ValueType::U64),
        vec![ValueType::U64],
        vec![
            Instruction::constant(ValueType::U64, 0, 42),
            Instruction::return_(ValueType::U64, 0),
        ],
    ));
    let architecture =
        ::polytime_compiler::target::NativeArchitecture::current().unwrap();
    let target = Target::Native(architecture);
    let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    placement.environment_mut().telemetry.push(TelemetrySample {
        sequence: 1,
        origin: MetricOrigin::Runtime,
        kind: MetricKind::ExecutionNsPerQuery,
        target: target.clone(),
        device: None,
        value: 1,
    });
    assert_eq!(
        placement
            .plan(&module, &BuiltinCost::default())
            .unwrap_err()
            .kind(),
        ::polytime_compiler::ErrorKind::TargetIneligible,
    );
    push_exact_region_measurements(&module, &mut placement, |candidate| {
        generation_two_exact(
            candidate,
            (candidate.target == target).then_some(1),
        )
    });
    let plan = placement.plan(&module, &BuiltinCost::default()).unwrap();
    assert_eq!(plan.assignments()[0].placement.target, target);

    let mut executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        Tier1RegionExecutor::new(*placement.board()),
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::u64(42)]);
    }
    assert!(executor.region_executor().events().iter().any(|event| {
        event.completed
            && event.scope == ExecutionScope::Native
            && event.target == target
    }));
}
