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

use crate::{
    FallbackEngine, HybridExecutor, LinearMemory, LoopbackHost, PAGE_SIZE,
    RegionExecutor, RuntimeOptimizer,
};

use super::*;

use crate::consts::{DESELECTED_EXACT_NS, PAPER_OFFLOAD_ELAPSED_NS};

fn test_device_runtime_fingerprint() -> ModuleId {
    ModuleId::new("auto-test-device-runtime").expect("valid runtime name")
}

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

fn generation_two_exact(
    candidate: &PlacementCandidate,
    selected: Option<u64>,
) -> Option<u64> {
    (candidate.activation.runtime_generation == 2)
        .then_some(selected.unwrap_or(DESELECTED_EXACT_NS))
}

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

fn exclude_non_ebpf_accelerators(function: &mut Function) {
    scope_explicit_function(
        function,
        ALWAYS_CAPABILITY_MASK
            & !Capability::Verilog.bit()
            & !Capability::Native.bit(),
    );
}

struct PreparedVerilogRuntime {
    device_id: String,
    emulator: VerilogEmulator,
    invalid_output: Option<Vec<Value>>,
    reject_prepare: bool,
    transactional: bool,
}

impl PreparedVerilogRuntime {
    fn new(device_id: &str, board: FpgaBoard) -> Self {
        Self {
            device_id: String::from(device_id),
            emulator: VerilogEmulator::new(board),
            invalid_output: None,
            reject_prepare: false,
            transactional: true,
        }
    }

    fn nontransactional(device_id: &str, board: FpgaBoard) -> Self {
        Self {
            device_id: String::from(device_id),
            emulator: VerilogEmulator::new(board),
            invalid_output: None,
            reject_prepare: false,
            transactional: false,
        }
    }

    fn rejecting(device_id: &str, board: FpgaBoard) -> Self {
        Self {
            device_id: String::from(device_id),
            emulator: VerilogEmulator::new(board),
            invalid_output: None,
            reject_prepare: true,
            transactional: true,
        }
    }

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
    fn device_id(&self) -> &str {
        &self.device_id
    }

    fn runtime_fingerprint(&self) -> ModuleId {
        test_device_runtime_fingerprint()
    }

    fn supports(&self, target: &Target) -> bool {
        matches!(
            target,
            Target::Verilog(board)
                if board == self.emulator.board().target()
        )
    }

    fn supports_plan_transactions(&self) -> bool {
        self.transactional
    }

    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    fn commit_plan_update(&mut self) {}

    fn rollback_plan_update(&mut self) {}

    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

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

    fn failure_policy(&self, region: &Region) -> RegionFailurePolicy {
        RegionFailurePolicy::for_function(region.function())
    }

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

struct PreparedEbpfRuntime {
    device_id: String,
    executor: EbpfUserSpaceExecutor,
}

impl PreparedEbpfRuntime {
    fn new(device_id: &str) -> Self {
        Self {
            device_id: String::from(device_id),
            executor: EbpfUserSpaceExecutor::new(),
        }
    }
}

impl PreparedDeviceRuntime for PreparedEbpfRuntime {
    fn device_id(&self) -> &str {
        &self.device_id
    }

    fn runtime_fingerprint(&self) -> ModuleId {
        test_device_runtime_fingerprint()
    }

    fn supports(&self, target: &Target) -> bool {
        *target == Target::Ebpf
    }

    fn supports_plan_transactions(&self) -> bool {
        true
    }

    fn begin_plan_update(&mut self) -> Result<()> {
        self.executor.begin_plan_update()
    }

    fn commit_plan_update(&mut self) {
        self.executor.commit_plan_update();
    }

    fn rollback_plan_update(&mut self) {
        self.executor.rollback_plan_update();
    }

    fn retain_plan_regions(&mut self, regions: &[Region]) -> Result<()> {
        self.executor.retain_plan_regions(regions)
    }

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

    fn failure_policy(&self, region: &Region) -> RegionFailurePolicy {
        self.executor
            .failure_policy(ExecutionScope::UserSpace, region)
    }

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

#[derive(Clone, Debug, PartialEq, Eq)]
struct TransactionState {
    committed: Vec<u32>,
    staged: Option<Vec<u32>>,
}

struct FailRetainRuntime {
    fail: Rc<Cell<bool>>,
    retain_count: Rc<Cell<u32>>,
    state: Rc<RefCell<TransactionState>>,
}

impl PreparedDeviceRuntime for FailRetainRuntime {
    fn device_id(&self) -> &str {
        "fpga0"
    }

    fn runtime_fingerprint(&self) -> ModuleId {
        test_device_runtime_fingerprint()
    }

    fn supports(&self, target: &Target) -> bool {
        matches!(target, Target::Verilog(_))
    }

    fn supports_plan_transactions(&self) -> bool {
        true
    }

    fn begin_plan_update(&mut self) -> Result<()> {
        let mut state = self.state.borrow_mut();
        if state.staged.is_some() {
            return Err(invalid_module());
        }
        state.staged = Some(state.committed.clone());
        Ok(())
    }

    fn commit_plan_update(&mut self) {
        let mut state = self.state.borrow_mut();
        if let Some(staged) = state.staged.take() {
            state.committed = staged;
        }
    }

    fn rollback_plan_update(&mut self) {
        self.state.borrow_mut().staged = None;
    }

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

    fn prepare(
        &mut self,
        _target: &Target,
        _region: &Region,
    ) -> Result<DevicePreparation> {
        Ok(DevicePreparation::Ready)
    }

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

struct CountingRuntime {
    begin_count: Rc<Cell<u32>>,
    prepare_count: Rc<Cell<u32>>,
}

impl PreparedDeviceRuntime for CountingRuntime {
    fn device_id(&self) -> &str {
        "fpga0"
    }

    fn runtime_fingerprint(&self) -> ModuleId {
        test_device_runtime_fingerprint()
    }

    fn supports(&self, target: &Target) -> bool {
        matches!(target, Target::Verilog(_))
    }

    fn supports_plan_transactions(&self) -> bool {
        true
    }

    fn begin_plan_update(&mut self) -> Result<()> {
        self.begin_count.set(self.begin_count.get() + 1);
        Ok(())
    }

    fn commit_plan_update(&mut self) {}

    fn rollback_plan_update(&mut self) {}

    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

    fn prepare(
        &mut self,
        _target: &Target,
        _region: &Region,
    ) -> Result<DevicePreparation> {
        self.prepare_count.set(self.prepare_count.get() + 1);
        Ok(DevicePreparation::Ready)
    }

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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct BeginFailureState {
    rollback_count: u32,
    staged: bool,
}

struct BeginFailureRuntime {
    state: Rc<RefCell<BeginFailureState>>,
}

impl PreparedDeviceRuntime for BeginFailureRuntime {
    fn device_id(&self) -> &str {
        "fpga0"
    }

    fn runtime_fingerprint(&self) -> ModuleId {
        test_device_runtime_fingerprint()
    }

    fn supports(&self, target: &Target) -> bool {
        matches!(target, Target::Verilog(_))
    }

    fn supports_plan_transactions(&self) -> bool {
        true
    }

    fn begin_plan_update(&mut self) -> Result<()> {
        self.state.borrow_mut().staged = true;
        Err(invalid_module())
    }

    fn commit_plan_update(&mut self) {}

    fn rollback_plan_update(&mut self) {
        let mut state = self.state.borrow_mut();
        state.staged = false;
        state.rollback_count += 1;
    }

    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct TrackingState {
    begin_count: u32,
    committed_regions: usize,
    staged_regions: Option<usize>,
}

struct TrackingRuntime {
    device_id: String,
    fail_retain: Rc<Cell<bool>>,
    state: Rc<RefCell<TrackingState>>,
}

impl PreparedDeviceRuntime for TrackingRuntime {
    fn device_id(&self) -> &str {
        &self.device_id
    }

    fn runtime_fingerprint(&self) -> ModuleId {
        test_device_runtime_fingerprint()
    }

    fn supports(&self, target: &Target) -> bool {
        matches!(target, Target::Verilog(_))
    }

    fn supports_plan_transactions(&self) -> bool {
        true
    }

    fn begin_plan_update(&mut self) -> Result<()> {
        let mut state = self.state.borrow_mut();
        if state.staged_regions.is_some() {
            return Err(invalid_module());
        }
        state.begin_count += 1;
        state.staged_regions = Some(state.committed_regions);
        Ok(())
    }

    fn commit_plan_update(&mut self) {
        let mut state = self.state.borrow_mut();
        if let Some(staged) = state.staged_regions.take() {
            state.committed_regions = staged;
        }
    }

    fn rollback_plan_update(&mut self) {
        self.state.borrow_mut().staged_regions = None;
    }

    fn retain_plan_regions(&mut self, regions: &[Region]) -> Result<()> {
        if self.fail_retain.get() {
            return Err(invalid_module());
        }
        let mut state = self.state.borrow_mut();
        *state.staged_regions.as_mut().ok_or_else(invalid_module)? =
            regions.len();
        Ok(())
    }

    fn prepare(
        &mut self,
        _target: &Target,
        _region: &Region,
    ) -> Result<DevicePreparation> {
        Ok(DevicePreparation::Ready)
    }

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
