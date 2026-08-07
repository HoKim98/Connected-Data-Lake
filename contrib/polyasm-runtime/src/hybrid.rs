extern crate alloc;

use alloc::{vec, vec::Vec};

use polyasm_compiler::{
    AnalysisHints, GraphPartitioner, GraphPlan, Region,
    capability::Capability,
    cost::{
        Cost, CostModel, ExecutionCost, PaperIndis2026, TargetCost,
        TransferCost, Workload,
    },
    environment::PlacementEnvironment,
    graph::{Module as GraphModule, Terminator},
    lower_module,
    target::Target,
};

use crate::{
    error::{Error, ErrorKind, Result},
    limits::Limits,
    memory::{self, DefaultMemory, GuestMemory, MemoryLayout},
    syscall::{Host, UnsupportedHost},
    value::Value,
    wasm::{self, WasmArtifact},
};

/// The trust boundary selected for one offloaded graph region.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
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
    /// The canonical syscall provider.
    pub host: &'context mut dyn Host,
    /// The same fixed guest memory used by the Wasm fallback.
    pub memory: &'context mut dyn GuestMemory,
}

/// Executes a target-specific region selected by the graph cost planner.
pub trait RegionExecutor {
    /// Invalidates compiled state for regions affected by a runtime profile.
    #[inline]
    fn invalidate(&mut self, _regions: &[Region]) {}

    /// Returns whether every error leaves guest memory byte-for-byte unchanged.
    #[inline]
    fn preserves_memory_on_error(&self) -> bool {
        false
    }

    /// Executes one closed region or returns an error to request Wasm fallback.
    fn invoke(
        &mut self,
        scope: ExecutionScope,
        region: &Region,
        inputs: &[Value],
        context: RegionContext<'_>,
    ) -> Result<Vec<Value>>;
}

/// A fail-closed executor that delegates every region to Wasm.
#[derive(Copy, Clone, Debug, Default)]
pub struct UnsupportedRegionExecutor;

impl RegionExecutor for UnsupportedRegionExecutor {
    #[inline]
    fn preserves_memory_on_error(&self) -> bool {
        true
    }

    fn invoke(
        &mut self,
        _scope: ExecutionScope,
        region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
    ) -> Result<Vec<Value>> {
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            region.block(),
        ))
    }
}

/// Counters from the most recent hybrid invocation.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ExecutionStats {
    pub fallback_regions: u64,
    pub offload_attempts: u64,
    pub offloaded_regions: u64,
    pub regions: u64,
}

/// A graph-unit executor with an internal, import-free Wasm fallback.
pub struct HybridExecutor<
    H = UnsupportedHost,
    M = DefaultMemory,
    R = UnsupportedRegionExecutor,
> {
    fallback: WasmArtifact,
    graph: GraphModule,
    host: H,
    last_stats: ExecutionStats,
    limits: Limits,
    memory: M,
    memory_layout: MemoryLayout,
    plans: Vec<FunctionPlan>,
    regions: R,
}

struct FunctionPlan {
    fallbacks: Vec<WasmArtifact>,
    graph: GraphPlan,
}

impl HybridExecutor<UnsupportedHost, DefaultMemory, UnsupportedRegionExecutor> {
    /// Creates a portable executor whose deterministic placement is Wasm.
    pub fn new(module: &polyasm::Module) -> Result<Self> {
        let model = CostModel::new(TargetCost {
            target: Target::Wasm,
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query: 1,
            },
        })
        .map_err(|_| invalid_module())?;
        let memory = memory::default_memory(module.memory_pages())?;
        Self::with_parts(
            module,
            memory,
            UnsupportedHost,
            UnsupportedRegionExecutor,
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
        )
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
        module: &polyasm::Module,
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
        module: &polyasm::Module,
        mut memory: M,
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
        polyasm::verify(module).map_err(|_| invalid_module())?;
        let memory_layout =
            MemoryLayout::capture(&mut memory, module.memory_pages())
                .ok_or_else(invalid_module)?;
        let graph = lower_module(module).map_err(|_| invalid_module())?;
        let entry = graph.entry.ok_or_else(invalid_module)?;
        let fallback = WasmArtifact::compile_graph(&graph, entry)?;
        let plans = graph
            .functions
            .iter()
            .map(|function| {
                let plan = GraphPartitioner
                    .plan_with_memory_and_cost(
                        function,
                        hints,
                        model,
                        workload,
                        environment,
                        module.memory_pages(),
                        cost,
                    )
                    .map_err(|_| invalid_module())?;
                let fallbacks = plan
                    .regions()
                    .iter()
                    .map(|region| region_fallback(&graph, region))
                    .collect::<Result<Vec<_>>>()?;
                Ok(FunctionPlan {
                    fallbacks,
                    graph: plan,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            fallback,
            graph,
            host,
            last_stats: ExecutionStats::default(),
            limits: Limits::default(),
            memory,
            memory_layout,
            plans,
            regions,
        })
    }

    /// Returns the complete Wasm artifact retained for portable execution.
    #[inline]
    pub const fn fallback(&self) -> &WasmArtifact {
        &self.fallback
    }

    /// Returns the eDMA/ePipe host provider.
    #[inline]
    pub fn host_mut(&mut self) -> &mut H {
        &mut self.host
    }

    /// Invokes the planned entry function and merges every region output.
    #[inline]
    pub fn invoke_entry(&mut self, args: &[Value]) -> Result<Vec<Value>> {
        let entry = self.graph.entry.ok_or_else(invalid_module)?;
        self.invoke(entry, args)
    }

    /// Invokes one function through its graph-unit placement plan.
    pub fn invoke(
        &mut self,
        function: u32,
        args: &[Value],
    ) -> Result<Vec<Value>> {
        self.validate_memory(function, 0)?;
        let result = self.execute(function, args);
        self.validate_memory(function, 0)?;
        result
    }

    fn execute(&mut self, function: u32, args: &[Value]) -> Result<Vec<Value>> {
        self.last_stats = ExecutionStats::default();
        let source = self
            .graph
            .functions
            .get(function as usize)
            .ok_or_else(invalid_module)?;
        if args.len() != source.signature.params.len()
            || args
                .iter()
                .zip(&source.signature.params)
                .any(|(value, ty)| value.ty() != wasm::value_type(*ty))
        {
            return Err(Error::new(ErrorKind::InvalidArgument, function, 0));
        }
        let mut frame = source
            .registers
            .iter()
            .copied()
            .map(wasm::value_type)
            .map(Value::zero)
            .collect::<Vec<_>>();
        frame[..args.len()].copy_from_slice(args);
        let mut block = self.plans[function as usize].graph.entry();
        let mut fuel = self.limits.fuel;
        let mut visits = vec![0_u64; source.blocks.len()];
        loop {
            spend(&mut fuel, function, block)?;
            let source_block = &source.blocks[block as usize];
            visits[block as usize] = visits[block as usize].saturating_add(1);
            if source_block
                .loop_bound
                .is_some_and(|bound| visits[block as usize] > bound)
            {
                return Err(Error::new(
                    ErrorKind::FuelExhausted,
                    function,
                    block,
                ));
            }
            let plan = &self.plans[function as usize];
            let region_index = plan
                .graph
                .regions()
                .binary_search_by_key(&block, Region::block)
                .map_err(|_| invalid_module())?;
            let region = &plan.graph.regions()[region_index];
            let inputs = region
                .inputs()
                .iter()
                .map(|&register| frame[register as usize])
                .collect::<Vec<_>>();
            let outputs = if region.placement().target == Target::Wasm {
                self.last_stats.fallback_regions += 1;
                plan.fallbacks[region_index].invoke_with_fuel(
                    plan.fallbacks[region_index].entry(),
                    &inputs,
                    &mut self.memory,
                    &mut self.host,
                    self.limits,
                    &mut fuel,
                )?
            } else {
                self.last_stats.offload_attempts += 1;
                let snapshot = if self.regions.preserves_memory_on_error() {
                    None
                } else {
                    Some(snapshot(&self.memory, function, block)?)
                };
                let scope = execution_scope(region);
                let output = self.regions.invoke(
                    scope,
                    region,
                    &inputs,
                    RegionContext {
                        host: &mut self.host,
                        memory: &mut self.memory,
                    },
                );
                match output.and_then(|output| validate_outputs(region, output))
                {
                    Ok(output) => {
                        self.last_stats.offloaded_regions += 1;
                        output
                    }
                    Err(_) => {
                        if let Some(snapshot) = snapshot {
                            self.memory
                                .as_mut_slice()
                                .copy_from_slice(&snapshot);
                        }
                        self.last_stats.fallback_regions += 1;
                        plan.fallbacks[region_index].invoke_with_fuel(
                            plan.fallbacks[region_index].entry(),
                            &inputs,
                            &mut self.memory,
                            &mut self.host,
                            self.limits,
                            &mut fuel,
                        )?
                    }
                }
            };
            for (&register, value) in region.outputs().iter().zip(outputs) {
                frame[register as usize] = value;
            }
            self.last_stats.regions += 1;
            block = match region.terminator() {
                Terminator::Jump(target) => *target,
                Terminator::Branch {
                    condition,
                    when_true,
                    when_false,
                } => {
                    if frame[*condition as usize].bits() == 0 {
                        *when_false
                    } else {
                        *when_true
                    }
                }
                Terminator::Return(registers) => {
                    return Ok(registers
                        .iter()
                        .map(|&register| frame[register as usize])
                        .collect());
                }
                Terminator::Unreachable => {
                    return Err(Error::new(ErrorKind::Trap, function, block));
                }
            };
        }
    }

    /// Executes the retained whole-module artifact without region offloading.
    pub fn invoke_wasm_entry(&mut self, args: &[Value]) -> Result<Vec<Value>> {
        let function = self.fallback.entry();
        self.validate_memory(function, 0)?;
        let result = self.fallback.invoke_entry_with_host(
            args,
            &mut self.memory,
            &mut self.host,
            self.limits,
        );
        self.validate_memory(function, 0)?;
        result
    }

    /// Returns counters from the most recent graph invocation.
    #[inline]
    pub const fn last_stats(&self) -> ExecutionStats {
        self.last_stats
    }

    /// Returns the fixed guest memory shared by all placements.
    #[inline]
    pub const fn memory(&self) -> &M {
        &self.memory
    }

    /// Returns the immutable page count and allocation identity.
    #[inline]
    pub const fn memory_layout(&self) -> MemoryLayout {
        self.memory_layout
    }

    /// Returns mutable fixed guest memory shared by all placements.
    #[inline]
    pub fn memory_mut(&mut self) -> &mut M {
        &mut self.memory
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

    pub(crate) const fn graph_module(&self) -> &GraphModule {
        &self.graph
    }

    pub(crate) fn replace_runtime_plans(
        &mut self,
        replacements: Vec<(u32, GraphPlan)>,
    ) -> Result<usize> {
        for (function, replacement) in &replacements {
            let plan = self
                .plans
                .get(*function as usize)
                .ok_or_else(invalid_module)?;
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
        let mut invalidated = 0_usize;
        for (function, replacement) in replacements {
            let plan = &mut self.plans[function as usize];
            if plan.graph == replacement {
                continue;
            }
            self.regions.invalidate(plan.graph.regions());
            invalidated =
                invalidated.saturating_add(plan.graph.regions().len());
            plan.graph = replacement;
        }
        Ok(invalidated)
    }

    fn validate_memory(&mut self, function: u32, pc: u32) -> Result<()> {
        if self.memory_layout.matches(&mut self.memory) {
            return Ok(());
        }
        Err(Error::new(ErrorKind::MemoryUnavailable, function, pc))
    }
}

fn execution_scope(region: &Region) -> ExecutionScope {
    scope_for(
        &region.placement().target,
        region.report().proves(Capability::LinuxSafe),
    )
}

fn scope_for(target: &Target, linux_safe: bool) -> ExecutionScope {
    match target {
        Target::Ebpf | Target::Xdp if linux_safe => ExecutionScope::LinuxKernel,
        Target::Ebpf | Target::Rust | Target::Xdp => ExecutionScope::UserSpace,
        Target::Native(_) => ExecutionScope::Native,
        _ => ExecutionScope::Device,
    }
}

fn region_fallback(
    module: &GraphModule,
    region: &Region,
) -> Result<WasmArtifact> {
    let mut module = module.clone();
    let entry = module.functions.len() as u32;
    module.functions.push(region.function().clone());
    WasmArtifact::compile_graph(&module, entry)
}

fn snapshot(
    memory: &impl GuestMemory,
    function: u32,
    block: u32,
) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    output.try_reserve_exact(memory.len()).map_err(|_| {
        Error::new(ErrorKind::MemoryUnavailable, function, block)
    })?;
    output.extend_from_slice(memory.as_slice());
    Ok(output)
}

fn spend(fuel: &mut u64, function: u32, block: u32) -> Result<()> {
    if *fuel == 0 {
        return Err(Error::new(ErrorKind::FuelExhausted, function, block));
    }
    *fuel -= 1;
    Ok(())
}

fn validate_outputs(region: &Region, output: Vec<Value>) -> Result<Vec<Value>> {
    if output.len() != region.outputs().len()
        || output
            .iter()
            .zip(&region.function().signature.returns)
            .any(|(value, ty)| value.ty() != wasm::value_type(*ty))
    {
        return Err(Error::new(
            ErrorKind::InvalidArgument,
            u32::MAX,
            region.block(),
        ));
    }
    Ok(output)
}

const fn invalid_module() -> Error {
    Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use polyasm::{Function, Instruction, Module, Opcode, Syscall, ValueType};
    use polyasm_compiler::{
        AnalysisHints,
        cost::{CostModel, ExecutionCost, TargetCost, TransferCost, Workload},
        environment::PlacementEnvironment,
        target::Target,
    };

    use super::*;
    use crate::{LinearMemory, SyscallBuffer, SyscallRequest, UnsupportedHost};

    #[derive(Default)]
    struct ReceiveHost {
        overreport: bool,
        request: Option<SyscallRequest>,
    }

    impl Host for ReceiveHost {
        fn syscall(
            &mut self,
            request: SyscallRequest,
            memory: SyscallBuffer<'_>,
            function: u32,
            pc: u32,
        ) -> Result<u64> {
            let length = request.len();
            let SyscallBuffer::GuestWrite(memory) = memory else {
                return Err(Error::new(
                    ErrorKind::InvalidArgument,
                    function,
                    pc,
                ));
            };
            memory.fill(0x2a);
            self.request = Some(request);
            Ok(length as u64 + u64::from(self.overreport))
        }
    }

    struct RecordingExecutor {
        fail: bool,
        scopes: Vec<ExecutionScope>,
    }

    impl RegionExecutor for RecordingExecutor {
        fn invoke(
            &mut self,
            scope: ExecutionScope,
            region: &Region,
            _inputs: &[Value],
            context: RegionContext<'_>,
        ) -> Result<Vec<Value>> {
            self.scopes.push(scope);
            if self.fail {
                context.memory.as_mut_slice()[0] = 0xaa;
                return Err(Error::new(
                    ErrorKind::Trap,
                    u32::MAX,
                    region.block(),
                ));
            }
            Ok(vec![Value::i64(99)])
        }
    }

    fn module() -> Module {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "callee",
            vec![],
            Some(ValueType::I64),
            vec![ValueType::I64],
            vec![
                Instruction::constant(ValueType::I64, 0, 7),
                Instruction::return_(ValueType::I64, 0),
            ],
        ));
        let entry = module.push_function(Function::new(
            "entry",
            vec![],
            Some(ValueType::I64),
            vec![ValueType::I64, ValueType::I64],
            vec![
                Instruction::call(ValueType::I64, 0, 0, 0, 0),
                Instruction::branch(2),
                Instruction::constant(ValueType::I64, 1, 42),
                Instruction::return_(ValueType::I64, 1),
            ],
        ));
        module.set_entry(entry);
        module
    }

    fn costs() -> CostModel {
        let mut model = CostModel::new(cost(Target::Wasm, 100)).unwrap();
        model.insert(cost(Target::Ebpf, 1));
        model
    }

    fn cost(target: Target, ns_per_query: u64) -> TargetCost {
        TargetCost {
            target,
            transfer: TransferCost::LOCAL,
            execute: ExecutionCost {
                setup_ns: 0,
                ns_per_query,
            },
        }
    }

    fn executor(
        fail: bool,
    ) -> HybridExecutor<UnsupportedHost, LinearMemory, RecordingExecutor> {
        let module = module();
        HybridExecutor::with_parts(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
            RecordingExecutor {
                fail,
                scopes: Vec::new(),
            },
            &costs(),
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
        )
        .unwrap()
    }

    #[test]
    fn executes_and_merges_a_mixed_wasm_kernel_plan() {
        let mut executor = executor(false);
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(99)]));
        assert_eq!(
            executor.last_stats(),
            ExecutionStats {
                fallback_regions: 1,
                offload_attempts: 1,
                offloaded_regions: 1,
                regions: 2,
            }
        );
        assert_eq!(executor.regions.scopes, [ExecutionScope::LinuxKernel]);
    }

    #[test]
    fn rolls_back_failed_offload_before_exact_wasm_fallback() {
        let mut executor = executor(true);
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
        assert_eq!(executor.memory().as_slice()[0], 0);
        assert_eq!(executor.last_stats().fallback_regions, 2);
        assert_eq!(executor.last_stats().offloaded_regions, 0);
    }

    #[test]
    fn executes_dynamic_memory_as_a_guarded_wasm_region() {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "memory",
            vec![],
            Some(ValueType::I32),
            vec![ValueType::I32, ValueType::I32, ValueType::I32],
            vec![
                Instruction::constant(ValueType::I32, 0, 16),
                Instruction::constant(ValueType::I32, 1, 42),
                Instruction::store(ValueType::I32, 0, 1, 0),
                Instruction::load(ValueType::I32, 2, 0, 0),
                Instruction::return_(ValueType::I32, 2),
            ],
        ));
        let mut executor = HybridExecutor::with_parts(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
            UnsupportedRegionExecutor,
            &costs(),
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
        )
        .unwrap();
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i32(42)]));
        assert_eq!(executor.last_stats().fallback_regions, 1);
        assert_eq!(
            &executor.memory().as_slice()[16..20],
            &42_i32.to_le_bytes()
        );
    }

    #[test]
    fn preserves_epipe_host_abi_through_the_wasm_fallback() {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "receive",
            vec![ValueType::U64; 3],
            Some(ValueType::U64),
            vec![ValueType::U64; 4],
            vec![
                Instruction::syscall(3, 0, Syscall::EpipeReceive),
                Instruction::return_(ValueType::U64, 3),
            ],
        ));
        let mut executor = HybridExecutor::with_parts(
            &module,
            LinearMemory::new(1).unwrap(),
            ReceiveHost::default(),
            UnsupportedRegionExecutor,
            &costs(),
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
        )
        .unwrap();

        let args = [Value::u64(7), Value::u64(8), Value::u64(4)];
        assert_eq!(executor.invoke_entry(&args), Ok(vec![Value::u64(4)]));
        assert_eq!(&executor.memory().as_slice()[8..12], &[0x2a; 4]);
        assert_eq!(
            executor.host_mut().request,
            Some(SyscallRequest::Epipe {
                memory: 8..12,
                operation: Syscall::EpipeReceive,
                pipe: 7,
            })
        );
        assert_eq!(
            executor.last_stats(),
            ExecutionStats {
                fallback_regions: 1,
                offload_attempts: 0,
                offloaded_regions: 0,
                regions: 1,
            }
        );
        executor.host_mut().overreport = true;
        assert_eq!(
            executor.invoke_entry(&args).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn creates_and_executes_an_atomic_portable_fallback() {
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "atomic_add",
            vec![ValueType::U64, ValueType::U64],
            Some(ValueType::U64),
            vec![ValueType::U64; 3],
            vec![
                Instruction::new(Opcode::AtomicAdd, ValueType::U64, 2, 0, 1, 0),
                Instruction::return_(ValueType::U64, 2),
            ],
        ));
        let mut memory = LinearMemory::new(1).unwrap();
        memory.as_mut_slice()[8..16].copy_from_slice(&7_u64.to_le_bytes());
        let mut executor = HybridExecutor::with_parts(
            &module,
            memory,
            UnsupportedHost,
            UnsupportedRegionExecutor,
            &costs(),
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
        )
        .unwrap();

        assert_eq!(
            executor.invoke_entry(&[Value::u64(8), Value::u64(5)]),
            Ok(vec![Value::u64(7)])
        );
        assert_eq!(&executor.memory().as_slice()[8..16], &12_u64.to_le_bytes());
        assert_eq!(executor.last_stats().fallback_regions, 1);
        assert_eq!(executor.last_stats().offload_attempts, 0);
    }

    #[test]
    fn routes_unsafe_ebpf_to_userspace_and_never_kernel() {
        assert_eq!(scope_for(&Target::Ebpf, false), ExecutionScope::UserSpace);
        assert_eq!(scope_for(&Target::Xdp, false), ExecutionScope::UserSpace);
        assert_eq!(scope_for(&Target::Rust, false), ExecutionScope::UserSpace);
        assert_eq!(scope_for(&Target::Ebpf, true), ExecutionScope::LinuxKernel);
    }
}
