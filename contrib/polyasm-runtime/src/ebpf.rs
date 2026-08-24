extern crate alloc;

mod ebpf_machine;
mod isa;
mod kernel;
mod region_abi;

use alloc::{string::String, vec, vec::Vec};
use core::fmt;

use polyasm_compiler::{
    ActivationIdentity, AnalysisHints, CandidateAvailabilityReason, Capability,
    FunctionAnalyzer, ModuleDigest,
    cost::{
        Cost, CostModel, ExecutionCost, PaperIndis2026, TargetCost,
        TransferCost, Workload,
    },
    emit::{EbpfProgramKind, UserEbpfEmitter},
    environment::PlacementEnvironment,
    graph::Function,
    target::Target,
};

use crate::{
    error::{Error, ErrorKind, Result},
    hybrid::{
        ExecutionScope, HybridExecutor, RegionContext, RegionExecutor,
        RegionFailurePolicy,
    },
    memory::GuestMemory,
    syscall::Host,
    value::Value,
};

use self::{
    ebpf_machine::{Machine, validate_code},
    region_abi::UserRegionAbi,
};

/// Executes standard raw eBPF against one caller-owned fixed memory window.
///
/// The program receives the window base in `r1`, its exact length in `r2`,
/// and a fixed 512-byte frame in `r10`. The executor never grows memory and
/// never exposes PolyASM's eDMA/ePipe helper ABI to raw programs.
#[derive(Copy, Clone, Debug, Default)]
pub struct EbpfFixedMemoryExecutor;

impl EbpfFixedMemoryExecutor {
    /// Executes `code` with access limited to `memory[..input_len]`.
    pub fn execute<M>(
        &self,
        code: &[u8],
        memory: &mut M,
        input_len: usize,
    ) -> Result<u64>
    where
        M: GuestMemory,
    {
        let mut host = crate::UnsupportedHost;
        Machine::conformance(
            code,
            RegionContext {
                function: 0,
                host: &mut host,
                memory,
            },
            0,
            input_len,
        )?
        .run()
    }
}

/// A no-std coordinator for verified PolyASM eBPF and XDP regions.
///
/// User-space programs are cached as raw `struct bpf_insn` bytes and use only
/// the canonical fixed-memory eDMA/ePipe helper ABI emitted by
/// [`UserEbpfEmitter`]. Linux-kernel scope instead uses a strict verifier/JIT
/// object and never enters the user-space machine. Unsupported hosted loaders
/// and all no-std kernel scopes fail closed into the exact Wasm fallback.
pub struct EbpfUserSpaceExecutor {
    cache: Vec<CachedProgram>,
    emission_count: u64,
    kernel_cache: Vec<KernelCachedProgram>,
    kernel_execution_count: u64,
    retained: Option<Vec<(ActivationIdentity, u32, Function)>>,
    transaction: Option<EbpfCacheCheckpoint>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct EbpfCacheCheckpoint {
    emission_count: u64,
    kernel_programs: usize,
    programs: usize,
}

struct KernelCachedProgram {
    activation: ActivationIdentity,
    block: u32,
    function: Function,
    kind: EbpfProgramKind,
    program: kernel::PreparedKernelProgram,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CachedProgram {
    activation: ActivationIdentity,
    block: u32,
    code: Vec<u8>,
    function: Function,
    kind: EbpfProgramKind,
    memory_len: usize,
    static_guest_memory: bool,
}

impl EbpfUserSpaceExecutor {
    /// Creates an empty verified-program cache.
    #[inline]
    pub const fn new() -> Self {
        Self {
            cache: Vec::new(),
            emission_count: 0,
            kernel_cache: Vec::new(),
            kernel_execution_count: 0,
            retained: None,
            transaction: None,
        }
    }

    /// Returns the number of distinct emitted graph regions.
    #[inline]
    pub fn cached_programs(&self) -> usize {
        self.cache.len()
    }

    /// Returns successful user-space eBPF emissions performed by this executor.
    #[inline]
    pub const fn emission_count(&self) -> u64 {
        self.emission_count
    }

    /// Returns successful strict Linux verifier/JIT executions.
    #[inline]
    pub const fn kernel_execution_count(&self) -> u64 {
        self.kernel_execution_count
    }

    /// Returns whether actual running-kernel load verification is compiled.
    #[inline]
    pub const fn kernel_loader_compiled(&self) -> bool {
        kernel::loader_compiled()
    }

    /// Returns whether the raw Linux `bpf(2)` loader can load a probe program.
    #[inline]
    pub fn kernel_loader_available(&self) -> bool {
        kernel::loader_available()
    }

    /// Returns the raw-syscall ABI name and implementation-generation digest
    /// used by kernel program load and test-run operations. The host identity
    /// independently binds the linked executable containing this loader.
    #[inline]
    pub fn kernel_loader_identity() -> Option<(String, ModuleDigest)> {
        kernel::loader_identity()
    }

    /// Returns the implementation-generation digest of the active kernel
    /// loader, or `None` when no verified loader is available. Exact regional
    /// authority additionally binds the linked executable through its host
    /// identity.
    #[inline]
    pub fn kernel_loader_fingerprint() -> Option<ModuleDigest> {
        kernel::loader_available()
            .then(Self::kernel_loader_identity)
            .flatten()
            .map(|(_, fingerprint)| fingerprint)
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn cache_snapshot(&self) -> Vec<CachedProgram> {
        self.cache.clone()
    }

    #[cfg(test)]
    pub(crate) fn kernel_cache_snapshot(
        &self,
    ) -> Vec<(ActivationIdentity, u32, Function, EbpfProgramKind)> {
        self.kernel_cache
            .iter()
            .map(|cached| {
                (
                    cached.activation.clone(),
                    cached.block,
                    cached.function.clone(),
                    cached.kind,
                )
            })
            .collect()
    }

    /// Captures the append-only preparation state for atomic plan updates.
    #[inline]
    pub(crate) const fn cache_checkpoint(&self) -> EbpfCacheCheckpoint {
        EbpfCacheCheckpoint {
            emission_count: self.emission_count,
            kernel_programs: self.kernel_cache.len(),
            programs: self.cache.len(),
        }
    }

    /// Discards only programs appended after an exact checkpoint.
    pub(crate) fn rollback_cache(
        &mut self,
        checkpoint: EbpfCacheCheckpoint,
    ) -> Result<()> {
        if checkpoint.programs > self.cache.len()
            || checkpoint.kernel_programs > self.kernel_cache.len()
            || checkpoint.emission_count > self.emission_count
        {
            return Err(Error::new(
                ErrorKind::InvalidModule,
                u32::MAX,
                u32::MAX,
            ));
        }
        self.cache.truncate(checkpoint.programs);
        self.kernel_cache.truncate(checkpoint.kernel_programs);
        self.emission_count = checkpoint.emission_count;
        Ok(())
    }

    fn compile(
        &mut self,
        region: &polyasm_compiler::Region,
        kind: EbpfProgramKind,
        memory_pages: u32,
    ) -> Result<usize> {
        let memory_len = usize::try_from(memory_pages)
            .ok()
            .and_then(|pages| pages.checked_mul(polyasm::PAGE_SIZE))
            .ok_or_else(|| {
                Error::new(ErrorKind::InvalidModule, u32::MAX, region.block())
            })?;
        if let Some(index) = self.cache.iter().position(|program| {
            program.activation == region.placement().activation
                && program.block == region.block()
                && program.function == *region.function()
                && program.kind == kind
                && program.memory_len == memory_len
        }) {
            return Ok(index);
        }
        let report = FunctionAnalyzer
            .analyze_with_memory(
                region.function(),
                AnalysisHints::default(),
                memory_pages,
            )
            .map_err(|_| {
                Error::new(
                    ErrorKind::UnsupportedInstruction,
                    u32::MAX,
                    region.block(),
                )
            })?;
        let static_guest_memory = report.proves(Capability::StaticMemoryUpper);
        let code = UserEbpfEmitter
            .emit_with_memory(region.function(), memory_pages)
            .map_err(|_| {
                Error::new(
                    ErrorKind::UnsupportedInstruction,
                    u32::MAX,
                    region.block(),
                )
            })?;
        validate_code(&code, region.block())?;
        self.cache.push(CachedProgram {
            activation: region.placement().activation.clone(),
            block: region.block(),
            code,
            function: region.function().clone(),
            kind,
            memory_len,
            static_guest_memory,
        });
        self.emission_count = self.emission_count.saturating_add(1);
        Ok(self.cache.len() - 1)
    }

    fn compile_kernel(
        &mut self,
        region: &polyasm_compiler::Region,
        kind: EbpfProgramKind,
    ) -> Result<usize> {
        if let Some(index) = self.kernel_cache.iter().position(|program| {
            program.activation == region.placement().activation
                && program.block == region.block()
                && program.function == *region.function()
                && program.kind == kind
        }) {
            return Ok(index);
        }
        let program =
            kernel::prepare_loaded(kind, region.function(), region.block())?;
        self.kernel_cache.push(KernelCachedProgram {
            activation: region.placement().activation.clone(),
            block: region.block(),
            function: region.function().clone(),
            kind,
            program,
        });
        Ok(self.kernel_cache.len() - 1)
    }
}

impl Default for EbpfUserSpaceExecutor {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<H, M> HybridExecutor<H, M, EbpfUserSpaceExecutor>
where
    H: Host,
    M: GuestMemory,
{
    /// Plans eligible regions for user-space eBPF and retains exact Wasm
    /// fallbacks for every other region.
    pub fn new_user_ebpf(
        module: &polyasm::Module,
        memory: M,
        host: H,
    ) -> Result<Self> {
        Self::new_user_ebpf_with_cost(module, memory, host, &PaperIndis2026)
    }

    /// Plans user-space eBPF regions with a caller-selected cost equation.
    pub fn new_user_ebpf_with_cost<C>(
        module: &polyasm::Module,
        memory: M,
        host: H,
        cost: &C,
    ) -> Result<Self>
    where
        C: Cost + ?Sized,
    {
        let model = user_ebpf_cost_model()?;
        let mut executor = Self::with_parts_and_cost(
            module,
            memory,
            host,
            EbpfUserSpaceExecutor::new(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
            cost,
        )?;
        executor.mark_forced_execution();
        Ok(executor)
    }
}

impl fmt::Debug for EbpfUserSpaceExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EbpfUserSpaceExecutor")
            .field("cached_programs", &self.cache.len())
            .field("emission_count", &self.emission_count)
            .field("kernel_execution_count", &self.kernel_execution_count)
            .finish()
    }
}

impl RegionExecutor for EbpfUserSpaceExecutor {
    fn begin_plan_update(&mut self) -> Result<()> {
        if self.transaction.is_some() || self.retained.is_some() {
            return Err(Error::new(
                ErrorKind::InvalidModule,
                u32::MAX,
                u32::MAX,
            ));
        }
        self.transaction = Some(self.cache_checkpoint());
        Ok(())
    }

    fn commit_plan_update(&mut self) {
        if let Some(retained) = self.retained.take() {
            self.cache.retain(|cached| {
                retained.iter().any(|(activation, block, function)| {
                    cached.activation == *activation
                        && cached.block == *block
                        && cached.function == *function
                })
            });
            self.kernel_cache.retain(|cached| {
                retained.iter().any(|(activation, block, function)| {
                    cached.activation == *activation
                        && cached.block == *block
                        && cached.function == *function
                })
            });
        }
        self.transaction = None;
    }

    fn rollback_plan_update(&mut self) {
        self.retained = None;
        if let Some(checkpoint) = self.transaction.take() {
            let _ = self.rollback_cache(checkpoint);
        }
    }

    fn retain_plan_regions(
        &mut self,
        regions: &[polyasm_compiler::Region],
    ) -> Result<()> {
        self.retained = Some(
            regions
                .iter()
                .map(|region| {
                    (
                        region.placement().activation.clone(),
                        region.block(),
                        region.function().clone(),
                    )
                })
                .collect(),
        );
        Ok(())
    }

    fn probe_candidate(
        &self,
        scope: ExecutionScope,
        region: &polyasm_compiler::Region,
    ) -> CandidateAvailabilityReason {
        match (&region.placement().target, scope) {
            (Target::Wasm, _) => CandidateAvailabilityReason::InternalWasm,
            (Target::Ebpf, ExecutionScope::UserSpace) => {
                CandidateAvailabilityReason::Ready
            }
            // Emitting a kernel object is not proof that a privileged loader,
            // the running kernel verifier, and attach point are ready, and no
            // loader carries a region whose ABI the boundary cannot express.
            (Target::Ebpf | Target::Xdp, ExecutionScope::LinuxKernel)
                if kernel::loader_available()
                    && kernel::loadable_signature(region.function()) =>
            {
                CandidateAvailabilityReason::Ready
            }
            _ => CandidateAvailabilityReason::PrepareRejected,
        }
    }

    fn prepare(
        &mut self,
        _function: u32,
        scope: ExecutionScope,
        region: &polyasm_compiler::Region,
        memory_pages: u32,
    ) -> Result<bool> {
        let kind = match region.placement().target {
            Target::Ebpf => EbpfProgramKind::Ebpf,
            Target::Xdp => EbpfProgramKind::Xdp,
            _ => return Ok(false),
        };
        match scope {
            ExecutionScope::LinuxKernel => {
                if !kernel::loadable_signature(region.function()) {
                    return Ok(false);
                }
                match self.compile_kernel(region, kind) {
                    Ok(_) => Ok(true),
                    Err(error)
                        if error.kind()
                            == ErrorKind::KernelVerifierRejected =>
                    {
                        Ok(false)
                    }
                    Err(error) => Err(error),
                }
            }
            ExecutionScope::UserSpace if kind == EbpfProgramKind::Ebpf => {
                let prepared = region_abi::validate(
                    region.function(),
                    region.inputs().len(),
                    region.outputs().len(),
                    region.block(),
                )
                .and_then(|()| {
                    self.compile(region, kind, memory_pages).map(|_| true)
                });
                match prepared {
                    Ok(prepared) => Ok(prepared),
                    Err(error) if candidate_rejection(error.kind()) => {
                        Ok(false)
                    }
                    Err(error) => Err(error),
                }
            }
            ExecutionScope::UserSpace => Ok(false),
            ExecutionScope::Device | ExecutionScope::Native => Ok(false),
        }
    }

    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        region: &polyasm_compiler::Region,
    ) -> RegionFailurePolicy {
        match region.placement().target {
            Target::Ebpf | Target::Xdp => {
                RegionFailurePolicy::for_function(region.function())
            }
            _ => RegionFailurePolicy::Fallback,
        }
    }

    fn invoke(
        &mut self,
        scope: ExecutionScope,
        region: &polyasm_compiler::Region,
        inputs: &[Value],
        context: RegionContext<'_>,
    ) -> Result<Vec<Value>> {
        let kind = match region.placement().target {
            Target::Ebpf => EbpfProgramKind::Ebpf,
            Target::Xdp => EbpfProgramKind::Xdp,
            _ => return unsupported(region.block()),
        };
        let result = match scope {
            ExecutionScope::LinuxKernel => {
                if !inputs.is_empty()
                    || !region.function().signature.params.is_empty()
                {
                    return Err(Error::new(
                        ErrorKind::UnsupportedEbpfArity,
                        u32::MAX,
                        region.block(),
                    ));
                }
                let cached = self
                    .kernel_cache
                    .iter()
                    .find(|program| {
                        program.activation == region.placement().activation
                            && program.block == region.block()
                            && program.function == *region.function()
                            && program.kind == kind
                    })
                    .ok_or_else(|| {
                        Error::new(
                            ErrorKind::UnsupportedInstruction,
                            u32::MAX,
                            region.block(),
                        )
                    })?;
                let result = cached.program.execute(region.block())?;
                self.kernel_execution_count =
                    self.kernel_execution_count.saturating_add(1);
                result
            }
            ExecutionScope::UserSpace if kind == EbpfProgramKind::Ebpf => {
                let abi = UserRegionAbi::bind(
                    region.function(),
                    region.inputs().len(),
                    region.outputs().len(),
                    inputs,
                    region.block(),
                )?;
                let memory_bytes = context.memory.as_slice().len();
                let memory_pages = memory_bytes
                    .checked_div(polyasm::PAGE_SIZE)
                    .filter(|_| memory_bytes.is_multiple_of(polyasm::PAGE_SIZE))
                    .and_then(|pages| u32::try_from(pages).ok())
                    .filter(|&pages| pages != 0)
                    .ok_or_else(|| {
                        Error::new(
                            ErrorKind::InvalidModule,
                            u32::MAX,
                            region.block(),
                        )
                    })?;
                let cached = self.compile(region, kind, memory_pages)?;
                let program = &self.cache[cached];
                let result = if program.static_guest_memory {
                    Machine::verified_region(
                        &program.code,
                        context,
                        region.block(),
                        program.memory_len,
                        &abi,
                    )?
                    .run()?
                } else {
                    Machine::region(
                        &program.code,
                        context,
                        region.block(),
                        &abi,
                    )?
                    .run()?
                };
                return Ok(abi.decode(result));
            }
            _ => return unsupported(region.block()),
        };
        match region.function().signature.returns.as_slice() {
            [] => Ok(Vec::new()),
            [ty] if !ty.is_float() => {
                Ok(vec![Value::from_bits(crate::wasm::value_type(*ty), result)])
            }
            _ => unsupported(region.block()),
        }
    }
}

const fn candidate_rejection(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::OpenEbpfRegion
            | ErrorKind::UnsupportedEbpfAbiType
            | ErrorKind::UnsupportedEbpfArity
            | ErrorKind::UnsupportedInstruction
    )
}

fn unsupported(block: u32) -> Result<Vec<Value>> {
    Err(Error::new(
        ErrorKind::UnsupportedInstruction,
        u32::MAX,
        block,
    ))
}

fn user_ebpf_cost_model() -> Result<CostModel> {
    let invalid = Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX);
    let mut model =
        CostModel::new(target_cost(Target::Wasm, 0)).map_err(|_| invalid)?;
    model.insert(target_cost(Target::Ebpf, 0));
    Ok(model)
}

fn target_cost(target: Target, ns_per_query: u64) -> TargetCost {
    TargetCost {
        target,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query,
        },
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use polyasm::{
        ByteOrder, Function as BytecodeFunction,
        Instruction as BytecodeInstruction, Module, Syscall, ValueType,
    };
    use polyasm_compiler::{
        CandidateAvailabilityReason, ExecutionLane, GlobalPlacementProof,
        emit::{
            UserEbpfEmitter,
            ebpf::{EbpfInstruction, USER_EBPF_STORE_HELPER},
        },
        graph::{
            AtomicOperator, BasicBlock, Function, Immediate, Instruction,
            MemoryAddress, MemoryWidth, Signature, Terminator,
            ValueType as GraphValueType,
        },
    };

    use super::{EbpfUserSpaceExecutor, Machine, candidate_rejection};
    use crate::{
        DirectHost, DirectTransfer, ErrorKind, ExecutionScope, GuestMemory,
        HybridExecutor, LinearMemory, LoopbackHost, RegionContext,
        SyscallBuffer, SyscallRequest, TransferDescriptor, UnsupportedHost,
    };

    const MESSAGE: &[u8; 8] = b"transfer";

    fn explicit_bytecode_function(
        name: &str,
        params: Vec<ValueType>,
        result: Option<ValueType>,
        registers: Vec<ValueType>,
        code: Vec<BytecodeInstruction>,
    ) -> BytecodeFunction {
        let mut function =
            BytecodeFunction::new(name, params, result, registers, code);
        function.push_always_scope(polyasm::AlwaysScope::new(
            polyasm::AlwaysScopeKind::Function,
            u32::MAX,
            u32::MAX,
            polyasm::ALWAYS_CAPABILITY_MASK,
        ));
        let starts = polyasm::always_block_starts(&function)
            .expect("test fixture must have representable block starts");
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
                                polyasm::Opcode::Branch
                                    | polyasm::Opcode::BranchIf
                                    | polyasm::Opcode::PortableFallback
                                    | polyasm::Opcode::Return
                                    | polyasm::Opcode::Trap
                            )
                        }),
                );
            for pc in start..body_end {
                function.push_always_scope(polyasm::AlwaysScope::new(
                    polyasm::AlwaysScopeKind::Statement,
                    block as u32,
                    pc - start,
                    polyasm::ALWAYS_CAPABILITY_MASK,
                ));
            }
        }
        function
    }

    fn fixed_memory_hostcall_module() -> Module {
        let mut module = Module::new(1);
        module.push_function(explicit_bytecode_function(
            "fixed_memory_hostcalls",
            vec![],
            None,
            vec![ValueType::U64; 5],
            vec![
                BytecodeInstruction::constant(ValueType::U64, 0, 0),
                BytecodeInstruction::constant(
                    ValueType::U64,
                    1,
                    u64::from_le_bytes(*MESSAGE) as i64,
                ),
                BytecodeInstruction::store(
                    ByteOrder::Little,
                    ValueType::U64,
                    0,
                    1,
                    0,
                ),
                BytecodeInstruction::constant(ValueType::U64, 0, 1),
                BytecodeInstruction::constant(ValueType::U64, 1, 0),
                BytecodeInstruction::constant(ValueType::U64, 2, 0),
                BytecodeInstruction::constant(
                    ValueType::U64,
                    3,
                    MESSAGE.len() as i64,
                ),
                BytecodeInstruction::syscall(4, 0, Syscall::EdmaWrite),
                BytecodeInstruction::constant(ValueType::U64, 0, 1),
                BytecodeInstruction::constant(ValueType::U64, 1, 0),
                BytecodeInstruction::constant(ValueType::U64, 2, 32),
                BytecodeInstruction::constant(
                    ValueType::U64,
                    3,
                    MESSAGE.len() as i64,
                ),
                BytecodeInstruction::syscall(4, 0, Syscall::EdmaRead),
                BytecodeInstruction::constant(ValueType::U64, 0, 1),
                BytecodeInstruction::constant(ValueType::U64, 1, 32),
                BytecodeInstruction::constant(
                    ValueType::U64,
                    2,
                    MESSAGE.len() as i64,
                ),
                BytecodeInstruction::syscall(3, 0, Syscall::EpipeSend),
                BytecodeInstruction::return_void(),
            ],
        ));
        module
    }

    #[test]
    fn preparation_rejects_only_candidate_specific_user_errors() {
        for kind in [
            ErrorKind::OpenEbpfRegion,
            ErrorKind::UnsupportedEbpfAbiType,
            ErrorKind::UnsupportedEbpfArity,
            ErrorKind::UnsupportedInstruction,
        ] {
            assert!(candidate_rejection(kind));
        }
        for kind in [
            ErrorKind::InvalidModule,
            ErrorKind::MemoryUnavailable,
            ErrorKind::NumericOverflow,
        ] {
            assert!(!candidate_rejection(kind));
        }
    }

    #[test]
    fn executes_an_actual_partition_signature_through_user_ebpf_registers() {
        let mut module = Module::new(1);
        module.push_function(explicit_bytecode_function(
            "sum",
            vec![ValueType::U64, ValueType::U64],
            Some(ValueType::U64),
            vec![ValueType::U64; 3],
            vec![
                BytecodeInstruction::binary(
                    polyasm::Opcode::Add,
                    ValueType::U64,
                    2,
                    0,
                    1,
                ),
                BytecodeInstruction::return_(ValueType::U64, 2),
            ],
        ));
        let mut executor = HybridExecutor::new_user_ebpf(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
        )
        .unwrap();

        assert!(!executor.placement_evidence().optimal);
        assert!(executor.placement_evidence().paper.is_none());
        assert_eq!(
            executor.placement_evidence().proof,
            GlobalPlacementProof::ForcedExecution,
        );

        assert_eq!(
            executor
                .invoke_entry(&[crate::Value::u64(19), crate::Value::u64(23)]),
            Ok(vec![crate::Value::u64(42)])
        );
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.last_stats().fallback_regions, 0);
        assert!(executor.preparations().iter().any(|preparation| {
            preparation.ready
                && preparation.scope == Some(ExecutionScope::UserSpace)
                && preparation.target == polyasm_compiler::Target::Ebpf
        }));
        assert!(executor.region_executions().iter().any(|execution| {
            execution.prepared
                && execution.offload_attempted
                && execution.offload_completed
                && !execution.fallback_completed
                && execution.scope == Some(ExecutionScope::UserSpace)
                && execution.target == polyasm_compiler::Target::Ebpf
        }));
        assert_eq!(executor.region_executor().cached_programs(), 1);
        assert_eq!(
            executor.region_executor().cache[0]
                .function
                .signature
                .params,
            vec![GraphValueType::U64, GraphValueType::U64]
        );
        assert_eq!(
            executor.region_executor().cache[0]
                .function
                .signature
                .returns,
            vec![GraphValueType::U64]
        );
    }

    #[test]
    fn canonical_boolean_u32_parameter_survives_user_ebpf_roundtrip() {
        let mut module = Module::new(1);
        module.push_function(explicit_bytecode_function(
            "boolean",
            vec![ValueType::U32],
            Some(ValueType::U32),
            vec![ValueType::U32; 2],
            vec![
                BytecodeInstruction::unary(
                    polyasm::Opcode::Move,
                    ValueType::U32,
                    1,
                    0,
                ),
                BytecodeInstruction::return_(ValueType::U32, 1),
            ],
        ));
        let mut executor = HybridExecutor::new_user_ebpf(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
        )
        .unwrap();

        assert_eq!(
            executor.invoke_entry(&[crate::Value::u32(1)]),
            Ok(vec![crate::Value::u32(1)])
        );
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.last_stats().fallback_regions, 0);
    }

    #[test]
    fn signed_i32_parameter_is_restored_from_canonical_register_bits() {
        let mut module = Module::new(1);
        module.push_function(explicit_bytecode_function(
            "signed",
            vec![ValueType::I32],
            Some(ValueType::I32),
            vec![ValueType::I32; 2],
            vec![
                BytecodeInstruction::unary(
                    polyasm::Opcode::Move,
                    ValueType::I32,
                    1,
                    0,
                ),
                BytecodeInstruction::return_(ValueType::I32, 1),
            ],
        ));
        let mut executor = HybridExecutor::new_user_ebpf(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
        )
        .unwrap();

        assert_eq!(
            executor.invoke_entry(&[crate::Value::i32(-7)]),
            Ok(vec![crate::Value::i32(-7)])
        );
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.last_stats().fallback_regions, 0);
    }

    #[test]
    fn executes_fixed_memory_hostcalls_as_user_ebpf() {
        let module = fixed_memory_hostcall_module();
        let memory = LinearMemory::new(1).unwrap();
        let host = LoopbackHost::new(1, 1, crate::PAGE_SIZE).unwrap();
        let mut executor =
            HybridExecutor::new_user_ebpf(&module, memory, host).unwrap();

        assert_eq!(executor.invoke_entry(&[]), Ok(vec![]));
        assert_eq!(executor.host_mut().output(), MESSAGE);
        assert_eq!(
            &executor.memory().as_slice()[32..32 + MESSAGE.len()],
            MESSAGE
        );
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.last_stats().fallback_regions, 0);
        assert_eq!(executor.last_stats().rollback_snapshots, 0);
        assert_eq!(executor.last_stats().rollback_snapshot_bytes, 0);
        assert_eq!(executor.region_executor().cached_programs(), 1);
        assert_eq!(executor.region_executor().emission_count(), 1);
        assert!(executor.region_executor().cache[0].static_guest_memory);
        assert_eq!(
            executor.region_executor().cache[0].memory_len,
            crate::PAGE_SIZE
        );
    }

    #[derive(Default)]
    struct CommitThenOverreport {
        calls: u64,
    }

    impl DirectTransfer for CommitThenOverreport {
        fn transfer(
            &mut self,
            request: SyscallRequest,
            _descriptor: TransferDescriptor,
            _memory: SyscallBuffer<'_>,
            _function: u32,
            _pc: u32,
        ) -> crate::Result<u64> {
            self.calls = self.calls.saturating_add(1);
            Ok(request.len() as u64 + 1)
        }
    }

    #[test]
    fn failed_side_effecting_region_never_repeats_the_syscall_in_wasm() {
        let mut module = Module::new(1);
        module.push_function(explicit_bytecode_function(
            "send_once",
            vec![],
            Some(ValueType::U64),
            vec![ValueType::U64; 4],
            vec![
                BytecodeInstruction::constant(ValueType::U64, 0, 1),
                BytecodeInstruction::constant(ValueType::U64, 1, 0),
                BytecodeInstruction::constant(ValueType::U64, 2, 1),
                BytecodeInstruction::syscall(3, 0, Syscall::EpipeSend),
                BytecodeInstruction::return_(ValueType::U64, 3),
            ],
        ));
        let mut executor = HybridExecutor::new_user_ebpf(
            &module,
            LinearMemory::new(1).unwrap(),
            DirectHost::new(CommitThenOverreport::default()),
        )
        .unwrap();

        assert_eq!(
            executor.invoke_entry(&[]).unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        assert_eq!(executor.host_mut().provider().calls, 1);
        assert_eq!(executor.last_stats().offload_attempts, 1);
        assert_eq!(executor.last_stats().fallback_regions, 0);
        assert_eq!(executor.last_stats().rollback_snapshots, 0);
        assert_eq!(executor.last_stats().rollback_snapshot_bytes, 0);
    }

    #[test]
    fn kernel_scope_never_enters_the_userspace_machine_when_unavailable() {
        let mut module = Module::new(1);
        module.push_function(explicit_bytecode_function(
            "multiply",
            vec![],
            Some(ValueType::U64),
            vec![ValueType::U64; 3],
            vec![
                BytecodeInstruction::constant(ValueType::U64, 0, 6),
                BytecodeInstruction::constant(ValueType::U64, 1, 7),
                BytecodeInstruction::binary(
                    polyasm::Opcode::Mul,
                    ValueType::U64,
                    2,
                    0,
                    1,
                ),
                BytecodeInstruction::return_(ValueType::U64, 2),
            ],
        ));
        let mut executor = HybridExecutor::new_user_ebpf(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
        )
        .unwrap();
        let kernel_selected = executor.preparations().iter().any(|prepared| {
            prepared.activation.lane == ExecutionLane::EbpfKernel
        });
        if EbpfUserSpaceExecutor::kernel_loader_fingerprint().is_none() {
            assert!(
                !kernel_selected,
                "an unavailable kernel loader must not become ready through None == None",
            );
        }
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![crate::Value::u64(42)]));
        if kernel_selected {
            assert_eq!(executor.last_stats().offloaded_regions, 1);
            assert_eq!(executor.last_stats().fallback_regions, 0);
            assert_eq!(executor.region_executor().cached_programs(), 0);
            assert_eq!(executor.region_executor().emission_count(), 0);
            assert_eq!(executor.region_executor().kernel_execution_count(), 1);
        } else {
            assert!(executor.candidate_availability().iter().any(
                |candidate| {
                    candidate.activation.lane == ExecutionLane::EbpfKernel
                        && !candidate.available
                        && candidate.reason
                            == CandidateAvailabilityReason::PrepareRejected
                }
            ));
            assert_eq!(executor.region_executor().kernel_execution_count(), 0);
            assert!(executor.region_executions().iter().all(|execution| {
                execution.scope != Some(ExecutionScope::LinuxKernel)
            }));
        }
    }

    #[test]
    fn writes_host_syscall_results_to_the_encoded_destination() {
        let mut function = Function::new(
            "result",
            Signature {
                params: vec![],
                returns: vec![GraphValueType::U64],
            },
        );
        function.registers.extend([GraphValueType::U64; 4]);
        function.blocks.push(BasicBlock::new(
            vec![
                Instruction::Const {
                    dst: 0,
                    value: Immediate::U64(1),
                },
                Instruction::Const {
                    dst: 1,
                    value: Immediate::U64(0),
                },
                Instruction::Const {
                    dst: 2,
                    value: Immediate::U64(3),
                },
                Instruction::Syscall {
                    number: Syscall::EpipeSend as u16,
                    args: vec![0, 1, 2],
                    results: vec![3],
                },
            ],
            Terminator::Return(vec![3]),
        ));
        let code = UserEbpfEmitter.emit(&function).unwrap();
        let mut memory = LinearMemory::new(1).unwrap();
        memory.as_mut_slice()[..3].copy_from_slice(b"bpf");
        let mut host = LoopbackHost::new(1, 1, 8).unwrap();
        let result = Machine::new(
            &code,
            RegionContext {
                function: 0,
                host: &mut host,
                memory: &mut memory,
            },
            0,
        )
        .unwrap()
        .run();
        assert_eq!(result, Ok(3));
        assert_eq!(host.output(), b"bpf");
    }

    #[test]
    fn rejects_out_of_bounds_user_helper_memory() {
        let mut code = vec![];
        for instruction in [
            EbpfInstruction {
                code: 0xb7,
                dst: 0,
                src: 0,
                offset: 0,
                immediate: -1,
            },
            EbpfInstruction {
                code: 0xb7,
                dst: 1,
                src: 0,
                offset: 0,
                immediate: 7,
            },
            EbpfInstruction {
                code: 0x85,
                dst: 0,
                src: 1,
                offset: 8,
                immediate: USER_EBPF_STORE_HELPER,
            },
            EbpfInstruction {
                code: 0x95,
                dst: 0,
                src: 0,
                offset: 0,
                immediate: 0,
            },
        ] {
            instruction.encode(&mut code);
        }
        let mut memory = LinearMemory::new(1).unwrap();
        let mut host = UnsupportedHost;
        let error = Machine::new(
            &code,
            RegionContext {
                function: 0,
                host: &mut host,
                memory: &mut memory,
            },
            0,
        )
        .unwrap()
        .run()
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::MemoryOutOfBounds);
    }

    #[test]
    fn compiler_proof_removes_repeated_user_memory_guards() {
        let mut function = Function::new(
            "fixed_load",
            Signature {
                params: vec![],
                returns: vec![GraphValueType::U64],
            },
        );
        function.registers.push(GraphValueType::U64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Load {
                order: polyasm::ByteOrder::Little,
                ty: GraphValueType::U64,
                width: MemoryWidth::U64,
                dst: 0,
                address: MemoryAddress::Fixed(8),
            }],
            Terminator::Return(vec![0]),
        ));
        let code = UserEbpfEmitter.emit_with_memory(&function, 1).unwrap();

        let mut checked_memory = LinearMemory::new(1).unwrap();
        checked_memory.as_mut_slice()[8..16]
            .copy_from_slice(&42_u64.to_le_bytes());
        let mut checked_host = UnsupportedHost;
        let checked = Machine::new(
            &code,
            RegionContext {
                function: 0,
                host: &mut checked_host,
                memory: &mut checked_memory,
            },
            0,
        )
        .unwrap()
        .run_observed()
        .unwrap();

        let mut verified_memory = LinearMemory::new(1).unwrap();
        verified_memory.as_mut_slice()[8..16]
            .copy_from_slice(&42_u64.to_le_bytes());
        let mut verified_host = UnsupportedHost;
        let verified = Machine::verified(
            &code,
            RegionContext {
                function: 0,
                host: &mut verified_host,
                memory: &mut verified_memory,
            },
            0,
            crate::PAGE_SIZE,
        )
        .unwrap()
        .run_observed()
        .unwrap();

        assert_eq!(checked, (42, 1));
        assert_eq!(verified, (42, 0));
    }

    #[test]
    fn user_ebpf_preserves_big_endian_stack_load_store_and_atomic() {
        let mut function = Function::new(
            "big_endian_stack",
            Signature {
                params: vec![],
                returns: vec![GraphValueType::U32],
            },
        );
        function.registers.extend([GraphValueType::U32; 4]);
        function.blocks.push(BasicBlock::new(
            vec![
                Instruction::Const {
                    dst: 0,
                    value: Immediate::U32(0x0102_0304),
                },
                Instruction::Store {
                    order: polyasm::ByteOrder::Big,
                    width: MemoryWidth::U32,
                    address: MemoryAddress::Stack(-4),
                    src: 0,
                },
                Instruction::Const {
                    dst: 1,
                    value: Immediate::U32(1),
                },
                Instruction::Atomic {
                    order: polyasm::ByteOrder::Big,
                    operator: AtomicOperator::Add,
                    width: MemoryWidth::U32,
                    dst: 2,
                    address: MemoryAddress::Stack(-4),
                    src: 1,
                    expected: None,
                },
                Instruction::Load {
                    order: polyasm::ByteOrder::Big,
                    ty: GraphValueType::U32,
                    width: MemoryWidth::U32,
                    dst: 3,
                    address: MemoryAddress::Stack(-4),
                },
            ],
            Terminator::Return(vec![3]),
        ));
        let code = UserEbpfEmitter.emit(&function).unwrap();
        let mut memory = LinearMemory::new(1).unwrap();
        let mut host = UnsupportedHost;
        let result = Machine::new(
            &code,
            RegionContext {
                function: 0,
                host: &mut host,
                memory: &mut memory,
            },
            0,
        )
        .unwrap()
        .run();

        assert_eq!(result, Ok(0x0102_0305));
    }

    #[test]
    fn user_ebpf_runs_atomic_load_and_store_on_both_byte_orders() {
        for order in [polyasm::ByteOrder::Little, polyasm::ByteOrder::Big] {
            let mut function = Function::new(
                "atomic_load_store",
                Signature {
                    params: vec![],
                    returns: vec![GraphValueType::U32],
                },
            );
            function.registers.extend([GraphValueType::U32; 2]);
            function.blocks.push(BasicBlock::new(
                vec![
                    Instruction::Const {
                        dst: 0,
                        value: Immediate::U32(0x0102_0304),
                    },
                    // eBPF owns no atomic load or store encoding, so both
                    // lower to the naturally aligned word access the kernel
                    // verifier admits; the pair must still round-trip.
                    Instruction::Atomic {
                        order,
                        operator: AtomicOperator::Store,
                        width: MemoryWidth::U32,
                        dst: polyasm::UNUSED_REGISTER,
                        address: MemoryAddress::Stack(-4),
                        src: 0,
                        expected: None,
                    },
                    Instruction::Atomic {
                        order,
                        operator: AtomicOperator::Load,
                        width: MemoryWidth::U32,
                        dst: 1,
                        address: MemoryAddress::Stack(-4),
                        src: polyasm::UNUSED_REGISTER,
                        expected: None,
                    },
                ],
                Terminator::Return(vec![1]),
            ));
            let code = UserEbpfEmitter.emit(&function).unwrap();
            let mut memory = LinearMemory::new(1).unwrap();
            let mut host = UnsupportedHost;
            let result = Machine::new(
                &code,
                RegionContext {
                    function: 0,
                    host: &mut host,
                    memory: &mut memory,
                },
                0,
            )
            .unwrap()
            .run();

            assert_eq!(result, Ok(0x0102_0304), "{order:?}");
        }
    }

    #[test]
    fn verified_user_memory_rejects_a_different_fixed_mapping() {
        let code = [
            0xb7, 0x00, 0, 0, 42, 0, 0, 0, // mov r0, 42
            0x95, 0, 0, 0, 0, 0, 0, 0, // exit
        ];
        let mut memory = LinearMemory::new(1).unwrap();
        let mut host = UnsupportedHost;
        let error = Machine::verified(
            &code,
            RegionContext {
                function: 0,
                host: &mut host,
                memory: &mut memory,
            },
            0,
            crate::PAGE_SIZE * 2,
        )
        .err()
        .unwrap();
        assert_eq!(error.kind(), ErrorKind::MemoryUnavailable);
    }
}

#[cfg(test)]
mod conformance;
