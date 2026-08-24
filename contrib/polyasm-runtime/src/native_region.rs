extern crate alloc;

use alloc::{string::String, vec, vec::Vec};
use core::{fmt, ptr};

use polyasm_compiler::{
    ActivationIdentity, AnalysisHints, CandidateAvailabilityReason,
    cost::{
        Cost, CostModel, ExecutionCost, PaperIndis2026, TargetCost,
        TransferCost, Workload,
    },
    environment::PlacementEnvironment,
    graph::{
        Function, Instruction as GraphInstruction, ValueType as GraphValueType,
    },
    native::NativeAotCompiler,
    target::{NativeArchitecture, Target},
};
use wasm_direct_core::buf::{Buf, BufMut};

use crate::{
    error::{Error, ErrorKind, Result},
    hybrid::{
        ExecutionScope, HybridExecutor, RegionContext, RegionExecutor,
        RegionFailurePolicy,
    },
    jit::{invoke_u64, invoke_void},
    memory::{self, DefaultMemory},
    syscall::{Host, UnsupportedHost},
    value::Value,
    virtual_memory::{ExecutableMemory, VirtualMemory},
};

/// A Cranelift/W^X executor for ABI-safe local native regions.
pub struct NativeRegionExecutor {
    cache: Vec<CachedRegion>,
    compile_count: u64,
    retained: Option<Vec<CacheKey>>,
    transaction: Option<NativeCacheCheckpoint>,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct NativeCacheCheckpoint {
    compile_count: u64,
    regions: usize,
}

struct CachedRegion {
    clif: String,
    code: ExecutableMemory,
    hidden_guest_memory: bool,
    key: CacheKey,
}

#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NativeCacheSnapshot {
    clif: String,
    code: Vec<u8>,
    hidden_guest_memory: bool,
    key: CacheKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CacheKey {
    activation: ActivationIdentity,
    architecture: NativeArchitecture,
    block: u32,
    /// The exact graph identity from which deterministic CLIF is derived.
    function: Function,
    memory_pages: u32,
}

impl NativeRegionExecutor {
    /// Creates an empty native-code cache.
    #[inline]
    pub const fn new() -> Self {
        Self {
            cache: Vec::new(),
            compile_count: 0,
            retained: None,
            transaction: None,
        }
    }

    /// Returns successful Cranelift compilations performed by this executor.
    #[inline]
    pub const fn compile_count(&self) -> u64 {
        self.compile_count
    }

    /// Returns the number of distinct cached graph regions.
    #[inline]
    pub fn cached_regions(&self) -> usize {
        self.cache.len()
    }

    #[cfg(test)]
    pub(crate) fn cache_snapshot(&self) -> Vec<NativeCacheSnapshot> {
        self.cache
            .iter()
            .map(|cached| {
                // SAFETY: an executable mapping remains readable for its
                // complete requested length while it is owned by `cached`.
                let code = unsafe {
                    core::slice::from_raw_parts(
                        cached.code.as_ptr().cast::<u8>(),
                        cached.code.len(),
                    )
                }
                .to_vec();
                NativeCacheSnapshot {
                    clif: cached.clif.clone(),
                    code,
                    hidden_guest_memory: cached.hidden_guest_memory,
                    key: cached.key.clone(),
                }
            })
            .collect()
    }

    /// Returns the canonical CLIF retained for a cached region.
    pub fn cached_clif(
        &self,
        architecture: NativeArchitecture,
        block: u32,
    ) -> Option<&str> {
        self.cache
            .iter()
            .find(|cached| {
                cached.key.architecture == architecture
                    && cached.key.block == block
            })
            .map(|cached| cached.clif.as_str())
    }

    /// Captures the append-only preparation state for atomic plan updates.
    #[inline]
    pub(crate) const fn cache_checkpoint(&self) -> NativeCacheCheckpoint {
        NativeCacheCheckpoint {
            compile_count: self.compile_count,
            regions: self.cache.len(),
        }
    }

    /// Discards only regions appended after an exact checkpoint.
    pub(crate) fn rollback_cache(
        &mut self,
        checkpoint: NativeCacheCheckpoint,
    ) -> Result<()> {
        if checkpoint.regions > self.cache.len()
            || checkpoint.compile_count > self.compile_count
        {
            return Err(Error::new(
                ErrorKind::InvalidModule,
                u32::MAX,
                u32::MAX,
            ));
        }
        self.cache.truncate(checkpoint.regions);
        self.compile_count = checkpoint.compile_count;
        Ok(())
    }

    pub(crate) fn compile(
        &mut self,
        region: &polyasm_compiler::Region,
        architecture: NativeArchitecture,
        memory_pages: u32,
    ) -> Result<usize> {
        let key = CacheKey {
            activation: region.placement().activation.clone(),
            architecture,
            block: region.block(),
            function: region.function().clone(),
            memory_pages,
        };
        if let Some(index) =
            self.cache.iter().position(|cached| cached.key == key)
        {
            return Ok(index);
        }
        let artifact = NativeAotCompiler::new()
            .with_memory_pages(memory_pages)
            .compile(region.function(), architecture)
            .map_err(|_| {
                Error::new(
                    ErrorKind::UnsupportedInstruction,
                    u32::MAX,
                    region.block(),
                )
            })?;
        let mut code =
            VirtualMemory::anonymous(artifact.code.len()).map_err(|_| {
                Error::new(
                    ErrorKind::MemoryUnavailable,
                    u32::MAX,
                    region.block(),
                )
            })?;
        // SAFETY: `code` owns a writable region at least as large as the
        // source.
        unsafe {
            ptr::copy_nonoverlapping(
                artifact.code.as_ptr(),
                code.as_mut_ptr().cast(),
                artifact.code.len(),
            )
        };
        let code = code.into_executable().map_err(|_| {
            Error::new(ErrorKind::Trap, u32::MAX, region.block())
        })?;
        self.cache.push(CachedRegion {
            clif: artifact.clif,
            code,
            hidden_guest_memory: artifact.hidden_guest_memory,
            key,
        });
        self.compile_count = self.compile_count.saturating_add(1);
        Ok(self.cache.len() - 1)
    }
}

impl HybridExecutor<UnsupportedHost, DefaultMemory, NativeRegionExecutor> {
    /// Plans the current host with the default paper cost equation.
    #[inline]
    pub fn new_native(module: &polyasm::Module) -> Result<Self> {
        Self::new_native_with_cost(module, &PaperIndis2026)
    }

    /// Plans current-host Cranelift regions with a selected cost equation.
    pub fn new_native_with_cost<C>(
        module: &polyasm::Module,
        cost: &C,
    ) -> Result<Self>
    where
        C: Cost + ?Sized,
    {
        Self::new_native_with_host_and_cost(module, UnsupportedHost, cost)
    }
}

impl<H> HybridExecutor<H, DefaultMemory, NativeRegionExecutor>
where
    H: Host,
{
    /// Plans current-host Cranelift regions with an explicit syscall host.
    pub fn new_native_with_host_and_cost<C>(
        module: &polyasm::Module,
        host: H,
        cost: &C,
    ) -> Result<Self>
    where
        C: Cost + ?Sized,
    {
        let architecture = NativeArchitecture::current().ok_or_else(|| {
            Error::new(ErrorKind::UnsupportedInstruction, u32::MAX, u32::MAX)
        })?;
        let model = native_cost_model(architecture)?;
        let memory = memory::default_memory(module.memory_pages())?;
        let mut executor = Self::with_parts_and_cost(
            module,
            memory,
            host,
            NativeRegionExecutor::new(),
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

impl Default for NativeRegionExecutor {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for NativeRegionExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeRegionExecutor")
            .field("cached_regions", &self.cache.len())
            .field("compile_count", &self.compile_count)
            .finish()
    }
}

impl RegionExecutor for NativeRegionExecutor {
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
            self.cache.retain(|cached| retained.contains(&cached.key));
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
            self.cache
                .iter()
                .filter(|cached| {
                    regions.iter().any(|region| {
                        cached.key.activation == region.placement().activation
                            && cached.key.block == region.block()
                            && cached.key.function == *region.function()
                    })
                })
                .map(|cached| cached.key.clone())
                .collect(),
        );
        Ok(())
    }

    fn probe_candidate(
        &self,
        scope: ExecutionScope,
        region: &polyasm_compiler::Region,
    ) -> CandidateAvailabilityReason {
        match region.placement().target {
            Target::Wasm => CandidateAvailabilityReason::InternalWasm,
            Target::Native(architecture)
                if scope == ExecutionScope::Native
                    && NativeArchitecture::current() == Some(architecture)
                    && abi_admits(region.function()) =>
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
        let Target::Native(architecture) = region.placement().target else {
            return Ok(false);
        };
        if scope != ExecutionScope::Native
            || NativeArchitecture::current() != Some(architecture)
            || !abi_admits(region.function())
        {
            return Ok(false);
        }
        match self.compile(region, architecture, memory_pages) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == ErrorKind::UnsupportedInstruction => {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    fn failure_policy(
        &self,
        scope: ExecutionScope,
        region: &polyasm_compiler::Region,
    ) -> RegionFailurePolicy {
        if scope == ExecutionScope::Native
            && matches!(region.placement().target, Target::Native(_))
        {
            RegionFailurePolicy::for_function(region.function())
        } else {
            RegionFailurePolicy::Fallback
        }
    }

    fn invoke(
        &mut self,
        scope: ExecutionScope,
        region: &polyasm_compiler::Region,
        inputs: &[Value],
        context: RegionContext<'_>,
    ) -> Result<Vec<Value>> {
        let Target::Native(architecture) = region.placement().target else {
            return unsupported(region.block());
        };
        if scope != ExecutionScope::Native
            || NativeArchitecture::current() != Some(architecture)
        {
            return unsupported(region.block());
        }
        let function = region.function();
        if !abi_admits(function)
            || inputs.len() != function.signature.params.len()
        {
            return unsupported(region.block());
        }
        let memory_pages = (context.memory.len() / crate::PAGE_SIZE) as u32;
        let cached = self.compile(region, architecture, memory_pages)?;
        let cached = &self.cache[cached];
        let values = native_arguments(
            cached.hidden_guest_memory,
            inputs,
            context.memory.as_slice().as_ptr() as usize,
            region.block(),
        )?;
        match function.signature.returns.as_slice() {
            [] => {
                // SAFETY: admission above proves the void-result platform ABI
                // and all-u64 parameter arity.
                unsafe { invoke_void(cached.code.as_ptr().cast(), &values) };
                Ok(Vec::new())
            }
            [result] => {
                // SAFETY: admission above proves the u64-result platform ABI
                // and all-u64 parameter arity.
                let value =
                    unsafe { invoke_u64(cached.code.as_ptr().cast(), &values) };
                Ok(vec![Value::from_bits(
                    crate::wasm::value_type(*result),
                    value,
                )])
            }
            _ => unsupported(region.block()),
        }
    }
}

/// Admits all-`u64` parameters and either no result or one `u64` result.
///
/// `invoke` passes every operand through one fixed arity table, so a region
/// outside that shape can never complete natively. Availability answers with
/// the same predicate, because a lane offered for a region it cannot enter is
/// selected as an exhaustive optimum that only ever falls back.
fn abi_admits(function: &Function) -> bool {
    function.signature.params.len() + usize::from(uses_guest_memory(function))
        <= 8
        && function.signature.returns.len() <= 1
        && function
            .signature
            .params
            .iter()
            .chain(&function.signature.returns)
            .all(|ty| matches!(ty, GraphValueType::I64 | GraphValueType::U64))
}

fn uses_guest_memory(function: &Function) -> bool {
    function.blocks.iter().any(|block| {
        block.instructions.iter().any(|instruction| {
            matches!(
                instruction,
                GraphInstruction::Atomic { .. }
                    | GraphInstruction::Load { .. }
                    | GraphInstruction::Store { .. }
            )
        })
    })
}

fn unsupported(block: u32) -> Result<Vec<Value>> {
    Err(Error::new(
        ErrorKind::UnsupportedInstruction,
        u32::MAX,
        block,
    ))
}

fn native_cost_model(architecture: NativeArchitecture) -> Result<CostModel> {
    let invalid = Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX);
    let mut model =
        CostModel::new(target_cost(Target::Wasm, 0, 0)).map_err(|_| invalid)?;
    model.insert(target_cost(Target::Native(architecture), 0, 0));
    Ok(model)
}

fn target_cost(target: Target, setup_ns: u64, ns_per_query: u64) -> TargetCost {
    TargetCost {
        target,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns,
            ns_per_query,
        },
    }
}

fn native_arguments(
    hidden_guest_memory: bool,
    inputs: &[Value],
    memory_base: usize,
    block: u32,
) -> Result<Vec<u64>> {
    let mut values =
        inputs.iter().map(|value| value.bits()).collect::<Vec<_>>();
    if hidden_guest_memory {
        if values.len() == 8 {
            return Err(Error::new(
                ErrorKind::UnsupportedInstruction,
                u32::MAX,
                block,
            ));
        }
        values.insert(0, memory_base as u64);
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use polyasm::{
        ALWAYS_CAPABILITY_MASK, AlwaysScope, AlwaysScopeKind, Function,
        Instruction, Module, Opcode, ValueType,
    };
    use polyasm_compiler::{
        AnalysisHints, GlobalPlacementProof,
        cost::{
            CostModel, ExecutionCost, SteadyState, TargetCost, TransferCost,
            Workload,
        },
        environment::PlacementEnvironment,
        lower_module,
        target::{NativeArchitecture, Target},
    };

    use super::{NativeRegionExecutor, abi_admits, native_arguments};
    use crate::{
        GuestMemory, HybridExecutor, LinearMemory, UnsupportedHost, Value,
    };

    fn explicit_function(
        name: &str,
        params: Vec<ValueType>,
        result: Option<ValueType>,
        registers: Vec<ValueType>,
        code: Vec<Instruction>,
    ) -> Function {
        let mut function = Function::new(name, params, result, registers, code);
        function.push_always_scope(AlwaysScope::new(
            AlwaysScopeKind::Function,
            u32::MAX,
            u32::MAX,
            ALWAYS_CAPABILITY_MASK,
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
        function
    }

    #[test]
    fn executes_a_planned_native_region() {
        let Some(architecture) = NativeArchitecture::current() else {
            return;
        };
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "native",
            vec![],
            Some(ValueType::I64),
            vec![ValueType::I64],
            vec![
                Instruction::constant(ValueType::I64, 0, 42),
                Instruction::return_(ValueType::I64, 0),
            ],
        ));
        let mut costs = CostModel::new(cost(Target::Wasm, 100)).unwrap();
        costs.insert(cost(Target::Native(architecture), 1));
        let mut executor = HybridExecutor::with_parts(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
            NativeRegionExecutor::new(),
            &costs,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
        )
        .unwrap();
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.last_stats().rollback_snapshots, 0);
        assert_eq!(executor.last_stats().rollback_snapshot_bytes, 0);
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
        assert_eq!(executor.region_executor().compile_count(), 1);
        assert_eq!(executor.region_executor().cached_regions(), 1);
        assert!(
            executor
                .region_executor()
                .cached_clif(architecture, 0)
                .is_some_and(|clif| clif.contains("function"))
        );
    }

    #[test]
    fn executes_a_planned_void_native_region() {
        let Some(architecture) = NativeArchitecture::current() else {
            return;
        };
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "native_void",
            vec![ValueType::U64],
            None,
            vec![ValueType::U64, ValueType::F32, ValueType::U64],
            vec![
                Instruction::constant(ValueType::F32, 1, 0x3f80_0000),
                Instruction::binary(
                    polyasm::Opcode::Add,
                    ValueType::U64,
                    2,
                    0,
                    0,
                ),
                Instruction::return_void(),
            ],
        ));
        let mut costs = CostModel::new(cost(Target::Wasm, 100)).unwrap();
        costs.insert(cost(Target::Native(architecture), 1));
        let mut executor = HybridExecutor::with_parts(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
            NativeRegionExecutor::new(),
            &costs,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
        )
        .unwrap();

        assert_eq!(executor.invoke_entry(&[Value::u64(21)]), Ok(vec![]));
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.region_executor().compile_count(), 1);
    }

    #[test]
    fn explicit_native_execution_is_not_reported_as_a_cost_optimum() {
        let _memory = crate::memory::lock_default_memory();
        if NativeArchitecture::current().is_none() {
            return;
        }
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "native",
            vec![],
            Some(ValueType::I64),
            vec![ValueType::I64],
            vec![
                Instruction::constant(ValueType::I64, 0, 42),
                Instruction::return_(ValueType::I64, 0),
            ],
        ));
        {
            let mut executor = HybridExecutor::new_native(&module).unwrap();
            assert!(!executor.placement_evidence().optimal);
            assert!(executor.placement_evidence().paper.is_none());
            assert_eq!(
                executor.placement_evidence().proof,
                GlobalPlacementProof::ForcedExecution,
            );
            assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
            assert_eq!(executor.last_stats().offloaded_regions, 1);
            assert_eq!(executor.region_executor().compile_count(), 1);
        }
        {
            let mut executor =
                HybridExecutor::new_native_with_cost(&module, &SteadyState)
                    .unwrap();
            assert!(!executor.placement_evidence().optimal);
            assert_eq!(
                executor.placement_evidence().proof,
                GlobalPlacementProof::ForcedExecution,
            );
            assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
            assert_eq!(executor.last_stats().offloaded_regions, 1);
            assert_eq!(executor.region_executor().compile_count(), 1);
        }

        let mut fallback = Module::new(1);
        fallback.push_function(explicit_function(
            "fallback",
            vec![],
            None,
            vec![],
            vec![Instruction::return_void()],
        ));
        let mut executor =
            HybridExecutor::new_native_with_cost(&fallback, &SteadyState)
                .unwrap();
        assert_eq!(executor.invoke_entry(&[]), Ok(vec![]));
        assert_eq!(executor.last_stats().control_dispatches, 1);
        assert_eq!(executor.last_stats().offload_attempts, 0);
        assert_eq!(executor.last_stats().offloaded_regions, 0);
        assert_eq!(executor.last_stats().fallback_regions, 0);
    }

    #[test]
    fn offloads_statically_bounded_guest_memory_from_linear_memory() {
        let Some(architecture) = NativeArchitecture::current() else {
            return;
        };
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "native_memory",
            vec![],
            Some(ValueType::U64),
            vec![ValueType::U64, ValueType::U64],
            vec![
                Instruction::constant(ValueType::U64, 0, 8),
                Instruction::load(
                    polyasm::ByteOrder::Big,
                    ValueType::U64,
                    1,
                    0,
                    0,
                ),
                Instruction::return_(ValueType::U64, 1),
            ],
        ));
        let mut executor = HybridExecutor::with_parts_and_cost(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
            NativeRegionExecutor::new(),
            &super::native_cost_model(architecture).unwrap(),
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
            &SteadyState,
        )
        .unwrap();
        assert_eq!(executor.preparations().len(), 1);
        assert_eq!(
            executor.preparations()[0].target,
            Target::Native(architecture),
        );
        assert!(executor.preparations()[0].ready);
        executor.memory_mut().as_mut_slice()[8..16]
            .copy_from_slice(&42_u64.to_be_bytes());

        assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::u64(42)]));
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.last_stats().fallback_regions, 0);
    }

    #[test]
    fn prepends_actual_base_and_bounds_the_hidden_guest_memory_abi() {
        let inputs = [Value::u64(7)];
        assert_eq!(native_arguments(true, &inputs, 1, 0), Ok(vec![1, 7]));
        assert_eq!(native_arguments(false, &inputs, 1, 0), Ok(vec![7]));
        assert!(
            native_arguments(
                true,
                &[Value::u64(0); 8],
                crate::LINEAR_MEMORY_BASE,
                0,
            )
            .is_err()
        );
    }

    #[test]
    fn hidden_guest_memory_consumes_one_native_abi_slot() {
        let mut module = Module::new(1);
        module.push_function(explicit_function(
            "eight_memory_parameters",
            vec![ValueType::U64; 8],
            Some(ValueType::U64),
            vec![ValueType::U64; 9],
            vec![
                Instruction::load(
                    polyasm::ByteOrder::Big,
                    ValueType::U64,
                    8,
                    0,
                    0,
                ),
                Instruction::return_(ValueType::U64, 8),
            ],
        ));
        let graph = lower_module(&module).unwrap();

        assert!(!abi_admits(&graph.functions[0]));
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
}
