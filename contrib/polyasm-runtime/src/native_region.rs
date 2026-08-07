extern crate alloc;

use alloc::{string::String, vec, vec::Vec};
use core::{fmt, ptr};

use polyasm_compiler::{
    AnalysisHints,
    cost::{
        Cost, CostModel, ExecutionCost, PaperIndis2026, TargetCost,
        TransferCost, Workload,
    },
    environment::PlacementEnvironment,
    graph::{Function, ValueType},
    native::NativeAotCompiler,
    target::{NativeArchitecture, Target},
};
use wasm_direct_core::{
    buf::{Buf, BufMut},
    vmem::{ExecutableMemory, VirtualMemory},
};

use crate::{
    error::{Error, ErrorKind, Result},
    hybrid::{ExecutionScope, HybridExecutor, RegionContext, RegionExecutor},
    jit::invoke_u64,
    memory::{self, DefaultMemory},
    syscall::{Host, UnsupportedHost},
    value::Value,
};

const NATIVE_SETUP_NS: u64 = 20_000;
const WASM_NS_PER_INSTRUCTION: u64 = 4;

/// A Cranelift/W^X executor for ABI-safe local native regions.
pub struct NativeRegionExecutor {
    cache: Vec<CachedRegion>,
    compile_count: u64,
}

struct CachedRegion {
    clif: String,
    code: ExecutableMemory,
    hidden_guest_memory: bool,
    key: CacheKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CacheKey {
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

    pub(crate) fn compile(
        &mut self,
        region: &polyasm_compiler::Region,
        architecture: NativeArchitecture,
        memory_pages: u32,
    ) -> Result<usize> {
        let key = CacheKey {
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
        let model = native_cost_model(module, architecture)?;
        let memory = memory::default_memory(module.memory_pages())?;
        Self::with_parts_and_cost(
            module,
            memory,
            host,
            NativeRegionExecutor::new(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
            cost,
        )
    }
}

impl Default for NativeRegionExecutor {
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
    fn invalidate(&mut self, regions: &[polyasm_compiler::Region]) {
        self.cache.retain(|cached| {
            !regions.iter().any(|region| {
                cached.key.block == region.block()
                    && cached.key.function == *region.function()
            })
        });
    }

    /// Compilation/admission errors happen before native code is invoked.
    #[inline]
    fn preserves_memory_on_error(&self) -> bool {
        true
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
        if function.signature.params.len() > 8
            || function
                .signature
                .params
                .iter()
                .chain(&function.signature.returns)
                .any(|ty| !matches!(ty, ValueType::I64 | ValueType::U64))
            || function.signature.returns.len() != 1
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
        // SAFETY: admission above proves the all-u64 platform ABI and arity.
        let result =
            unsafe { invoke_u64(cached.code.as_ptr().cast(), &values) };
        Ok(vec![Value::from_bits(
            crate::wasm::value_type(function.signature.returns[0]),
            result,
        )])
    }
}

fn unsupported(block: u32) -> Result<Vec<Value>> {
    Err(Error::new(
        ErrorKind::UnsupportedInstruction,
        u32::MAX,
        block,
    ))
}

fn native_cost_model(
    module: &polyasm::Module,
    architecture: NativeArchitecture,
) -> Result<CostModel> {
    let invalid = Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX);
    let instructions = module
        .functions()
        .iter()
        .try_fold(0_u64, |total, function| {
            let instructions = u64::try_from(function.code().len()).ok()?;
            total.checked_add(instructions)
        })
        .ok_or(invalid)?
        .max(1);
    let wasm = instructions
        .checked_mul(WASM_NS_PER_INSTRUCTION)
        .ok_or(invalid)?;
    let mut model = CostModel::new(target_cost(Target::Wasm, 0, wasm))
        .map_err(|_| invalid)?;
    model.insert(target_cost(
        Target::Native(architecture),
        NATIVE_SETUP_NS,
        instructions,
    ));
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
        if memory_base != crate::LINEAR_MEMORY_BASE || values.len() == 8 {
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
    use alloc::vec;

    use polyasm::{Function, Instruction, Module, ValueType};
    use polyasm_compiler::{
        AnalysisHints,
        cost::{
            CostModel, ExecutionCost, SteadyState, TargetCost, TransferCost,
            Workload,
        },
        environment::PlacementEnvironment,
        target::{NativeArchitecture, Target},
    };

    use super::{NativeRegionExecutor, native_arguments};
    use crate::{
        GuestMemory, HybridExecutor, LinearMemory, UnsupportedHost, Value,
    };

    #[test]
    fn executes_a_planned_native_region() {
        let Some(architecture) = NativeArchitecture::current() else {
            return;
        };
        let mut module = Module::new(1);
        module.push_function(Function::new(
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
    fn selected_cost_controls_native_execution_and_exact_wasm_fallback() {
        let _memory = crate::memory::lock_default_memory();
        if NativeArchitecture::current().is_none() {
            return;
        }
        let mut module = Module::new(1);
        module.push_function(Function::new(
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
            assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
            assert_eq!(executor.last_stats().offload_attempts, 0);
            assert_eq!(executor.last_stats().fallback_regions, 1);
        }
        {
            let mut executor =
                HybridExecutor::new_native_with_cost(&module, &SteadyState)
                    .unwrap();
            assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
            assert_eq!(executor.last_stats().offloaded_regions, 1);
            assert_eq!(executor.region_executor().compile_count(), 1);
        }

        let mut fallback = Module::new(1);
        fallback.push_function(Function::new(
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
        assert_eq!(executor.last_stats().offload_attempts, 1);
        assert_eq!(executor.last_stats().offloaded_regions, 0);
        assert_eq!(executor.last_stats().fallback_regions, 1);
    }

    #[test]
    fn offloads_statically_bounded_guest_memory_with_module_context() {
        let _memory = crate::memory::lock_default_memory();
        if NativeArchitecture::current().is_none() {
            return;
        }
        let mut module = Module::new(1);
        module.push_function(Function::new(
            "native_memory",
            vec![],
            Some(ValueType::U64),
            vec![ValueType::U64, ValueType::U64],
            vec![
                Instruction::constant(ValueType::U64, 0, 8),
                Instruction::load(ValueType::U64, 1, 0, 0),
                Instruction::return_(ValueType::U64, 1),
            ],
        ));
        let mut executor =
            HybridExecutor::new_native_with_cost(&module, &SteadyState)
                .unwrap();
        executor.memory_mut().as_mut_slice()[8..16]
            .copy_from_slice(&42_u64.to_le_bytes());

        assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::u64(42)]));
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.last_stats().fallback_regions, 0);
    }

    #[test]
    fn prepends_and_bounds_the_hidden_guest_memory_abi() {
        let inputs = [Value::u64(7)];
        assert_eq!(
            native_arguments(true, &inputs, crate::LINEAR_MEMORY_BASE, 0),
            Ok(vec![crate::LINEAR_MEMORY_BASE as u64, 7])
        );
        assert_eq!(native_arguments(false, &inputs, 1, 0), Ok(vec![7]));
        assert_eq!(
            native_arguments(true, &inputs, 1, 0).unwrap_err().kind(),
            crate::ErrorKind::UnsupportedInstruction
        );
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
