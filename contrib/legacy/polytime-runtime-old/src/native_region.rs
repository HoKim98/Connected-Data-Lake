extern crate alloc;

use alloc::{string::String, vec::Vec};
use core::{fmt, ptr};

use polytime_compiler::{
    ActivationIdentity, AnalysisHints, CandidateAvailabilityReason,
    capability::native_abi_admits,
    cost::{
        Cost, CostModel, ExecutionCost, PaperIndis2026, TargetCost,
        TransferCost, Workload,
    },
    environment::PlacementEnvironment,
    graph::Function,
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

use crate::consts::{
    NATIVE_ABI_SLOTS, UNPREPARED,
};

/// A Cranelift/W^X executor for ABI-safe local native regions.
pub struct NativeRegionExecutor {
    cache: Vec<CachedRegion>,
    compile_count: u64,
    retained: Option<Vec<CacheKey>>,
    slots: Vec<Vec<u32>>,
    transaction: Option<NativeCacheCheckpoint>,
}

/// A mark in the append-only compile history, enough to undo everything after
/// it.
///
/// Two numbers rather than a copy of the cache, because the cache only ever
/// grows within a transaction: truncating to `regions` restores it exactly, and
/// `compile_count` is restored alongside so the compile counter cannot drift
/// upward across a rolled-back replan. A counter that kept climbing would make
/// a rollback look like work that happened.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeCacheCheckpoint {
    compile_count: u64,
    regions: usize,
}

/// One compiled region: its CLIF, its executable pages, and the key it was
/// compiled for.
///
/// The CLIF is retained rather than regenerated because it is the only
/// human-readable record of what was actually emitted, and regenerating it
/// later would recompile against whatever the compiler does then rather than
/// what it did here. `hidden_guest_memory` is stored beside the code because
/// it changes the ABI the code expects, and reading it from the artifact at
/// call time would mean trusting a second derivation of the same fact.
struct CachedRegion {
    clif: String,
    code: ExecutableMemory,
    hidden_guest_memory: bool,
    key: CacheKey,
}

/// A test-only copy of the cache with the executable pages read out as bytes.
///
/// Exists so a test can compare two cache states for exact equality, which is
/// how a rollback is shown to be byte-identical rather than merely the right
/// length. `ExecutableMemory` cannot be compared, so the bytes have to be
/// lifted out.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeCacheSnapshot {
    clif: String,
    code: Vec<u8>,
    hidden_guest_memory: bool,
    key: CacheKey,
}

/// Everything a compilation's output depends on, so that two regions sharing a
/// key share their code.
///
/// The whole `Function` graph is part of the key rather than a hash of it: a
/// hash collision here would execute the wrong machine code, and the graph is
/// already held for other reasons. Architecture and `memory_pages` are in the
/// key because both change the emitted code; `owner` and `block` are in it
/// because two regions with identical bodies in different functions must still
/// bind to their own slots.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CacheKey {
    activation: ActivationIdentity,
    architecture: NativeArchitecture,
    block: u32,
    /// The exact graph identity from which deterministic CLIF is derived.
    function: Function,
    memory_pages: u32,
    owner: u32,
}

impl NativeRegionExecutor {
    /// Creates an empty native-code cache.
    #[inline]
    pub const fn new() -> Self {
        Self {
            cache: Vec::new(),
            compile_count: 0,
            retained: None,
            slots: Vec::new(),
            transaction: None,
        }
    }

    /// Captures the append-only preparation state for atomic plan updates.
    #[inline]
    pub(crate) const fn cache_checkpoint(&self) -> NativeCacheCheckpoint {
        NativeCacheCheckpoint {
            compile_count: self.compile_count,
            regions: self.cache.len(),
        }
    }

    /// Lifts the whole cache into comparable values for a test.
    ///
    /// Kept out of the shipping build because reading executable pages back as data
    /// exists only to prove rollback is exact, and nothing in production has a
    /// reason to.
    #[cfg(test)]
    pub(crate) fn cache_snapshot(&self) -> Vec<NativeCacheSnapshot> {
        self.cache
            .iter()
            .map(|cached| {
                // SAFETY: an executable mapping remains readable for its
                // complete requested length while it is owned by `cached`.
                let code = unsafe {
                    ::core::slice::from_raw_parts(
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

    /// Returns the number of distinct cached graph regions.
    #[inline]
    pub fn cached_regions(&self) -> usize {
        self.cache.len()
    }

    /// Returns the committed cache index one prepared region executes from.
    #[inline]
    fn prepared_slot(&self, owner: u32, block: u32) -> Option<usize> {
        let index = *self.slots.get(owner as usize)?.get(block as usize)?;
        (index != UNPREPARED).then_some(index as usize)
    }

    /// Points one (function, block) pair at a cache index, growing the table as
    /// needed.
    ///
    /// The table is a dense two-level `Vec` rather than a map because `invoke` is
    /// on the hot path and does two bounds-checked indexes instead of a hash. Rows
    /// are filled with `UNPREPARED` rather than left short, so a lookup for a block
    /// that exists but was never prepared is a value check and not a length check.
    fn bind_slot(&mut self, owner: u32, block: u32, index: usize) {
        let (owner, block) = (owner as usize, block as usize);
        if self.slots.len() <= owner {
            self.slots.resize_with(owner + 1, Vec::new);
        }
        let row = &mut self.slots[owner];
        if row.len() <= block {
            row.resize(block + 1, UNPREPARED);
        }
        row[block] = index as u32;
    }

    /// Rebuilds the whole slot table from the cache.
    ///
    /// Called after any operation that removes cache entries, because every index
    /// past a removal has moved. Clearing to `UNPREPARED` first is what makes a
    /// region that was dropped stop resolving, rather than resolving to whatever
    /// slid into its old index.
    fn rebind_slots(&mut self) {
        for row in &mut self.slots {
            row.fill(UNPREPARED);
        }
        for index in 0..self.cache.len() {
            let owner = self.cache[index].key.owner;
            let block = self.cache[index].key.block;
            self.bind_slot(owner, block, index);
        }
    }

    /// Compiles a region, or reuses the identical one already cached.
    ///
    /// The lookup is by full key equality, so reuse only happens when the emitted
    /// code would have been the same. `compile_count` is incremented only on an
    /// actual compilation, which is what lets a test distinguish a cache hit from
    /// a recompile -- the count is evidence about the cache, so counting reuses
    /// would destroy it.
    ///
    /// Code is copied into a fresh anonymous mapping and only then made executable,
    /// so no page is ever writable and executable at once.
    fn compile(
        &mut self,
        owner: u32,
        region: &::polytime_compiler::Region,
        architecture: NativeArchitecture,
        memory_pages: u32,
    ) -> Result<usize> {
        let key = CacheKey {
            activation: region.placement().activation.clone(),
            architecture,
            block: region.block(),
            function: region.function().clone(),
            memory_pages,
            owner,
        };
        if let Some(index) =
            self.cache.iter().position(|cached| cached.key == key)
        {
            self.bind_slot(owner, region.block(), index);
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
        let index = self.cache.len() - 1;
        self.bind_slot(owner, region.block(), index);
        Ok(index)
    }

    /// Returns successful Cranelift compilations performed by this executor.
    #[inline]
    pub const fn compile_count(&self) -> u64 {
        self.compile_count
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
        self.rebind_slots();
        Ok(())
    }
}

impl HybridExecutor<UnsupportedHost, DefaultMemory, NativeRegionExecutor> {
    /// Plans the current host with the default paper cost equation.
    #[inline]
    pub fn new_native(module: &::polyasm::Module) -> Result<Self> {
        Self::new_native_with_cost(module, &PaperIndis2026)
    }

    /// Plans current-host Cranelift regions with a selected cost equation.
    #[inline]
    pub fn new_native_with_cost<C>(
        module: &::polyasm::Module,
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
        module: &::polyasm::Module,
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
    /// An empty cache, identical to [`NativeRegionExecutor::new`]. Present so the
    /// executor can sit in a `#[derive(Default)]` struct; there is no other default
    /// state it could have.
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for NativeRegionExecutor {
    /// Prints the two counts and nothing else.
    ///
    /// Hand-written because the derived form would try to format executable
    /// mappings and cached CLIF, producing megabytes of output for a value whose
    /// interesting state is how many regions are cached and how many compilations
    /// produced them.
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeRegionExecutor")
            .field("cached_regions", &self.cache.len())
            .field("compile_count", &self.compile_count)
            .finish()
    }
}

impl RegionExecutor for NativeRegionExecutor {
    /// Marks the cache and refuses a nested or already-narrowed transaction.
    ///
    /// `retained` being set means a `retain_plan_regions` is pending from a
    /// transaction that was never committed or rolled back; beginning on top of it
    /// would apply that retention to the wrong plan.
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

    /// Applies the pending retention and drops the checkpoint.
    ///
    /// Retention is deferred to commit rather than performed in
    /// `retain_plan_regions` so that a transaction abandoned after retaining still
    /// has every region it started with. Slots are rebound because retention moves
    /// cache indices.
    #[inline]
    fn commit_plan_update(&mut self) {
        if let Some(retained) = self.retained.take() {
            self.cache.retain(|cached| retained.contains(&cached.key));
            self.rebind_slots();
        }
        self.transaction = None;
    }

    /// Discards the pending retention and truncates back to the checkpoint.
    ///
    /// The retention is dropped first: it describes the plan being abandoned, and
    /// applying it after truncation would remove regions that predate the
    /// transaction. The truncation error is discarded because there is no state
    /// left worth protecting once the transaction is being abandoned.
    #[inline]
    fn rollback_plan_update(&mut self) {
        self.retained = None;
        if let Some(checkpoint) = self.transaction.take() {
            let _ = self.rollback_cache(checkpoint);
        }
    }

    /// Records which cached regions the new plan still uses, without removing
    /// anything yet.
    ///
    /// A region is kept when its activation, block, and function graph all match --
    /// the same three fields the cache key compares, minus architecture and page
    /// count, which cannot differ within one executor. Recording rather than
    /// removing is what lets [`rollback_plan_update`](Self::rollback_plan_update)
    /// be a no-op on the cache contents.
    fn retain_plan_regions(
        &mut self,
        regions: &[::polytime_compiler::Region],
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

    /// Answers whether this lane could take the region, checking the three things
    /// that make native execution possible at all.
    ///
    /// The architecture must be this host's -- code for another one cannot be run
    /// here even though it can be emitted -- and `native_abi_admits` must accept
    /// the signature, because the invocation thunks below only cover all-`u64`
    /// parameters with a void or single `u64` result. Wasm answers `InternalWasm`
    /// rather than a rejection so the caller can tell a lane that declines from a
    /// lane that is not being asked.
    fn probe_candidate(
        &self,
        scope: ExecutionScope,
        region: &::polytime_compiler::Region,
    ) -> CandidateAvailabilityReason {
        match region.placement().target {
            Target::Wasm => CandidateAvailabilityReason::InternalWasm,
            Target::Native(architecture)
                if scope == ExecutionScope::Native
                    && NativeArchitecture::current() == Some(architecture)
                    && native_abi_admits(region.function()) =>
            {
                CandidateAvailabilityReason::Ready
            }
            _ => CandidateAvailabilityReason::PrepareRejected,
        }
    }

    /// Compiles the region if this lane admits it.
    ///
    /// The same three admission checks as `probe_candidate` are repeated rather
    /// than assumed, because `prepare` is reachable without a probe. An
    /// `UnsupportedInstruction` from the compiler becomes `Ok(false)` -- a region
    /// Cranelift cannot lower is one another lane may still take, so it must not
    /// fail the plan -- while any other error propagates, since a failed mapping or
    /// a W^X refusal is about the host and not about the region.
    fn prepare(
        &mut self,
        function: u32,
        scope: ExecutionScope,
        region: &::polytime_compiler::Region,
        memory_pages: u32,
    ) -> Result<bool> {
        let Target::Native(architecture) = region.placement().target else {
            return Ok(false);
        };
        if scope != ExecutionScope::Native
            || NativeArchitecture::current() != Some(architecture)
            || !native_abi_admits(region.function())
        {
            return Ok(false);
        }
        match self.compile(function, region, architecture, memory_pages) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == ErrorKind::UnsupportedInstruction => {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// A native region's failure is judged by the function itself; anything else
    /// falls back.
    ///
    /// A region this lane would not have run cannot have a meaningful policy here,
    /// and `Fallback` is the answer that leaves the decision to whoever does run
    /// it.
    fn failure_policy(
        &self,
        scope: ExecutionScope,
        region: &::polytime_compiler::Region,
    ) -> RegionFailurePolicy {
        if scope == ExecutionScope::Native
            && matches!(region.placement().target, Target::Native(_))
        {
            RegionFailurePolicy::for_function(region.function())
        } else {
            RegionFailurePolicy::Fallback
        }
    }

    /// Enters compiled native code for a prepared region.
    ///
    /// Every admission check is repeated here and each failure is the same
    /// `unsupported`, because this is the last point before an indirect call into
    /// machine code: the checks are what make the two `unsafe` invocations sound,
    /// so they cannot be inherited from an earlier call that may not have happened.
    /// The prepared slot is consulted rather than the cache searched, so that a
    /// region that was never prepared is refused instead of running code compiled
    /// for a different plan.
    fn invoke(
        &mut self,
        scope: ExecutionScope,
        region: &::polytime_compiler::Region,
        inputs: &[Value],
        context: RegionContext<'_>,
        out: &mut [Value],
    ) -> Result<usize> {
        let Target::Native(architecture) = region.placement().target else {
            return unsupported(region.block());
        };
        if scope != ExecutionScope::Native
            || NativeArchitecture::current() != Some(architecture)
        {
            return unsupported(region.block());
        }
        let function = region.function();
        if !native_abi_admits(function)
            || inputs.len() != function.signature.params.len()
        {
            return unsupported(region.block());
        }
        let Some(index) = self.prepared_slot(context.function, region.block())
        else {
            return unsupported(region.block());
        };
        let Some(cached) = self.cache.get(index) else {
            return unsupported(region.block());
        };
        let (values, count) = native_arguments(
            cached.hidden_guest_memory,
            inputs,
            context.memory.as_slice().as_ptr() as usize,
            region.block(),
        )?;
        let Some(values) = values.get(..count) else {
            return unsupported(region.block());
        };
        match function.signature.returns.as_slice() {
            [] => {
                // SAFETY: admission above proves the void-result platform ABI
                // and all-u64 parameter arity.
                unsafe { invoke_void(cached.code.as_ptr().cast(), values) }?;
                Ok(0)
            }
            [result] => {
                // SAFETY: admission above proves the u64-result platform ABI
                // and all-u64 parameter arity.
                let value =
                    unsafe { invoke_u64(cached.code.as_ptr().cast(), values) }?;
                let Some(slot) = out.first_mut() else {
                    return unsupported(region.block());
                };
                *slot =
                    Value::from_bits(crate::wasm::value_type(*result), value);
                Ok(1)
            }
            _ => unsupported(region.block()),
        }
    }
}

/// The single refusal this lane returns, so that every reason a region cannot
/// be entered natively is indistinguishable to the caller -- all of them mean
/// the same thing, run it somewhere else.
fn unsupported(block: u32) -> Result<usize> {
    Err(Error::new(
        ErrorKind::UnsupportedInstruction,
        u32::MAX,
        block,
    ))
}

/// A model in which wasm and native both cost nothing.
///
/// This is the model for a run that has already decided to use native code, so
/// the numbers exist only to make the model well-formed. Putting real
/// measurements here would make the choice look cost-driven when it is not, and
/// the measured models live in `auto::defaults` where they can be traced to
/// their source.
fn native_cost_model(architecture: NativeArchitecture) -> Result<CostModel> {
    let invalid = Error::new(ErrorKind::InvalidModule, u32::MAX, u32::MAX);
    let mut model =
        CostModel::new(target_cost(Target::Wasm, 0, 0)).map_err(|_| invalid)?;
    model.insert(target_cost(Target::Native(architecture), 0, 0));
    Ok(model)
}

/// Builds a cost with a free boundary and the two execution terms supplied.
///
/// `TransferCost::LOCAL` is fixed rather than a parameter because every target
/// this file constructs runs in this process, where there is no boundary to
/// pay for.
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

/// Lays the guest's values into the platform ABI's register slots, prepending
/// the guest memory base when the compiled code expects it.
///
/// A fixed `[u64; NATIVE_ABI_SLOTS]` rather than a `Vec` because this runs per
/// invocation and an allocation here would be the dominant cost of entering a
/// region. Overflow is refused rather than truncated: a call with more
/// arguments than the ABI passes in registers would otherwise enter the code
/// with garbage in the slots it did read.
///
/// The hidden base occupies slot zero when present, which is why the count
/// includes it -- it consumes an ABI slot exactly as a declared parameter
/// does.
fn native_arguments(
    hidden_guest_memory: bool,
    inputs: &[Value],
    memory_base: usize,
    block: u32,
) -> Result<([u64; NATIVE_ABI_SLOTS], usize)> {
    let offset = usize::from(hidden_guest_memory);
    let count = inputs.len() + offset;
    if count > NATIVE_ABI_SLOTS {
        return Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            block,
        ));
    }
    let mut values = [0_u64; NATIVE_ABI_SLOTS];
    if hidden_guest_memory {
        values[0] = memory_base as u64;
    }
    for (slot, value) in values[offset..count].iter_mut().zip(inputs) {
        *slot = value.bits();
    }
    Ok((values, count))
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use polyasm::{
        ALWAYS_CAPABILITY_MASK, Function, Instruction, Module, ValueType,
    };
    use polytime_compiler::{
        AnalysisHints, GlobalPlacementProof,
        capability::native_abi_admits,
        cost::{
            CostModel, ExecutionCost, SteadyState, TargetCost, TransferCost,
            Workload,
        },
        environment::PlacementEnvironment,
        lower_module,
        target::{NativeArchitecture, Target},
    };

    use crate::{
        GuestMemory, HybridExecutor, LinearMemory, UnsupportedHost, Value,
    };

    use crate::native_region::{NativeRegionExecutor, native_arguments};

    fn explicit_function(
        name: &str,
        params: Vec<ValueType>,
        result: Option<ValueType>,
        registers: Vec<ValueType>,
        code: Vec<Instruction>,
    ) -> Function {
        let mut function = Function::new(name, params, result, registers, code);
        assert!(function.push_always_partition(ALWAYS_CAPABILITY_MASK));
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
        {
            let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
                crate::hybrid::execution::MAX_BOUNDARY_VALUES];
            let count = executor.invoke_entry(&[], &mut out).unwrap();
            assert_eq!(&out[..count], [Value::i64(42)]);
        }
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.last_stats().rollback_snapshots, 0);
        assert_eq!(executor.last_stats().rollback_snapshot_bytes, 0);
        {
            let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
                crate::hybrid::execution::MAX_BOUNDARY_VALUES];
            let count = executor.invoke_entry(&[], &mut out).unwrap();
            assert_eq!(&out[..count], [Value::i64(42)]);
        }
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
                    ::polyasm::Opcode::Add,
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

        {
            let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
                crate::hybrid::execution::MAX_BOUNDARY_VALUES];
            let count =
                executor.invoke_entry(&[Value::u64(21)], &mut out).unwrap();
            assert_eq!(&out[..count], []);
        }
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
            {
                let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
                    crate::hybrid::execution::MAX_BOUNDARY_VALUES];
                let count = executor.invoke_entry(&[], &mut out).unwrap();
                assert_eq!(&out[..count], [Value::i64(42)]);
            }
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
            {
                let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
                    crate::hybrid::execution::MAX_BOUNDARY_VALUES];
                let count = executor.invoke_entry(&[], &mut out).unwrap();
                assert_eq!(&out[..count], [Value::i64(42)]);
            }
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
        {
            let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
                crate::hybrid::execution::MAX_BOUNDARY_VALUES];
            let count = executor.invoke_entry(&[], &mut out).unwrap();
            assert_eq!(&out[..count], []);
        }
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
                    ::polyasm::ByteOrder::Big,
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

        {
            let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
                crate::hybrid::execution::MAX_BOUNDARY_VALUES];
            let count = executor.invoke_entry(&[], &mut out).unwrap();
            assert_eq!(&out[..count], [Value::u64(42)]);
        }
        assert_eq!(executor.last_stats().offloaded_regions, 1);
        assert_eq!(executor.last_stats().fallback_regions, 0);
    }

    #[test]
    fn prepends_actual_base_and_bounds_the_hidden_guest_memory_abi() {
        let inputs = [Value::u64(7)];
        let taken = |result: crate::Result<([u64; 8], usize)>| {
            result.map(|(values, count)| values[..count].to_vec())
        };
        assert_eq!(
            taken(native_arguments(true, &inputs, 1, 0)),
            Ok(vec![1, 7])
        );
        assert_eq!(taken(native_arguments(false, &inputs, 1, 0)), Ok(vec![7]));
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
                    ::polyasm::ByteOrder::Big,
                    ValueType::U64,
                    8,
                    0,
                    0,
                ),
                Instruction::return_(ValueType::U64, 8),
            ],
        ));
        let graph = lower_module(&module).unwrap();

        assert!(!native_abi_admits(&graph.functions[0]));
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
