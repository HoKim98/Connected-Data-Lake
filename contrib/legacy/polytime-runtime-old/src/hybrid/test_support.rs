use alloc::{rc::Rc, string::String, vec, vec::Vec};
use core::cell::Cell;

use polyasm::{
    ALWAYS_CAPABILITY_MASK, Function, Instruction, Module, ValueType,
};
use polytime_compiler::{
    AnalysisHints, CandidateAvailabilityReason, Region,
    cost::{CostModel, ExecutionCost, TargetCost, TransferCost, Workload},
    environment::PlacementEnvironment,
    target::Target,
};

use crate::{
    Error, ErrorKind, Host, LinearMemory, Result, SyscallBuffer,
    SyscallRequest, UnsupportedHost, Value,
    hybrid::{
        ExecutionScope, FallbackEngine, HybridExecutor, RegionContext,
        RegionExecutor, RegionFailurePolicy,
    },
};

/// Builds a function with every capability asserted on it.
///
/// The planner refuses to place what it cannot prove, so a fixture without a
/// proof partition would be declined for the wrong reason and the test would
/// observe nothing. Asserting everything keeps these tests about placement
/// rather than about the analyzer.
pub(super) fn explicit_function(
    name: impl Into<String>,
    params: Vec<ValueType>,
    result: Option<ValueType>,
    registers: Vec<ValueType>,
    code: Vec<Instruction>,
) -> Function {
    explicit_function_with_capabilities(
        name,
        params,
        result,
        registers,
        code,
        ALWAYS_CAPABILITY_MASK,
    )
}

/// The same, with the asserted capability set chosen by the caller.
///
/// A test that wants one lane to be the only candidate withholds the others'
/// capabilities here, which is cleaner than pricing them out -- an excluded
/// lane cannot win on a tie.
pub(super) fn explicit_function_with_capabilities(
    name: impl Into<String>,
    params: Vec<ValueType>,
    result: Option<ValueType>,
    registers: Vec<ValueType>,
    code: Vec<Instruction>,
    root_capabilities: u32,
) -> Function {
    let mut function = Function::new(name, params, result, registers, code);
    assert!(function.push_always_partition(root_capabilities));
    function
}

/// A host that fills the guest's buffer and can be told to over-report.
///
/// `overreport` is the point: a host claiming it transferred more than the
/// buffer holds is the one failure the runtime cannot detect from the buffer
/// itself, so it has to be checked against the request's declared length.
#[derive(Default)]
pub(super) struct ReceiveHost {
    pub(crate) overreport: bool,
    pub(crate) request: Option<SyscallRequest>,
}

impl Host for ReceiveHost {
    /// Writes a recognisable byte over the whole borrow and answers its length,
    /// plus one when over-reporting.
    ///
    /// A read borrow is refused rather than filled, so a test that handed the
    /// wrong direction fails here instead of silently passing on untouched
    /// memory.
    fn syscall(
        &mut self,
        request: SyscallRequest,
        memory: SyscallBuffer<'_>,
        function: u32,
        pc: u32,
    ) -> Result<u64> {
        let length = request.len();
        let SyscallBuffer::GuestWrite(memory) = memory else {
            return Err(Error::new(ErrorKind::InvalidArgument, function, pc));
        };
        memory.fill(0x2a);
        self.request = Some(request);
        Ok(length as u64 + u64::from(self.overreport))
    }
}

/// The general-purpose fake: records the scopes it was invoked at and the wasm
/// receipts it was handed, and can be switched to fail.
///
/// Scopes are recorded rather than counted because which scope a region was
/// entered at is the thing placement decides, and a count cannot show it.
pub(super) struct RecordingExecutor {
    pub(crate) fail: bool,
    pub(crate) scopes: Vec<ExecutionScope>,
    pub(crate) wasm: Vec<(String, u32, bool)>,
}

/// An executor that writes to guest memory and then fails.
///
/// That order is the whole fixture: a failure with no side effect needs no
/// rollback, so only an executor that has already touched memory can show
/// whether the runtime restores it.
pub(super) struct EffectAwareFailingExecutor;

/// An executor that implements `begin_plan_update` and leaves every other
/// transaction method at its trait default.
///
/// That is the shape of a real executor with nothing to roll back, and it is
/// how the defaults themselves get exercised rather than assumed.
pub(super) struct BeginOnlyExecutor;

/// An executor that implements nothing beyond the two required methods.
///
/// Every transaction method is the trait's default, so a runtime that called
/// one and depended on an override would fail against this rather than only
/// against a real backend that happens not to define it.
pub(super) struct SilentExecutor;

/// An executor that always refuses, counting how often it was asked.
///
/// The count is what distinguishes a region the runtime never attempted from
/// one it attempted and fell back from -- states the final result cannot tell
/// apart.
#[derive(Default)]
pub(super) struct UnavailableExecutor {
    pub(crate) invocations: usize,
}

impl RegionExecutor for UnavailableExecutor {
    /// Succeeds; this fake's refusals happen at invocation, not during
    /// planning.
    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    /// Nothing to commit -- the invocation counter is this fake's only state,
    /// and it is not transactional.
    fn commit_plan_update(&mut self) {}

    /// Accepts any region set; this fake holds no compiled state to narrow.
    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

    /// `Fallback`, so a refusal here becomes a fallback execution rather than a
    /// guest trap -- which is what makes the invocation count observable at
    /// all.
    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::Fallback
    }

    /// Counts the attempt and refuses. The count saturates rather than
    /// wrapping, so a test asserting on it cannot be defeated by an
    /// unexpected loop.
    fn invoke(
        &mut self,
        _scope: ExecutionScope,
        region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
        out: &mut [Value],
    ) -> Result<usize> {
        self.invocations = self.invocations.saturating_add(1);
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            region.block(),
        ))
    }
}

impl RegionExecutor for SilentExecutor {
    /// `Fallback`, so every region reaching this executor is run by the
    /// fallback lane instead.
    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::Fallback
    }

    /// Refuses without touching guest memory, which is what makes this the
    /// no-side-effect counterpart to [`EffectAwareFailingExecutor`].
    fn invoke(
        &mut self,
        _scope: ExecutionScope,
        region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
        out: &mut [Value],
    ) -> Result<usize> {
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            region.block(),
        ))
    }
}

impl RegionExecutor for BeginOnlyExecutor {
    /// The one transaction method this fake defines, so the rest are exercised
    /// as trait defaults.
    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    /// `Fallback`, keeping a refusal survivable so the test observes the plan
    /// rather than a trap.
    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::Fallback
    }

    /// Refuses; this fake exists for its transaction shape and never runs a
    /// region.
    fn invoke(
        &mut self,
        _scope: ExecutionScope,
        region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
        out: &mut [Value],
    ) -> Result<usize> {
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            region.block(),
        ))
    }
}

/// An executor that stages state and then fails to begin a plan update.
///
/// The hardest unwind case, and the reason both cells are shared: the staged
/// flag shows the failing begin left something behind, and the rollback count
/// shows it was cleaned up. Either alone would let a rollback that never
/// happened look like one with nothing to do.
pub(super) struct BeginMutatingFailExecutor {
    pub(crate) rollback_count: Rc<Cell<u32>>,
    pub(crate) staged: Rc<Cell<bool>>,
}

impl RegionExecutor for BeginMutatingFailExecutor {
    /// Stages first, then fails. Failing without staging would test nothing:
    /// what has to be shown is that the runtime rolls back the executor
    /// that failed and not only the ones that succeeded before it.
    fn begin_plan_update(&mut self) -> Result<()> {
        self.staged.set(true);
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            u32::MAX,
        ))
    }

    /// Clears the staged flag and counts the rollback, which together are the
    /// assertion the failing-begin test makes.
    fn rollback_plan_update(&mut self) {
        self.staged.set(false);
        self.rollback_count
            .set(self.rollback_count.get().saturating_add(1));
    }

    /// Answers `Ready` for everything except wasm, so a non-wasm region really
    /// is selected onto this executor and the failing begin is actually
    /// reached.
    fn probe_candidate(
        &self,
        _scope: ExecutionScope,
        region: &Region,
    ) -> CandidateAvailabilityReason {
        if region.placement().target == Target::Wasm {
            CandidateAvailabilityReason::InternalWasm
        } else {
            CandidateAvailabilityReason::Ready
        }
    }

    /// `FailClosed`, so a failure here stops the guest rather than falling back
    /// -- which is what makes the rollback the only thing that can restore
    /// state.
    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::FailClosed
    }

    /// Refuses; this fake fails during planning and never reaches execution.
    fn invoke(
        &mut self,
        _scope: ExecutionScope,
        region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
        out: &mut [Value],
    ) -> Result<usize> {
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            region.block(),
        ))
    }
}

impl RegionExecutor for EffectAwareFailingExecutor {
    /// Succeeds; this fake's failures are at invocation, not during planning.
    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    /// Nothing to commit -- this fake holds no compiled state a transaction
    /// could protect.
    fn commit_plan_update(&mut self) {}

    /// Accepts any region set, for the same reason.
    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

    /// Answers `Ready` for everything except wasm, so a region is really placed
    /// here and the memory-mutating failure below is reached.
    fn probe_candidate(
        &self,
        _scope: ExecutionScope,
        region: &Region,
    ) -> CandidateAvailabilityReason {
        if region.placement().target == Target::Wasm {
            CandidateAvailabilityReason::InternalWasm
        } else {
            CandidateAvailabilityReason::Ready
        }
    }

    /// Always ready, so nothing before invocation can be the reason a test's
    /// region failed.
    fn prepare(
        &mut self,
        _function: u32,
        _scope: ExecutionScope,
        _region: &Region,
        _memory_pages: u32,
    ) -> Result<bool> {
        Ok(true)
    }

    /// Defers to the region's own function, so the policy under test is the
    /// real one rather than this fake's opinion of it.
    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::for_function(region.function())
    }

    /// Writes a recognisable byte into guest memory and then fails.
    ///
    /// The write happens first on purpose: it is the side effect a rollback has
    /// to undo, and a test can only see the rollback by seeing that byte
    /// gone.
    fn invoke(
        &mut self,
        _scope: ExecutionScope,
        region: &Region,
        _inputs: &[Value],
        context: RegionContext<'_>,
        _out: &mut [Value],
    ) -> Result<usize> {
        context.memory.as_mut_slice()[0] = 0xaa;
        Err(Error::new(ErrorKind::Trap, u32::MAX, region.block()))
    }
}

impl RegionExecutor for RecordingExecutor {
    /// Succeeds; what this recorder observes happens at invocation.
    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    /// Nothing to commit -- the recorded scopes and receipts are observations,
    /// not transactional state, so a rollback must not discard them.
    fn commit_plan_update(&mut self) {}

    /// Accepts any region set; narrowing is not what this recorder is here to
    /// observe.
    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

    /// Answers `Ready` for everything except wasm, so regions reach this
    /// recorder rather than staying on the internal lane.
    fn probe_candidate(
        &self,
        _scope: ExecutionScope,
        region: &Region,
    ) -> CandidateAvailabilityReason {
        if region.placement().target == Target::Wasm {
            CandidateAvailabilityReason::InternalWasm
        } else {
            CandidateAvailabilityReason::Ready
        }
    }

    /// Always ready, so what the recorder observes is invocation rather than
    /// preparation.
    fn prepare(
        &mut self,
        _function: u32,
        _scope: ExecutionScope,
        _region: &Region,
        _memory_pages: u32,
    ) -> Result<bool> {
        Ok(true)
    }

    /// Records the name, block and completion of each wasm receipt handed in.
    ///
    /// All three, because a receipt is only meaningful as a triple: the same
    /// block can be reached under different names after specialization, and
    /// completion is what separates an attempt from a success.
    fn observe_wasm(
        &mut self,
        _function: u32,
        name: &str,
        block: u32,
        completed: bool,
        _fallback_engine: FallbackEngine,
        _activation: &::polytime_compiler::ActivationIdentity,
    ) -> Result<()> {
        self.wasm.push((String::from(name), block, completed));
        Ok(())
    }

    /// `RollbackGuestMemory` when failing, `Fallback` otherwise, so one fake
    /// covers both the surviving and the state-restoring paths.
    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        if self.fail {
            RegionFailurePolicy::RollbackGuestMemory
        } else {
            RegionFailurePolicy::Fallback
        }
    }

    /// Records the scope, then either dirties guest memory and fails or answers
    /// a recognisable value.
    ///
    /// The scope is recorded before the branch, so a failing invocation is
    /// still evidence about where placement sent the region.
    fn invoke(
        &mut self,
        scope: ExecutionScope,
        region: &Region,
        _inputs: &[Value],
        context: RegionContext<'_>,
        out: &mut [Value],
    ) -> Result<usize> {
        self.scopes.push(scope);
        if self.fail {
            context.memory.as_mut_slice()[0] = 0xaa;
            return Err(Error::new(ErrorKind::Trap, u32::MAX, region.block()));
        }
        out[0] = Value::i64(99);
        Ok(1)
    }
}

/// A two-function guest: a callee and an entry that calls it.
///
/// Two functions rather than one because a call is what makes region boundaries
/// and cross-lane placement possible at all -- a single straight-line body has
/// nothing to place apart.
pub(super) fn module() -> Module {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "callee",
        vec![],
        Some(ValueType::I64),
        vec![ValueType::I64],
        vec![
            Instruction::constant(ValueType::I64, 0, 7),
            Instruction::return_(ValueType::I64, 0),
        ],
    ));
    let entry = module.push_function(explicit_function(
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

/// A model where eBPF is a hundred times cheaper than wasm.
///
/// The spread is deliberate: wide enough that choosing eBPF is a decision the
/// model forced rather than a tie broken arbitrarily, so a test asserting on
/// the choice is asserting on the cost model.
pub(super) fn costs() -> CostModel {
    let mut model = CostModel::new(cost(Target::Wasm, 100)).unwrap();
    model.insert(cost(Target::Ebpf, 1));
    model
}

/// A cost with a free boundary and no setup, carrying only a per-query time.
///
/// `TransferCost::LOCAL` because every target here runs in this process, and
/// zero setup so the only term that varies between two targets is the one the
/// test set.
pub(super) fn cost(target: Target, ns_per_query: u64) -> TargetCost {
    TargetCost {
        target,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query,
        },
    }
}

/// The standard executor these tests drive: the shared module, a real linear
/// memory, and a [`RecordingExecutor`] that either fails or succeeds.
///
/// A real memory rather than a stub, because the rollback tests assert on bytes
/// in it -- a fake memory would make the property they check unobservable.
pub(super) fn executor(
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
            wasm: Vec::new(),
        },
        &costs(),
        Workload::queries(1),
        &PlacementEnvironment::local(),
        AnalysisHints::default(),
    )
    .unwrap()
}
