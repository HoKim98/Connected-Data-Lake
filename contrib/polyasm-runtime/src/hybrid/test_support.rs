use alloc::{rc::Rc, string::String, vec, vec::Vec};
use core::cell::Cell;

use polyasm::{
    ALWAYS_CAPABILITY_MASK, AlwaysScope, AlwaysScopeKind, Function,
    Instruction, Module, Opcode, ValueType,
};
use polyasm_compiler::{
    AnalysisHints, CandidateAvailabilityReason, Region,
    cost::{CostModel, ExecutionCost, TargetCost, TransferCost, Workload},
    environment::PlacementEnvironment,
    target::Target,
};

use crate::{
    Error, ErrorKind, Host, LinearMemory, Result, SyscallBuffer,
    SyscallRequest, UnsupportedHost, Value,
};

use super::{
    ExecutionScope, FallbackEngine, HybridExecutor, RegionContext,
    RegionExecutor, RegionFailurePolicy,
};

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

pub(super) fn explicit_function_with_capabilities(
    name: impl Into<String>,
    params: Vec<ValueType>,
    result: Option<ValueType>,
    registers: Vec<ValueType>,
    code: Vec<Instruction>,
    root_capabilities: u32,
) -> Function {
    let mut function = Function::new(name, params, result, registers, code);
    function.push_always_scope(AlwaysScope::new(
        AlwaysScopeKind::Function,
        u32::MAX,
        u32::MAX,
        root_capabilities,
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

#[derive(Default)]
pub(super) struct ReceiveHost {
    pub(super) overreport: bool,
    pub(super) request: Option<SyscallRequest>,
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
            return Err(Error::new(ErrorKind::InvalidArgument, function, pc));
        };
        memory.fill(0x2a);
        self.request = Some(request);
        Ok(length as u64 + u64::from(self.overreport))
    }
}

pub(super) struct RecordingExecutor {
    pub(super) fail: bool,
    pub(super) scopes: Vec<ExecutionScope>,
    pub(super) wasm: Vec<(String, u32, bool)>,
}

pub(super) struct EffectAwareFailingExecutor;

pub(super) struct BeginOnlyExecutor;

pub(super) struct SilentExecutor;

#[derive(Default)]
pub(super) struct UnavailableExecutor {
    pub(super) invocations: usize,
}

impl RegionExecutor for UnavailableExecutor {
    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    fn commit_plan_update(&mut self) {}

    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::Fallback
    }

    fn invoke(
        &mut self,
        _scope: ExecutionScope,
        region: &Region,
        _inputs: &[Value],
        _context: RegionContext<'_>,
    ) -> Result<Vec<Value>> {
        self.invocations = self.invocations.saturating_add(1);
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            region.block(),
        ))
    }
}

impl RegionExecutor for SilentExecutor {
    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::Fallback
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

impl RegionExecutor for BeginOnlyExecutor {
    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::Fallback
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

pub(super) struct BeginMutatingFailExecutor {
    pub(super) rollback_count: Rc<Cell<u32>>,
    pub(super) staged: Rc<Cell<bool>>,
}

impl RegionExecutor for BeginMutatingFailExecutor {
    fn begin_plan_update(&mut self) -> Result<()> {
        self.staged.set(true);
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            u32::MAX,
        ))
    }

    fn rollback_plan_update(&mut self) {
        self.staged.set(false);
        self.rollback_count
            .set(self.rollback_count.get().saturating_add(1));
    }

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

    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        _region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::FailClosed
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

impl RegionExecutor for EffectAwareFailingExecutor {
    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    fn commit_plan_update(&mut self) {}

    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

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

    fn prepare(
        &mut self,
        _function: u32,
        _scope: ExecutionScope,
        _region: &Region,
        _memory_pages: u32,
    ) -> Result<bool> {
        Ok(true)
    }

    fn failure_policy(
        &self,
        _scope: ExecutionScope,
        region: &Region,
    ) -> RegionFailurePolicy {
        RegionFailurePolicy::for_function(region.function())
    }

    fn invoke(
        &mut self,
        _scope: ExecutionScope,
        region: &Region,
        _inputs: &[Value],
        context: RegionContext<'_>,
    ) -> Result<Vec<Value>> {
        context.memory.as_mut_slice()[0] = 0xaa;
        Err(Error::new(ErrorKind::Trap, u32::MAX, region.block()))
    }
}

impl RegionExecutor for RecordingExecutor {
    fn begin_plan_update(&mut self) -> Result<()> {
        Ok(())
    }

    fn commit_plan_update(&mut self) {}

    fn retain_plan_regions(&mut self, _regions: &[Region]) -> Result<()> {
        Ok(())
    }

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

    fn prepare(
        &mut self,
        _function: u32,
        _scope: ExecutionScope,
        _region: &Region,
        _memory_pages: u32,
    ) -> Result<bool> {
        Ok(true)
    }

    fn observe_wasm(
        &mut self,
        _function: u32,
        name: &str,
        block: u32,
        completed: bool,
        _fallback_engine: FallbackEngine,
        _activation: &polyasm_compiler::ActivationIdentity,
    ) -> Result<()> {
        self.wasm.push((String::from(name), block, completed));
        Ok(())
    }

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
            return Err(Error::new(ErrorKind::Trap, u32::MAX, region.block()));
        }
        Ok(vec![Value::i64(99)])
    }
}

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

pub(super) fn costs() -> CostModel {
    let mut model = CostModel::new(cost(Target::Wasm, 100)).unwrap();
    model.insert(cost(Target::Ebpf, 1));
    model
}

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
