use alloc::{string::String, vec, vec::Vec};

use polyasm::{Instruction, Module, Opcode, Syscall, ValueType};
use polytime_compiler::{
    AnalysisHints, GlobalPlacementProof,
    cost::{CostModel, Workload},
    environment::PlacementEnvironment,
    target::Target,
};

use super::super::*;
use crate::{
    ErrorKind, GuestMemory, Limits, LinearMemory, PAGE_SIZE, SyscallRequest,
    UnsupportedHost, Value,
    hybrid::{
        execution::{GraphInstruction, record_visit, scope_for},
        test_support::{
            EffectAwareFailingExecutor, ReceiveHost, RecordingExecutor, cost,
            costs, executor, explicit_function,
        },
    },
};

#[test]
fn visit_counter_overflow_fails_closed() {
    let mut visits = u64::MAX;
    let error = record_visit(&mut visits, 3, 7).unwrap_err();

    assert_eq!(error.kind(), ErrorKind::FuelExhausted);
    assert_eq!(error.function(), 3);
    assert_eq!(error.pc(), 7);
    assert_eq!(visits, u64::MAX);
}

#[test]
fn verified_closed_call_executes_from_the_specialized_graph() {
    let _memory = crate::memory::lock_default_memory();
    let mut module = Module::new(1);
    let entry = module.push_function(explicit_function(
        "caller",
        vec![],
        Some(ValueType::U32),
        vec![ValueType::U32],
        vec![
            Instruction::call(ValueType::U32, 0, 0, 0, 1),
            Instruction::return_(ValueType::U32, 0),
        ],
    ));
    module.push_function(explicit_function(
        "callee",
        vec![],
        Some(ValueType::U32),
        vec![ValueType::U32],
        vec![
            Instruction::constant(ValueType::U32, 0, 42),
            Instruction::return_(ValueType::U32, 0),
        ],
    ));
    module.set_entry(entry);

    let memory = LinearMemory::new(1).unwrap();
    let mut executor =
        HybridExecutor::new_wasm(&module, memory, UnsupportedHost).unwrap();
    assert!(!executor.placement_evidence().optimal);
    assert!(executor.placement_evidence().paper.is_none());
    assert_eq!(
        executor.placement_evidence().proof,
        GlobalPlacementProof::ForcedExecution,
    );
    let default_executor = HybridExecutor::new(&module).unwrap();
    assert!(!default_executor.placement_evidence().optimal);
    assert!(default_executor.placement_evidence().paper.is_none());
    assert_eq!(
        default_executor.placement_evidence().proof,
        GlobalPlacementProof::ForcedExecution,
    );
    assert!(
        executor.source_graph.functions[entry as usize]
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .any(|instruction| matches!(
                instruction,
                GraphInstruction::Call { .. }
            ))
    );
    assert!(
        executor.graph.functions[entry as usize]
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .all(|instruction| !matches!(
                instruction,
                GraphInstruction::Call { .. }
            ))
    );
    assert_eq!(
        executor.invoke_entry_owned(&[]).unwrap(),
        vec![Value::u32(42)]
    );
    assert_eq!(executor.last_stats().function_dispatches, 0);
}

#[test]
fn executes_and_merges_a_mixed_wasm_kernel_plan() {
    let mut executor = executor(false);
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(99)]);
    }
    assert_eq!(
        executor.last_stats(),
        ExecutionStats {
            control_dispatches: 3,
            fallback_regions: 1,
            function_dispatches: 0,
            offload_attempts: 2,
            offloaded_regions: 1,
            regions: 5,
            rollback_snapshot_bytes: 0,
            rollback_snapshots: 0,
        }
    );
    assert_eq!(executor.regions.scopes, [ExecutionScope::LinuxKernel; 2]);
    assert_eq!(executor.regions.wasm.len(), 1);
    assert!(executor.region_executions().iter().any(|execution| {
        execution.prepared
            && execution.offload_attempted
            && execution.offload_completed
            && !execution.fallback_completed
    }));
    assert!(executor.region_executions().iter().any(|execution| {
        execution.prepared
            && execution.offload_attempted
            && !execution.offload_completed
            && execution.fallback_completed
            && execution.target == Target::Ebpf
    }));
}

#[test]
fn function_dispatches_share_one_call_depth_limit() {
    let mut executor = executor(false);
    executor.set_limits(Limits::metered(1, 64));

    assert_eq!(
        executor.invoke_entry_owned(&[]).unwrap_err().kind(),
        ErrorKind::CallDepthExceeded
    );
    assert_eq!(executor.last_stats().function_dispatches, 0);
    assert_eq!(executor.last_stats().fallback_regions, 1);
    assert_eq!(executor.region_executions().len(), 1);
    assert!(!executor.region_executions()[0].fallback_completed);
    assert_eq!(executor.region_executions()[0].target, Target::Ebpf);
}

#[test]
fn source_call_limit_fallback_observes_the_actual_branch() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "callee",
        vec![],
        Some(ValueType::U32),
        vec![ValueType::U32],
        vec![
            Instruction::constant(ValueType::U32, 0, 7),
            Instruction::return_(ValueType::U32, 0),
        ],
    ));
    let entry = module.push_function(explicit_function(
        "conditional_caller",
        vec![ValueType::U32],
        Some(ValueType::U32),
        vec![ValueType::U32; 2],
        vec![
            Instruction::branch_if(0, 3),
            Instruction::constant(ValueType::U32, 1, 42),
            Instruction::return_(ValueType::U32, 1),
            Instruction::call(ValueType::U32, 1, 0, 0, 0),
            Instruction::return_(ValueType::U32, 1),
        ],
    ));
    module.set_entry(entry);
    let mut executor = HybridExecutor::new_wasm(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
    )
    .unwrap();
    executor.set_limits(Limits::metered(1, 64));

    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[Value::u32(0)], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::u32(42)]);
    }
    assert_eq!(executor.last_stats().fallback_regions, 1);
    assert_eq!(
        executor
            .invoke_entry_owned(&[Value::u32(1)])
            .unwrap_err()
            .kind(),
        ErrorKind::CallDepthExceeded
    );
}

#[test]
fn function_dispatches_share_one_fuel_budget() {
    let mut executor = executor(false);
    executor.set_limits(Limits::metered(64, 1));

    assert_eq!(
        executor.invoke_entry_owned(&[]).unwrap_err().kind(),
        ErrorKind::FuelExhausted
    );
    assert_eq!(executor.last_stats().function_dispatches, 0);
}

#[test]
fn rolls_back_failed_offload_before_exact_wasm_fallback() {
    let mut executor = executor(true);
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(42)]);
    }
    assert_eq!(executor.memory().as_slice()[0], 0);
    assert_eq!(executor.last_stats().control_dispatches, 3);
    assert_eq!(executor.last_stats().fallback_regions, 2);
    assert_eq!(executor.last_stats().function_dispatches, 0);
    assert_eq!(executor.last_stats().offload_attempts, 2);
    assert_eq!(executor.last_stats().offloaded_regions, 0);
    assert_eq!(executor.last_stats().rollback_snapshots, 2);
    assert_eq!(
        executor.last_stats().rollback_snapshot_bytes,
        2 * PAGE_SIZE as u64
    );
    assert_eq!(
        executor
            .region_executor()
            .wasm
            .iter()
            .map(|event| event.2)
            .collect::<Vec<_>>(),
        [true, true]
    );
    let backend = executor
        .region_executions()
        .iter()
        .filter(|execution| execution.route == RegionRoute::Backend)
        .collect::<Vec<_>>();
    assert_eq!(backend.len(), 2);
    assert!(backend.iter().all(|execution| {
        execution.prepared
            && execution.offload_attempted
            && !execution.offload_completed
            && execution.fallback_completed
            && execution.target == Target::Ebpf
    }));
}

#[test]
fn records_a_failed_wasm_fallback_without_claiming_completion() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "divide",
        vec![ValueType::U32],
        Some(ValueType::U32),
        vec![ValueType::U32; 2],
        vec![
            Instruction::constant(ValueType::U32, 1, 1),
            Instruction::binary(Opcode::Div, ValueType::U32, 1, 1, 0),
            Instruction::return_(ValueType::U32, 1),
        ],
    ));
    let model = CostModel::new(cost(Target::Wasm, 1)).unwrap();
    let mut executor = HybridExecutor::with_parts(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        RecordingExecutor {
            fail: false,
            scopes: Vec::new(),
            wasm: Vec::new(),
        },
        &model,
        Workload::queries(1),
        &PlacementEnvironment::local(),
        AnalysisHints::default(),
    )
    .unwrap();

    assert!(executor.invoke_entry_owned(&[Value::u32(0)]).is_err());
    assert_eq!(
        executor.region_executor().wasm,
        [(String::from("divide__block_0"), 0, false)]
    );
}

#[test]
fn effect_policy_snapshots_only_a_retryable_guest_memory_write() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "store",
        vec![],
        Some(ValueType::U64),
        vec![ValueType::U64; 3],
        vec![
            Instruction::constant(ValueType::U64, 0, 8),
            Instruction::constant(ValueType::U64, 1, 42),
            Instruction::store(
                ::polyasm::ByteOrder::Little,
                ValueType::U64,
                0,
                1,
                0,
            ),
            Instruction::constant(ValueType::U64, 2, 42),
            Instruction::return_(ValueType::U64, 2),
        ],
    ));
    let mut executor = HybridExecutor::with_parts(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        EffectAwareFailingExecutor,
        &costs(),
        Workload::queries(1),
        &PlacementEnvironment::local(),
        AnalysisHints::default(),
    )
    .unwrap();

    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::u64(42)]);
    }
    assert_eq!(executor.memory().as_slice()[0], 0);
    assert_eq!(&executor.memory().as_slice()[8..16], &42_u64.to_le_bytes());
    assert_eq!(executor.last_stats().offload_attempts, 1);
    assert_eq!(executor.last_stats().fallback_regions, 1);
    assert_eq!(executor.last_stats().rollback_snapshots, 1);
    assert_eq!(
        executor.last_stats().rollback_snapshot_bytes,
        PAGE_SIZE as u64
    );
}

#[test]
fn executes_dynamic_memory_as_a_guarded_wasm_region() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "memory",
        vec![],
        Some(ValueType::I32),
        vec![ValueType::I32, ValueType::I32, ValueType::I32],
        vec![
            Instruction::constant(ValueType::I32, 0, 16),
            Instruction::constant(ValueType::I32, 1, 42),
            Instruction::store(
                ::polyasm::ByteOrder::Little,
                ValueType::I32,
                0,
                1,
                0,
            ),
            Instruction::load(
                ::polyasm::ByteOrder::Little,
                ValueType::I32,
                2,
                0,
                0,
            ),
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
    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i32(42)]);
    }
    assert_eq!(executor.last_stats().fallback_regions, 1);
    assert_eq!(&executor.memory().as_slice()[16..20], &42_i32.to_le_bytes());
}
#[test]
fn preserves_epipe_host_abi_through_the_wasm_fallback() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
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
    assert_eq!(executor.invoke_entry_owned(&args), Ok(vec![Value::u64(4)]));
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
            control_dispatches: 0,
            fallback_regions: 1,
            function_dispatches: 0,
            offload_attempts: 0,
            offloaded_regions: 0,
            regions: 1,
            rollback_snapshot_bytes: 0,
            rollback_snapshots: 0,
        }
    );
    executor.host_mut().overreport = true;
    assert_eq!(
        executor.invoke_entry_owned(&args).unwrap_err().kind(),
        ErrorKind::InvalidArgument
    );
}

#[test]
fn creates_and_executes_an_atomic_portable_fallback() {
    let mut module = Module::new(1);
    module.push_function(explicit_function(
        "atomic_add",
        vec![ValueType::U64, ValueType::U64],
        Some(ValueType::U64),
        vec![ValueType::U64; 3],
        vec![
            Instruction::new(
                Opcode::AtomicAddLittle,
                ValueType::U64,
                2,
                0,
                1,
                0,
            ),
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

    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor
            .invoke_entry(&[Value::u64(8), Value::u64(5)], &mut out)
            .unwrap();
        assert_eq!(&out[..count], [Value::u64(7)]);
    }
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
