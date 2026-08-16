use alloc::{rc::Rc, vec, vec::Vec};
use core::cell::Cell;

use polyasm::{
    Function, Instruction, Module, Opcode, UNUSED_REGISTER, ValueType,
    polyasm_format::pulley::{
        self, AbiParam, AbiType, CallConv, Function as PulleyFunction, Image,
        Linkage,
    },
};
use polyasm_compiler::{
    AnalysisHints, CandidateAvailabilityReason, DemandEvidence, ExecutionLane,
    Region, WorkloadGeometry,
    cost::{CostModel, ExecutionCost, TargetCost, TransferCost, Workload},
    environment::PlacementEnvironment,
    target::Target,
};

use super::super::test_support::*;
use super::super::*;
use crate::{Error, ErrorKind, LinearMemory, Result, UnsupportedHost, Value};

struct DemandTrackingExecutor {
    begun_kernel_regions: Rc<Cell<usize>>,
    invocations: Rc<Cell<usize>>,
    preparations: Rc<Cell<usize>>,
    retained_kernel_regions: Rc<Cell<usize>>,
}

impl RegionExecutor for DemandTrackingExecutor {
    fn begin_plan_update_for(&mut self, regions: &[Region]) -> Result<()> {
        self.begun_kernel_regions.set(
            self.begun_kernel_regions.get()
                + regions
                    .iter()
                    .filter(|region| {
                        region.placement().lane == ExecutionLane::EbpfKernel
                    })
                    .count(),
        );
        Ok(())
    }

    fn commit_plan_update(&mut self) {}

    fn retain_plan_regions(&mut self, regions: &[Region]) -> Result<()> {
        self.retained_kernel_regions.set(
            self.retained_kernel_regions.get()
                + regions
                    .iter()
                    .filter(|region| {
                        region.placement().lane == ExecutionLane::EbpfKernel
                    })
                    .count(),
        );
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
        self.preparations.set(self.preparations.get() + 1);
        Ok(true)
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
        self.invocations.set(self.invocations.get() + 1);
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            region.block(),
        ))
    }
}

#[test]
fn zero_demand_kernel_selection_is_retained_but_never_prepared_or_run() {
    let mut module = Module::new(1);
    module.push_function(Function::new(
        "portable",
        vec![],
        Some(ValueType::U32),
        vec![],
        vec![Instruction::new(
            Opcode::PortableFallback,
            ValueType::I32,
            UNUSED_REGISTER,
            UNUSED_REGISTER,
            UNUSED_REGISTER,
            0,
        )],
    ));
    module.push_function(Function::new(
        "wasm-region",
        vec![],
        Some(ValueType::U32),
        vec![ValueType::U32],
        vec![
            Instruction::constant(ValueType::U32, 0, 7),
            Instruction::return_(ValueType::U32, 0),
        ],
    ));
    let mut image = Image::new(0);
    image.push_function(PulleyFunction::defined(
        "portable",
        Linkage::Export,
        CallConv::Fast,
        vec![],
        vec![AbiParam::normal(AbiType::I32)],
        1,
        vec![69, 0, 42, 0, 1],
        vec![],
    ));
    image.push_function(PulleyFunction::defined(
        "wasm-region",
        Linkage::Export,
        CallConv::Fast,
        vec![],
        vec![AbiParam::normal(AbiType::I32)],
        1,
        vec![69, 0, 7, 0, 1],
        vec![],
    ));
    module.push_section(pulley::encode(&image).unwrap());

    let wasm = TargetCost {
        target: Target::Wasm,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query: 1,
        },
    };
    let mut model = CostModel::new(wasm).unwrap();
    model.insert(TargetCost {
        target: Target::Ebpf,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query: 1,
        },
    });
    let begun_kernel_regions = Rc::new(Cell::new(0));
    let invocations = Rc::new(Cell::new(0));
    let preparations = Rc::new(Cell::new(0));
    let retained_kernel_regions = Rc::new(Cell::new(0));
    let memory = LinearMemory::new(1).unwrap();
    let mut executor = HybridExecutor::with_parts(
        &module,
        memory,
        UnsupportedHost,
        DemandTrackingExecutor {
            begun_kernel_regions: begun_kernel_regions.clone(),
            invocations: invocations.clone(),
            preparations: preparations.clone(),
            retained_kernel_regions: retained_kernel_regions.clone(),
        },
        &model,
        Workload::queries(1),
        &PlacementEnvironment::local(),
        AnalysisHints::default(),
    )
    .unwrap();

    let deferred = &executor.preparations()[1];
    let unused = &executor.placement_plan(1).unwrap().regions()[0];
    assert_eq!(deferred.function, 1);
    assert_eq!(unused.visits(), 0);
    assert_eq!(unused.placement().activation, deferred.activation);
    assert_eq!(deferred.visits, 0);
    assert_eq!(deferred.activation.lane, ExecutionLane::EbpfKernel);
    assert_eq!(deferred.target, Target::Ebpf);
    assert!(!deferred.ready);
    assert_eq!(deferred.scope, None);
    assert!(executor.candidate_availability().iter().any(|candidate| {
        candidate.function == 1
            && candidate.activation == deferred.activation
            && candidate.available
            && candidate.reason == CandidateAvailabilityReason::Ready
    }));
    let plan_fingerprint = executor.placement_evidence().plan_fingerprint;
    assert_eq!(begun_kernel_regions.get(), 0);
    assert_eq!(preparations.get(), 0);
    assert_eq!(retained_kernel_regions.get(), 0);
    assert_eq!(executor.invoke_entry(&[]).unwrap(), vec![Value::u32(42)]);
    assert_eq!(
        executor.invoke_wasm_entry(&[]).unwrap(),
        vec![Value::u32(42)]
    );
    assert_eq!(executor.preparations()[0].target, Target::Wasm);
    assert!(executor.preparations()[0].ready);
    assert_eq!(executor.preparations()[0].visits, 1);
    let error = executor.invoke(1, &[]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidModule);
    assert_eq!(error.function(), 1);
    assert_eq!(error.pc(), 0);
    assert_eq!(begun_kernel_regions.get(), 0);
    assert_eq!(preparations.get(), 0);
    assert_eq!(retained_kernel_regions.get(), 0);
    assert_eq!(invocations.get(), 0);
    assert_eq!(
        executor.placement_evidence().plan_fingerprint,
        plan_fingerprint,
    );
}

#[test]
fn bootstrap_reachability_is_canonical_bound_and_omissions_fail_closed() {
    let mut module = module();
    let independent = module.push_function(Function::new(
        "independent",
        vec![],
        Some(ValueType::I64),
        vec![ValueType::I64],
        vec![
            Instruction::constant(ValueType::I64, 0, 9),
            Instruction::return_(ValueType::I64, 0),
        ],
    ));
    let entry = module.entry();
    let geometry = WorkloadGeometry::new(
        Workload::queries(1),
        b"bootstrap-reachability-v1",
    )
    .unwrap();
    let bootstrap = |functions: &[u32]| {
        HybridExecutor::with_parts_for_measured_bootstrap_reachability(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
            UnsupportedRegionExecutor,
            &costs(),
            geometry,
            &PlacementEnvironment::local(),
            AnalysisHints::default(),
            functions,
        )
    };

    assert!(bootstrap(&[]).is_err());
    assert!(bootstrap(&[entry, entry]).is_err());
    assert!(bootstrap(&[independent, entry]).is_err());
    assert!(bootstrap(&[entry, u32::MAX]).is_err());

    let mut omitted = bootstrap(&[entry]).unwrap();
    assert!(matches!(
        omitted.placement_evidence().demand,
        DemandEvidence::Bootstrap { .. }
    ));
    assert!(omitted.placement_evidence().demand_roots.is_empty());
    assert!(!omitted.placement_evidence().optimal);
    let omitted_fingerprint = omitted.placement_evidence().plan_fingerprint;
    let error = omitted.invoke(independent, &[]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidModule);
    assert_eq!(error.function(), independent);
    assert_eq!(error.pc(), 0);

    let mut complete = bootstrap(&[entry, independent]).unwrap();
    assert_ne!(
        complete.placement_evidence().plan_fingerprint,
        omitted_fingerprint,
    );
    assert_eq!(complete.invoke(independent, &[]), Ok(vec![Value::i64(9)]));
}

#[test]
fn custom_executor_without_transaction_contract_fails_closed() {
    let result = HybridExecutor::with_parts(
        &module(),
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        SilentExecutor,
        &costs(),
        Workload::queries(1),
        &PlacementEnvironment::local(),
        AnalysisHints::default(),
    );
    let Err(error) = result else {
        panic!("untransactional executor was accepted");
    };
    assert_eq!(error.kind(), ErrorKind::UnsupportedInstruction);
}

#[test]
fn custom_executor_without_transactional_retention_fails_closed() {
    let result = HybridExecutor::with_parts(
        &module(),
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        BeginOnlyExecutor,
        &costs(),
        Workload::queries(1),
        &PlacementEnvironment::local(),
        AnalysisHints::default(),
    );
    let Err(error) = result else {
        panic!("executor without transactional retention was accepted");
    };
    assert_eq!(error.kind(), ErrorKind::UnsupportedInstruction);
}

#[test]
fn failed_transaction_begin_is_explicitly_rolled_back() {
    let staged = Rc::new(Cell::new(false));
    let rollback_count = Rc::new(Cell::new(0));
    let result = HybridExecutor::with_parts(
        &module(),
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        BeginMutatingFailExecutor {
            rollback_count: rollback_count.clone(),
            staged: staged.clone(),
        },
        &costs(),
        Workload::queries(1),
        &PlacementEnvironment::local(),
        AnalysisHints::default(),
    );

    assert!(result.is_err());
    assert!(!staged.get());
    assert_eq!(rollback_count.get(), 1);
}

#[test]
fn unavailable_target_is_never_invoked_and_runs_exact_wasm() {
    let module = module();
    let mut executor = HybridExecutor::with_parts(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        UnavailableExecutor::default(),
        &costs(),
        Workload::queries(1),
        &PlacementEnvironment::local(),
        AnalysisHints::default(),
    )
    .unwrap();

    assert_eq!(executor.invoke_entry(&[]), Ok(vec![Value::i64(42)]));
    assert_eq!(executor.region_executor().invocations, 0);
    assert_eq!(executor.last_stats().offload_attempts, 0);
    assert_eq!(executor.last_stats().fallback_regions, 2);
    assert!(executor.candidate_availability().iter().any(|candidate| {
        candidate.activation.target == Target::Ebpf
            && !candidate.available
            && candidate.reason == CandidateAvailabilityReason::PrepareRejected
    }));
    let backend = executor
        .region_executions()
        .iter()
        .filter(|execution| execution.route == RegionRoute::Backend)
        .collect::<Vec<_>>();
    assert_eq!(backend.len(), 2);
    assert!(backend.iter().all(|execution| {
        execution.prepared
            && !execution.offload_attempted
            && !execution.offload_completed
            && execution.fallback_completed
            && execution.target == Target::Wasm
    }));
}
