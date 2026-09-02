use alloc::{rc::Rc, vec, vec::Vec};
use core::cell::Cell;

use polyasm::{
    Instruction, Module, ValueType,
    polyasm_format::executable::{
        self, AbiParam, CallingConvention, Function as ExecutableFunction,
        Image, InstructionRecord, InstructionStream, Linkage, Opcode,
        ScalarType,
    },
};
use polytime_compiler::{
    AnalysisHints, CandidateAvailability, CandidateAvailabilityReason,
    DemandEvidence, ExecutionLane, GlobalPlacementProof, LaneTargetCost,
    ModuleId, Region, WorkloadGeometry,
    cost::{CostModel, ExecutionCost, TargetCost, TransferCost, Workload},
    environment::{DeviceClass, DeviceResource, PlacementEnvironment},
    target::Target,
};

use super::super::*;
use crate::{
    Error, ErrorKind, LinearMemory, Result, UnsupportedHost, Value,
    hybrid::test_support::{
        BeginMutatingFailExecutor, BeginOnlyExecutor, SilentExecutor,
        UnavailableExecutor, cost, costs, explicit_function,
        explicit_function_with_capabilities, module,
    },
};

struct DemandTrackingExecutor {
    begun_kernel_regions: Rc<Cell<usize>>,
    invocations: Rc<Cell<usize>>,
    preparations: Rc<Cell<usize>>,
    retained_kernel_regions: Rc<Cell<usize>>,
}

struct TelemetryGateExecutor {
    unavailable: CandidateAvailabilityReason,
}

impl RegionExecutor for TelemetryGateExecutor {
    fn begin_plan_update_for(&mut self, _regions: &[Region]) -> Result<()> {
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
            self.unavailable
        }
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
        _out: &mut [Value],
    ) -> Result<usize> {
        Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            region.block(),
        ))
    }
}

fn telemetry_gate_model() -> CostModel {
    let mut model = CostModel::new(cost(Target::Wasm, 10)).unwrap();
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::Wasm,
            cost(Target::Wasm, 100),
            1,
            "telemetry-gate-reference",
        )
        .with_activation_execution()
        .as_reference_only(),
    );
    model.insert_lane(LaneTargetCost::new(
        ExecutionLane::Wasm,
        cost(Target::Wasm, 10),
        2,
        "telemetry-gate-wasm",
    ));
    model.insert(cost(Target::Ebpf, 0));
    model.insert_lane(
        LaneTargetCost::new(
            ExecutionLane::EbpfUser,
            cost(Target::Ebpf, 0),
            2,
            "telemetry-gate-ebpf",
        )
        .requiring_region_telemetry(),
    );
    model
}

fn telemetry_gate_plan(
    unavailable: CandidateAvailabilityReason,
) -> HybridExecutor<UnsupportedHost, LinearMemory, TelemetryGateExecutor> {
    telemetry_gate_result(unavailable).unwrap()
}

fn telemetry_gate_result(
    unavailable: CandidateAvailabilityReason,
) -> Result<HybridExecutor<UnsupportedHost, LinearMemory, TelemetryGateExecutor>>
{
    let module = module();
    let mut environment = PlacementEnvironment::local();
    environment.host_identity =
        Some(ModuleId::new("telemetry-gate-host").unwrap());
    HybridExecutor::with_parts(
        &module,
        LinearMemory::new(1).unwrap(),
        UnsupportedHost,
        TelemetryGateExecutor { unavailable },
        &telemetry_gate_model(),
        Workload::queries(1),
        &environment,
        AnalysisHints::default(),
    )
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
        _out: &mut [Value],
    ) -> Result<usize> {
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
    let portable = explicit_function_with_capabilities(
        "portable",
        vec![],
        Some(ValueType::U32),
        vec![],
        vec![Instruction::portable_fallback(0)],
        0,
    );
    module.push_function(portable);
    module.push_function(explicit_function(
        "wasm-region",
        vec![],
        Some(ValueType::U32),
        vec![ValueType::U32],
        vec![
            Instruction::constant(ValueType::U32, 0, 7),
            Instruction::return_(ValueType::U32, 0),
        ],
    ));
    let mut image = Image::new(Some(0));
    image.push_function(ExecutableFunction::defined(
        "portable",
        Linkage::Export,
        CallingConvention::Fast,
        vec![],
        vec![AbiParam::normal(ScalarType::I32)],
        1,
        InstructionStream::new(&[
            InstructionRecord::new(Opcode::Xconst16, 4, 1, vec![0, 42, 0])
                .unwrap(),
            InstructionRecord::new(Opcode::Ret, 1, 1, vec![]).unwrap(),
        ])
        .unwrap(),
        vec![],
    ));
    image.push_function(ExecutableFunction::defined(
        "wasm-region",
        Linkage::Export,
        CallingConvention::Fast,
        vec![],
        vec![AbiParam::normal(ScalarType::I32)],
        1,
        InstructionStream::new(&[
            InstructionRecord::new(Opcode::Xconst16, 4, 1, vec![0, 7, 0])
                .unwrap(),
            InstructionRecord::new(Opcode::Ret, 1, 1, vec![]).unwrap(),
        ])
        .unwrap(),
        vec![],
    ));
    module.push_section(executable::encode(&image).unwrap());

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
    let committed_plan = executor.placement_evidence().clone();
    assert_eq!(begun_kernel_regions.get(), 0);
    assert_eq!(preparations.get(), 0);
    assert_eq!(retained_kernel_regions.get(), 0);
    assert_eq!(
        executor.invoke_entry_owned(&[]).unwrap(),
        vec![Value::u32(42)]
    );
    assert_eq!(
        executor.region_executions()[0].fallback_engine,
        Some(FallbackEngine::PolytimeMachine),
    );
    assert_eq!(
        executor.invoke_wasm_entry_owned(&[]).unwrap(),
        vec![Value::u32(42)]
    );
    assert_eq!(
        executor.region_executions()[0].fallback_engine,
        Some(FallbackEngine::PolytimeMachine),
    );
    assert_eq!(executor.preparations()[0].target, Target::Wasm);
    assert!(executor.preparations()[0].ready);
    assert_eq!(executor.preparations()[0].visits, 1);
    let error = executor.invoke_owned(1, &[]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidModule);
    assert_eq!(error.function(), 1);
    assert_eq!(error.pc(), 0);
    assert_eq!(begun_kernel_regions.get(), 0);
    assert_eq!(preparations.get(), 0);
    assert_eq!(retained_kernel_regions.get(), 0);
    assert_eq!(invocations.get(), 0);
    assert_eq!(executor.placement_evidence(), &committed_plan);
}

#[test]
fn telemetry_bootstrap_only_blocks_executor_ready_candidates() {
    for unavailable in [
        CandidateAvailabilityReason::PrepareRejected,
        CandidateAvailabilityReason::MissingRuntime,
        CandidateAvailabilityReason::NonTransactionalRuntime,
    ] {
        let executor = telemetry_gate_plan(unavailable);
        assert!(
            executor.placement_evidence().optimal,
            "{unavailable:?} candidate blocked the exact solve",
        );
        assert_eq!(
            executor.placement_evidence().proof,
            GlobalPlacementProof::ExhaustiveFixedCharge,
        );
        assert!(executor.candidate_availability().iter().any(|candidate| {
            candidate.activation.lane == ExecutionLane::EbpfUser
                && candidate.reason == unavailable
        }));
    }

    let ready = telemetry_gate_plan(CandidateAvailabilityReason::Ready);
    assert!(!ready.placement_evidence().optimal);
    assert_eq!(
        ready.placement_evidence().proof,
        GlobalPlacementProof::PortableBootstrap,
    );
    assert!(ready.candidate_availability().iter().any(|candidate| {
        candidate.activation.lane == ExecutionLane::EbpfUser
            && candidate.reason
                == CandidateAvailabilityReason::BootstrapDeferred
    }));

    let Err(missing_telemetry) =
        telemetry_gate_result(CandidateAvailabilityReason::MissingTelemetry)
    else {
        panic!("demanded MissingTelemetry forged a placement");
    };
    assert_eq!(missing_telemetry.kind(), ErrorKind::InvalidModule);
}

#[test]
fn bootstrap_candidate_cursor_preserves_availability_semantics() {
    let executor = telemetry_gate_plan(CandidateAvailabilityReason::Ready);
    let graphs = executor
        .plans
        .iter()
        .map(|plan| plan.graph.clone())
        .collect::<Vec<_>>();
    let mut availability =
        super::probe_candidate_records(executor.region_executor(), &graphs)
            .unwrap();

    assert!(
        super::enable_incomplete_telemetry_bootstrap(
            &graphs,
            &mut availability,
        )
        .unwrap()
    );
    assert_eq!(availability, executor.candidate_availability());
}

#[test]
fn bootstrap_candidate_cursor_rejects_inventory_shape_drift() {
    let executor = telemetry_gate_plan(CandidateAvailabilityReason::Ready);
    let graphs = executor
        .plans
        .iter()
        .map(|plan| plan.graph.clone())
        .collect::<Vec<_>>();
    let canonical =
        super::probe_candidate_records(executor.region_executor(), &graphs)
            .unwrap();
    assert!(canonical.len() > 1);
    let rejects_without_mutation = |mut records: Vec<CandidateAvailability>| {
        let before = records.clone();
        let result =
            super::enable_incomplete_telemetry_bootstrap(&graphs, &mut records);
        assert!(result.is_err());
        assert_eq!(records, before);
    };

    let mut missing = canonical.clone();
    missing.pop();
    rejects_without_mutation(missing);

    let mut extra = canonical.clone();
    extra.push(canonical[0].clone());
    rejects_without_mutation(extra);

    let mut reordered = canonical;
    let last = reordered.len() - 1;
    reordered.swap(0, last);
    rejects_without_mutation(reordered);
}

#[test]
fn bootstrap_reachability_is_canonical_bound_and_omissions_fail_closed() {
    let mut module = module();
    let independent = module.push_function(explicit_function(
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
        "bootstrap-reachability-v1",
    )
    .unwrap();
    let mut environment = PlacementEnvironment::local();
    environment.devices.insert(DeviceResource::new(
        "bootstrap-dpu",
        DeviceClass::Dpu,
        vec![Target::Ebpf],
    ));
    let bootstrap = |functions: &[u32]| {
        HybridExecutor::with_parts_for_measured_bootstrap_reachability(
            &module,
            LinearMemory::new(1).unwrap(),
            UnsupportedHost,
            UnsupportedRegionExecutor,
            &costs(),
            geometry,
            &environment,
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
    let deferred_device = omitted
        .candidate_availability()
        .iter()
        .filter(|candidate| {
            candidate.activation.device.as_deref() == Some("bootstrap-dpu")
        })
        .collect::<Vec<_>>();
    assert!(!deferred_device.is_empty());
    assert!(deferred_device.iter().all(|candidate| {
        !candidate.available
            && candidate.reason
                == CandidateAvailabilityReason::EnvironmentUnavailable
    }));
    let error = omitted.invoke_owned(independent, &[]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidModule);
    assert_eq!(error.function(), independent);
    assert_eq!(error.pc(), 0);

    let omitted_independent = omitted
        .preparations()
        .iter()
        .filter(|prepared| prepared.function == independent)
        .collect::<Vec<_>>();
    assert_eq!(omitted_independent.len(), 1);
    assert_eq!(omitted_independent[0].visits, 0);
    assert!(!omitted_independent[0].ready);
    assert!(omitted_independent[0].scope.is_none());

    let mut complete = bootstrap(&[entry, independent]).unwrap();
    let complete_independent = complete
        .preparations()
        .iter()
        .filter(|prepared| prepared.function == independent)
        .collect::<Vec<_>>();
    assert_eq!(complete_independent.len(), 1);
    assert_eq!(complete_independent[0].visits, 1);
    assert!(complete_independent[0].ready);
    assert!(complete_independent[0].scope.is_some());
    assert_eq!(
        complete.invoke_owned(independent, &[]),
        Ok(vec![Value::i64(9)])
    );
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

    {
        let mut out = [crate::hybrid::execution::BOUNDARY_ZERO;
            crate::hybrid::execution::MAX_BOUNDARY_VALUES];
        let count = executor.invoke_entry(&[], &mut out).unwrap();
        assert_eq!(&out[..count], [Value::i64(42)]);
    }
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
