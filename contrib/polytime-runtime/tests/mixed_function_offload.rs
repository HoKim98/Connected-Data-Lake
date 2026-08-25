use std::process::Command;

use polyasm::{
    ALWAYS_CAPABILITY_MASK, AlwaysScope, AlwaysScopeKind, ByteOrder, Function,
    Instruction, Module, Opcode, Syscall, ValueType,
};
use polytime_compiler::{
    ActivationIdentity, ActivationTelemetrySample, BuiltinCost,
    CandidateAvailability, Capability, DemandRoot, ExecutionLane,
    FunctionAnalyzer, GlobalPlacementProof, GuestPlacementPlanner, ModuleId,
    PlacementCandidate, RegionAssignment, RegionTelemetrySample, Workload,
    capability::RejectionReason,
    environment::{MetricKind, MetricOrigin},
    graph::{
        BinaryOperator, Immediate, Instruction as GraphInstruction, Operand,
    },
    lower_module, specialize_closed_calls,
};
use polytime_runtime::{
    AutoPlacement, HybridExecutor, LinearMemory, LoopbackHost, PAGE_SIZE,
    RegionPreparation, RegionRoute, Tier1RegionExecutor, Value,
};

#[test]
fn one_run_globally_places_and_executes_every_tier_one_lane() {
    const TEST_NAME: &str =
        "one_run_globally_places_and_executes_every_tier_one_lane";
    if !run_as_root(TEST_NAME) {
        return;
    }

    let module = mixed_guest();
    let mut placement = AutoPlacement::local(Workload::queries(1)).unwrap();
    configure_exact_region_measurements(&module, &mut placement);
    assert_capability_matrix(&module, &placement);
    let blocks = specialized_blocks(&module);

    let mut executor = HybridExecutor::with_parts_and_cost(
        &module,
        LinearMemory::new(1).unwrap(),
        LoopbackHost::new(1, 1, PAGE_SIZE).unwrap(),
        Tier1RegionExecutor::new(*placement.board()),
        placement.model(),
        placement.workload(),
        placement.environment(),
        placement.hints(),
        &BuiltinCost::default(),
    )
    .unwrap();

    for function in 0..module.functions().len() as u32 {
        let preparations = executor
            .preparations()
            .iter()
            .filter(|prepared| prepared.function == function)
            .collect::<Vec<_>>();
        assert!(!preparations.is_empty(), "function {function} is missing");
        if function == blocks.entry {
            assert!(preparations.iter().all(|prepared| {
                prepared.visits != 0
                    && prepared.ready
                    && prepared.scope.is_some()
            }));
        } else {
            assert!(preparations.iter().all(|prepared| {
                prepared.visits == 0
                    && !prepared.ready
                    && prepared.scope.is_none()
            }));
        }
    }
    let reached = executor
        .preparations()
        .iter()
        .filter(|prepared| prepared.visits != 0)
        .collect::<Vec<_>>();
    for lane in tier_one_lanes() {
        assert!(
            reached
                .iter()
                .any(|prepared| prepared.activation.lane == lane),
            "the global optimum did not select {lane:?}",
        );
        assert!(executor.candidate_availability().iter().any(|candidate| {
            candidate.available && candidate.activation.lane == lane
        }));
    }
    assert_eq!(
        reached
            .iter()
            .find(|prepared| prepared.block == blocks.epipe)
            .unwrap()
            .activation
            .lane,
        ExecutionLane::EbpfUser,
    );
    assert_eq!(
        reached
            .iter()
            .find(|prepared| prepared.block == blocks.verilog)
            .unwrap()
            .activation
            .lane,
        ExecutionLane::VerilogEmulator,
    );
    assert_eq!(
        reached
            .iter()
            .find(|prepared| prepared.block == blocks.wasm)
            .unwrap()
            .activation
            .lane,
        ExecutionLane::Wasm,
    );

    let assignments = assignments(executor.preparations());
    let evidence = executor.placement_evidence();
    assert!(evidence.optimal);
    assert_eq!(evidence.proof, GlobalPlacementProof::ExhaustiveFixedCharge);
    assert!(evidence.matches_assignments(&assignments));
    let oracle = exhaustive_minimum(
        executor.preparations(),
        executor.candidate_availability(),
        evidence.workload.queries,
    );
    assert_eq!(evidence.objective_ns, oracle.objective_ns);
    assert_eq!(evidence.states_examined, oracle.states_examined);
    assert_eq!(evidence.candidate_evaluations, oracle.candidate_evaluations);

    assert_eq!(executor.invoke_entry(&[]).unwrap(), [Value::i32(19)]);
    assert_exact_execution_receipts(&executor);
    let events = executor.region_executor().events();
    for lane in tier_one_lanes() {
        assert!(
            events.iter().any(|event| {
                event.completed && event.activation.lane == lane
            })
        );
        assert!(executor.region_executions().iter().any(|execution| {
            execution.prepared
                && execution.activation.lane == lane
                && if lane == ExecutionLane::Wasm {
                    !execution.offload_attempted
                        && !execution.offload_completed
                        && execution.fallback_completed
                } else {
                    execution.offload_attempted
                        && execution.offload_completed
                        && !execution.fallback_completed
                }
        }));
    }
    for (block, lane) in [
        (blocks.epipe, ExecutionLane::EbpfUser),
        (blocks.verilog, ExecutionLane::VerilogEmulator),
        (blocks.wasm, ExecutionLane::Wasm),
    ] {
        assert!(events.iter().any(|event| {
            event.completed
                && event.function_index == blocks.entry
                && event.block == block
                && event.activation.lane == lane
        }));
    }
    assert_eq!(executor.last_stats().function_dispatches, 0);
    assert!(executor.last_stats().offloaded_regions != 0);
    assert!(executor.last_stats().fallback_regions != 0);
}

fn run_as_root(test_name: &str) -> bool {
    const CHILD: &str = "POLYASM_MIXED_KERNEL_CHILD";
    // A filter matching nothing still leaves the harness at exit 0 with
    // `test result: ok. 0 passed`, so the child's own count is the proof
    // that the privileged case ran instead of being filtered away.
    const EXECUTED: &str = "test result: ok. 1 passed; 0 failed;";
    if ::std::env::var_os(CHILD).is_some() {
        return true;
    }
    let executable = ::std::env::current_exe().unwrap();
    let output = Command::new("sudo")
        .args(["-n", "env"])
        .arg(::std::format!("{CHILD}=1"))
        .arg(executable)
        .arg(test_name)
        .args(["--exact", "--nocapture"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(EXECUTED),
        "privileged mixed execution child failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
    false
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct ExhaustiveMinimum {
    candidate_evaluations: u64,
    objective_ns: u128,
    states_examined: u64,
}

fn assignments(preparations: &[RegionPreparation]) -> Vec<RegionAssignment> {
    preparations
        .iter()
        .map(|prepared| {
            let candidate = prepared
                .candidates
                .iter()
                .find(|candidate| candidate.activation == prepared.activation)
                .unwrap();
            RegionAssignment {
                block: prepared.block,
                function: prepared.function,
                lane: prepared.activation.lane,
                placement: candidate.placement(),
                visits: prepared.visits,
            }
        })
        .collect()
}

fn exhaustive_minimum(
    preparations: &[RegionPreparation],
    availability: &[CandidateAvailability],
    queries: u64,
) -> ExhaustiveMinimum {
    let available = |prepared: &RegionPreparation,
                     candidate: &PlacementCandidate| {
        availability.iter().any(|record| {
            record.available
                && record.function == prepared.function
                && record.block == prepared.block
                && record.activation == candidate.activation
        })
    };
    let mut activations = preparations
        .iter()
        .flat_map(|prepared| {
            prepared
                .candidates
                .iter()
                .filter(|candidate| available(prepared, candidate))
                .map(|candidate| candidate.activation.clone())
        })
        .collect::<Vec<_>>();
    activations.sort_by(compare_activations);
    activations.dedup();
    let states_examined = 1_u64 << activations.len();
    let mut minimum = None;
    let mut candidate_evaluations = 0_u64;
    for mask in 0..states_examined {
        let mut reached = vec![false; activations.len()];
        let mut selected_activations = Vec::with_capacity(preparations.len());
        let mut region_cost_ns = 0_u128;
        let mut feasible = true;
        for prepared in preparations {
            let mut selected: Option<&PlacementCandidate> = None;
            for candidate in prepared.candidates.iter() {
                if !available(prepared, candidate) {
                    continue;
                }
                candidate_evaluations =
                    candidate_evaluations.checked_add(1).unwrap();
                let active = activations
                    .binary_search_by(|activation| {
                        compare_activations(activation, &candidate.activation)
                    })
                    .is_ok_and(|index| mask & (1_u64 << index) != 0);
                if !active {
                    continue;
                }
                if selected.is_none_or(|best| {
                    candidate
                        .additive
                        .unwrap()
                        .region_total(prepared.visits)
                        .unwrap()
                        .cmp(
                            &best
                                .additive
                                .unwrap()
                                .region_total(prepared.visits)
                                .unwrap(),
                        )
                        .then_with(|| compare_candidates(candidate, best))
                        .is_lt()
                }) {
                    selected = Some(candidate);
                }
            }
            let Some(selected) = selected else {
                feasible = false;
                break;
            };
            region_cost_ns += selected
                .additive
                .unwrap()
                .region_total(prepared.visits)
                .unwrap();
            if prepared.visits != 0 {
                let index = activations
                    .binary_search_by(|activation| {
                        compare_activations(activation, &selected.activation)
                    })
                    .unwrap();
                reached[index] = true;
            }
            selected_activations.push((
                prepared.visits,
                selected.activation.clone(),
                selected.activation_execution,
            ));
        }
        if !feasible {
            continue;
        }
        if selected_activations
            .iter()
            .find(|(visits, _, complete)| *visits != 0 && *complete)
            .is_some_and(|(_, activation, _)| {
                selected_activations.iter().any(|(visits, selected, _)| {
                    *visits != 0 && selected != activation
                })
            })
        {
            continue;
        }
        let activation_cost_ns = reached
            .iter()
            .enumerate()
            .filter(|(_, reached)| **reached)
            .map(|(index, _)| {
                let additive = preparations
                    .iter()
                    .flat_map(|prepared| prepared.candidates.iter())
                    .find(|candidate| {
                        candidate.activation == activations[index]
                    })
                    .unwrap()
                    .additive
                    .unwrap();
                additive.activation_setup_ns
                    + additive.activation_variable_ns_per_query
                        * u128::from(queries)
            })
            .sum::<u128>();
        let objective_ns = activation_cost_ns + region_cost_ns;
        minimum =
            Some(minimum.map_or(objective_ns, |minimum: u128| {
                minimum.min(objective_ns)
            }));
    }
    ExhaustiveMinimum {
        candidate_evaluations,
        objective_ns: minimum.unwrap(),
        states_examined,
    }
}

fn configure_exact_region_measurements(
    module: &Module,
    placement: &mut AutoPlacement,
) {
    placement.environment_mut().host_identity =
        Some(ModuleId::new("mixed-runtime-host").unwrap());
    let artifact = ::polytime_compiler::module_artifact_id(module).unwrap();
    let graph =
        specialize_closed_calls(&lower_module(module).unwrap()).unwrap();
    let entry = graph.entry.unwrap();
    let candidate = GuestPlacementPlanner
        .candidate_graphs_with_cost_and_roots_for_artifact(
            &graph,
            placement.hints(),
            placement.model(),
            placement.workload(),
            placement.environment(),
            &BuiltinCost::default(),
            &[DemandRoot::entry(entry)],
            artifact,
        )
        .unwrap();
    let (_, graphs, _, _) = candidate.into_parts();
    let mut sequence = 1_u64;
    let candidates = graphs
        .iter()
        .flat_map(|graph| graph.regions())
        .flat_map(|region| region.candidates())
        .filter(|candidate| candidate.activation.runtime_generation == 2)
        .collect::<Vec<_>>();
    let mut activations = Vec::new();
    for candidate in &candidates {
        let region = candidate.region_telemetry.as_ref().unwrap();
        let identity = (candidate.activation.clone(), region.host);
        if !activations.contains(&identity) {
            activations.push(identity);
        }
    }
    for (activation, host) in activations {
        placement.environment_mut().telemetry.push_activation(
            ActivationTelemetrySample {
                activation,
                host: Some(host),
                kind: MetricKind::ExecutionSetupNs,
                origin: MetricOrigin::External,
                sequence,
                value: 1,
            },
        );
        sequence += 1;
    }
    for candidate in candidates {
        let value = match candidate.lane {
            ExecutionLane::EbpfKernel => 1,
            ExecutionLane::EbpfUser => 2,
            ExecutionLane::VerilogEmulator => 3,
            ExecutionLane::Wasm => 1_000,
            // Exact telemetry is all-or-none. Keep the available local native
            // candidate measurable but deliberately more expensive than the
            // four tier-one lanes exercised by this algorithmic workload.
            ExecutionLane::OtherDevice => 2_000,
            _ => continue,
        };
        placement.environment_mut().telemetry.push_region(
            RegionTelemetrySample {
                region: candidate.region_telemetry.clone().unwrap(),
                kind: MetricKind::RegionPreparationNs,
                origin: MetricOrigin::External,
                sequence,
                value: 1,
            },
        );
        sequence += 1;
        placement.environment_mut().telemetry.push_region(
            RegionTelemetrySample {
                region: candidate.region_telemetry.clone().unwrap(),
                kind: MetricKind::RegionExecutionNsPerVisit,
                origin: MetricOrigin::External,
                sequence,
                value,
            },
        );
        sequence += 1;
    }
}

fn assert_exact_execution_receipts(
    executor: &HybridExecutor<LoopbackHost, LinearMemory, Tier1RegionExecutor>,
) {
    let reached = executor
        .preparations()
        .iter()
        .filter(|prepared| prepared.visits != 0)
        .collect::<Vec<_>>();
    let executions = executor.region_executions();
    let events = executor
        .region_executor()
        .events()
        .iter()
        .filter(|event| event.completed)
        .collect::<Vec<_>>();
    assert_eq!(executions.len(), reached.len());
    assert_eq!(
        events.len(),
        executions
            .iter()
            .filter(|execution| execution.route == RegionRoute::Backend)
            .count(),
    );
    for prepared in reached {
        let matching = executions
            .iter()
            .filter(|execution| {
                execution.identity == prepared.identity
                    && execution.function == prepared.function
                    && execution.block == prepared.block
                    && execution.activation == prepared.activation
                    && execution.scope == prepared.scope
            })
            .collect::<Vec<_>>();
        assert_eq!(matching.len(), 1, "missing or duplicate region receipt");
        let backend = events
            .iter()
            .filter(|event| {
                event.identity == prepared.identity
                    && event.function_index == prepared.function
                    && event.block == prepared.block
                    && event.activation == prepared.activation
                    && Some(event.scope) == prepared.scope
            })
            .count();
        if matching[0].route == RegionRoute::Backend {
            assert_eq!(backend, 1, "missing or duplicate backend receipt");
        } else {
            assert_eq!(backend, 0, "control region entered a backend");
        }
    }
}

fn compare_activations(
    lhs: &ActivationIdentity,
    rhs: &ActivationIdentity,
) -> ::core::cmp::Ordering {
    (
        lhs.target.preference(),
        &lhs.target,
        lhs.lane,
        &lhs.device,
        lhs.runtime_fingerprint,
        lhs.runtime_generation,
        &lhs.transport,
    )
        .cmp(&(
            rhs.target.preference(),
            &rhs.target,
            rhs.lane,
            &rhs.device,
            rhs.runtime_fingerprint,
            rhs.runtime_generation,
            &rhs.transport,
        ))
}

fn compare_candidates(
    lhs: &PlacementCandidate,
    rhs: &PlacementCandidate,
) -> ::core::cmp::Ordering {
    (
        lhs.target.preference(),
        &lhs.target,
        lhs.lane,
        &lhs.device,
        lhs.activation.runtime_fingerprint,
        lhs.activation.runtime_generation,
        &lhs.activation.transport,
    )
        .cmp(&(
            rhs.target.preference(),
            &rhs.target,
            rhs.lane,
            &rhs.device,
            rhs.activation.runtime_fingerprint,
            rhs.activation.runtime_generation,
            &rhs.activation.transport,
        ))
}

const fn tier_one_lanes() -> [ExecutionLane; 4] {
    [
        ExecutionLane::EbpfKernel,
        ExecutionLane::EbpfUser,
        ExecutionLane::VerilogEmulator,
        ExecutionLane::Wasm,
    ]
}

#[derive(Copy, Clone)]
struct SpecializedBlocks {
    entry: u32,
    epipe: u32,
    verilog: u32,
    wasm: u32,
}

fn specialized_blocks(module: &Module) -> SpecializedBlocks {
    let source = lower_module(module).unwrap();
    let specialized = specialize_closed_calls(&source).unwrap();
    let entry = specialized.entry.unwrap();
    let function = &specialized.functions[entry as usize];
    let unique = |predicate: &dyn Fn(&GraphInstruction) -> bool| {
        let blocks = function
            .blocks
            .iter()
            .enumerate()
            .filter(|(_, block)| block.instructions.iter().any(predicate))
            .map(|(block, _)| block as u32)
            .collect::<Vec<_>>();
        assert_eq!(blocks.len(), 1, "specialized blocks: {blocks:?}");
        blocks[0]
    };
    let verilog = unique(&|instruction| {
        matches!(
            instruction,
            GraphInstruction::Binary {
                operator: BinaryOperator::DivSigned,
                rhs: Operand::Immediate(Immediate::I32(2)),
                ..
            }
        )
    });
    assert!(function.blocks[verilog as usize].instructions.iter().any(
        |instruction| matches!(
            instruction,
            GraphInstruction::Binary {
                operator: BinaryOperator::RemSigned,
                rhs: Operand::Immediate(Immediate::I32(13)),
                ..
            }
        )
    ));
    SpecializedBlocks {
        entry,
        epipe: unique(&|instruction| {
            matches!(
                instruction,
                GraphInstruction::Syscall { number, .. }
                    if *number == Syscall::EpipeSend as u16
            )
        }),
        verilog,
        wasm: unique(&|instruction| {
            matches!(
                instruction,
                GraphInstruction::Const {
                    value: Immediate::F32(bits),
                    ..
                } if *bits == 1.25_f32.to_bits()
            )
        }),
    }
}

fn assert_capability_matrix(module: &Module, placement: &AutoPlacement) {
    let graph = lower_module(module).unwrap();
    let report = |function: usize| {
        FunctionAnalyzer
            .analyze(&graph.functions[function], placement.hints())
            .unwrap()
    };

    let ebpf_only = report(1);
    assert!(ebpf_only.proves(Capability::Ebpf));
    assert!(!ebpf_only.proves(Capability::Verilog));

    let ebpf_compatible = report(2);
    assert!(ebpf_compatible.proves(Capability::Ebpf));
    assert!(ebpf_compatible.proves(Capability::Wasm));

    let verilog_only = report(3);
    assert!(graph.functions[3].registers.len() <= 8);
    let operations = &graph.functions[3].blocks[0].instructions;
    assert!(operations.iter().any(|instruction| matches!(
        instruction,
        GraphInstruction::Binary {
            operator: BinaryOperator::DivSigned,
            lhs: Operand::Register(_),
            rhs: Operand::Immediate(Immediate::I32(2)),
            ..
        }
    )));
    assert!(operations.iter().any(|instruction| matches!(
        instruction,
        GraphInstruction::Binary {
            operator: BinaryOperator::RemSigned,
            lhs: Operand::Register(_),
            rhs: Operand::Immediate(Immediate::I32(13)),
            ..
        }
    )));
    assert!(!verilog_only.proves(Capability::Ebpf));
    assert!(verilog_only.proves(Capability::Verilog));
    assert!(verilog_only.rejections().iter().any(|rejection| {
        rejection.capability == Capability::Ebpf
            && rejection.reason == RejectionReason::UnsupportedInstruction
            && rejection.instruction.is_some()
    }));
    let emitted =
        ::polytime_compiler::emit::VerilogEmitter::new(*placement.board())
            .emit(&graph.functions[3])
            .unwrap();
    assert!(emitted.contains("$signed(32'h00000002)"));
    assert!(emitted.contains("$signed(32'h0000000d)"));

    let universal = report(4);
    for capability in [Capability::Ebpf, Capability::Verilog, Capability::Wasm]
    {
        assert!(universal.proves(capability));
    }

    let wasm_only = report(5);
    assert!(!wasm_only.proves(Capability::Ebpf));
    assert!(!wasm_only.proves(Capability::Verilog));
    assert!(wasm_only.proves(Capability::Wasm));
}

fn mixed_guest() -> Module {
    let mut module = Module::new(1);
    module.push_function(entry());
    module.push_function(memory_function("ebpf_only", ValueType::I32, 0, 11));
    module.push_function(constant_function(
        "ebpf_compatible",
        ValueType::I32,
        30,
    ));
    module.push_function(verilog_function());
    module.push_function(constant_function("universal", ValueType::I32, 19));
    module.push_function(explicit_function(
        "wasm_only",
        vec![],
        Some(ValueType::F32),
        vec![ValueType::F32],
        vec![
            Instruction::constant(ValueType::F32, 0, 1.25_f32.to_bits() as i64),
            Instruction::return_(ValueType::F32, 0),
        ],
    ));
    module.push_function(memory_function(
        "fixed_pointer_filter",
        ValueType::U32,
        64,
        0x4552_524f,
    ));
    module.push_function(epipe_function());
    module.push_function(constant_function(
        "fixed_chunk_sum",
        ValueType::U32,
        512,
    ));
    module
}

fn entry() -> Function {
    explicit_function(
        "polyasm_entry",
        vec![],
        Some(ValueType::I32),
        vec![
            ValueType::I32,
            ValueType::I32,
            ValueType::I32,
            ValueType::I32,
            ValueType::I32,
            ValueType::I32,
            ValueType::F32,
            ValueType::U32,
            ValueType::U64,
            ValueType::U32,
        ],
        vec![
            Instruction::call(ValueType::I32, 0, 0, 0, 1),
            Instruction::call(ValueType::I32, 1, 0, 0, 2),
            Instruction::unary(Opcode::Move, ValueType::I32, 2, 0),
            Instruction::unary(Opcode::Move, ValueType::I32, 3, 1),
            Instruction::call(ValueType::I32, 4, 2, 2, 3),
            Instruction::call(ValueType::I32, 5, 0, 0, 4),
            Instruction::binary(Opcode::Xor, ValueType::I32, 4, 4, 5),
            Instruction::binary(Opcode::Add, ValueType::I32, 4, 4, 5),
            Instruction::call(ValueType::F32, 6, 0, 0, 5),
            Instruction::call(ValueType::U32, 7, 0, 0, 6),
            Instruction::call(ValueType::U64, 8, 0, 0, 7),
            Instruction::call(ValueType::U32, 9, 0, 0, 8),
            Instruction::return_(ValueType::I32, 4),
        ],
    )
}

fn memory_function(
    name: &str,
    ty: ValueType,
    address: i64,
    value: i64,
) -> Function {
    explicit_function(
        name,
        vec![],
        Some(ty),
        vec![ValueType::U32, ty, ty],
        vec![
            Instruction::constant(ValueType::U32, 0, address),
            Instruction::constant(ty, 1, value),
            Instruction::store(ByteOrder::Little, ty, 0, 1, 0),
            Instruction::load(ByteOrder::Little, ty, 2, 0, 0),
            Instruction::return_(ty, 2),
        ],
    )
}

fn constant_function(name: &str, ty: ValueType, value: i64) -> Function {
    explicit_function(
        name,
        vec![],
        Some(ty),
        vec![ty],
        vec![
            Instruction::constant(ty, 0, value),
            Instruction::return_(ty, 0),
        ],
    )
}

fn verilog_function() -> Function {
    explicit_function(
        "verilog_only",
        vec![ValueType::I32, ValueType::I32],
        Some(ValueType::I32),
        vec![ValueType::I32; 7],
        vec![
            Instruction::constant(ValueType::I32, 2, 2),
            Instruction::binary(Opcode::Div, ValueType::I32, 3, 1, 2),
            Instruction::constant(ValueType::I32, 4, 13),
            Instruction::binary(Opcode::Rem, ValueType::I32, 5, 1, 4),
            Instruction::binary(Opcode::Add, ValueType::I32, 6, 3, 5),
            Instruction::return_(ValueType::I32, 6),
        ],
    )
}

fn epipe_function() -> Function {
    explicit_function(
        "epipe_user",
        vec![],
        Some(ValueType::U64),
        vec![ValueType::U64; 4],
        vec![
            Instruction::constant(ValueType::U64, 0, 1),
            Instruction::constant(ValueType::U64, 1, 0),
            Instruction::constant(ValueType::U64, 2, 0),
            Instruction::syscall(3, 0, Syscall::EpipeSend),
            Instruction::return_(ValueType::U64, 3),
        ],
    )
}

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
    let starts = ::polyasm::always_block_starts(&function)
        .expect("block starts must be representable");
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
