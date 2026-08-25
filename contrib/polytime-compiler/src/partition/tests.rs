use alloc::{string::String, vec, vec::Vec};

use crate::{
    capability::{AnalysisHints, Capability, FunctionAnalyzer},
    cost::{CostModel, ExecutionCost, TargetCost, TransferCost, Workload},
    environment::PlacementEnvironment,
    error::ErrorKind,
    feedback::MeasuredRegionCounter,
    graph::{
        BasicBlock, BinaryOperator, Function, Immediate, Instruction,
        MemoryAddress, MemoryUpperBound, MemoryWidth, Operand, Signature,
        Terminator, ValueType,
    },
    lower::{explicit_function, lower_module},
    target::{NativeArchitecture, Target},
};

use crate::partition::{
    GraphPartitioner, Region, apply_measured_region_counters, close_region,
};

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

#[test]
fn independently_places_float_and_integer_subgraphs() {
    let mut function = Function::new(
        "mixed",
        Signature {
            params: vec![],
            returns: vec![ValueType::I64],
        },
    );
    function.registers.extend([ValueType::F32, ValueType::I64]);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Const {
            dst: 0,
            value: Immediate::F32(0x3f80_0000),
        }],
        Terminator::Jump(1),
    ));
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Binary {
            operator: BinaryOperator::Add,
            ty: ValueType::I64,
            dst: 1,
            lhs: Operand::Immediate(Immediate::I64(19)),
            rhs: Operand::Immediate(Immediate::I64(23)),
        }],
        Terminator::Return(vec![1]),
    ));

    let mut model = CostModel::new(cost(Target::Wasm, 10)).unwrap();
    model.insert(cost(Target::Ebpf, 1));
    let plan = GraphPartitioner
        .plan(
            &function,
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
        )
        .unwrap();

    assert_eq!(plan.regions().len(), 2);
    assert_eq!(plan.regions()[0].placement().target, Target::Wasm);
    assert_eq!(plan.regions()[1].placement().target, Target::Ebpf);
    assert!(!plan.regions()[0].report().proves(Capability::Ebpf));
    assert!(plan.regions()[1].inputs().is_empty());
    assert_eq!(plan.regions()[1].outputs(), &[1]);
    assert_eq!(
        plan.region(1).unwrap().function().name,
        String::from("mixed__block_1")
    );
}

#[test]
fn compiler_statement_boundary_retains_an_eligible_region_inside_a_rejected_function()
 {
    let mut bytecode = ::polyasm::Function::new(
        "mixed-statement",
        vec![],
        Some(::polyasm::ValueType::U32),
        vec![::polyasm::ValueType::F32, ::polyasm::ValueType::U32],
        vec![
            ::polyasm::Instruction::constant(
                ::polyasm::ValueType::F32,
                0,
                i64::from(1.0_f32.to_bits()),
            ),
            ::polyasm::Instruction::constant(::polyasm::ValueType::U32, 1, 42),
            ::polyasm::Instruction::return_(::polyasm::ValueType::U32, 1),
        ],
    );
    bytecode.push_always_scope(::polyasm::AlwaysScope::new(
        ::polyasm::AlwaysScopeKind::Function,
        u32::MAX,
        u32::MAX,
        ::polyasm::ALWAYS_CAPABILITY_MASK & !Capability::Ebpf.bit(),
    ));
    bytecode.push_always_scope(::polyasm::AlwaysScope::new(
        ::polyasm::AlwaysScopeKind::Statement,
        0,
        0,
        0,
    ));
    bytecode.push_always_scope(::polyasm::AlwaysScope::new(
        ::polyasm::AlwaysScopeKind::Statement,
        0,
        1,
        0,
    ));
    bytecode.push_always_scope(::polyasm::AlwaysScope::statement_range(
        1,
        2,
        ::polyasm::ALWAYS_CAPABILITY_MASK,
    ));
    let mut module = ::polyasm::Module::new(1);
    let entry = module.push_function(bytecode);
    module.set_entry(entry);

    let graph = lower_module(&module).unwrap();
    assert_eq!(graph.functions[0].blocks.len(), 3);
    assert_eq!(
        graph.functions[0].capability_ceiling() & Capability::Ebpf.bit(),
        0,
    );

    let mut model = CostModel::new(cost(Target::Wasm, 10)).unwrap();
    model.insert(cost(Target::Ebpf, 1));
    let plan = GraphPartitioner
        .plan(
            &graph.functions[0],
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
        )
        .unwrap();

    assert_eq!(plan.regions().len(), 3);
    assert_eq!(plan.regions()[0].placement().target, Target::Wasm);
    assert_eq!(plan.regions()[1].placement().target, Target::Ebpf);
    assert!(plan.regions()[1].report().proves(Capability::Ebpf));
}

#[test]
fn closed_region_preserves_consecutive_user_ebpf_syscall_registers() {
    let mut function = Function::new("syscall", Signature::default());
    function.registers.extend([ValueType::U64; 4]);
    function.blocks.push(BasicBlock::new(
        vec![
            Instruction::Nop,
            Instruction::Const {
                dst: 1,
                value: Immediate::U64(1),
            },
            Instruction::Const {
                dst: 0,
                value: Immediate::U64(0),
            },
            Instruction::Const {
                dst: 2,
                value: Immediate::U64(16),
            },
            Instruction::Syscall {
                number: ::polyasm::Syscall::EpipeSend as u16,
                args: vec![0, 1, 2],
                results: vec![3],
            },
        ],
        Terminator::Return(vec![]),
    ));

    let region = close_region(
        &function,
        0,
        &[false, false, false, false],
        &[false, false, false, false],
    )
    .unwrap();
    let Instruction::Syscall { args, results, .. } =
        &region.blocks[0].instructions[4]
    else {
        panic!("expected syscall");
    };
    assert_eq!(args, &[0, 1, 2]);
    assert_eq!(results, &[3]);
    let report = FunctionAnalyzer
        .analyze_with_memory(&region, AnalysisHints::default(), 1)
        .unwrap();
    assert!(report.proves(Capability::Ebpf));
    assert!(!report.proves(Capability::LinuxSafe));
}

#[test]
fn portable_fallback_region_can_only_use_the_wasm_lane() {
    let mut function = Function::new("portable", Signature::default());
    function.blocks.push(BasicBlock::new(
        vec![],
        Terminator::PortableFallback { record: 4 },
    ));
    let mut model = CostModel::new(cost(Target::Wasm, 10)).unwrap();
    model.insert(cost(Target::Ebpf, 1));
    model.insert(cost(
        Target::Verilog(String::from("xilinx-zynq-7000-100mhz")),
        1,
    ));
    let plan = GraphPartitioner
        .plan_with_memory(
            &function,
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
            1,
        )
        .unwrap();
    let region = &plan.regions()[0];
    assert_eq!(region.placement().target, Target::Wasm);
    assert_eq!(
        region.function().blocks[0].terminator,
        Terminator::PortableFallback { record: 4 },
    );
    assert!(region.report().proves(Capability::Wasm));
    assert!(!region.report().proves(Capability::Ebpf));
    assert!(!region.report().proves(Capability::Verilog));
}

#[test]
fn partition_preserves_memory_upper_bound_proof() {
    let upper_bound = MemoryUpperBound::new(65_532);
    let mut function = Function::new(
        "bounded",
        Signature {
            params: vec![ValueType::U64],
            returns: vec![ValueType::U32],
        },
    );
    function.registers.push(ValueType::U32);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Load {
            order: ::polyasm::ByteOrder::Little,
            ty: ValueType::U32,
            width: MemoryWidth::U32,
            dst: 1,
            address: MemoryAddress::Register {
                base: 0,
                offset: 0,
                upper_bound: Some(upper_bound),
            },
        }],
        Terminator::Return(vec![1]),
    ));
    let region =
        close_region(&function, 0, &[true, false], &[false, true]).unwrap();
    let Instruction::Load { address, .. } = &region.blocks[0].instructions[0]
    else {
        panic!("expected load");
    };
    assert_eq!(
        *address,
        MemoryAddress::Register {
            base: 0,
            offset: 0,
            upper_bound: Some(upper_bound),
        }
    );
}

#[test]
fn memory_context_preserves_native_placement() {
    let mut function = Function::new(
        "fixed",
        Signature {
            params: vec![],
            returns: vec![ValueType::U64],
        },
    );
    function.registers.push(ValueType::U64);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Load {
            order: ::polyasm::ByteOrder::Little,
            ty: ValueType::U64,
            width: MemoryWidth::U64,
            dst: 0,
            address: MemoryAddress::Fixed(0),
        }],
        Terminator::Return(vec![0]),
    ));
    let native = Target::Native(NativeArchitecture::current().unwrap());
    let mut model = CostModel::new(cost(Target::Wasm, 10)).unwrap();
    model.insert(cost(native.clone(), 1));
    let environment = PlacementEnvironment::local();
    let unknown = GraphPartitioner
        .plan(
            &function,
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &environment,
        )
        .unwrap();
    let fixed = GraphPartitioner
        .plan_with_memory(
            &function,
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &environment,
            1,
        )
        .unwrap();
    assert_eq!(unknown.regions()[0].placement().target, Target::Wasm);
    assert_eq!(fixed.regions()[0].placement().target, native);
    assert_eq!(fixed.regions()[0].report().memory_pages(), Some(1));
}

#[test]
fn verified_calls_retain_the_mandatory_wasm_fallback() {
    let mut module = ::polyasm::Module::new(1);
    module.push_function(explicit_function(
        "callee",
        vec![],
        Some(::polyasm::ValueType::I32),
        vec![::polyasm::ValueType::I32],
        vec![
            ::polyasm::Instruction::constant(::polyasm::ValueType::I32, 0, 7),
            ::polyasm::Instruction::return_(::polyasm::ValueType::I32, 0),
        ],
    ));
    let entry = module.push_function(explicit_function(
        "caller",
        vec![],
        Some(::polyasm::ValueType::I32),
        vec![::polyasm::ValueType::I32],
        vec![
            ::polyasm::Instruction::call(::polyasm::ValueType::I32, 0, 0, 0, 0),
            ::polyasm::Instruction::return_(::polyasm::ValueType::I32, 0),
        ],
    ));
    module.set_entry(entry);
    let graph = lower_module(&module).unwrap();
    let model = CostModel::new(cost(Target::Wasm, 1)).unwrap();
    let plan = GraphPartitioner
        .plan(
            &graph.functions[1],
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
        )
        .unwrap();
    assert_eq!(plan.regions()[0].placement().target, Target::Wasm);
    assert!(plan.regions()[0].report().proves(Capability::Wasm));
}

#[test]
fn loop_liveness_reaches_a_fixed_point() {
    let mut function = Function::new(
        "loop",
        Signature {
            params: vec![ValueType::I32],
            returns: vec![ValueType::I32],
        },
    );
    function.registers.push(ValueType::I32);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Move { dst: 1, src: 0 }],
        Terminator::Jump(1),
    ));
    function.blocks.push(
        BasicBlock::new(
            vec![Instruction::Binary {
                operator: BinaryOperator::Sub,
                ty: ValueType::I32,
                dst: 1,
                lhs: Operand::Register(1),
                rhs: Operand::Immediate(Immediate::I32(1)),
            }],
            Terminator::Branch {
                condition: 1,
                when_true: 1,
                when_false: 2,
            },
        )
        .with_loop_bound(8),
    );
    function
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Return(vec![1])));
    let model = CostModel::new(cost(Target::Wasm, 1)).unwrap();
    let plan = GraphPartitioner
        .plan(
            &function,
            AnalysisHints::default(),
            &model,
            Workload::queries(1),
            &PlacementEnvironment::local(),
        )
        .unwrap();

    assert_eq!(plan.region(1).unwrap().inputs(), &[1]);
    assert_eq!(plan.region(1).unwrap().outputs(), &[1]);
    assert_eq!(plan.region(2).unwrap().inputs(), &[1]);
}

#[test]
fn conservative_demand_charges_both_branch_arms_and_join_once() {
    let mut function = Function::new(
        "demand",
        Signature {
            params: vec![ValueType::I32],
            returns: vec![],
        },
    );
    function.blocks.push(BasicBlock::new(
        vec![],
        Terminator::Branch {
            condition: 0,
            when_true: 1,
            when_false: 2,
        },
    ));
    function
        .blocks
        .push(BasicBlock::new(vec![Instruction::Nop], Terminator::Jump(3)));
    function
        .blocks
        .push(BasicBlock::new(vec![Instruction::Nop], Terminator::Jump(3)));
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Nop],
        Terminator::Return(vec![]),
    ));
    let plan = GraphPartitioner
        .plan(
            &function,
            AnalysisHints::default(),
            &CostModel::new(cost(Target::Wasm, 1)).unwrap(),
            Workload::queries(3),
            &PlacementEnvironment::local(),
        )
        .unwrap();
    assert_eq!(plan.regions().len(), 4);
    assert!(plan.regions().iter().all(|region| region.visits() == 3));
}

#[test]
fn measured_demand_requires_every_reachable_counter_exactly_once() {
    let function = Function::from_verified_parts(
        String::from("measured"),
        Signature::default(),
        vec![],
        vec![
            BasicBlock::new(vec![], Terminator::Jump(1)),
            BasicBlock::new(vec![], Terminator::Return(vec![])),
        ],
        0,
        vec![],
        None,
    );
    let mut graphs = vec![
        GraphPartitioner
            .plan(
                &function,
                AnalysisHints::default(),
                &CostModel::new(cost(Target::Wasm, 1)).unwrap(),
                Workload::queries(9),
                &PlacementEnvironment::local(),
            )
            .unwrap(),
    ];
    let counters = [
        MeasuredRegionCounter {
            block: 1,
            function: 0,
            visits: 0,
        },
        MeasuredRegionCounter {
            block: 0,
            function: 0,
            visits: 4,
        },
    ];
    apply_measured_region_counters(&mut graphs, &counters, 3).unwrap();
    assert_eq!(graphs[0].regions()[0].visits(), 12);
    assert_eq!(graphs[0].regions()[1].visits(), 0);

    let missing =
        apply_measured_region_counters(&mut graphs, &counters[..1], 3)
            .unwrap_err();
    assert_eq!(missing.kind(), ErrorKind::UnmodeledGlobalConstraint);
    let duplicate = apply_measured_region_counters(
        &mut graphs,
        &[counters[0], counters[0]],
        3,
    )
    .unwrap_err();
    assert_eq!(duplicate.kind(), ErrorKind::UnmodeledGlobalConstraint);
    let extra = apply_measured_region_counters(
        &mut graphs,
        &[
            counters[0],
            MeasuredRegionCounter {
                block: 9,
                function: 0,
                visits: 1,
            },
        ],
        3,
    )
    .unwrap_err();
    assert_eq!(extra.kind(), ErrorKind::UnmodeledGlobalConstraint);
}

#[test]
fn sequential_and_nested_loops_have_region_specific_demand() {
    let mut sequential = Function::new(
        "sequential",
        Signature {
            params: vec![ValueType::I32],
            returns: vec![],
        },
    );
    sequential.blocks.extend([
        BasicBlock::new(vec![], Terminator::Jump(1)),
        BasicBlock::new(
            vec![],
            Terminator::Branch {
                condition: 0,
                when_true: 2,
                when_false: 3,
            },
        ),
        BasicBlock::new(vec![], Terminator::Jump(1)).with_loop_bound(3),
        BasicBlock::new(vec![], Terminator::Jump(4)),
        BasicBlock::new(
            vec![],
            Terminator::Branch {
                condition: 0,
                when_true: 5,
                when_false: 6,
            },
        ),
        BasicBlock::new(vec![], Terminator::Jump(4)).with_loop_bound(5),
        BasicBlock::new(vec![], Terminator::Return(vec![])),
    ]);
    let model = CostModel::new(cost(Target::Wasm, 1)).unwrap();
    let sequential = GraphPartitioner
        .plan(
            &sequential,
            AnalysisHints::default(),
            &model,
            Workload::queries(2),
            &PlacementEnvironment::local(),
        )
        .unwrap();
    assert_eq!(
        sequential
            .regions()
            .iter()
            .map(Region::visits)
            .collect::<Vec<_>>(),
        [2, 8, 6, 2, 12, 10, 2],
    );

    let mut nested = Function::new(
        "nested",
        Signature {
            params: vec![ValueType::I32],
            returns: vec![],
        },
    );
    nested.blocks.extend([
        BasicBlock::new(
            vec![],
            Terminator::Branch {
                condition: 0,
                when_true: 1,
                when_false: 5,
            },
        ),
        BasicBlock::new(
            vec![],
            Terminator::Branch {
                condition: 0,
                when_true: 2,
                when_false: 3,
            },
        ),
        BasicBlock::new(vec![], Terminator::Jump(1)).with_loop_bound(5),
        BasicBlock::new(vec![], Terminator::Jump(4)),
        BasicBlock::new(vec![], Terminator::Jump(0)).with_loop_bound(3),
        BasicBlock::new(vec![], Terminator::Return(vec![])),
    ]);
    let nested = GraphPartitioner
        .plan(
            &nested,
            AnalysisHints::default(),
            &model,
            Workload::queries(2),
            &PlacementEnvironment::local(),
        )
        .unwrap();
    assert_eq!(
        nested
            .regions()
            .iter()
            .map(Region::visits)
            .collect::<Vec<_>>(),
        [8, 36, 30, 6, 6, 2],
    );
}

#[test]
fn final_non_latch_loop_exit_charges_the_reached_body_once_more() {
    let mut function = Function::new(
        "final_body_exit",
        Signature {
            params: vec![ValueType::I32],
            returns: vec![],
        },
    );
    function.blocks.extend([
        BasicBlock::new(vec![], Terminator::Jump(1)),
        BasicBlock::new(
            vec![],
            Terminator::Branch {
                condition: 0,
                when_true: 2,
                when_false: 4,
            },
        ),
        BasicBlock::new(
            vec![Instruction::Nop],
            Terminator::Branch {
                condition: 0,
                when_true: 3,
                when_false: 4,
            },
        ),
        BasicBlock::new(vec![], Terminator::Jump(1)).with_loop_bound(3),
        BasicBlock::new(vec![], Terminator::Return(vec![])),
    ]);
    let plan = GraphPartitioner
        .plan(
            &function,
            AnalysisHints::default(),
            &CostModel::new(cost(Target::Wasm, 1)).unwrap(),
            Workload::queries(2),
            &PlacementEnvironment::local(),
        )
        .unwrap();

    assert_eq!(
        plan.regions()
            .iter()
            .map(Region::visits)
            .collect::<Vec<_>>(),
        [2, 8, 8, 6, 2],
    );
}

#[test]
fn conservative_demand_overflow_fails_closed() {
    let mut function = Function::new(
        "overflow",
        Signature {
            params: vec![ValueType::I32],
            returns: vec![],
        },
    );
    function.blocks.extend([
        BasicBlock::new(
            vec![],
            Terminator::Branch {
                condition: 0,
                when_true: 1,
                when_false: 4,
            },
        ),
        BasicBlock::new(
            vec![],
            Terminator::Branch {
                condition: 0,
                when_true: 2,
                when_false: 3,
            },
        ),
        BasicBlock::new(vec![], Terminator::Jump(1)).with_loop_bound(u64::MAX),
        BasicBlock::new(vec![], Terminator::Jump(0)).with_loop_bound(u64::MAX),
        BasicBlock::new(vec![], Terminator::Return(vec![])),
    ]);
    let error = GraphPartitioner
        .plan(
            &function,
            AnalysisHints::default(),
            &CostModel::new(cost(Target::Wasm, 1)).unwrap(),
            Workload::queries(u64::MAX),
            &PlacementEnvironment::local(),
        )
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ArithmeticOverflow);
}
