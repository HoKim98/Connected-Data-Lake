use alloc::vec;

use crate::{
    capability::{AnalysisHints, Capability, FunctionAnalyzer, ScopeKind},
    cost::{CostModel, ExecutionCost, TargetCost, TransferCost, Workload},
    emit::{EbpfEmitter, UserEbpfEmitter},
    environment::{
        DeviceClass, DeviceInventory, DeviceResource, PlacementEnvironment,
        TelemetrySnapshot,
    },
    error::ErrorKind,
    graph::{
        BasicBlock, CallableKind, Function as GraphFunction, Immediate,
        Instruction as GraphInstruction, MemoryAddress, MemoryUpperBound,
        MemoryWidth, Signature, Terminator, ValueType,
    },
    lower::{
        explicit_function, lower_function, lower_module, lowered_module_entry,
        source_callable_kind,
    },
    placement::{ExecutionLane, GuestPlacementPlanner},
    target::Target,
};

#[test]
fn absent_wire_entry_lowers_to_no_graph_entry() {
    assert_eq!(lowered_module_entry(0), Some(0));
    assert_eq!(lowered_module_entry(u32::MAX), None);
}

fn lower(
    function: ::polyasm::Function,
    memory_pages: u32,
) -> crate::graph::Function {
    let mut module = ::polyasm::Module::new(memory_pages);
    module.push_function(function);
    lower_module(&module).unwrap().functions.remove(0)
}

fn load_address(function: &crate::graph::Function) -> MemoryAddress {
    function
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .find_map(|instruction| match instruction {
            GraphInstruction::Load { address, .. } => Some(*address),
            _ => None,
        })
        .unwrap()
}

fn ranged_load() -> ::polyasm::Function {
    explicit_function(
        "ranged",
        vec![::polyasm::ValueType::U64],
        Some(::polyasm::ValueType::U32),
        vec![
            ::polyasm::ValueType::U64,
            ::polyasm::ValueType::U64,
            ::polyasm::ValueType::U64,
            ::polyasm::ValueType::U32,
        ],
        vec![
            ::polyasm::Instruction::constant(
                ::polyasm::ValueType::U64,
                1,
                65_532,
            ),
            ::polyasm::Instruction::binary(
                ::polyasm::Opcode::And,
                ::polyasm::ValueType::U64,
                2,
                0,
                1,
            ),
            ::polyasm::Instruction::load(
                ::polyasm::ByteOrder::Little,
                ::polyasm::ValueType::U32,
                3,
                2,
                0,
            ),
            ::polyasm::Instruction::return_(::polyasm::ValueType::U32, 3),
        ],
    )
}

#[test]
fn splits_linear_bytecode_at_branches() {
    let mut module = ::polyasm::Module::new(1);
    let function = explicit_function(
        "entry",
        vec![],
        None,
        vec![],
        vec![::polyasm::Instruction::branch(0)],
    );
    module.push_function(function);
    let lowered = lower_module(&module).unwrap();
    assert_eq!(lowered.functions.len(), 1);
    assert!(matches!(
        lowered.functions[0].blocks[0].terminator,
        Terminator::Jump(0)
    ));
}

#[test]
fn proven_constant_divisor_lowers_to_an_immediate_operand() {
    let function = explicit_function(
        "division",
        vec![::polyasm::ValueType::I32],
        Some(::polyasm::ValueType::I32),
        vec![::polyasm::ValueType::I32; 3],
        vec![
            ::polyasm::Instruction::constant(::polyasm::ValueType::I32, 1, 2),
            ::polyasm::Instruction::binary(
                ::polyasm::Opcode::Div,
                ::polyasm::ValueType::I32,
                2,
                0,
                1,
            ),
            ::polyasm::Instruction::return_(::polyasm::ValueType::I32, 2),
        ],
    );
    let lowered = lower(function, 1);
    assert!(
        matches!(
            lowered.blocks[0].instructions.as_slice(),
            [
                GraphInstruction::Nop,
                GraphInstruction::Binary {
                    operator: crate::graph::BinaryOperator::DivSigned,
                    lhs: crate::graph::Operand::Register(0),
                    rhs: crate::graph::Operand::Immediate(Immediate::I32(2)),
                    ..
                }
            ]
        ),
        "{:?}",
        lowered.blocks[0].instructions
    );
    let board =
        crate::emit::FpgaBoard::from_target(crate::emit::FPGA_TARGET_NAMES[0])
            .unwrap();
    let report = FunctionAnalyzer
        .analyze(
            &lowered,
            AnalysisHints {
                machine_clock: Some(board.clock()),
            },
        )
        .unwrap();
    assert!(!report.proves(Capability::Ebpf));
    assert!(report.proves(Capability::Verilog));
    assert!(crate::emit::UserEbpfEmitter.emit(&lowered).is_err());
    assert!(
        crate::emit::VerilogEmitter::new(board)
            .emit(&lowered)
            .is_ok()
    );
}

#[test]
fn folds_raw_pointer_guards_into_a_kernel_ebpf_function() {
    use polyasm::{Instruction, Opcode, ValueType};

    let function = explicit_function(
        "ebpf_only",
        vec![],
        Some(ValueType::U32),
        vec![ValueType::U32; 11],
        vec![
            Instruction::constant(ValueType::U32, 1, 11),
            Instruction::constant(ValueType::U32, 2, 512),
            Instruction::unary(Opcode::Move, ValueType::U32, 3, 2),
            Instruction::constant(ValueType::U32, 8, 3),
            Instruction::binary(Opcode::And, ValueType::U32, 4, 3, 8),
            Instruction::constant(ValueType::U32, 9, 0),
            Instruction::binary(Opcode::CompareEq, ValueType::U32, 5, 4, 9),
            Instruction::branch_if(5, 9),
            Instruction::trap(),
            Instruction::constant(ValueType::U32, 10, 0),
            Instruction::binary(Opcode::CompareEq, ValueType::U32, 6, 3, 10),
            Instruction::unary(Opcode::Not, ValueType::U32, 7, 6),
            Instruction::branch_if(7, 14),
            Instruction::trap(),
            Instruction::unary(Opcode::Move, ValueType::U32, 0, 1),
            Instruction::return_(ValueType::U32, 0),
        ],
    );

    let lowered = lower(function, 1);
    let report = FunctionAnalyzer
        .analyze(&lowered, AnalysisHints::default())
        .unwrap();

    assert_eq!(lowered.blocks.len(), 3);
    assert_eq!(lowered.registers, [crate::graph::ValueType::U32]);
    assert!(lowered.blocks.iter().all(|block| !matches!(
        block.terminator,
        Terminator::Branch { .. } | Terminator::Unreachable
    )));
    assert!(report.proves(Capability::Ebpf));
    assert!(report.proves(Capability::LinuxSafe));
    assert!(!EbpfEmitter::default().emit(&lowered).unwrap().is_empty());
    assert!(!UserEbpfEmitter.emit(&lowered).unwrap().is_empty());

    let board =
        crate::emit::FpgaBoard::from_target(crate::emit::FPGA_TARGET_NAMES[0])
            .unwrap();
    let verilog = Target::Verilog(board.target().into());
    let target_cost = |target, nanoseconds| TargetCost {
        target,
        transfer: TransferCost::LOCAL,
        execute: ExecutionCost {
            setup_ns: 0,
            ns_per_query: nanoseconds,
        },
    };
    let mut model = CostModel::new(target_cost(Target::Wasm, 100)).unwrap();
    model.insert(target_cost(Target::Ebpf, 50));
    model.insert(target_cost(verilog.clone(), 1));
    let mut devices = DeviceInventory::default();
    devices.insert(DeviceResource::new(
        "polyasm-verilog-emulator",
        DeviceClass::Cpu,
        vec![verilog],
    ));
    let module = crate::graph::Module {
        functions: vec![lowered],
        entry: Some(0),
        memory_pages: 1,
        debug: None,
    };
    let placement = GuestPlacementPlanner
        .plan(
            &module,
            AnalysisHints {
                machine_clock: Some(board.clock()),
            },
            &model,
            Workload::queries(1),
            &PlacementEnvironment {
                devices,
                telemetry: TelemetrySnapshot::default(),
                host_identity: None,
                host_available: true,
                kernel_runtime_fingerprint: None,
            },
        )
        .unwrap();
    assert!(placement.assignments().iter().any(|assignment| {
        assignment.function == 0 && assignment.lane == ExecutionLane::EbpfKernel
    }));
}

#[test]
fn compiler_negative_scope_is_a_fail_closed_target_ceiling() {
    use polyasm::{AlwaysScope, AlwaysScopeKind, Instruction, ValueType};

    let mut function = ::polyasm::Function::new(
        "ebpf-only",
        vec![],
        Some(ValueType::U32),
        vec![ValueType::U32],
        vec![
            Instruction::constant(ValueType::U32, 0, 11),
            Instruction::return_(ValueType::U32, 0),
        ],
    );
    function.push_always_scope(AlwaysScope::new(
        AlwaysScopeKind::Function,
        u32::MAX,
        u32::MAX,
        ::polyasm::ALWAYS_CAPABILITY_MASK & !Capability::Verilog.bit(),
    ));
    function.push_always_scope(AlwaysScope::new(
        AlwaysScopeKind::Statement,
        0,
        0,
        ::polyasm::ALWAYS_CAPABILITY_MASK,
    ));

    let lowered = lower(function, 1);
    let report = FunctionAnalyzer
        .analyze(
            &lowered,
            AnalysisHints {
                machine_clock: Some(
                    crate::emit::FpgaBoard::from_target(
                        crate::emit::FPGA_TARGET_NAMES[0],
                    )
                    .unwrap()
                    .clock(),
                ),
            },
        )
        .unwrap();

    assert!(report.proves(Capability::Ebpf));
    assert!(report.proves(Capability::Wasm));
    assert!(!report.proves(Capability::Verilog));
    assert!(report.rejections().iter().any(|rejection| {
        rejection.capability == Capability::Verilog
            && rejection.reason
                == crate::capability::RejectionReason::CompilerEvidence
    }));
}

#[test]
fn verified_callable_kind_survives_raw_symbol_lowering() {
    use polyasm::{AlwaysScope, AlwaysScopeKind, Instruction};

    let scoped = |name: &str, kind| {
        let mut function = ::polyasm::Function::new(
            name,
            vec![],
            None,
            vec![],
            vec![Instruction::return_void()],
        );
        function.push_always_scope(AlwaysScope::new(
            kind,
            u32::MAX,
            u32::MAX,
            ::polyasm::ALWAYS_CAPABILITY_MASK,
        ));
        lower(function, 1)
    };
    let closure = scoped("_RNCNvCs_raw_v0_symbol", AlwaysScopeKind::Closure);
    let function = scoped("misleading::{closure#0}", AlwaysScopeKind::Function);

    assert_eq!(
        FunctionAnalyzer
            .analyze(&closure, AnalysisHints::default())
            .unwrap()
            .scopes()[0]
            .kind(),
        ScopeKind::Closure,
    );
    assert_eq!(
        FunctionAnalyzer
            .analyze(&function, AnalysisHints::default())
            .unwrap()
            .scopes()[0]
            .kind(),
        ScopeKind::Function,
    );
}

#[test]
fn retains_a_branch_when_its_condition_is_not_statically_known() {
    let function = explicit_function(
        "unknown",
        vec![::polyasm::ValueType::U32],
        None,
        vec![::polyasm::ValueType::U32],
        vec![
            ::polyasm::Instruction::branch_if(0, 2),
            ::polyasm::Instruction::return_void(),
            ::polyasm::Instruction::return_void(),
        ],
    );

    let lowered = lower_function(&function).unwrap();

    assert_eq!(lowered.blocks.len(), 3);
    assert!(matches!(
        lowered.blocks[0].terminator,
        Terminator::Branch {
            when_true: 2,
            when_false: 1,
            ..
        }
    ));
}

#[test]
fn lowers_portable_fallback_as_an_opaque_terminal() {
    use polyasm::{AlwaysScope, AlwaysScopeKind};

    let mut function = ::polyasm::Function::new(
        "portable",
        vec![],
        None,
        vec![],
        vec![::polyasm::Instruction::portable_fallback(17)],
    );
    function.push_always_scope(AlwaysScope::new(
        AlwaysScopeKind::Function,
        u32::MAX,
        u32::MAX,
        0,
    ));
    let lowered = lower_function(&function).unwrap();
    assert!(lowered.blocks[0].instructions.is_empty());
    assert_eq!(
        lowered.blocks[0].terminator,
        Terminator::PortableFallback { record: 17 },
    );
    let report = FunctionAnalyzer
        .analyze(&lowered, AnalysisHints::default())
        .unwrap();
    assert!(report.proves(Capability::Wasm));
    assert!(!report.proves(Capability::Rust));
    assert!(!report.proves(Capability::Ebpf));
    assert!(!report.proves(Capability::Verilog));
    assert!(!report.proves(Capability::StaticMemory));
}

#[test]
fn callable_kind_defaults_absent_and_rejects_ambiguous_roots() {
    use polyasm::{AlwaysScope, AlwaysScopeKind};

    let absent = ::polyasm::Function::new(
        "absent",
        vec![],
        None,
        vec![],
        vec![::polyasm::Instruction::return_void()],
    );
    assert_eq!(
        source_callable_kind(&absent).unwrap(),
        CallableKind::Function,
    );

    let fallback = || {
        ::polyasm::Function::new(
            "portable",
            vec![],
            None,
            vec![],
            vec![::polyasm::Instruction::portable_fallback(0)],
        )
    };
    assert_eq!(
        source_callable_kind(&fallback()).unwrap(),
        CallableKind::Function,
    );

    let mut forged = fallback();
    forged.push_always_scope(AlwaysScope::new(
        AlwaysScopeKind::Statement,
        u32::MAX,
        u32::MAX,
        0,
    ));
    assert_eq!(
        source_callable_kind(&forged).unwrap_err().kind(),
        ErrorKind::InvalidSignature,
    );

    let mut conflicting = fallback();
    for kind in [AlwaysScopeKind::Function, AlwaysScopeKind::Closure] {
        conflicting.push_always_scope(AlwaysScope::new(
            kind,
            u32::MAX,
            u32::MAX,
            0,
        ));
    }
    assert_eq!(
        source_callable_kind(&conflicting).unwrap_err().kind(),
        ErrorKind::InvalidProperty,
    );
}

#[test]
fn lowers_all_hint_kinds() {
    let mut module = ::polyasm::Module::new(1);
    let mut function = explicit_function(
        "hinted",
        vec![],
        None,
        vec![::polyasm::ValueType::I32],
        vec![
            ::polyasm::Instruction::constant(::polyasm::ValueType::I32, 0, 1),
            ::polyasm::Instruction::branch_if(0, 1),
            ::polyasm::Instruction::return_void(),
        ],
    );
    function.push_hint(::polyasm::Hint::new(
        ::polyasm::HintKind::Machine,
        1,
        2,
        4,
    ));
    function.push_hint(::polyasm::Hint::new(
        ::polyasm::HintKind::Compiler,
        1,
        2,
        1,
    ));
    function.push_hint(::polyasm::Hint::new(
        ::polyasm::HintKind::Runtime,
        0,
        2,
        77,
    ));
    module.push_function(function);

    let lowered = lower_module(&module).unwrap();
    let function = &lowered.functions[0];
    assert_eq!(function.blocks[1].loop_bound, Some(4));
    assert_eq!(function.blocks[1].branch_likelihood, None);
    assert_eq!(function.runtime_hints, [77]);
}

#[test]
fn maps_bytecode_pcs_to_exact_rust_source_offsets() {
    let source =
        b"\xef\xbb\xbffn prelude() {}\r\nfn answer() -> i32 { 42 }".to_vec();
    let mut module = ::polyasm::Module::new(1);
    let source_index = module.push_source(::polyasm::Source::new(
        ::polyasm::SourceLanguage::Rust,
        "answer.rs",
        source.clone(),
    ));
    let mut function = explicit_function(
        "answer",
        vec![],
        Some(::polyasm::ValueType::I32),
        vec![::polyasm::ValueType::I32],
        vec![
            ::polyasm::Instruction::constant(::polyasm::ValueType::I32, 0, 42),
            ::polyasm::Instruction::return_(::polyasm::ValueType::I32, 0),
        ],
    );
    function.set_source(Some(source_index));
    function.push_location(::polyasm::DebugLocation::new(
        0,
        source_index,
        2,
        22,
    ));
    function.push_location(::polyasm::DebugLocation::new(
        1,
        source_index,
        2,
        25,
    ));
    let entry = module.push_function(function);
    module.set_entry(entry);

    let lowered = lower_module(&module).unwrap();
    let debug = lowered.debug.unwrap();
    assert_eq!(debug.rust, source);
    assert_eq!(debug.mappings.len(), 2);
    assert_eq!(debug.mappings[0].instruction, 0);
    assert_eq!(
        debug.mappings[0].source_start,
        u32::try_from(
            source
                .windows(2)
                .position(|window| window == b"42")
                .unwrap()
        )
        .unwrap(),
    );
    assert_eq!(debug.mappings[1].instruction, 1);
    assert_eq!(debug.mappings[1].source_start, source.len() as u32 - 1);
}

#[test]
fn lowers_typed_debug_scope_place_and_live_range_without_source_tokens() {
    let mut function = explicit_function(
        "answer",
        vec![],
        Some(::polyasm::ValueType::I32),
        vec![::polyasm::ValueType::I32],
        vec![
            ::polyasm::Instruction::constant(::polyasm::ValueType::I32, 0, 42),
            ::polyasm::Instruction::return_(::polyasm::ValueType::I32, 0),
        ],
    );
    function.push_debug_scope(::polyasm::DebugScope::new(None));
    function.push_debug_scope(::polyasm::DebugScope::new(Some(0)));
    function.push_debug_variable(::polyasm::DebugVariable::new(
        "answer",
        1,
        2,
        Some(0),
        vec![
            ::polyasm::DebugProjection::Deref,
            ::polyasm::DebugProjection::Field(3),
            ::polyasm::DebugProjection::Index(2),
            ::polyasm::DebugProjection::ConstantIndex {
                offset: 1,
                min_length: 4,
                from_end: true,
            },
            ::polyasm::DebugProjection::Subslice {
                from: 1,
                to: 2,
                from_end: false,
            },
            ::polyasm::DebugProjection::Downcast(5),
            ::polyasm::DebugProjection::OpaqueCast,
            ::polyasm::DebugProjection::UnwrapUnsafeBinder,
        ],
        vec![::polyasm::DebugRange::new(0, 2)],
    ));

    let lowered = lower(function, 1);
    assert_eq!(
        lowered.debug_scopes,
        [
            crate::graph::DebugScope { parent: None },
            crate::graph::DebugScope { parent: Some(0) }
        ]
    );
    assert_eq!(lowered.debug_variables.len(), 1);
    let variable = &lowered.debug_variables[0];
    assert_eq!(variable.name, "answer");
    assert_eq!(variable.scope, 1);
    assert_eq!(variable.register, Some(0));
    assert_eq!(
        variable.projections,
        [
            crate::graph::DebugProjection::Deref,
            crate::graph::DebugProjection::Field(3),
            crate::graph::DebugProjection::Index(2),
            crate::graph::DebugProjection::ConstantIndex {
                offset: 1,
                min_length: 4,
                from_end: true,
            },
            crate::graph::DebugProjection::Subslice {
                from: 1,
                to: 2,
                from_end: false,
            },
            crate::graph::DebugProjection::Downcast(5),
            crate::graph::DebugProjection::OpaqueCast,
            crate::graph::DebugProjection::UnwrapUnsafeBinder,
        ]
    );
    assert_eq!(
        variable.ranges,
        [crate::graph::DebugRange { start: 0, end: 2 }]
    );
}

#[test]
fn remaps_debug_locations_after_impossible_blocks_are_removed() {
    let mut module = ::polyasm::Module::new(1);
    let source = module.push_source(::polyasm::Source::new(
        ::polyasm::SourceLanguage::Rust,
        "guard.rs",
        b"abc".to_vec(),
    ));
    let mut function = explicit_function(
        "guard",
        vec![],
        Some(::polyasm::ValueType::U32),
        vec![::polyasm::ValueType::U32; 2],
        vec![
            ::polyasm::Instruction::constant(::polyasm::ValueType::U32, 0, 1),
            ::polyasm::Instruction::branch_if(0, 3),
            ::polyasm::Instruction::trap(),
            ::polyasm::Instruction::constant(::polyasm::ValueType::U32, 1, 42),
            ::polyasm::Instruction::return_(::polyasm::ValueType::U32, 1),
        ],
    );
    function.set_source(Some(source));
    function.push_debug_scope(::polyasm::DebugScope::new(None));
    function.push_debug_variable(::polyasm::DebugVariable::new(
        "answer",
        0,
        1,
        Some(1),
        vec![],
        vec![::polyasm::DebugRange::new(0, 5)],
    ));
    for (pc, column) in [(0, 1), (2, 2), (3, 3)] {
        function.push_location(::polyasm::DebugLocation::new(
            pc, source, 1, column,
        ));
    }
    module.push_function(function);

    let lowered = lower_module(&module).unwrap();
    let debug = lowered.debug.unwrap();

    assert_eq!(lowered.functions[0].blocks.len(), 2);
    assert_eq!(lowered.functions[0].debug_variables.len(), 1);
    assert_eq!(
        lowered.functions[0].debug_variables[0].ranges,
        [crate::graph::DebugRange { start: 0, end: 4 }]
    );
    assert_eq!(lowered.functions[0].debug_variables[0].register, Some(0));
    assert_eq!(debug.mappings.len(), 2);
    assert_eq!(debug.mappings[0].block, 0);
    assert_eq!(debug.mappings[0].instruction, 0);
    assert_eq!(debug.mappings[1].block, 1);
    assert_eq!(debug.mappings[1].instruction, 0);
    assert_eq!(debug.mappings[1].source_start, 2);
}

#[test]
fn folds_only_in_bounds_constant_addresses() {
    let function = |address, offset| {
        explicit_function(
            "load",
            vec![],
            Some(::polyasm::ValueType::U32),
            vec![::polyasm::ValueType::U64, ::polyasm::ValueType::U32],
            vec![
                ::polyasm::Instruction::constant(
                    ::polyasm::ValueType::U64,
                    0,
                    address,
                ),
                ::polyasm::Instruction::load(
                    ::polyasm::ByteOrder::Little,
                    ::polyasm::ValueType::U32,
                    1,
                    0,
                    offset,
                ),
                ::polyasm::Instruction::return_(::polyasm::ValueType::U32, 1),
            ],
        )
    };
    let in_bounds = lower(function(64, 0), 1);
    assert_eq!(load_address(&in_bounds), MemoryAddress::Fixed(64));
    let report = FunctionAnalyzer
        .analyze_with_memory(&in_bounds, AnalysisHints::default(), 1)
        .unwrap();
    assert!(report.proves(Capability::StaticMemory));
    assert!(report.proves(Capability::Native));

    assert_eq!(
        load_address(&lower(function(68, -4), 1)),
        MemoryAddress::Fixed(64)
    );

    let one_page = lower(function(65_534, 0), 1);
    assert!(matches!(
        load_address(&one_page),
        MemoryAddress::Register {
            upper_bound: None,
            ..
        }
    ));
    let two_pages = lower(function(65_534, 0), 2);
    assert_eq!(load_address(&two_pages), MemoryAddress::Fixed(65_534));
    assert!(matches!(
        load_address(&lower(function(-1, 1), 1)),
        MemoryAddress::Register {
            upper_bound: None,
            ..
        }
    ));
}

#[test]
fn proves_masked_ranges_and_fails_closed_after_redefinition() {
    let ranged = lower(ranged_load(), 1);
    assert_eq!(
        load_address(&ranged),
        MemoryAddress::Register {
            base: 2,
            offset: 0,
            upper_bound: Some(MemoryUpperBound::new(65_532)),
        }
    );
    let report = FunctionAnalyzer
        .analyze_with_memory(&ranged, AnalysisHints::default(), 1)
        .unwrap();
    assert!(!report.proves(Capability::StaticMemory));
    assert!(report.proves(Capability::StaticMemoryUpper));
    assert!(report.proves(Capability::Native));

    let redefined = explicit_function(
        "redefined",
        vec![],
        Some(::polyasm::ValueType::U32),
        vec![::polyasm::ValueType::U64, ::polyasm::ValueType::U32],
        vec![
            ::polyasm::Instruction::constant(::polyasm::ValueType::U64, 0, 4),
            ::polyasm::Instruction::constant(
                ::polyasm::ValueType::U64,
                0,
                65_534,
            ),
            ::polyasm::Instruction::load(
                ::polyasm::ByteOrder::Little,
                ::polyasm::ValueType::U32,
                1,
                0,
                0,
            ),
            ::polyasm::Instruction::return_(::polyasm::ValueType::U32, 1),
        ],
    );
    assert!(matches!(
        load_address(&lower(redefined, 1)),
        MemoryAddress::Register {
            upper_bound: None,
            ..
        }
    ));
}

#[test]
fn joins_cfg_ranges_and_widens_loops() {
    let joined = explicit_function(
        "joined",
        vec![::polyasm::ValueType::I32],
        Some(::polyasm::ValueType::U32),
        vec![
            ::polyasm::ValueType::I32,
            ::polyasm::ValueType::U64,
            ::polyasm::ValueType::U32,
        ],
        vec![
            ::polyasm::Instruction::constant(::polyasm::ValueType::U64, 1, 4),
            ::polyasm::Instruction::branch_if(0, 4),
            ::polyasm::Instruction::constant(::polyasm::ValueType::U64, 1, 8),
            ::polyasm::Instruction::branch(5),
            ::polyasm::Instruction::constant(::polyasm::ValueType::U64, 1, 12),
            ::polyasm::Instruction::load(
                ::polyasm::ByteOrder::Little,
                ::polyasm::ValueType::U32,
                2,
                1,
                0,
            ),
            ::polyasm::Instruction::return_(::polyasm::ValueType::U32, 2),
        ],
    );
    assert_eq!(
        load_address(&lower(joined, 1)),
        MemoryAddress::Register {
            base: 1,
            offset: 0,
            upper_bound: Some(MemoryUpperBound::new(12)),
        }
    );

    let looped = explicit_function(
        "looped",
        vec![::polyasm::ValueType::I32],
        Some(::polyasm::ValueType::U32),
        vec![
            ::polyasm::ValueType::I32,
            ::polyasm::ValueType::U64,
            ::polyasm::ValueType::U64,
            ::polyasm::ValueType::U32,
        ],
        vec![
            ::polyasm::Instruction::constant(::polyasm::ValueType::U64, 1, 0),
            ::polyasm::Instruction::constant(::polyasm::ValueType::U64, 2, 1),
            ::polyasm::Instruction::binary(
                ::polyasm::Opcode::Add,
                ::polyasm::ValueType::U64,
                1,
                1,
                2,
            ),
            ::polyasm::Instruction::load(
                ::polyasm::ByteOrder::Little,
                ::polyasm::ValueType::U32,
                3,
                1,
                0,
            ),
            ::polyasm::Instruction::branch_if(0, 2),
            ::polyasm::Instruction::return_(::polyasm::ValueType::U32, 3),
        ],
    );
    assert!(matches!(
        load_address(&lower(looped, 1)),
        MemoryAddress::Register {
            upper_bound: None,
            ..
        }
    ));
}

#[test]
fn binds_memory_proofs_to_the_verified_graph() {
    let function = lower(ranged_load(), 1);
    let address = load_address(&function);
    let mut changed = function.clone();
    let GraphInstruction::Const { value, .. } =
        &mut changed.blocks[0].instructions[0]
    else {
        panic!("expected constant");
    };
    *value = Immediate::U64(0);
    let error = FunctionAnalyzer
        .analyze_with_memory(&changed, AnalysisHints::default(), 1)
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidMemory);

    let mut replayed = GraphFunction::new(
        "replayed",
        Signature {
            params: vec![ValueType::U64; 3],
            returns: vec![ValueType::U32],
        },
    );
    replayed.registers.push(ValueType::U32);
    replayed.blocks.push(BasicBlock::new(
        vec![GraphInstruction::Load {
            order: ::polyasm::ByteOrder::Little,
            ty: ValueType::U32,
            width: MemoryWidth::U32,
            dst: 3,
            address,
        }],
        Terminator::Return(vec![3]),
    ));
    let error = FunctionAnalyzer
        .analyze_with_memory(&replayed, AnalysisHints::default(), 1)
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidMemory);
}

#[test]
fn seals_verified_call_contracts_for_portable_backends() {
    let caller = || {
        explicit_function(
            "caller",
            vec![],
            Some(::polyasm::ValueType::I32),
            vec![::polyasm::ValueType::I32],
            vec![
                ::polyasm::Instruction::call(
                    ::polyasm::ValueType::I32,
                    0,
                    0,
                    0,
                    0,
                ),
                ::polyasm::Instruction::return_(::polyasm::ValueType::I32, 0),
            ],
        )
    };
    let standalone_source = caller();
    let standalone = lower_function(&standalone_source).unwrap();
    let report = FunctionAnalyzer
        .analyze(&standalone, AnalysisHints::default())
        .unwrap();
    assert!(!report.proves(Capability::Rust));
    assert!(!report.proves(Capability::Wasm));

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
    let entry = module.push_function(caller());
    module.set_entry(entry);
    let lowered = lower_module(&module).unwrap();
    assert_eq!(lowered.functions[1].blocks.len(), 2);
    assert!(matches!(
        lowered.functions[1].blocks[0].instructions.as_slice(),
        [GraphInstruction::Call { function: 0, .. }]
    ));
    assert_eq!(
        lowered.functions[1].blocks[0].terminator,
        Terminator::Jump(1)
    );
    let report = FunctionAnalyzer
        .analyze(&lowered.functions[1], AnalysisHints::default())
        .unwrap();
    assert!(report.proves(Capability::Rust));
    assert!(report.proves(Capability::Wasm));

    let mut changed = lowered.functions[1].clone();
    let GraphInstruction::Call { function, .. } =
        &mut changed.blocks[0].instructions[0]
    else {
        panic!("expected call");
    };
    *function = 1;
    let error = FunctionAnalyzer
        .analyze(&changed, AnalysisHints::default())
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidSignature);
}
