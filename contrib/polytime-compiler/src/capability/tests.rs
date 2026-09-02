use alloc::{string::ToString, vec};

use crate::{
    capability::{
        AnalysisHints, Capability, FunctionAnalyzer, InstructionClass,
        MachineClockHint, RejectionReason, ScopeKind, arch, marker,
    },
    graph::{
        BasicBlock, BinaryOperator, CallableKind, Function, Immediate,
        Instruction, MemoryAddress, MemoryUpperBound, MemoryWidth, Operand,
        Signature, Terminator, UnaryOperator, ValueType,
    },
};

fn add_function() -> Function {
    let mut function = Function::new(
        "add",
        Signature {
            params: vec![ValueType::I64, ValueType::I64],
            returns: vec![ValueType::I64],
        },
    );
    function.registers.push(ValueType::I64);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Binary {
            operator: BinaryOperator::Add,
            ty: ValueType::I64,
            dst: 2,
            lhs: Operand::Register(0),
            rhs: Operand::Register(1),
        }],
        Terminator::Return(vec![2]),
    ));
    function
}

fn ebpf_function() -> Function {
    let mut function = Function::new(
        "constant",
        Signature {
            params: vec![],
            returns: vec![ValueType::I64],
        },
    );
    function.registers.push(ValueType::I64);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Const {
            dst: 0,
            value: crate::graph::Immediate::I64(42),
        }],
        Terminator::Return(vec![0]),
    ));
    function
}

fn instruction_function(
    name: &str,
    signature: Signature,
    instruction: Instruction,
) -> Function {
    let mut function = Function::new(name, signature);
    function.blocks.push(BasicBlock::new(
        vec![instruction],
        Terminator::Return(vec![]),
    ));
    function
}

fn division_function(
    operator: BinaryOperator,
    ty: ValueType,
    rhs: Immediate,
) -> Function {
    let mut function = Function::new(
        "division",
        Signature {
            params: vec![ty],
            returns: vec![ty],
        },
    );
    function.registers.push(ty);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Binary {
            operator,
            ty,
            dst: 1,
            lhs: Operand::Register(0),
            rhs: Operand::Immediate(rhs),
        }],
        Terminator::Return(vec![1]),
    ));
    function
}

#[test]
fn proves_parameterized_user_ebpf_integer_subset() {
    let clock = MachineClockHint::new(200_000_000)
        .with_cycles(InstructionClass::Integer, 1)
        .with_cycles(InstructionClass::Control, 1);
    let report = FunctionAnalyzer
        .analyze(
            &add_function(),
            AnalysisHints {
                machine_clock: Some(clock),
            },
        )
        .unwrap();
    assert!(report.proves(Capability::Ebpf));
    assert!(!report.proves(Capability::LinuxSafe));
    assert!(report.proves(Capability::Verilog));
    assert_eq!(report.static_cycles(), Some(2));
}

#[test]
fn div_rem_reports_match_ebpf_and_verilog_emitter_admission() {
    let board =
        crate::emit::FpgaBoard::from_target(crate::emit::FPGA_TARGET_NAMES[0])
            .unwrap();
    for (operator, ty, divisor) in [
        (BinaryOperator::DivSigned, ValueType::I32, Immediate::I32(2)),
        (
            BinaryOperator::RemSigned,
            ValueType::I32,
            Immediate::I32(13),
        ),
        (
            BinaryOperator::DivUnsigned,
            ValueType::U32,
            Immediate::U32(2),
        ),
        (
            BinaryOperator::RemUnsigned,
            ValueType::U32,
            Immediate::U32(13),
        ),
    ] {
        let function = division_function(operator, ty, divisor);
        let report = FunctionAnalyzer
            .analyze(
                &function,
                AnalysisHints {
                    machine_clock: Some(board.clock()),
                },
            )
            .unwrap();
        assert!(!report.proves(Capability::Ebpf));
        assert!(report.proves(Capability::Verilog));
        assert!(!report.scopes()[1].proves(Capability::Ebpf));
        assert!(report.scopes()[1].proves(Capability::Verilog));
        assert!(crate::emit::UserEbpfEmitter.emit(&function).is_err());
        assert!(
            crate::emit::VerilogEmitter::new(board)
                .emit(&function)
                .is_ok()
        );
    }
}

#[test]
fn verilog_div_rem_proof_matches_every_emitter_rejected_immediate() {
    let board =
        crate::emit::FpgaBoard::from_target(crate::emit::FPGA_TARGET_NAMES[0])
            .unwrap();
    for (operator, ty, divisor) in [
        (BinaryOperator::DivSigned, ValueType::I32, Immediate::I32(0)),
        (
            BinaryOperator::RemSigned,
            ValueType::I32,
            Immediate::I32(-1),
        ),
        (
            BinaryOperator::DivUnsigned,
            ValueType::U32,
            Immediate::U32(0),
        ),
        (
            BinaryOperator::RemUnsigned,
            ValueType::U32,
            Immediate::U32(0),
        ),
    ] {
        let function = division_function(operator, ty, divisor);
        let report = FunctionAnalyzer
            .analyze(
                &function,
                AnalysisHints {
                    machine_clock: Some(board.clock()),
                },
            )
            .unwrap();
        assert!(!report.proves(Capability::Verilog));
        assert!(!report.scopes()[1].proves(Capability::Verilog));
        assert!(
            crate::emit::VerilogEmitter::new(board)
                .emit(&function)
                .is_err()
        );
    }
}

#[test]
fn carries_exact_typed_static_clock_evidence() {
    fn assert_always<A, T>(_proof: &T)
    where
        A: ::polyasm::property::Architecture,
        T: ::polyasm::property::Always<::polyasm::property::StaticClock, A>,
    {
    }

    type Board = arch::XilinxZynq7000At100Mhz;

    let clock = MachineClockHint::from_fpga_board(
        &::polyasm_format::board::XILINX_ZYNQ_7000_AT_100_MHZ,
    );
    let function = add_function();
    let report = FunctionAnalyzer
        .analyze(
            &function,
            AnalysisHints {
                machine_clock: Some(clock),
            },
        )
        .unwrap();
    let proof = report.static_clock_proof_for::<Board>().unwrap();
    assert_always::<Board, _>(&proof);
    assert_eq!(proof.schedule().cycles(), 2);
    assert_eq!(proof.schedule().clock_hz(), 100_000_000);

    let verified = FunctionAnalyzer
        .verify_for::<marker::StaticClock, Board>(
            &function,
            AnalysisHints {
                machine_clock: Some(clock),
            },
        )
        .unwrap();
    let proof = verified.static_clock_proof().unwrap();
    assert_always::<Board, _>(&proof);
    assert_eq!(proof.schedule().cycles(), 2);

    assert!(
        FunctionAnalyzer
            .verify_for::<marker::StaticClock, arch::Fpga>(
                &function,
                AnalysisHints {
                    machine_clock: Some(clock),
                },
            )
            .is_err()
    );

    let wrong_timing = MachineClockHint::new(100_000_000)
        .with_cycles(InstructionClass::Integer, 2)
        .with_cycles(InstructionClass::Control, 1);
    assert!(
        FunctionAnalyzer
            .verify_for::<marker::StaticClock, Board>(
                &function,
                AnalysisHints {
                    machine_clock: Some(wrong_timing),
                },
            )
            .is_err()
    );
}

#[test]
fn zero_hz_clock_fails_closed() {
    let clock = MachineClockHint::new(0)
        .with_cycles(InstructionClass::Integer, 1)
        .with_cycles(InstructionClass::Control, 1);
    let report = FunctionAnalyzer
        .analyze(
            &add_function(),
            AnalysisHints {
                machine_clock: Some(clock),
            },
        )
        .unwrap();

    assert!(!report.proves(Capability::StaticClock));
    assert_eq!(report.static_cycles(), None);
    assert_eq!(report.static_clock_schedule(), None);
    assert_eq!(
        report.static_clock_proof_for::<arch::XilinxZynq7000At100Mhz>(),
        None
    );
}

#[test]
fn constructs_typed_proof() {
    let function = ebpf_function();
    let _: super::Verified<'_, marker::Ebpf> = FunctionAnalyzer
        .verify(&function, AnalysisHints::default())
        .unwrap();
}

#[test]
fn rejects_capability_on_the_wrong_architecture() {
    let function = ebpf_function();
    assert_eq!(
        FunctionAnalyzer
            .verify_for::<marker::Ebpf, arch::Fpga>(
                &function,
                AnalysisHints::default(),
            )
            .err()
            .unwrap()
            .kind(),
        crate::error::ErrorKind::AlwaysViolation,
    );
    assert!(
        FunctionAnalyzer
            .verify_for::<marker::Ebpf, arch::Ebpf>(
                &function,
                AnalysisHints::default(),
            )
            .is_ok()
    );
}

#[test]
fn automatically_verifies_function_closure_and_statement_scopes() {
    fn assert_always<T>(_proof: &T)
    where
        T: ::polyasm::property::Always<
                ::polyasm::property::StaticMemory,
                arch::Current,
            >,
    {
    }

    let mut function = ebpf_function();
    function.set_callable_kind(CallableKind::Closure);
    let report = FunctionAnalyzer
        .analyze(&function, AnalysisHints::default())
        .unwrap();
    assert_eq!(report.scopes().len(), 2);
    assert_eq!(report.scopes()[0].kind(), super::ScopeKind::Closure);
    assert_eq!(
        report.scopes()[1].kind(),
        super::ScopeKind::Statement {
            block: 0,
            instruction: 0,
        }
    );
    let function_proof =
        report.verify_scope::<marker::StaticMemory>(0).unwrap();
    let statement_proof =
        report.verify_scope::<marker::StaticMemory>(1).unwrap();
    assert_always(&function_proof.static_memory_proof());
    assert_always(&statement_proof.static_memory_proof());
}

#[test]
fn reinterpret_retains_emitters_but_statement_proof_is_wasm_only() {
    let mut function = Function::new(
        "reinterpret",
        Signature {
            params: vec![ValueType::F32],
            returns: vec![ValueType::U32],
        },
    );
    function.registers.push(ValueType::U32);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Unary {
            operator: UnaryOperator::Reinterpret(::polyasm::ByteOrder::Big),
            ty: ValueType::U32,
            dst: 1,
            src: 0,
        }],
        Terminator::Return(vec![1]),
    ));
    let clock = MachineClockHint::new(100_000_000)
        .with_cycles(InstructionClass::Float, 1);
    let report = FunctionAnalyzer
        .analyze(
            &function,
            AnalysisHints {
                machine_clock: Some(clock),
            },
        )
        .unwrap();
    for capability in [
        Capability::Native,
        Capability::LlvmBridge,
        Capability::Rust,
        Capability::Wasm,
    ] {
        assert!(report.proves(capability));
    }

    let statement = &report.scopes()[1];
    assert!(statement.proves(Capability::Wasm));
    assert!(statement.proves(Capability::StaticMemory));
    assert!(statement.proves(Capability::StaticClock));
    for capability in [
        Capability::Native,
        Capability::Rust,
        Capability::Ebpf,
        Capability::Verilog,
        Capability::Accelerator,
    ] {
        assert!(!statement.proves(capability));
    }
}

#[test]
fn statement_always_failure_preserves_its_location() {
    let function = Function::from_verified_parts(
        "dynamic".into(),
        Signature {
            params: vec![ValueType::U64],
            returns: vec![ValueType::U64],
        },
        vec![ValueType::U64, ValueType::U64],
        vec![BasicBlock::new(
            vec![Instruction::Load {
                order: ::polyasm::ByteOrder::Little,
                ty: ValueType::U64,
                width: MemoryWidth::U64,
                dst: 1,
                address: MemoryAddress::Register {
                    base: 0,
                    offset: 0,
                    upper_bound: None,
                },
            }],
            Terminator::Return(vec![1]),
        )],
        0,
        vec![],
        None,
    );
    let report = FunctionAnalyzer
        .analyze(&function, AnalysisHints::default())
        .unwrap();
    let error = report
        .verify_scope::<marker::StaticMemory>(1)
        .err()
        .unwrap();
    assert_eq!(error.kind(), crate::error::ErrorKind::AlwaysViolation);
    assert_eq!(error.block(), Some(0));
    assert_eq!(error.instruction(), Some(0));
    assert!(
        error
            .to_string()
            .starts_with("PolyASM `Always` proof obligation was not satisfied")
    );
}

#[test]
fn distinguishes_fixed_from_bounded_register_memory() {
    let function = Function::from_verified_parts(
        "load".into(),
        Signature {
            params: vec![ValueType::U64],
            returns: vec![ValueType::U64],
        },
        vec![ValueType::U64, ValueType::U64],
        vec![BasicBlock::new(
            vec![Instruction::Load {
                order: ::polyasm::ByteOrder::Little,
                ty: ValueType::U64,
                width: MemoryWidth::U64,
                dst: 1,
                address: MemoryAddress::Register {
                    base: 0,
                    offset: 0,
                    upper_bound: Some(MemoryUpperBound::new(65_527)),
                },
            }],
            Terminator::Return(vec![1]),
        )],
        0,
        vec![],
        None,
    );
    let report = FunctionAnalyzer
        .analyze(&function, AnalysisHints::default())
        .unwrap();
    assert!(!report.proves(Capability::StaticMemory));
    assert!(report.proves(Capability::StaticMemoryUpper));
    assert!(!report.proves(Capability::Native));
}

#[test]
fn native_memory_proof_requires_exact_page_context() {
    let address = ::polyasm::PAGE_SIZE as u32 - 4;
    let mut function = Function::new(
        "load",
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
            address: MemoryAddress::Fixed(address),
        }],
        Terminator::Return(vec![0]),
    ));
    let unknown = FunctionAnalyzer
        .analyze(&function, AnalysisHints::default())
        .unwrap();
    let one_page = FunctionAnalyzer
        .analyze_with_memory(&function, AnalysisHints::default(), 1)
        .unwrap();
    let two_pages = FunctionAnalyzer
        .analyze_with_memory(&function, AnalysisHints::default(), 2)
        .unwrap();
    assert!(!unknown.proves(Capability::Native));
    assert!(!one_page.proves(Capability::Native));
    assert!(two_pages.proves(Capability::Native));
    assert!(unknown.proves(Capability::StaticMemory));
    assert!(!one_page.proves(Capability::StaticMemory));
    assert!(two_pages.proves(Capability::StaticMemory));
    assert!(unknown.proves(Capability::StaticMemoryUpper));
    assert!(!one_page.proves(Capability::StaticMemoryUpper));
    assert!(two_pages.proves(Capability::StaticMemoryUpper));
    let rejection = one_page
        .rejections()
        .iter()
        .find(|rejection| rejection.capability == Capability::StaticMemoryUpper)
        .unwrap();
    assert_eq!(rejection.reason, RejectionReason::MemoryOutOfBounds);
    assert_eq!(rejection.block, Some(0));
    assert_eq!(rejection.instruction, Some(0));
    let statement = one_page
        .scopes()
        .iter()
        .find(|scope| {
            scope.kind()
                == ScopeKind::Statement {
                    block: 0,
                    instruction: 0,
                }
        })
        .unwrap();
    assert!(!statement.proves(Capability::StaticMemoryUpper));
    assert!(statement.rejections().contains(rejection));
    assert!(!statement.proves(Capability::StaticMemory));
    assert!(statement.rejections().iter().any(|rejection| {
        rejection.capability == Capability::StaticMemory
            && rejection.reason == RejectionReason::MemoryOutOfBounds
    }));
    assert_eq!(unknown.memory_pages(), None);
    assert_eq!(two_pages.memory_pages(), Some(2));
}

#[test]
fn fixed_page_proof_does_not_misclassify_the_ebpf_stack() {
    let mut function = Function::new(
        "stack",
        Signature {
            params: vec![ValueType::U64],
            returns: vec![],
        },
    );
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Store {
            order: ::polyasm::ByteOrder::Little,
            width: MemoryWidth::U64,
            address: MemoryAddress::Stack(-8),
            src: 0,
        }],
        Terminator::Return(vec![]),
    ));
    let report = FunctionAnalyzer
        .analyze_with_memory(&function, AnalysisHints::default(), 1)
        .unwrap();
    assert!(report.proves(Capability::StaticMemory));
    assert!(report.proves(Capability::StaticMemoryUpper));
    assert!(report.scopes()[1].proves(Capability::StaticMemory));
    assert!(report.scopes()[1].proves(Capability::StaticMemoryUpper));
}

#[test]
fn manual_calls_fail_closed_without_module_contracts() {
    let mut function = Function::new("call", Signature::default());
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Call {
            function: 0,
            args: vec![],
            results: vec![],
        }],
        Terminator::Return(vec![]),
    ));
    let report = FunctionAnalyzer
        .analyze(&function, AnalysisHints::default())
        .unwrap();
    assert!(!report.proves(Capability::Rust));
    assert!(!report.proves(Capability::Wasm));
}

#[test]
fn native_proof_requires_full_width_memory_accesses() {
    let mut load = Function::new(
        "narrow_load",
        Signature {
            params: vec![],
            returns: vec![ValueType::U64],
        },
    );
    load.registers.push(ValueType::U64);
    load.blocks.push(BasicBlock::new(
        vec![Instruction::Load {
            order: ::polyasm::ByteOrder::Little,
            ty: ValueType::U64,
            width: MemoryWidth::U8,
            dst: 0,
            address: MemoryAddress::Fixed(0),
        }],
        Terminator::Return(vec![0]),
    ));
    let mut store = Function::new(
        "narrow_store",
        Signature {
            params: vec![ValueType::U64],
            returns: vec![],
        },
    );
    store.blocks.push(BasicBlock::new(
        vec![Instruction::Store {
            order: ::polyasm::ByteOrder::Little,
            width: MemoryWidth::U8,
            address: MemoryAddress::Fixed(0),
            src: 0,
        }],
        Terminator::Return(vec![]),
    ));
    for function in [&load, &store] {
        let report = FunctionAnalyzer
            .analyze_with_memory(function, AnalysisHints::default(), 1)
            .unwrap();
        assert!(!report.proves(Capability::Native));
        assert!(!report.proves(Capability::LlvmBridge));
    }
}

#[test]
fn rejects_invalid_store_and_syscall_abis() {
    let store = instruction_function(
        "store",
        Signature {
            params: vec![ValueType::U32],
            returns: vec![],
        },
        Instruction::Store {
            order: ::polyasm::ByteOrder::Little,
            width: MemoryWidth::U64,
            address: MemoryAddress::Fixed(0),
            src: 0,
        },
    );
    let syscall_number = instruction_function(
        "syscall_number",
        Signature::default(),
        Instruction::Syscall {
            number: u16::MAX,
            args: vec![],
            results: vec![],
        },
    );
    let syscall_abi = instruction_function(
        "syscall_abi",
        Signature {
            params: vec![ValueType::U32],
            returns: vec![],
        },
        Instruction::Syscall {
            number: ::polyasm::Syscall::EpipeSend as u16,
            args: vec![0],
            results: vec![0],
        },
    );
    for function in [&store, &syscall_number, &syscall_abi] {
        assert!(
            FunctionAnalyzer
                .analyze(function, AnalysisHints::default())
                .is_err()
        );
    }
}

#[test]
fn machine_loop_hint_bounds_static_cycles() {
    let mut function = Function::new("loop", Signature::default());
    function.blocks.push(
        BasicBlock::new(vec![Instruction::Nop], Terminator::Jump(0))
            .with_loop_bound(4),
    );
    let clock = MachineClockHint::new(100_000_000)
        .with_cycles(InstructionClass::Constant, 2)
        .with_cycles(InstructionClass::Control, 1);
    let report = FunctionAnalyzer
        .analyze(
            &function,
            AnalysisHints {
                machine_clock: Some(clock),
            },
        )
        .unwrap();
    assert_eq!(report.static_cycles(), Some(12));
    assert!(report.proves(Capability::StaticClock));
}

#[test]
fn machine_loop_hint_overflow_fails_closed() {
    let mut function = Function::new("loop", Signature::default());
    function.blocks.push(
        BasicBlock::new(vec![Instruction::Nop], Terminator::Jump(0))
            .with_loop_bound(u64::MAX),
    );
    let clock = MachineClockHint::new(100_000_000)
        .with_cycles(InstructionClass::Constant, 1)
        .with_cycles(InstructionClass::Control, 1);
    let error = FunctionAnalyzer
        .analyze(
            &function,
            AnalysisHints {
                machine_clock: Some(clock),
            },
        )
        .unwrap_err();
    assert_eq!(error.kind(), crate::error::ErrorKind::ArithmeticOverflow);
}
