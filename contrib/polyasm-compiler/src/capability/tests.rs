use alloc::vec;

use super::{
    AnalysisHints, Capability, FunctionAnalyzer, InstructionClass,
    MachineClockHint, arch, marker,
};
use crate::graph::{
    BasicBlock, BinaryOperator, Function, Instruction, MemoryAddress,
    MemoryUpperBound, MemoryWidth, Operand, Signature, Terminator, ValueType,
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

#[test]
fn proves_integer_subset() {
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
    assert!(!report.proves(Capability::Ebpf));
    assert!(report.proves(Capability::Verilog));
    assert_eq!(report.static_cycles(), Some(2));
}

#[test]
fn carries_exact_typed_static_clock_evidence() {
    fn assert_always<A, T>(_proof: &T)
    where
        A: polyasm::property::Architecture,
        T: polyasm::property::Always<polyasm::property::StaticClock, A>,
    {
    }

    let clock = MachineClockHint::new(200_000_000)
        .with_cycles(InstructionClass::Integer, 1)
        .with_cycles(InstructionClass::Control, 1);
    let function = add_function();
    let report = FunctionAnalyzer
        .analyze(
            &function,
            AnalysisHints {
                machine_clock: Some(clock),
            },
        )
        .unwrap();
    let proof = report.static_clock_proof().unwrap();
    assert_always::<arch::Current, _>(&proof);
    assert_eq!(proof.schedule().cycles(), 2);
    assert_eq!(proof.schedule().clock_hz(), 200_000_000);

    let verified = FunctionAnalyzer
        .verify_for::<marker::StaticClock, arch::Fpga>(
            &function,
            AnalysisHints {
                machine_clock: Some(clock),
            },
        )
        .unwrap();
    let proof = verified.static_clock_proof().unwrap();
    assert_always::<arch::Fpga, _>(&proof);
    assert_eq!(proof.schedule().cycles(), 2);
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
    assert_eq!(report.static_clock_proof(), None);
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
    assert!(
        FunctionAnalyzer
            .verify_for::<marker::Ebpf, arch::Fpga>(
                &function,
                AnalysisHints::default(),
            )
            .is_err()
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
    let address = polyasm::PAGE_SIZE as u32 - 4;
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
    assert_eq!(unknown.memory_pages(), None);
    assert_eq!(two_pages.memory_pages(), Some(2));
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
            number: polyasm::Syscall::EpipeSend as u16,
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
