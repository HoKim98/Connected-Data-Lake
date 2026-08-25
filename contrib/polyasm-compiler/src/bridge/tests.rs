use alloc::vec;

use crate::{
    capability::{AnalysisHints, Capability, FunctionAnalyzer},
    graph::{
        BasicBlock, BinaryOperator, Function, Instruction, Operand, Signature,
        Terminator, UnaryOperator, ValueType,
    },
    target::Target,
};

use crate::bridge::CraneliftBridge;

#[test]
fn portable_clif_has_hidden_memory_and_is_deterministic() {
    let mut function = Function::new(
        "add",
        Signature {
            params: vec![ValueType::I64],
            returns: vec![ValueType::I64],
        },
    );
    function.registers.push(ValueType::I64);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Binary {
            operator: BinaryOperator::Add,
            ty: ValueType::I64,
            dst: 1,
            lhs: Operand::Register(0),
            rhs: Operand::Immediate(crate::graph::Immediate::I64(1)),
        }],
        Terminator::Return(vec![1]),
    ));
    let report = FunctionAnalyzer
        .analyze(&function, AnalysisHints::default())
        .unwrap();
    assert!(report.proves(Capability::LlvmBridge));
    assert!(report.supports_target(&Target::LlvmBridge));
    let first = CraneliftBridge.lower(&function, 1).unwrap();
    let second = CraneliftBridge.lower(&function, 1).unwrap();
    assert!(first.has_hidden_guest_memory());
    assert_eq!(first.text(), second.text());
    assert!(first.text().contains("(i64, i64) -> i64"));
}

#[test]
fn ordered_reinterpret_lowers_to_one_typed_clif_bitcast() {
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

    let clif = CraneliftBridge.lower(&function, 1).unwrap();
    assert_eq!(clif.text().matches("bitcast").count(), 1);
    assert!(clif.text().contains("bitcast.i32 big"));
}

#[test]
fn aot_abi_prelude_keeps_entry_back_edges_well_typed() {
    let mut function = Function::new("loop", Signature::default());
    function
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Jump(0)));

    let legalized = CraneliftBridge.legalize_aot(&function, 1).unwrap();

    assert!(legalized.has_hidden_guest_memory());
    assert!(legalized.text().contains("jump block1"));
}

#[test]
fn rejects_llvm_poison_divisors() {
    let mut function = Function::new(
        "divide",
        Signature {
            params: vec![ValueType::I64, ValueType::I64],
            returns: vec![ValueType::I64],
        },
    );
    function.registers.push(ValueType::I64);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Binary {
            operator: BinaryOperator::DivSigned,
            ty: ValueType::I64,
            dst: 2,
            lhs: Operand::Register(0),
            rhs: Operand::Register(1),
        }],
        Terminator::Return(vec![2]),
    ));
    let report = FunctionAnalyzer
        .analyze(&function, AnalysisHints::default())
        .unwrap();
    assert!(report.proves(Capability::Native));
    assert!(!report.proves(Capability::LlvmBridge));
    assert!(!report.supports_target(&Target::LlvmBridge));
    assert!(CraneliftBridge.lower(&function, 1).is_err());
}
