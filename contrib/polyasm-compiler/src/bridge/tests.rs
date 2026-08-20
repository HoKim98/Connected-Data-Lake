use alloc::vec;

use crate::{
    capability::{AnalysisHints, Capability, FunctionAnalyzer},
    graph::{
        BasicBlock, BinaryOperator, Function, Instruction, Operand, Signature,
        Terminator, ValueType,
    },
    target::Target,
};

use super::CraneliftBridge;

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
