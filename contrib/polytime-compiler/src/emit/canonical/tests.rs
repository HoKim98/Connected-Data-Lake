use alloc::{vec, vec::Vec};

use cranelift_codegen::ir::{InstructionData, Opcode, SourceLoc};

use crate::{
    CraneliftBridge,
    emit::{EbpfEmitter, canonicalize_aot},
    graph::{
        AtomicOperator, BasicBlock, ByteOrder, CallableKind, Function,
        Immediate, Instruction, MemoryAddress, MemoryWidth, Signature,
        Terminator, UnaryOperator, ValueType,
    },
};

use crate::emit::canonical::CanonicalAotFunction;

fn constant(value: i64) -> Function {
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
            value: Immediate::I64(value),
        }],
        Terminator::Return(vec![0]),
    ));
    function
}

fn emitted_immediate(bytes: &[u8]) -> i32 {
    i32::from_le_bytes(bytes[4..8].try_into().unwrap())
}

#[test]
fn canonical_artifact_is_independent_of_later_source_mutation() {
    let mut source = constant(7);
    let canonical = canonicalize_aot(&source, 1).unwrap();
    let before = EbpfEmitter::default().emit_canonical(&canonical).unwrap();
    source.blocks[0].instructions[0] = Instruction::Const {
        dst: 0,
        value: Immediate::I64(99),
    };
    let after = EbpfEmitter::default().emit_canonical(&canonical).unwrap();
    assert_eq!(before, after);
    assert_eq!(emitted_immediate(&after), 7);
}

#[test]
fn canonical_roundtrip_preserves_verified_callable_kind() {
    let mut source = constant(7);
    source.name = "_RNCNvCs_raw_v0_symbol".into();
    source.set_callable_kind(CallableKind::Closure);

    let canonical = canonicalize_aot(&source, 1).unwrap();

    assert_eq!(canonical.function().callable_kind(), CallableKind::Closure);
}

#[test]
fn clif_constant_mutation_changes_the_portable_artifact_value() {
    let source = constant(7);
    let mut clif = CraneliftBridge.legalize_aot(&source, 1).unwrap();
    for block in clif.function().layout.blocks().collect::<Vec<_>>() {
        for inst in clif
            .function()
            .layout
            .block_insts(block)
            .collect::<Vec<_>>()
        {
            if matches!(
                crate::bridge::decode_aot_source_loc(
                    clif.function().srcloc(inst)
                ),
                Some((crate::bridge::AotSourceKind::Const, _, _))
            ) && let InstructionData::UnaryImm {
                opcode: Opcode::Iconst,
                imm,
            } = &mut clif.function_mut().dfg.insts[inst]
            {
                *imm = 41_i64.into();
            }
        }
    }
    let canonical = CanonicalAotFunction::from_clif(&source, &clif, 1).unwrap();
    let bytes = EbpfEmitter::default().emit_canonical(&canonical).unwrap();
    assert_eq!(emitted_immediate(&bytes), 41);
}

#[test]
fn explicit_memory_order_survives_the_cranelift_roundtrip() {
    for (operator, order) in [
        AtomicOperator::Add,
        AtomicOperator::And,
        AtomicOperator::Or,
        AtomicOperator::Xor,
        AtomicOperator::Exchange,
    ]
    .into_iter()
    .flat_map(|operator| {
        [ByteOrder::Little, ByteOrder::Big]
            .into_iter()
            .map(move |order| (operator, order))
    }) {
        let mut source = Function::new(
            "ordered_memory",
            Signature {
                params: vec![ValueType::U32],
                returns: vec![ValueType::U32, ValueType::U32],
            },
        );
        source.registers.extend([ValueType::U32; 2]);
        source.blocks.push(BasicBlock::new(
            vec![
                Instruction::Store {
                    order,
                    width: MemoryWidth::U32,
                    address: MemoryAddress::Fixed(0),
                    src: 0,
                },
                Instruction::Load {
                    order,
                    ty: ValueType::U32,
                    width: MemoryWidth::U32,
                    dst: 1,
                    address: MemoryAddress::Fixed(0),
                },
                Instruction::Atomic {
                    order,
                    operator,
                    width: MemoryWidth::U32,
                    dst: 2,
                    address: MemoryAddress::Fixed(0),
                    src: 0,
                    expected: None,
                },
            ],
            Terminator::Return(vec![1, 2]),
        ));

        let canonical = canonicalize_aot(&source, 1).unwrap();
        assert_eq!(canonical.function(), &source);
    }
}

#[test]
fn explicit_reinterpret_order_survives_the_cranelift_roundtrip() {
    for (source_ty, destination_ty) in [
        (ValueType::F32, ValueType::U32),
        (ValueType::U32, ValueType::F32),
        (ValueType::F64, ValueType::U64),
        (ValueType::U64, ValueType::F64),
    ] {
        for order in [ByteOrder::Little, ByteOrder::Big] {
            let mut source = Function::new(
                "ordered_reinterpret",
                Signature {
                    params: vec![source_ty],
                    returns: vec![destination_ty],
                },
            );
            source.registers.push(destination_ty);
            source.blocks.push(BasicBlock::new(
                vec![Instruction::Unary {
                    operator: UnaryOperator::Reinterpret(order),
                    ty: destination_ty,
                    dst: 1,
                    src: 0,
                }],
                Terminator::Return(vec![1]),
            ));

            let canonical = canonicalize_aot(&source, 1).unwrap();
            assert_eq!(canonical.function(), &source);
        }
    }
}

#[test]
fn rejects_noncanonical_clif_before_target_encoding() {
    let source = constant(7);
    let mut clif = CraneliftBridge.legalize_aot(&source, 1).unwrap();
    let abi = clif.function().layout.blocks().next().unwrap();
    let first = clif.function().layout.block_insts(abi).next().unwrap();
    clif.function_mut()
        .set_srcloc(first, SourceLoc::new(1 << 27));
    assert!(CanonicalAotFunction::from_clif(&source, &clif, 1).is_err());
}
