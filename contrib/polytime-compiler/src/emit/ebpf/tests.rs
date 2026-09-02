use alloc::{vec, vec::Vec};

use crate::{
    capability::{AnalysisHints, Capability, FunctionAnalyzer},
    emit::ebpf::{
        EbpfEmitter, EbpfProgramKind, USER_EBPF_MAX_PARAMETERS, UserEbpfEmitter,
    },
    graph::{
        BasicBlock, BinaryOperator, Function, Immediate, Instruction,
        MemoryAddress, MemoryWidth, Operand, Signature, Terminator, ValueType,
    },
};
use ::wasm_direct_core::primitive::{U64Primitive};

#[test]
fn emits_raw_exit_stream() {
    let mut function = Function::new(
        "xdp",
        Signature {
            params: vec![],
            returns: vec![ValueType::U32],
        },
    );
    function.registers.push(ValueType::U32);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Const {
            dst: 0,
            value: Immediate::U32(2),
        }],
        Terminator::Return(vec![0]),
    ));
    let bytes = EbpfEmitter::new(EbpfProgramKind::Xdp)
        .emit(&function)
        .unwrap();
    assert_eq!(bytes.len() % 8, 0);
    assert_eq!(bytes[bytes.len() - 8], 0x95);
}

#[test]
fn emits_loader_object_with_bpf_machine_id() {
    let mut function = Function::new(
        "xdp",
        Signature {
            params: vec![],
            returns: vec![ValueType::U32],
        },
    );
    function.registers.push(ValueType::U32);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Const {
            dst: 0,
            value: Immediate::U32(2),
        }],
        Terminator::Return(vec![0]),
    ));
    let bytes = EbpfEmitter::new(EbpfProgramKind::Xdp)
        .emit_object(&function)
        .unwrap();
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert_eq!(u16::from_le_bytes([bytes[18], bytes[19]]), 247);
}

#[test]
fn user_scalar_parameters_use_registers_while_kernel_abi_stays_closed() {
    let mut function = Function::new(
        "parameters",
        Signature {
            params: vec![ValueType::U64, ValueType::U64],
            returns: vec![ValueType::U64],
        },
    );
    function.registers.push(ValueType::U64);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Binary {
            operator: BinaryOperator::Add,
            ty: ValueType::U64,
            dst: 2,
            lhs: Operand::Register(0),
            rhs: Operand::Register(1),
        }],
        Terminator::Return(vec![2]),
    ));

    let report = FunctionAnalyzer
        .analyze(&function, AnalysisHints::default())
        .unwrap();
    assert!(report.proves(Capability::Ebpf));
    assert!(!report.proves(Capability::LinuxSafe));

    let bytes = UserEbpfEmitter.emit(&function).unwrap();
    assert_eq!(bytes.len() % 8, 0);
    assert_eq!(bytes[bytes.len() - 8], 0x95);
    assert!(EbpfEmitter::default().emit(&function).is_err());
    assert!(
        EbpfEmitter::new(EbpfProgramKind::Xdp)
            .emit(&function)
            .is_err()
    );
}

#[test]
fn user_scalar_abi_reports_dedicated_fail_closed_errors() {
    let float = Function::new(
        "float_parameter",
        Signature {
            params: vec![ValueType::F32],
            returns: vec![],
        },
    );
    assert_eq!(
        UserEbpfEmitter.emit(&float).unwrap_err().kind(),
        crate::ErrorKind::UnsupportedEbpfAbiType
    );

    let excessive = Function::new(
        "excessive_parameters",
        Signature {
            params: vec![ValueType::U64; USER_EBPF_MAX_PARAMETERS + 1],
            returns: vec![],
        },
    );
    assert_eq!(
        UserEbpfEmitter.emit(&excessive).unwrap_err().kind(),
        crate::ErrorKind::UnsupportedEbpfArity
    );

    let mut open = Function::new(
        "open",
        Signature {
            params: vec![ValueType::U64],
            returns: vec![],
        },
    );
    open.registers[0] = ValueType::I64;
    assert_eq!(
        UserEbpfEmitter.emit(&open).unwrap_err().kind(),
        crate::ErrorKind::OpenEbpfRegion
    );
}

#[test]
fn preserves_a_register_rhs_that_aliases_the_destination() {
    let mut function = Function::new(
        "alias",
        Signature {
            params: vec![],
            returns: vec![ValueType::U64],
        },
    );
    function.registers.extend([ValueType::U64; 2]);
    function.blocks.push(BasicBlock::new(
        vec![
            Instruction::Const {
                dst: 0,
                value: Immediate::U64(6),
            },
            Instruction::Const {
                dst: 1,
                value: Immediate::U64(7),
            },
            Instruction::Binary {
                operator: BinaryOperator::Add,
                ty: ValueType::U64,
                dst: 1,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            },
        ],
        Terminator::Return(vec![1]),
    ));
    let bytes = EbpfEmitter::default().emit(&function).unwrap();
    let (instructions, remainder) = bytes.as_chunks::<8>();
    assert!(remainder.is_empty());
    assert_eq!(instructions.len(), 7);
    assert_eq!((instructions[2][0], instructions[2][1]), (0xbf, 0x29));
    assert_eq!((instructions[3][0], instructions[3][1]), (0xbf, 0x12));
    assert_eq!((instructions[4][0], instructions[4][1]), (0x0f, 0x92));
}

#[test]
fn emits_32_bit_moves_and_full_width_immediate_bits() {
    let mut moved = Function::new(
        "move32",
        Signature {
            params: vec![],
            returns: vec![ValueType::U32],
        },
    );
    moved.registers.extend([ValueType::U32; 2]);
    moved.blocks.push(BasicBlock::new(
        vec![
            Instruction::Const {
                dst: 0,
                value: Immediate::U32(u32::MAX),
            },
            Instruction::Move { dst: 1, src: 0 },
        ],
        Terminator::Return(vec![1]),
    ));
    let moved = EbpfEmitter::default().emit(&moved).unwrap();
    assert_eq!(moved[8], 0xbc);

    for (ty, lhs, rhs, operation) in [
        (
            ValueType::U32,
            Immediate::U32(1),
            Immediate::U32(u32::MAX),
            0x04,
        ),
        (
            ValueType::U64,
            Immediate::U64(1),
            Immediate::U64(u64::MAX),
            0x07,
        ),
    ] {
        let mut function = Function::new(
            "immediate",
            Signature {
                params: vec![],
                returns: vec![ty],
            },
        );
        function.registers.push(ty);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator: BinaryOperator::Add,
                ty,
                dst: 0,
                lhs: Operand::Immediate(lhs),
                rhs: Operand::Immediate(rhs),
            }],
            Terminator::Return(vec![0]),
        ));
        let bytes = EbpfEmitter::default().emit(&function).unwrap();
        assert_eq!(bytes[8], operation);
        assert_eq!(i32::from_le_bytes(bytes[12..16].try_into().unwrap()), -1);
    }
}

#[test]
fn rejects_all_integer_division_and_remainder_variants() {
    for (operator, ty, lhs, rhs) in [
        (
            BinaryOperator::DivSigned,
            ValueType::I64,
            Immediate::I64(30),
            Immediate::I64(2),
        ),
        (
            BinaryOperator::RemSigned,
            ValueType::I64,
            Immediate::I64(30),
            Immediate::I64(13),
        ),
        (
            BinaryOperator::DivUnsigned,
            ValueType::U64,
            Immediate::U64(30),
            Immediate::U64(2),
        ),
        (
            BinaryOperator::RemUnsigned,
            ValueType::U64,
            Immediate::U64(30),
            Immediate::U64(13),
        ),
    ] {
        let mut function = Function::new(
            "division",
            Signature {
                params: vec![],
                returns: vec![ty],
            },
        );
        function.registers.push(ty);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator,
                ty,
                dst: 0,
                lhs: Operand::Immediate(lhs),
                rhs: Operand::Immediate(rhs),
            }],
            Terminator::Return(vec![0]),
        ));
        let report = FunctionAnalyzer
            .analyze(&function, AnalysisHints::default())
            .unwrap();
        assert!(!report.proves(Capability::Ebpf));
        assert!(EbpfEmitter::default().emit(&function).is_err());
        assert!(UserEbpfEmitter.emit(&function).is_err());
    }
}

#[test]
fn proof_rejects_every_instruction_the_emitter_cannot_encode() {
    let mut function = Function::new(
        "wide_immediate",
        Signature {
            params: vec![],
            returns: vec![ValueType::U64],
        },
    );
    function.registers.push(ValueType::U64);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Binary {
            operator: BinaryOperator::Add,
            ty: ValueType::U64,
            dst: 0,
            lhs: Operand::Immediate(Immediate::U64(1)),
            rhs: Operand::Immediate(Immediate::U64(i32::MAX.to_u64() + 1)),
        }],
        Terminator::Return(vec![0]),
    ));
    let report = FunctionAnalyzer
        .analyze(&function, AnalysisHints::default())
        .unwrap();
    assert!(!report.proves(Capability::Ebpf));
    assert!(EbpfEmitter::default().emit(&function).is_err());
}

#[test]
fn accepts_only_initialized_aligned_stack_memory() {
    let mut function = Function::new(
        "stack",
        Signature {
            params: vec![],
            returns: vec![ValueType::U32],
        },
    );
    function.registers.extend([ValueType::U32, ValueType::U32]);
    function.blocks.push(BasicBlock::new(
        vec![
            Instruction::Const {
                dst: 0,
                value: Immediate::U32(7),
            },
            Instruction::Store {
                order: ::polyasm::ByteOrder::Little,
                width: MemoryWidth::U32,
                address: MemoryAddress::Stack(-4),
                src: 0,
            },
            Instruction::Load {
                order: ::polyasm::ByteOrder::Little,
                ty: ValueType::U32,
                width: MemoryWidth::U32,
                dst: 1,
                address: MemoryAddress::Stack(-4),
            },
        ],
        Terminator::Return(vec![1]),
    ));
    let emitted = EbpfEmitter::default().emit(&function);
    assert!(emitted.is_ok(), "{emitted:?}");

    if let Instruction::Store { address, .. } =
        &mut function.blocks[0].instructions[1]
    {
        *address = MemoryAddress::Stack(-3);
    }
    assert!(EbpfEmitter::default().emit(&function).is_err());
}

#[test]
fn rejects_metadata_only_bounded_loops() {
    let mut function = Function::new("loop", Signature::default());
    function
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Jump(0)).with_loop_bound(4));
    assert!(EbpfEmitter::default().emit(&function).is_err());
}

#[test]
fn user_helpers_never_enter_kernel_artifacts() {
    let function = user_helper_function();
    let report = FunctionAnalyzer
        .analyze(&function, AnalysisHints::default())
        .unwrap();
    assert!(report.proves(Capability::Ebpf));
    assert!(!report.proves(Capability::LinuxSafe));

    let code = UserEbpfEmitter.emit(&function).unwrap();
    let (instructions, remainder) = code.as_chunks::<8>();
    assert!(remainder.is_empty());
    let calls = instructions
        .iter()
        .filter(|instruction| instruction[0] == 0x85)
        .collect::<Vec<_>>();
    assert_eq!(calls.len(), 2);
    let syscall = calls
        .iter()
        .copied()
        .find(|instruction| {
            i32::from_le_bytes(instruction[4..8].try_into().unwrap())
                == i32::from(::polyasm::Syscall::EpipeSend as u16)
        })
        .unwrap();
    assert_eq!(syscall[1] & 0x0f, 4);

    assert!(EbpfEmitter::default().emit(&function).is_err());
    assert!(EbpfEmitter::default().emit_object(&function).is_err());
}

#[test]
fn user_helpers_reject_invalid_syscall_result_types() {
    let mut function = user_helper_function();
    function.registers[3] = ValueType::U32;
    assert!(UserEbpfEmitter.emit(&function).is_err());
}

fn user_helper_function() -> Function {
    let mut function = Function::new("user", Signature::default());
    function.registers.extend([ValueType::U64; 4]);
    function.blocks.push(BasicBlock::new(
        vec![
            Instruction::Const {
                dst: 0,
                value: Immediate::U64(1),
            },
            Instruction::Const {
                dst: 1,
                value: Immediate::U64(0),
            },
            Instruction::Const {
                dst: 2,
                value: Immediate::U64(8),
            },
            Instruction::Store {
                order: ::polyasm::ByteOrder::Little,
                width: MemoryWidth::U64,
                address: MemoryAddress::Fixed(0),
                src: 1,
            },
            Instruction::Syscall {
                number: ::polyasm::Syscall::EpipeSend as u16,
                args: vec![0, 1, 2],
                results: vec![3],
            },
        ],
        Terminator::Return(vec![]),
    ));
    function
}
