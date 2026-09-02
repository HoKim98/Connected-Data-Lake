use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use polytime_compiler::{
    ErrorKind as CompilerErrorKind,
    capability::InstructionClass,
    emit::{FPGA_TARGET_NAMES, FpgaBoard, VerilogEmitter},
    graph::{
        AtomicOperator, BasicBlock, BinaryOperator, ByteOrder, CompareOperator,
        Function, Immediate, Instruction, MemoryAddress, MemoryWidth, Operand,
        Signature, Terminator, UnaryOperator, ValueType,
    },
};
use polytime_runtime::{
    ErrorKind as RuntimeErrorKind, GuestMemory, LinearMemory, Value,
    VerilogEmulator,
};

const BINARY_OPERATORS: [BinaryOperator; 6] = [
    BinaryOperator::Add,
    BinaryOperator::Sub,
    BinaryOperator::Mul,
    BinaryOperator::And,
    BinaryOperator::Or,
    BinaryOperator::Xor,
];

const COMPARE_OPERATORS: [CompareOperator; 10] = [
    CompareOperator::Equal,
    CompareOperator::NotEqual,
    CompareOperator::LessSigned,
    CompareOperator::LessUnsigned,
    CompareOperator::LessOrEqualSigned,
    CompareOperator::LessOrEqualUnsigned,
    CompareOperator::GreaterSigned,
    CompareOperator::GreaterUnsigned,
    CompareOperator::GreaterOrEqualSigned,
    CompareOperator::GreaterOrEqualUnsigned,
];
const INTEGER_TYPES: [ValueType; 4] = [
    ValueType::I32,
    ValueType::U32,
    ValueType::I64,
    ValueType::U64,
];

#[test]
fn internal_emulator_and_icarus_match_the_complete_scalar_edge_oracle() {
    let (function, inputs, expected) = scalar_function();
    assert_eq!(expected.len(), 420);
    for &target in FPGA_TARGET_NAMES {
        let board = FpgaBoard::from_target(target).unwrap();
        let verilog = VerilogEmitter::new(board).emit(&function).unwrap();
        let mut memory = LinearMemory::new(1).unwrap();
        let execution = VerilogEmulator::new(board)
            .execute(&function, &inputs, &mut memory)
            .unwrap();
        let expected_cycles = scalar_cycle_oracle(&function, board);
        assert_eq!(execution.cycles(), expected_cycles, "{target}");
        assert_eq!(execution.outputs(), expected.as_slice(), "{target}");
        simulate_scalar(
            target,
            &function,
            &inputs,
            &expected,
            expected_cycles,
            &verilog,
        );
    }
}

#[test]
fn load_and_store_are_rejected_by_both_admission_layers() {
    let mut cases = 0;
    for &target in FPGA_TARGET_NAMES {
        let board = FpgaBoard::from_target(target).unwrap();
        for width in [
            MemoryWidth::U8,
            MemoryWidth::U16,
            MemoryWidth::U32,
            MemoryWidth::U64,
        ] {
            for order in [ByteOrder::Little, ByteOrder::Big] {
                for function in [
                    rejected_memory_function(width, order, true),
                    rejected_memory_function(width, order, false),
                ] {
                    let error =
                        VerilogEmitter::new(board).emit(&function).unwrap_err();
                    assert_eq!(
                        error.kind(),
                        CompilerErrorKind::TargetIneligible,
                        "{target} {width:?} {order:?}",
                    );
                    let input = value(function.signature.params[0], 7);
                    let mut memory = LinearMemory::new(1).unwrap();
                    let error = VerilogEmulator::new(board)
                        .execute(&function, &[input], &mut memory)
                        .unwrap_err();
                    assert_eq!(
                        error.kind(),
                        RuntimeErrorKind::UnsupportedInstruction
                    );
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 48);
}

#[test]
fn internal_emulator_and_icarus_match_every_atomic_oracle() {
    let mut cases = 0;
    for &target in FPGA_TARGET_NAMES {
        let board = FpgaBoard::from_target(target).unwrap();
        for width in [MemoryWidth::U32, MemoryWidth::U64] {
            for order in [ByteOrder::Little, ByteOrder::Big] {
                for operator in [
                    AtomicOperator::Add,
                    AtomicOperator::And,
                    AtomicOperator::Or,
                    AtomicOperator::Xor,
                    AtomicOperator::Exchange,
                    AtomicOperator::CompareExchange,
                    AtomicOperator::Load,
                    AtomicOperator::Store,
                ] {
                    let outcomes =
                        if operator == AtomicOperator::CompareExchange {
                            &[true, false][..]
                        } else {
                            &[true][..]
                        };
                    for &compare_matches in outcomes {
                        cases += 1;
                        verify_atomic(
                            target,
                            board,
                            width,
                            order,
                            operator,
                            compare_matches,
                            8,
                            width_mask(if width == MemoryWidth::U32 {
                                ValueType::U32
                            } else {
                                ValueType::U64
                            })
                            .wrapping_sub(15),
                            0x31,
                        );
                    }
                }
            }
        }
    }
    assert_eq!(cases, 108);
}

#[test]
fn final_memory_boundaries_and_both_u32_halves_match_randomized_oracles() {
    let mut state = 0x243f_6a88_85a3_08d3_u64;
    let mut cases = 0;
    for &target in FPGA_TARGET_NAMES {
        let board = FpgaBoard::from_target(target).unwrap();
        for (width, address) in [
            (MemoryWidth::U32, 0),
            (MemoryWidth::U32, 4),
            (MemoryWidth::U32, 65_528),
            (MemoryWidth::U32, 65_532),
            (MemoryWidth::U64, 0),
            (MemoryWidth::U64, 65_528),
        ] {
            for order in [ByteOrder::Little, ByteOrder::Big] {
                let initial = next_random(&mut state);
                let operand = next_random(&mut state);
                verify_atomic(
                    target,
                    board,
                    width,
                    order,
                    AtomicOperator::Xor,
                    true,
                    address,
                    initial,
                    operand,
                );
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 36);
}

#[test]
fn misaligned_and_out_of_bounds_atomics_are_rejected_by_both_layers() {
    let mut cases = 0;
    for &target in FPGA_TARGET_NAMES {
        let board = FpgaBoard::from_target(target).unwrap();
        for (width, address) in [
            (MemoryWidth::U32, 2),
            (MemoryWidth::U32, 65_536),
            (MemoryWidth::U64, 4),
            (MemoryWidth::U64, 65_536),
        ] {
            let function = atomic_function(
                AtomicOperator::Add,
                width,
                ByteOrder::Little,
                address,
            );
            let error = VerilogEmitter::new(board).emit(&function).unwrap_err();
            assert_eq!(
                error.kind(),
                CompilerErrorKind::TargetIneligible,
                "{target} {width:?} {address}",
            );
            let mut memory = LinearMemory::new(1).unwrap();
            let error = VerilogEmulator::new(board)
                .execute(&function, &[value_for_width(width, 1)], &mut memory)
                .unwrap_err();
            assert_eq!(
                error.kind(),
                RuntimeErrorKind::UnsupportedInstruction,
                "{target} {width:?} {address}",
            );
            cases += 1;
        }
    }
    assert_eq!(cases, 12);
}

#[test]
fn held_request_reset_and_back_to_back_protocol_match_the_atomic_oracle() {
    let function = atomic_function(
        AtomicOperator::Add,
        MemoryWidth::U32,
        ByteOrder::Little,
        4,
    );
    for &target in FPGA_TARGET_NAMES {
        let board = FpgaBoard::from_target(target).unwrap();
        let verilog = VerilogEmitter::new(board).emit(&function).unwrap();
        simulate_atomic_protocol(
            target,
            atomic_cycle_oracle(board, 1),
            &verilog,
        );
    }
}

#[test]
fn multi_atomic_scheduler_and_icarus_match_exact_ready_cycles() {
    let function = atomic_sequence_function();
    let inputs = [Value::u32(5), Value::u64(5)];
    for &target in FPGA_TARGET_NAMES {
        let board = FpgaBoard::from_target(target).unwrap();
        let verilog = VerilogEmitter::new(board).emit(&function).unwrap();
        let mut memory = LinearMemory::new(1).unwrap();
        memory.as_mut_slice()[8..16]
            .copy_from_slice(&0xaabb_ccdd_0000_0007_u64.to_le_bytes());
        memory.as_mut_slice()[16..24].copy_from_slice(&7_u64.to_be_bytes());
        let initial_words = [
            u64::from_le_bytes(memory.as_slice()[8..16].try_into().unwrap()),
            u64::from_le_bytes(memory.as_slice()[16..24].try_into().unwrap()),
        ];
        let execution = VerilogEmulator::new(board)
            .execute(&function, &inputs, &mut memory)
            .unwrap();
        let expected_cycles = atomic_cycle_oracle(board, 2);
        assert_eq!(execution.cycles(), expected_cycles, "{target}");
        assert_eq!(
            execution.outputs(),
            &[Value::u32(7), Value::u64(7)],
            "{target}",
        );
        let final_words = [
            u64::from_le_bytes(memory.as_slice()[8..16].try_into().unwrap()),
            u64::from_le_bytes(memory.as_slice()[16..24].try_into().unwrap()),
        ];
        assert_eq!(final_words[0], 0xaabb_ccdd_0000_000c, "{target}");
        assert_eq!(final_words[1], u64::from_le_bytes(2_u64.to_be_bytes()));
        simulate_atomic_sequence(
            target,
            &inputs,
            expected_cycles,
            initial_words,
            final_words,
            &verilog,
        );
    }
}

fn scalar_function() -> (Function, Vec<Value>, Vec<Value>) {
    let input_bits = [
        0x8000_0005,
        0x8000_0005,
        0x8000_0000_0000_0005,
        0x8000_0000_0000_0005,
    ];
    let inputs = INTEGER_TYPES
        .iter()
        .zip(input_bits)
        .map(|(&ty, bits)| value(ty, bits))
        .collect::<Vec<_>>();
    let mut function = Function::new(
        "scalar_differential",
        Signature {
            params: INTEGER_TYPES.into(),
            returns: Vec::new(),
        },
    );
    let mut instructions = Vec::new();
    let mut returns = Vec::new();
    let mut expected = Vec::new();

    instructions.push(Instruction::Nop);
    for (input, (&ty, bits)) in INTEGER_TYPES.iter().zip(input_bits).enumerate()
    {
        push_result(
            &mut function,
            &mut instructions,
            &mut returns,
            &mut expected,
            ty,
            bits,
            |dst| Instruction::Move {
                dst,
                src: input as u16,
            },
        );
        for operator in [UnaryOperator::Not, UnaryOperator::Neg] {
            push_result(
                &mut function,
                &mut instructions,
                &mut returns,
                &mut expected,
                ty,
                unary_oracle(operator, ty, bits),
                |dst| Instruction::Unary {
                    operator,
                    ty,
                    dst,
                    src: input as u16,
                },
            );
        }
        for operator in BINARY_OPERATORS {
            for rhs in [3, width_mask(ty) - 1] {
                let rhs_register = push_register(
                    &mut function,
                    &mut instructions,
                    ty,
                    |dst| Instruction::Const {
                        dst,
                        value: immediate(ty, rhs),
                    },
                );
                for operand in [
                    Operand::Immediate(immediate(ty, rhs)),
                    Operand::Register(rhs_register),
                ] {
                    push_result(
                        &mut function,
                        &mut instructions,
                        &mut returns,
                        &mut expected,
                        ty,
                        binary_oracle(operator, ty, bits, rhs),
                        |dst| Instruction::Binary {
                            operator,
                            ty,
                            dst,
                            lhs: Operand::Register(input as u16),
                            rhs: operand,
                        },
                    );
                }
            }
        }
    }

    for (input, (&ty, lhs)) in INTEGER_TYPES.iter().zip(input_bits).enumerate()
    {
        for operator in COMPARE_OPERATORS {
            let [true_rhs, false_rhs] = compare_cases(operator, ty, lhs);
            assert!(compare_oracle(operator, ty, lhs, true_rhs));
            assert!(!compare_oracle(operator, ty, lhs, false_rhs));
            for (rhs, result) in [(true_rhs, 1), (false_rhs, 0)] {
                let rhs_register = push_register(
                    &mut function,
                    &mut instructions,
                    ty,
                    |dst| Instruction::Const {
                        dst,
                        value: immediate(ty, rhs),
                    },
                );
                for operand in [
                    Operand::Immediate(immediate(ty, rhs)),
                    Operand::Register(rhs_register),
                ] {
                    push_result(
                        &mut function,
                        &mut instructions,
                        &mut returns,
                        &mut expected,
                        ValueType::U32,
                        result,
                        |dst| Instruction::Compare {
                            operator,
                            ty,
                            dst,
                            lhs: Operand::Register(input as u16),
                            rhs: operand,
                        },
                    );
                }
            }
        }
    }

    let false_condition = push_register(
        &mut function,
        &mut instructions,
        ValueType::U32,
        |dst| Instruction::Const {
            dst,
            value: Immediate::U32(0),
        },
    );
    let true_condition = push_register(
        &mut function,
        &mut instructions,
        ValueType::U32,
        |dst| Instruction::Const {
            dst,
            value: Immediate::U32(1),
        },
    );
    let alternative_bits = [
        0x55aa_00ff,
        0x55aa_00ff,
        0x55aa_00ff_33cc_7711,
        0x55aa_00ff_33cc_7711,
    ];
    for (input, ((&ty, selected), alternative)) in INTEGER_TYPES
        .iter()
        .zip(input_bits)
        .zip(alternative_bits)
        .enumerate()
    {
        let alternative_register =
            push_register(&mut function, &mut instructions, ty, |dst| {
                Instruction::Const {
                    dst,
                    value: immediate(ty, alternative),
                }
            });
        for (condition, bits) in
            [(true_condition, selected), (false_condition, alternative)]
        {
            push_result(
                &mut function,
                &mut instructions,
                &mut returns,
                &mut expected,
                ty,
                bits,
                |dst| Instruction::Select {
                    ty,
                    dst,
                    condition,
                    when_true: input as u16,
                    when_false: alternative_register,
                },
            );
        }
    }

    for (input, (&ty, lhs)) in INTEGER_TYPES.iter().zip(input_bits).enumerate()
    {
        for operator in [
            BinaryOperator::DivSigned,
            BinaryOperator::DivUnsigned,
            BinaryOperator::RemSigned,
            BinaryOperator::RemUnsigned,
        ] {
            for rhs in [1, 3, width_mask(ty) - 1] {
                push_result(
                    &mut function,
                    &mut instructions,
                    &mut returns,
                    &mut expected,
                    ty,
                    binary_oracle(operator, ty, lhs, rhs),
                    |dst| Instruction::Binary {
                        operator,
                        ty,
                        dst,
                        lhs: Operand::Register(input as u16),
                        rhs: Operand::Immediate(immediate(ty, rhs)),
                    },
                );
            }
        }
        let width = u64::from(ty.width());
        for shift in [width - 1, width, width + 1, width * 2 + 3] {
            let shift_register =
                push_register(&mut function, &mut instructions, ty, |dst| {
                    Instruction::Const {
                        dst,
                        value: immediate(ty, shift),
                    }
                });
            for operator in [
                BinaryOperator::ShiftLeft,
                BinaryOperator::ShiftRightSigned,
                BinaryOperator::ShiftRightUnsigned,
            ] {
                for operand in [
                    Operand::Immediate(immediate(ty, shift)),
                    Operand::Register(shift_register),
                ] {
                    push_result(
                        &mut function,
                        &mut instructions,
                        &mut returns,
                        &mut expected,
                        ty,
                        binary_oracle(operator, ty, lhs, shift),
                        |dst| Instruction::Binary {
                            operator,
                            ty,
                            dst,
                            lhs: Operand::Register(input as u16),
                            rhs: operand,
                        },
                    );
                }
            }
        }
    }

    function
        .blocks
        .push(BasicBlock::new(instructions, Terminator::Return(returns)));
    (function, inputs, expected)
}

fn atomic_cycle_oracle(board: FpgaBoard, operations: u64) -> u64 {
    let primitive = board
        .clock()
        .cycles(InstructionClass::Atomic)
        .expect("every registered FPGA board defines atomic latency");
    operations * (u64::from(primitive) + 3)
}

fn scalar_cycle_oracle(function: &Function, board: FpgaBoard) -> u64 {
    let instructions = function.blocks[function.entry as usize]
        .instructions
        .iter()
        .map(|instruction| {
            let class = match instruction {
                Instruction::Nop | Instruction::Const { .. } => {
                    InstructionClass::Constant
                }
                Instruction::Move { .. }
                | Instruction::Unary { .. }
                | Instruction::Binary { .. } => InstructionClass::Integer,
                Instruction::Compare { .. } => InstructionClass::Compare,
                Instruction::Select { .. } => InstructionClass::Control,
                Instruction::Load { .. }
                | Instruction::Store { .. }
                | Instruction::MemoryGrow { .. }
                | Instruction::MemorySize { .. }
                | Instruction::HeapAlloc { .. } => InstructionClass::Memory,
                Instruction::Atomic { .. } => InstructionClass::Atomic,
                Instruction::Call { .. } | Instruction::Syscall { .. } => {
                    InstructionClass::Call
                }
            };
            u64::from(
                board
                    .clock()
                    .cycles(class)
                    .expect("every admitted class has a board latency"),
            )
        })
        .sum::<u64>();
    let control = board
        .clock()
        .cycles(InstructionClass::Control)
        .expect("every admitted return has a board control latency");
    instructions + u64::from(control)
}

fn push_register<F>(
    function: &mut Function,
    instructions: &mut Vec<Instruction>,
    ty: ValueType,
    instruction: F,
) -> u16
where
    F: FnOnce(u16) -> Instruction,
{
    let dst = function.registers.len() as u16;
    function.registers.push(ty);
    instructions.push(instruction(dst));
    dst
}

fn push_result<F>(
    function: &mut Function,
    instructions: &mut Vec<Instruction>,
    returns: &mut Vec<u16>,
    expected: &mut Vec<Value>,
    ty: ValueType,
    bits: u64,
    instruction: F,
) where
    F: FnOnce(u16) -> Instruction,
{
    let dst = push_register(function, instructions, ty, instruction);
    function.signature.returns.push(ty);
    returns.push(dst);
    expected.push(value(ty, bits));
}

fn verify_atomic(
    target: &str,
    board: FpgaBoard,
    width: MemoryWidth,
    order: ByteOrder,
    operator: AtomicOperator,
    compare_matches: bool,
    address: u32,
    initial: u64,
    operand: u64,
) {
    let ty = match width {
        MemoryWidth::U32 => ValueType::U32,
        MemoryWidth::U64 => ValueType::U64,
        MemoryWidth::U8 | MemoryWidth::U16 => unreachable!(),
    };
    let mask = width_mask(ty);
    let initial = initial & mask;
    let operand = operand & mask;
    let comparison = if compare_matches {
        initial
    } else {
        initial ^ 1
    };
    let expected_argument =
        (operator == AtomicOperator::CompareExchange).then_some(comparison);
    let expected_next =
        atomic_oracle(operator, initial, operand, expected_argument, mask);
    let function = atomic_function(operator, width, order, address);
    // A load names no operand register, so it drives no input port.
    let mut inputs = if operator.reads_source() {
        vec![value(ty, operand)]
    } else {
        Vec::new()
    };
    if let Some(expected) = expected_argument {
        inputs.push(value(ty, expected));
    }
    let mut memory = LinearMemory::new(1).unwrap();
    let word_address = address as usize & !7;
    memory.as_mut_slice()[word_address..word_address + 8]
        .copy_from_slice(&0xa55a_c33c_f00f_9669_u64.to_le_bytes());
    write_atomic_value(&mut memory, width, order, address, initial);
    let initial_word = atomic_word(&memory, address);
    let expected_final_word = expected_atomic_word(
        initial_word,
        width,
        order,
        address,
        expected_next,
    );
    let verilog = VerilogEmitter::new(board).emit(&function).unwrap();
    let execution = VerilogEmulator::new(board)
        .execute(&function, &inputs, &mut memory)
        .unwrap();
    let expected_cycles = atomic_cycle_oracle(board, 1);
    assert_eq!(execution.cycles(), expected_cycles, "{target}");
    if operator.defines_destination() {
        assert_eq!(execution.outputs(), &[value(ty, initial)]);
    } else {
        assert!(execution.outputs().is_empty(), "{target}");
    }
    assert_eq!(
        read_atomic_value(&memory, width, order, address),
        expected_next,
    );
    assert_eq!(
        atomic_word(&memory, address),
        expected_final_word,
        "{target} {operator:?} {width:?} {order:?} {address}",
    );
    simulate_atomic(
        target,
        AtomicSimulation {
            operator,
            width,
            order,
            compare_matches,
            address,
            inputs: &inputs,
            expected_cycles,
            expected_old: initial,
            initial_word,
            final_word: expected_final_word,
        },
        &verilog,
    );
}

fn atomic_function(
    operator: AtomicOperator,
    width: MemoryWidth,
    order: ByteOrder,
    address: u32,
) -> Function {
    let ty = match width {
        MemoryWidth::U32 => ValueType::U32,
        MemoryWidth::U64 => ValueType::U64,
        MemoryWidth::U8 | MemoryWidth::U16 => unreachable!(),
    };
    // A load names no operand register and a store no result register, so the
    // parameter and return lists each lose one entry for those operators.
    let mut params = if operator.reads_source() {
        vec![ty]
    } else {
        Vec::new()
    };
    let expected = if operator == AtomicOperator::CompareExchange {
        params.push(ty);
        Some(1)
    } else {
        None
    };
    let src = if operator.reads_source() {
        0
    } else {
        ::polyasm::UNUSED_REGISTER
    };
    let (dst, returns) = if operator.defines_destination() {
        (params.len() as u16, vec![ty])
    } else {
        (::polyasm::UNUSED_REGISTER, Vec::new())
    };
    let mut function =
        Function::new("atomic_differential", Signature { params, returns });
    if operator.defines_destination() {
        function.registers.push(ty);
    }
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Atomic {
            order,
            operator,
            width,
            dst,
            address: MemoryAddress::Fixed(address),
            src,
            expected,
        }],
        Terminator::Return(if operator.defines_destination() {
            vec![dst]
        } else {
            Vec::new()
        }),
    ));
    function
}

fn atomic_sequence_function() -> Function {
    let mut function = Function::new(
        "atomic_sequence",
        Signature {
            params: vec![ValueType::U32, ValueType::U64],
            returns: vec![ValueType::U32, ValueType::U64],
        },
    );
    function.registers.extend([ValueType::U32, ValueType::U64]);
    function.blocks.push(BasicBlock::new(
        vec![
            Instruction::Atomic {
                order: ByteOrder::Little,
                operator: AtomicOperator::Add,
                width: MemoryWidth::U32,
                dst: 2,
                address: MemoryAddress::Fixed(8),
                src: 0,
                expected: None,
            },
            Instruction::Atomic {
                order: ByteOrder::Big,
                operator: AtomicOperator::Xor,
                width: MemoryWidth::U64,
                dst: 3,
                address: MemoryAddress::Fixed(16),
                src: 1,
                expected: None,
            },
        ],
        Terminator::Return(vec![2, 3]),
    ));
    function
}

fn rejected_memory_function(
    width: MemoryWidth,
    order: ByteOrder,
    load: bool,
) -> Function {
    let ty = if width == MemoryWidth::U64 {
        ValueType::U64
    } else {
        ValueType::U32
    };
    let mut function = Function::new(
        if load {
            "rejected_load"
        } else {
            "rejected_store"
        },
        Signature {
            params: vec![ty],
            returns: if load { vec![ty] } else { vec![] },
        },
    );
    let (instructions, returns) = if load {
        let dst = function.registers.len() as u16;
        function.registers.push(ty);
        (
            vec![Instruction::Load {
                order,
                ty,
                width,
                dst,
                address: MemoryAddress::Fixed(8),
            }],
            vec![dst],
        )
    } else {
        (
            vec![Instruction::Store {
                order,
                width,
                address: MemoryAddress::Fixed(8),
                src: 0,
            }],
            vec![],
        )
    };
    function
        .blocks
        .push(BasicBlock::new(instructions, Terminator::Return(returns)));
    function
}

fn compare_oracle(
    operator: CompareOperator,
    ty: ValueType,
    lhs: u64,
    rhs: u64,
) -> bool {
    let lhs = normalize(ty, lhs);
    let rhs = normalize(ty, rhs);
    match operator {
        CompareOperator::Equal => lhs == rhs,
        CompareOperator::NotEqual => lhs != rhs,
        CompareOperator::LessSigned => signed(ty, lhs) < signed(ty, rhs),
        CompareOperator::LessUnsigned => lhs < rhs,
        CompareOperator::LessOrEqualSigned => {
            signed(ty, lhs) <= signed(ty, rhs)
        }
        CompareOperator::LessOrEqualUnsigned => lhs <= rhs,
        CompareOperator::GreaterSigned => signed(ty, lhs) > signed(ty, rhs),
        CompareOperator::GreaterUnsigned => lhs > rhs,
        CompareOperator::GreaterOrEqualSigned => {
            signed(ty, lhs) >= signed(ty, rhs)
        }
        CompareOperator::GreaterOrEqualUnsigned => lhs >= rhs,
    }
}

fn compare_cases(
    operator: CompareOperator,
    ty: ValueType,
    lhs: u64,
) -> [u64; 2] {
    let minimum = 1_u64 << (ty.width() - 1);
    let maximum = width_mask(ty);
    match operator {
        CompareOperator::Equal => [lhs, lhs ^ 1],
        CompareOperator::NotEqual => [lhs ^ 1, lhs],
        CompareOperator::LessSigned => [0, lhs],
        CompareOperator::LessUnsigned => [maximum, lhs],
        CompareOperator::LessOrEqualSigned => [lhs, minimum],
        CompareOperator::LessOrEqualUnsigned => [lhs, 0],
        CompareOperator::GreaterSigned => [minimum, lhs],
        CompareOperator::GreaterUnsigned => [0, lhs],
        CompareOperator::GreaterOrEqualSigned => [lhs, 0],
        CompareOperator::GreaterOrEqualUnsigned => [lhs, maximum],
    }
}

fn binary_oracle(
    operator: BinaryOperator,
    ty: ValueType,
    lhs: u64,
    rhs: u64,
) -> u64 {
    let lhs = normalize(ty, lhs);
    let rhs = normalize(ty, rhs);
    let shift = rhs as u32 & u32::from(ty.width() - 1);
    let result = match operator {
        BinaryOperator::Add => lhs.wrapping_add(rhs),
        BinaryOperator::Sub => lhs.wrapping_sub(rhs),
        BinaryOperator::Mul => lhs.wrapping_mul(rhs),
        BinaryOperator::DivSigned => {
            if ty.width() == 32 {
                ((lhs as u32 as i32) / (rhs as u32 as i32)) as u32 as u64
            } else {
                (lhs as i64 / rhs as i64) as u64
            }
        }
        BinaryOperator::DivUnsigned => lhs / rhs,
        BinaryOperator::RemSigned => {
            if ty.width() == 32 {
                ((lhs as u32 as i32) % (rhs as u32 as i32)) as u32 as u64
            } else {
                (lhs as i64 % rhs as i64) as u64
            }
        }
        BinaryOperator::RemUnsigned => lhs % rhs,
        BinaryOperator::And => lhs & rhs,
        BinaryOperator::Or => lhs | rhs,
        BinaryOperator::Xor => lhs ^ rhs,
        BinaryOperator::ShiftLeft => lhs.wrapping_shl(shift),
        BinaryOperator::ShiftRightSigned => {
            if ty.width() == 32 {
                (lhs as u32 as i32).wrapping_shr(shift) as u32 as u64
            } else {
                (lhs as i64).wrapping_shr(shift) as u64
            }
        }
        BinaryOperator::ShiftRightUnsigned => lhs.wrapping_shr(shift),
    };
    normalize(ty, result)
}

fn unary_oracle(operator: UnaryOperator, ty: ValueType, value: u64) -> u64 {
    normalize(
        ty,
        match operator {
            UnaryOperator::Not => !value,
            UnaryOperator::Neg => 0_u64.wrapping_sub(value),
            UnaryOperator::Reinterpret(_) => value,
        },
    )
}

fn atomic_oracle(
    operator: AtomicOperator,
    initial: u64,
    operand: u64,
    expected: Option<u64>,
    mask: u64,
) -> u64 {
    let operand = operand & mask;
    match operator {
        AtomicOperator::Add => initial.wrapping_add(operand) & mask,
        AtomicOperator::And => initial & operand,
        AtomicOperator::Or => initial | operand,
        AtomicOperator::Xor => initial ^ operand,
        AtomicOperator::Exchange | AtomicOperator::Store => operand,
        AtomicOperator::CompareExchange => {
            if expected == Some(initial) {
                operand
            } else {
                initial
            }
        }
        AtomicOperator::Load => initial,
    }
}

fn immediate(ty: ValueType, bits: u64) -> Immediate {
    match ty {
        ValueType::I32 => Immediate::I32(bits as u32 as i32),
        ValueType::U32 => Immediate::U32(bits as u32),
        ValueType::I64 => Immediate::I64(bits as i64),
        ValueType::U64 => Immediate::U64(bits),
        ValueType::F32 | ValueType::F64 => unreachable!(),
    }
}

fn value(ty: ValueType, bits: u64) -> Value {
    match ty {
        ValueType::I32 => Value::i32(bits as u32 as i32),
        ValueType::U32 => Value::u32(bits as u32),
        ValueType::I64 => Value::i64(bits as i64),
        ValueType::U64 => Value::u64(bits),
        ValueType::F32 | ValueType::F64 => unreachable!(),
    }
}

fn value_for_width(width: MemoryWidth, bits: u64) -> Value {
    match width {
        MemoryWidth::U32 => Value::u32(bits as u32),
        MemoryWidth::U64 => Value::u64(bits),
        MemoryWidth::U8 | MemoryWidth::U16 => unreachable!(),
    }
}

fn next_random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn normalize(ty: ValueType, bits: u64) -> u64 {
    bits & width_mask(ty)
}

fn width_mask(ty: ValueType) -> u64 {
    if ty.width() == 32 {
        u32::MAX as u64
    } else {
        u64::MAX
    }
}

fn signed(ty: ValueType, bits: u64) -> i64 {
    if ty.width() == 32 {
        bits as u32 as i32 as i64
    } else {
        bits as i64
    }
}

fn write_atomic_value(
    memory: &mut LinearMemory,
    width: MemoryWidth,
    order: ByteOrder,
    address: u32,
    value: u64,
) {
    let start = address as usize;
    let slot =
        &mut memory.as_mut_slice()[start..start + width.bytes() as usize];
    match (width, order) {
        (MemoryWidth::U32, ByteOrder::Little) => {
            slot.copy_from_slice(&(value as u32).to_le_bytes());
        }
        (MemoryWidth::U32, ByteOrder::Big) => {
            slot.copy_from_slice(&(value as u32).to_be_bytes());
        }
        (MemoryWidth::U64, ByteOrder::Little) => {
            slot.copy_from_slice(&value.to_le_bytes());
        }
        (MemoryWidth::U64, ByteOrder::Big) => {
            slot.copy_from_slice(&value.to_be_bytes());
        }
        (MemoryWidth::U8 | MemoryWidth::U16, _) => unreachable!(),
    }
}

fn read_atomic_value(
    memory: &LinearMemory,
    width: MemoryWidth,
    order: ByteOrder,
    address: u32,
) -> u64 {
    let start = address as usize;
    let slot = &memory.as_slice()[start..start + width.bytes() as usize];
    match (width, order) {
        (MemoryWidth::U32, ByteOrder::Little) => {
            u32::from_le_bytes(slot.try_into().unwrap()) as u64
        }
        (MemoryWidth::U32, ByteOrder::Big) => {
            u32::from_be_bytes(slot.try_into().unwrap()) as u64
        }
        (MemoryWidth::U64, ByteOrder::Little) => {
            u64::from_le_bytes(slot.try_into().unwrap())
        }
        (MemoryWidth::U64, ByteOrder::Big) => {
            u64::from_be_bytes(slot.try_into().unwrap())
        }
        (MemoryWidth::U8 | MemoryWidth::U16, _) => unreachable!(),
    }
}

fn atomic_word(memory: &LinearMemory, address: u32) -> u64 {
    let start = address as usize & !7;
    u64::from_le_bytes(memory.as_slice()[start..start + 8].try_into().unwrap())
}

fn expected_atomic_word(
    initial_word: u64,
    width: MemoryWidth,
    order: ByteOrder,
    address: u32,
    expected_next: u64,
) -> u64 {
    match width {
        MemoryWidth::U32 => {
            let stored = match order {
                ByteOrder::Little => expected_next as u32,
                ByteOrder::Big => (expected_next as u32).swap_bytes(),
            };
            if address & 4 == 0 {
                initial_word & 0xffff_ffff_0000_0000 | u64::from(stored)
            } else {
                initial_word & 0x0000_0000_ffff_ffff | u64::from(stored) << 32
            }
        }
        MemoryWidth::U64 => match order {
            ByteOrder::Little => expected_next,
            ByteOrder::Big => expected_next.swap_bytes(),
        },
        MemoryWidth::U8 | MemoryWidth::U16 => unreachable!(),
    }
}

fn simulate_scalar(
    target: &str,
    function: &Function,
    inputs: &[Value],
    expected: &[Value],
    expected_cycles: u64,
    verilog: &str,
) {
    let module =
        format!("polyasm_{}_scalar_differential", target.replace('-', "_"));
    let mut testbench = format!(
        "{verilog}\nmodule testbench;\nreg clk = 0;\nreg reset_n = 1;\n"
    );
    for (index, value) in inputs.iter().enumerate() {
        let width = value.ty().bytes() * 8;
        testbench.push_str(&format!(
            "reg [{}:0] in_{index} = {width}'h{:x};\n",
            width - 1,
            value.bits(),
        ));
    }
    for (index, value) in expected.iter().enumerate() {
        testbench.push_str(&format!(
            "wire [{}:0] out_{index};\n",
            value.ty().bytes() * 8 - 1,
        ));
    }
    testbench.push_str(&format!("{module} dut(.clk(clk), .reset_n(reset_n)"));
    for index in 0..inputs.len() {
        testbench.push_str(&format!(", .in_{index}(in_{index})"));
    }
    for index in 0..expected.len() {
        testbench.push_str(&format!(", .out_{index}(out_{index})"));
    }
    testbench.push_str(");\ninitial begin\n#1;\n");
    testbench.push_str(&format!(
        "if (dut.POLYASM_STATIC_CYCLES !== 64'd{expected_cycles}) $fatal(1, \"cycles\");\n"
    ));
    for (index, value) in expected.iter().enumerate() {
        testbench.push_str(&format!(
            "if (out_{index} !== {}'h{:x}) $fatal(1, \"out_{index}\");\n",
            value.ty().bytes() * 8,
            value.bits(),
        ));
    }
    testbench.push_str("$display(\"PASS\");\n$finish;\nend\nendmodule\n");
    let executable = ::std::env::temp_dir().join(format!(
        "polyasm-verilog-differential-scalar-{}-{target}",
        ::std::process::id(),
    ));
    compile(&testbench, &executable);
    run(target, &executable);
    fs::remove_file(executable).unwrap();
    assert_eq!(function.signature.returns.len(), expected.len());
}

struct AtomicSimulation<'a> {
    address: u32,
    operator: AtomicOperator,
    width: MemoryWidth,
    order: ByteOrder,
    compare_matches: bool,
    inputs: &'a [Value],
    expected_old: u64,
    expected_cycles: u64,
    initial_word: u64,
    final_word: u64,
}

fn simulate_atomic(
    target: &str,
    simulation: AtomicSimulation<'_>,
    verilog: &str,
) {
    let AtomicSimulation {
        address,
        operator,
        width,
        order,
        compare_matches,
        inputs,
        expected_old,
        expected_cycles,
        initial_word,
        final_word,
    } = simulation;
    let module =
        format!("polyasm_{}_atomic_differential", target.replace('-', "_"));
    let bits = width.bytes() * 8;
    let operator_name = atomic_name(operator);
    let order_name = match order {
        ByteOrder::Little => "little",
        ByteOrder::Big => "big",
    };
    let outcome = if operator == AtomicOperator::CompareExchange {
        if compare_matches {
            "success"
        } else {
            "failure"
        }
    } else {
        "single"
    };
    let word_index = address / 8;
    let mut testbench = format!(
        "{verilog}\nmodule testbench;\nreg clk = 0;\nreg reset_n = 0;\nreg request = 0;\n"
    );
    for (index, value) in inputs.iter().enumerate() {
        testbench.push_str(&format!(
            "reg [{}:0] in_{index} = {bits}'h{:x};\n",
            bits - 1,
            value.bits(),
        ));
    }
    // A store defines no result register, so the emitted module exposes no
    // `out_0` port to declare, connect, or check.
    let result = operator.defines_destination();
    if result {
        testbench.push_str(&format!("wire [{}:0] out_0;\n", bits - 1));
    }
    testbench.push_str("wire ready;\ninteger cycles;\n");
    testbench.push_str(&format!(
        "{module} dut(.clk(clk), .reset_n(reset_n), .request(request)"
    ));
    for index in 0..inputs.len() {
        testbench.push_str(&format!(", .in_{index}(in_{index})"));
    }
    if result {
        testbench.push_str(", .out_0(out_0)");
    }
    testbench.push_str(", .ready(ready));\n");
    testbench.push_str("always #1 clk = ~clk;\ninitial begin\n");
    testbench.push_str(&format!(
        "dut.atomic_unit.memory[{word_index}] = 64'h{initial_word:016x};\n"
    ));
    testbench.push_str(
        "repeat (2) @(negedge clk);\nreset_n = 1;\nrequest = 1;\n@(negedge clk);\nrequest = 0;\ncycles = 0;\nrepeat (1024) begin\n@(negedge clk);\ncycles = cycles + 1;\nif (ready) begin\n",
    );
    let old_value = if result {
        format!(
            "if (out_0 !== {bits}'h{expected_old:x}) $fatal(1, \"old value\");\n"
        )
    } else {
        String::new()
    };
    testbench.push_str(&format!(
        "if (cycles !== {expected_cycles}) $fatal(1, \"cycles\");\n{old_value}if (dut.atomic_unit.memory[{word_index}] !== 64'h{final_word:016x}) $fatal(1, \"memory\");\n"
    ));
    testbench.push_str(
        "$display(\"PASS\");\n$finish;\nend\nend\n$fatal(1, \"ready timeout\");\nend\nendmodule\n",
    );
    let executable = ::std::env::temp_dir().join(format!(
        "polyasm-verilog-differential-atomic-{}-{target}-{operator_name}-{bits}-{order_name}-{outcome}-{address}",
        ::std::process::id(),
    ));
    compile(&testbench, &executable);
    run(target, &executable);
    fs::remove_file(executable).unwrap();
}

fn simulate_atomic_sequence(
    target: &str,
    inputs: &[Value; 2],
    expected_cycles: u64,
    initial_words: [u64; 2],
    final_words: [u64; 2],
    verilog: &str,
) {
    let module =
        format!("polyasm_{}_atomic_sequence", target.replace('-', "_"));
    let executable = ::std::env::temp_dir().join(format!(
        "polyasm-verilog-differential-sequence-{}-{target}",
        ::std::process::id(),
    ));
    let testbench = format!(
        "{verilog}\nmodule testbench;\nreg clk = 0;\nreg reset_n = 0;\nreg request = 0;\nreg [31:0] in_0 = 32'h{:08x};\nreg [63:0] in_1 = 64'h{:016x};\nwire [31:0] out_0;\nwire [63:0] out_1;\nwire ready;\ninteger cycles;\n{module} dut(.clk(clk), .reset_n(reset_n), .request(request), .in_0(in_0), .in_1(in_1), .out_0(out_0), .out_1(out_1), .ready(ready));\nalways #1 clk = ~clk;\ninitial begin\ndut.atomic_unit.memory[1] = 64'h{:016x};\ndut.atomic_unit.memory[2] = 64'h{:016x};\nrepeat (2) @(negedge clk);\nreset_n = 1;\nrequest = 1;\n@(negedge clk);\nrequest = 0;\ncycles = 0;\nrepeat (1024) begin\n@(negedge clk);\ncycles = cycles + 1;\nif (ready) begin\nif (cycles !== {expected_cycles}) $fatal(1, \"cycles\");\nif (out_0 !== 32'h00000007) $fatal(1, \"out_0\");\nif (out_1 !== 64'h0000000000000007) $fatal(1, \"out_1\");\nif (dut.atomic_unit.memory[1] !== 64'h{:016x}) $fatal(1, \"memory_1\");\nif (dut.atomic_unit.memory[2] !== 64'h{:016x}) $fatal(1, \"memory_2\");\n$display(\"PASS\");\n$finish;\nend\nend\n$fatal(1, \"ready timeout\");\nend\nendmodule\n",
        inputs[0].bits(),
        inputs[1].bits(),
        initial_words[0],
        initial_words[1],
        final_words[0],
        final_words[1],
    );
    compile(&testbench, &executable);
    run(target, &executable);
    fs::remove_file(executable).unwrap();
}

fn simulate_atomic_protocol(target: &str, expected_cycles: u64, verilog: &str) {
    let module =
        format!("polyasm_{}_atomic_differential", target.replace('-', "_"));
    let executable = ::std::env::temp_dir().join(format!(
        "polyasm-verilog-differential-protocol-{}-{target}",
        ::std::process::id(),
    ));
    let preserved = 0xa55a_9669_u64;
    let initial = 7_u64;
    let next = |value, operand| {
        atomic_oracle(
            AtomicOperator::Add,
            value,
            operand,
            None,
            u32::MAX as u64,
        )
    };
    let held = next(initial, 5);
    let retry = next(initial, 9);
    let first = next(initial, 3);
    let second = next(first, 4);
    let word = |value| (value << 32) | preserved;
    let initial_word = word(initial);
    let held_word = word(held);
    let retry_word = word(retry);
    let first_word = word(first);
    let second_word = word(second);
    let testbench = format!(
        "{verilog}\nmodule testbench;\n\
         reg clk = 0;\n\
         reg reset_n = 0;\n\
         reg request = 0;\n\
         reg [31:0] in_0 = 32'd5;\n\
         wire [31:0] out_0;\n\
         wire ready;\n\
         integer cycles;\n\
         {module} dut(.clk(clk), .reset_n(reset_n), .request(request), .in_0(in_0), .out_0(out_0), .ready(ready));\n\
         always #1 clk = ~clk;\n\
         initial begin\n\
         dut.atomic_unit.memory[0] = 64'h{initial_word:016x};\n\
         repeat (2) @(negedge clk);\n\
         reset_n = 1;\n\
         request = 1;\n\
         @(negedge clk);\n\
         cycles = 0;\n\
         while (!ready && cycles < 1024) begin\n\
             @(negedge clk);\n\
             cycles = cycles + 1;\n\
         end\n\
         if (!ready) $fatal(1, \"held request timeout\");\n\
         if (cycles !== {expected_cycles}) $fatal(1, \"held cycles\");\n\
         if (out_0 !== 32'h{initial:08x}) $fatal(1, \"held old\");\n\
         if (dut.atomic_unit.memory[0] !== 64'h{held_word:016x}) $fatal(1, \"held memory\");\n\
         request = 0;\n\
         @(negedge clk);\n\
         if (ready) $fatal(1, \"ready did not pulse\");\n\
         if (dut.atomic_unit.memory[0] !== 64'h{held_word:016x}) $fatal(1, \"held request replayed\");\n\
         reset_n = 0;\n\
         repeat (2) @(negedge clk);\n\
         dut.atomic_unit.memory[0] = 64'h{initial_word:016x};\n\
         in_0 = 32'd9;\n\
         reset_n = 1;\n\
         request = 1;\n\
         @(negedge clk);\n\
         request = 0;\n\
         repeat (2) @(negedge clk);\n\
         reset_n = 0;\n\
         repeat (2) @(negedge clk);\n\
         if (ready) $fatal(1, \"reset produced ready\");\n\
         if (dut.atomic_unit.memory[0] !== 64'h{initial_word:016x}) $fatal(1, \"reset committed aborted request\");\n\
         reset_n = 1;\n\
         request = 1;\n\
         @(negedge clk);\n\
         request = 0;\n\
         cycles = 0;\n\
         while (!ready && cycles < 1024) begin\n\
             @(negedge clk);\n\
             cycles = cycles + 1;\n\
         end\n\
         if (!ready) $fatal(1, \"retry timeout\");\n\
         if (cycles !== {expected_cycles}) $fatal(1, \"retry cycles\");\n\
         if (out_0 !== 32'h{initial:08x}) $fatal(1, \"retry old\");\n\
         if (dut.atomic_unit.memory[0] !== 64'h{retry_word:016x}) $fatal(1, \"retry memory\");\n\
         reset_n = 0;\n\
         repeat (2) @(negedge clk);\n\
         dut.atomic_unit.memory[0] = 64'h{initial_word:016x};\n\
         in_0 = 32'd3;\n\
         reset_n = 1;\n\
         request = 1;\n\
         @(negedge clk);\n\
         request = 0;\n\
         cycles = 0;\n\
         while (!ready && cycles < 1024) begin\n\
             @(negedge clk);\n\
             cycles = cycles + 1;\n\
         end\n\
         if (!ready) $fatal(1, \"first back-to-back timeout\");\n\
         if (cycles !== {expected_cycles}) $fatal(1, \"first back-to-back cycles\");\n\
         if (out_0 !== 32'h{initial:08x}) $fatal(1, \"first back-to-back old\");\n\
         if (dut.atomic_unit.memory[0] !== 64'h{first_word:016x}) $fatal(1, \"first back-to-back memory\");\n\
         in_0 = 32'd4;\n\
         request = 1;\n\
         @(negedge clk);\n\
         request = 0;\n\
         if (ready) $fatal(1, \"ready stuck across back-to-back request\");\n\
         cycles = 0;\n\
         while (!ready && cycles < 1024) begin\n\
             @(negedge clk);\n\
             cycles = cycles + 1;\n\
         end\n\
         if (!ready) $fatal(1, \"second back-to-back timeout\");\n\
         if (cycles !== {expected_cycles}) $fatal(1, \"second back-to-back cycles\");\n\
         if (out_0 !== 32'h{first:08x}) $fatal(1, \"second back-to-back old\");\n\
         if (dut.atomic_unit.memory[0] !== 64'h{second_word:016x}) $fatal(1, \"second back-to-back memory\");\n\
         $display(\"PASS\");\n\
         $finish;\n\
         end\n\
         endmodule\n"
    );
    compile(&testbench, &executable);
    run(target, &executable);
    fs::remove_file(executable).unwrap();
}

fn atomic_name(operator: AtomicOperator) -> &'static str {
    match operator {
        AtomicOperator::Add => "add",
        AtomicOperator::And => "and",
        AtomicOperator::Or => "or",
        AtomicOperator::Xor => "xor",
        AtomicOperator::Exchange => "exchange",
        AtomicOperator::CompareExchange => "compare-exchange",
        AtomicOperator::Load => "load",
        AtomicOperator::Store => "store",
    }
}

fn run(target: &str, executable: &Path) {
    let output = Command::new("vvp").arg(executable).output().unwrap();
    assert!(
        output.status.success(),
        "vvp {target}: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().lines().next(),
        Some("PASS"),
    );
}

fn compile(source: &str, output: &Path) {
    let mut child = Command::new("iverilog")
        .args(["-g2012", "-s", "testbench", "-o"])
        .arg(output)
        .arg("/dev/stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iverilog is required for differential validation");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "iverilog: {}",
        String::from_utf8_lossy(&output.stderr),
    );
}
