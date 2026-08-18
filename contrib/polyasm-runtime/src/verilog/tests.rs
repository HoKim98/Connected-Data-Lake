use alloc::{vec, vec::Vec};

use polyasm_compiler::{
    emit::{FPGA_TARGET_NAMES, VerilogEmitter},
    graph::{
        AtomicOperator, BasicBlock, BinaryOperator, CompareOperator, Function,
        Immediate, Instruction, MemoryAddress, MemoryWidth, Operand, Signature,
        Terminator, ValueType,
    },
};

use super::{VerilogEmulator, elaborate, lexer::Lexer};
use crate::{ErrorKind, GuestMemory, LinearMemory, Value};

#[test]
fn executes_the_complete_combinational_subset_with_static_cycles() {
    for &target in FPGA_TARGET_NAMES {
        let board =
            polyasm_compiler::emit::FpgaBoard::from_target(target).unwrap();
        let mut function = Function::new(
            "combinational",
            Signature {
                params: vec![ValueType::U32],
                returns: vec![ValueType::U32],
            },
        );
        function.registers.extend([ValueType::U32; 5]);
        function.blocks.push(BasicBlock::new(
            vec![
                Instruction::Const {
                    dst: 1,
                    value: Immediate::U32(5),
                },
                Instruction::Binary {
                    operator: BinaryOperator::Add,
                    ty: ValueType::U32,
                    dst: 2,
                    lhs: Operand::Register(0),
                    rhs: Operand::Register(1),
                },
                Instruction::Compare {
                    operator: CompareOperator::GreaterUnsigned,
                    ty: ValueType::U32,
                    dst: 3,
                    lhs: Operand::Register(2),
                    rhs: Operand::Immediate(Immediate::U32(40)),
                },
                Instruction::Select {
                    ty: ValueType::U32,
                    dst: 4,
                    condition: 3,
                    when_true: 2,
                    when_false: 1,
                },
            ],
            Terminator::Return(vec![4]),
        ));
        let mut memory = LinearMemory::new(1).unwrap();
        let execution = VerilogEmulator::new(board)
            .execute(&function, &[Value::u32(37)], &mut memory)
            .unwrap();
        assert_eq!(execution.outputs(), &[Value::u32(42)]);
        assert!(execution.cycles() >= 5);
    }
}

#[test]
fn every_board_and_atomic_operator_matches_fpga_memory_semantics() {
    for &target in FPGA_TARGET_NAMES {
        let board =
            polyasm_compiler::emit::FpgaBoard::from_target(target).unwrap();
        for width in [MemoryWidth::U32, MemoryWidth::U64] {
            for order in [polyasm::ByteOrder::Little, polyasm::ByteOrder::Big] {
                for operator in [
                    AtomicOperator::Add,
                    AtomicOperator::And,
                    AtomicOperator::Or,
                    AtomicOperator::Xor,
                    AtomicOperator::Exchange,
                    AtomicOperator::CompareExchange,
                ] {
                    let function = atomic_function(operator, width, order);
                    let mut memory = LinearMemory::new(1).unwrap();
                    let initial = match order {
                        polyasm::ByteOrder::Little => 7_u64.to_le_bytes(),
                        polyasm::ByteOrder::Big => 7_u64.to_be_bytes(),
                    };
                    let initial = match (width, order) {
                        (MemoryWidth::U32, polyasm::ByteOrder::Little) => {
                            &initial[..4]
                        }
                        (MemoryWidth::U32, polyasm::ByteOrder::Big) => {
                            &initial[4..]
                        }
                        (MemoryWidth::U64, _) => &initial[..],
                        (MemoryWidth::U8 | MemoryWidth::U16, _) => {
                            unreachable!()
                        }
                    };
                    memory.as_mut_slice()[8..8 + initial.len()]
                        .copy_from_slice(initial);
                    let mut inputs = vec![Value::u64(5)];
                    if operator == AtomicOperator::CompareExchange {
                        inputs.push(Value::u64(7));
                    }
                    if width == MemoryWidth::U32 {
                        inputs = inputs
                            .into_iter()
                            .map(|value| Value::u32(value.bits() as u32))
                            .collect();
                    }
                    let execution = VerilogEmulator::new(board)
                        .execute(&function, &inputs, &mut memory)
                        .unwrap();
                    assert_eq!(
                        execution.outputs()[0].bits(),
                        7,
                        "{target} {order:?}",
                    );
                    let expected = match operator {
                        AtomicOperator::Add => 12,
                        AtomicOperator::And => 5,
                        AtomicOperator::Or => 7,
                        AtomicOperator::Xor => 2,
                        AtomicOperator::Exchange
                        | AtomicOperator::CompareExchange => 5,
                    };
                    let actual = match (width, order) {
                        (MemoryWidth::U32, polyasm::ByteOrder::Little) => {
                            u32::from_le_bytes(
                                memory.as_slice()[8..12].try_into().unwrap(),
                            ) as u64
                        }
                        (MemoryWidth::U32, polyasm::ByteOrder::Big) => {
                            u32::from_be_bytes(
                                memory.as_slice()[8..12].try_into().unwrap(),
                            ) as u64
                        }
                        (MemoryWidth::U64, polyasm::ByteOrder::Little) => {
                            u64::from_le_bytes(
                                memory.as_slice()[8..16].try_into().unwrap(),
                            )
                        }
                        (MemoryWidth::U64, polyasm::ByteOrder::Big) => {
                            u64::from_be_bytes(
                                memory.as_slice()[8..16].try_into().unwrap(),
                            )
                        }
                        (MemoryWidth::U8 | MemoryWidth::U16, _) => {
                            unreachable!()
                        }
                    };
                    assert_eq!(
                        actual, expected,
                        "{target} {operator:?} {order:?}",
                    );
                }
            }
        }
    }
}

#[test]
fn rejects_functions_the_verilog_backend_cannot_emit() {
    let board =
        polyasm_compiler::emit::FpgaBoard::from_target(FPGA_TARGET_NAMES[0])
            .unwrap();
    let mut function = Function::new("branch", Signature::default());
    function
        .blocks
        .push(BasicBlock::new(vec![], Terminator::Jump(0)));
    let mut memory = LinearMemory::new(1).unwrap();
    let error = VerilogEmulator::new(board)
        .execute(&function, &[], &mut memory)
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::UnsupportedInstruction);
}

#[test]
fn elaboration_executes_the_emitted_text_not_the_source_instruction() {
    let board =
        polyasm_compiler::emit::FpgaBoard::from_target(FPGA_TARGET_NAMES[0])
            .unwrap();
    let mut function = Function::new(
        "emitted_constant",
        Signature {
            params: vec![],
            returns: vec![ValueType::U32],
        },
    );
    function.registers.push(ValueType::U32);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Const {
            dst: 0,
            value: Immediate::U32(42),
        }],
        Terminator::Return(vec![0]),
    ));
    let emitted = VerilogEmitter::new(board).emit(&function).unwrap();
    let modified = emitted.replacen("32'h0000002a", "32'h0000002b", 1);
    assert_ne!(emitted, modified);
    let design = elaborate::parse(&modified, &function).unwrap();
    let mut registers = vec![0; design.registers.len()];
    let mut initialized = vec![false; design.registers.len()];
    let mut memory = LinearMemory::new(1).unwrap();
    design
        .execute(&mut registers, &mut initialized, &mut memory)
        .unwrap();
    assert_eq!(registers[design.returns[0] as usize], 43);
}

#[test]
fn generated_elaboration_is_independent_of_emitter_whitespace() {
    let board =
        polyasm_compiler::emit::FpgaBoard::from_target(FPGA_TARGET_NAMES[0])
            .unwrap();
    let function = atomic_function(
        AtomicOperator::Add,
        MemoryWidth::U32,
        polyasm::ByteOrder::Little,
    );
    let emitted = VerilogEmitter::new(board).emit(&function).unwrap();
    let modified = emitted
        .replace("3'd0: next_value", "3'd0:\n next_value")
        .replace("atomic_request <= 1'b1;", "atomic_request\n<=\n1'b1;");
    assert_ne!(emitted, modified);
    elaborate::parse(&modified, &function).unwrap();
}

#[test]
fn elaboration_rejects_an_atomic_primitive_semantic_change() {
    let board =
        polyasm_compiler::emit::FpgaBoard::from_target(FPGA_TARGET_NAMES[0])
            .unwrap();
    let function = atomic_function(
        AtomicOperator::Add,
        MemoryWidth::U32,
        polyasm::ByteOrder::Little,
    );
    let emitted = VerilogEmitter::new(board).emit(&function).unwrap();
    let modified = emitted.replacen(
        "3'd0: next_value = current_value + captured_operand;",
        "3'd0: next_value = current_value - captured_operand;",
        1,
    );
    assert_ne!(emitted, modified);
    assert_eq!(
        elaborate::parse(&modified, &function).unwrap_err().kind(),
        ErrorKind::InvalidModule,
    );
}

#[test]
fn elaboration_rejects_every_atomic_sequence_control_mutation() {
    let board =
        polyasm_compiler::emit::FpgaBoard::from_target(FPGA_TARGET_NAMES[0])
            .unwrap();
    let function = atomic_function(
        AtomicOperator::Add,
        MemoryWidth::U32,
        polyasm::ByteOrder::Little,
    );
    let emitted = VerilogEmitter::new(board).emit(&function).unwrap();
    let mutations = [
        (
            "if (!reset_n) begin\n        ready <= 1'b0;\n        busy <= 1'b0;",
            "if (!reset_n) begin\n        ready <= 1'b1;\n        busy <= 1'b0;",
        ),
        (
            "busy <= 1'b0;\n        wait_cycles <= 16'd0;",
            "busy <= 1'b1;\n        wait_cycles <= 16'd0;",
        ),
        (
            "busy <= 1'b0;\n        wait_cycles <= 16'd0;",
            "busy <= 1'b0;\n        wait_cycles <= 16'd1;",
        ),
        (
            "end else begin\n        ready <= 1'b0;\n        if (!busy && request) begin",
            "end else begin\n        ready <= 1'b1;\n        if (!busy && request) begin",
        ),
        ("if (!busy && request) begin", "if (!busy || request) begin"),
        (
            "busy <= 1'b1;\n            wait_cycles <= POLYASM_ATOMIC_CYCLES - 16'd1;",
            "busy <= 1'b0;\n            wait_cycles <= POLYASM_ATOMIC_CYCLES - 16'd1;",
        ),
        (
            "wait_cycles <= POLYASM_ATOMIC_CYCLES - 16'd1;",
            "wait_cycles <= POLYASM_ATOMIC_CYCLES - 16'd2;",
        ),
        (
            "captured_operation <= operation;",
            "captured_operation <= 3'd0;",
        ),
        (
            "captured_width64 <= width64;",
            "captured_width64 <= big_endian;",
        ),
        (
            "captured_big_endian <= big_endian;",
            "captured_big_endian <= width64;",
        ),
        ("captured_address <= address;", "captured_address <= 16'd0;"),
        (
            "captured_operand <= operand;",
            "captured_operand <= expected;",
        ),
        (
            "captured_expected <= expected;",
            "captured_expected <= operand;",
        ),
        (
            "captured_valid <= request_valid;",
            "captured_valid <= 1'b1;",
        ),
        ("end else if (busy) begin", "end else if (!busy) begin"),
        (
            "if (wait_cycles == 16'd0) begin",
            "if (wait_cycles == 16'd1) begin",
        ),
        (
            "if (wait_cycles == 16'd0) begin\n                busy <= 1'b0;\n                ready <= 1'b1;",
            "if (wait_cycles == 16'd0) begin\n                busy <= 1'b1;\n                ready <= 1'b1;",
        ),
        (
            "if (wait_cycles == 16'd0) begin\n                busy <= 1'b0;\n                ready <= 1'b1;",
            "if (wait_cycles == 16'd0) begin\n                busy <= 1'b0;\n                ready <= 1'b0;",
        ),
        (
            "old_value <= captured_valid ? current_value : 64'd0;",
            "old_value <= current_value;",
        ),
        ("if (write_enable) begin", "if (captured_valid) begin"),
        ("if (captured_width64)", "if (!captured_width64)"),
        (
            "else if (captured_address[2])",
            "else if (captured_address[1])",
        ),
        (
            "memory[captured_word_address] <= stored_value;",
            "memory[captured_word_address] <= current_value;",
        ),
        (
            "{stored_value[31:0], captured_word[31:0]};",
            "{captured_word[31:0], stored_value[31:0]};",
        ),
        (
            "{captured_word[63:32], stored_value[31:0]};",
            "{stored_value[31:0], captured_word[63:32]};",
        ),
        (
            "wait_cycles <= wait_cycles - 16'd1;",
            "wait_cycles <= wait_cycles + 16'd1;",
        ),
    ];
    for (original, replacement) in mutations {
        assert!(emitted.contains(original), "missing mutation: {original}");
        let modified = emitted.replacen(original, replacement, 1);
        assert_eq!(
            elaborate::parse(&modified, &function).unwrap_err().kind(),
            ErrorKind::InvalidModule,
            "accepted mutation: {original}",
        );
    }
}

#[test]
fn elaboration_rejects_misaligned_and_past_end_atomic_launches() {
    let board =
        polyasm_compiler::emit::FpgaBoard::from_target(FPGA_TARGET_NAMES[0])
            .unwrap();
    for (width, address) in
        [(MemoryWidth::U32, "16'd6"), (MemoryWidth::U64, "16'd65532")]
    {
        let function = atomic_function(
            AtomicOperator::Add,
            width,
            polyasm::ByteOrder::Little,
        );
        let emitted = VerilogEmitter::new(board).emit(&function).unwrap();
        let modified = emitted.replacen("atomic_address <= 16'd8;", address, 1);
        assert_ne!(emitted, modified);
        assert_eq!(
            elaborate::parse(&modified, &function).unwrap_err().kind(),
            ErrorKind::InvalidModule,
            "{width:?} {address}",
        );
    }
}

#[test]
fn emitted_design_parser_rejects_deterministic_random_token_corruption() {
    let board =
        polyasm_compiler::emit::FpgaBoard::from_target(FPGA_TARGET_NAMES[0])
            .unwrap();
    let function = atomic_function(
        AtomicOperator::CompareExchange,
        MemoryWidth::U64,
        polyasm::ByteOrder::Big,
    );
    let emitted = VerilogEmitter::new(board).emit(&function).unwrap();
    let spans = Lexer::new(&emitted)
        .map(|token| {
            let (start, _, end) = token.unwrap();
            (start, end)
        })
        .collect::<Vec<_>>();
    let mut state = 0x6a09_e667_f3bc_c909_u64;
    for _ in 0..256 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let (start, end) = spans[state as usize % spans.len()];
        let replacement = if &emitted[start..end] == "@" {
            "#"
        } else {
            "@"
        };
        let mut modified = emitted.clone();
        modified.replace_range(start..end, replacement);
        assert_eq!(
            elaborate::parse(&modified, &function).unwrap_err().kind(),
            ErrorKind::InvalidModule,
            "accepted token mutation at {start}..{end}",
        );
    }
}

fn atomic_function(
    operator: AtomicOperator,
    width: MemoryWidth,
    order: polyasm::ByteOrder,
) -> Function {
    let ty = match width {
        MemoryWidth::U32 => ValueType::U32,
        MemoryWidth::U64 => ValueType::U64,
        MemoryWidth::U8 | MemoryWidth::U16 => unreachable!(),
    };
    let expected = if operator == AtomicOperator::CompareExchange {
        Some(1)
    } else {
        None
    };
    let mut params = vec![ty];
    if expected.is_some() {
        params.push(ty);
    }
    let dst = params.len() as u16;
    let mut function = Function::new(
        "atomic",
        Signature {
            params,
            returns: vec![ty],
        },
    );
    function.registers.push(ty);
    function.blocks.push(BasicBlock::new(
        vec![Instruction::Atomic {
            order,
            operator,
            width,
            dst,
            address: MemoryAddress::Fixed(8),
            src: 0,
            expected,
        }],
        Terminator::Return(vec![dst]),
    ));
    function
}
