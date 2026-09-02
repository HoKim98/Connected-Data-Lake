extern crate alloc;

use alloc::{vec, vec::Vec};

use crate::{
    emit::ebpf::{
        USER_EBPF_RESULT_REGISTER,
        encoding::{
            BPF_CALL, BPF_JMP, BPF_K, BPF_LDX, BPF_MEM, BPF_NEG, BPF_STX,
            BPF_XOR, EbpfInstruction, KERNEL_RESULT_REGISTER,
            MAX_EBPF_INSTRUCTIONS, TEMP_REGISTER, USER_EBPF_LOAD_BIG_HELPER,
            USER_EBPF_LOAD_HELPER, USER_EBPF_STORE_BIG_HELPER,
            USER_EBPF_STORE_HELPER, alu_class, emit_atomic, emit_binary,
            emit_byte_order, emit_compare, emit_load_immediate,
            emit_mov_register, emit_terminator, insn, integer_type,
            memory_address, register, size,
        },
    },
    error::{Error, ErrorKind, Result},
    graph::{
        ByteOrder, Function, Immediate, Instruction, MemoryAddress,
        UnaryOperator,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

pub(super) fn lower_program(
    function: &Function,
) -> Result<Vec<EbpfInstruction>> {
    lower_with(function, emit_instruction, KERNEL_RESULT_REGISTER)
}

pub(super) fn lower_user_program(
    function: &Function,
) -> Result<Vec<EbpfInstruction>> {
    lower_with(function, emit_user_instruction, USER_EBPF_RESULT_REGISTER)
}

fn lower_with<F>(
    function: &Function,
    mut emit: F,
    result_register: u8,
) -> Result<Vec<EbpfInstruction>>
where
    F: FnMut(&Function, &Instruction, &mut Vec<EbpfInstruction>) -> Result<()>,
{
    let mut instructions = Vec::new();
    let mut block_offsets = vec![0_usize; function.blocks.len()];
    let mut fixups = Vec::new();
    for (block_index, block) in function.blocks.iter().enumerate() {
        block_offsets[block_index] = instructions.len();
        for (instruction_index, instruction) in
            block.instructions.iter().enumerate()
        {
            emit(function, instruction, &mut instructions).map_err(
                |error| {
                    error
                        .at_block_index(block_index)
                        .at_instruction_index(instruction_index)
                },
            )?;
        }
        emit_terminator(
            &block.terminator,
            result_register,
            &mut instructions,
            &mut fixups,
        )
        .map_err(|error| error.at_block_index(block_index))?;
    }
    for (instruction, target) in fixups {
        let target = *block_offsets
            .get(target.to_usize())
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
        let relative = i64::try_from(target)
            .ok()
            .and_then(|target| {
                i64::try_from(instruction)
                    .ok()
                    .map(|instruction| target - instruction - 1)
            })
            .and_then(|relative| i16::try_from(relative).ok())
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
        instructions[instruction].offset = relative;
    }
    if instructions.len() > MAX_EBPF_INSTRUCTIONS {
        return Err(Error::new(ErrorKind::TargetIneligible));
    }
    Ok(instructions)
}

fn emit_user_instruction(
    function: &Function,
    instruction: &Instruction,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    match instruction {
        Instruction::Load {
            order,
            width,
            dst,
            address: MemoryAddress::Fixed(address),
            ..
        } => {
            emit_load_immediate(
                0,
                Immediate::U64(u64::from(*address)),
                output,
            )?;
            output.push(insn(
                BPF_JMP | BPF_CALL,
                register(*dst)?,
                0,
                i16::from(width.bytes()),
                match order {
                    ByteOrder::Little => USER_EBPF_LOAD_HELPER,
                    ByteOrder::Big => USER_EBPF_LOAD_BIG_HELPER,
                },
            ));
            Ok(())
        }
        Instruction::Store {
            order,
            width,
            address: MemoryAddress::Fixed(address),
            src,
        } => {
            emit_load_immediate(
                0,
                Immediate::U64(u64::from(*address)),
                output,
            )?;
            output.push(insn(
                BPF_JMP | BPF_CALL,
                0,
                register(*src)?,
                i16::from(width.bytes()),
                match order {
                    ByteOrder::Little => USER_EBPF_STORE_HELPER,
                    ByteOrder::Big => USER_EBPF_STORE_BIG_HELPER,
                },
            ));
            Ok(())
        }
        Instruction::Syscall {
            number,
            args,
            results,
        } => {
            let (_, result) = crate::capability::validate_syscall_types(
                function, *number, args, results,
            )?;
            if args.windows(2).any(|pair| pair[1] != pair[0] + 1) {
                return Err(Error::new(ErrorKind::InvalidRegister));
            }
            let first = args
                .first()
                .copied()
                .ok_or(Error::new(ErrorKind::InvalidSignature))?;
            output.push(insn(
                BPF_JMP | BPF_CALL,
                register(result)?,
                register(first)?,
                i16::try_from(args.len())
                    .map_err(|_| Error::new(ErrorKind::InvalidSignature))?,
                i32::from(*number),
            ));
            Ok(())
        }
        _ => emit_instruction(function, instruction, output),
    }
}

fn emit_instruction(
    function: &Function,
    instruction: &Instruction,
    output: &mut Vec<EbpfInstruction>,
) -> Result<()> {
    match instruction {
        Instruction::Nop => {}
        Instruction::Const { dst, value } => {
            emit_load_immediate(register(*dst)?, *value, output)?;
        }
        Instruction::Move { dst, src } => {
            let ty = *function
                .registers
                .get(dst.to_usize())
                .ok_or(Error::new(ErrorKind::InvalidRegister))?;
            emit_mov_register(register(*dst)?, register(*src)?, ty, output)?;
        }
        Instruction::Unary {
            operator,
            ty,
            dst,
            src,
        } => {
            let dst = register(*dst)?;
            emit_mov_register(dst, register(*src)?, *ty, output)?;
            let (operation, immediate) = match operator {
                UnaryOperator::Neg => (BPF_NEG, 0),
                UnaryOperator::Not => (BPF_XOR, -1),
                UnaryOperator::Reinterpret(_) => {
                    return Err(Error::new(ErrorKind::UnsupportedOpcode));
                }
            };
            output.push(insn(
                alu_class(*ty)? | operation | BPF_K,
                dst,
                0,
                0,
                immediate,
            ));
        }
        Instruction::Binary {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => emit_binary(*operator, *ty, *dst, *lhs, *rhs, output)?,
        Instruction::Compare {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => emit_compare(*operator, *ty, *dst, *lhs, *rhs, output)?,
        Instruction::Load {
            order,
            width,
            dst,
            address,
            ..
        } => {
            let (base, offset) = memory_address(*address)?;
            let dst = register(*dst)?;
            output.push(insn(
                BPF_LDX | BPF_MEM | size(*width),
                dst,
                base,
                offset,
                0,
            ));
            emit_byte_order(dst, *width, *order, output);
        }
        Instruction::Store {
            order,
            width,
            address: memory,
            src,
        } => {
            let (base, offset) = memory_address(*memory)?;
            emit_mov_register(
                TEMP_REGISTER,
                register(*src)?,
                integer_type(*width),
                output,
            )?;
            emit_byte_order(TEMP_REGISTER, *width, *order, output);
            output.push(insn(
                BPF_STX | BPF_MEM | size(*width),
                base,
                TEMP_REGISTER,
                offset,
                0,
            ));
        }
        instruction @ Instruction::Atomic { .. } => {
            emit_atomic(instruction, output)?;
        }
        Instruction::Select { .. }
        | Instruction::Call { .. }
        | Instruction::Syscall { .. }
        | Instruction::MemoryGrow { .. }
        | Instruction::MemorySize { .. }
        | Instruction::HeapAlloc { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
    }
    let _ = function;
    Ok(())
}
