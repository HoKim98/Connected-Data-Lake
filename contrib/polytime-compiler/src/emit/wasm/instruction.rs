extern crate alloc;

use alloc::vec::Vec;

use crate::{
    emit::{
        binary::push_u32_leb,
        wasm::{
            memory::{emit_address, emit_big_load, emit_big_store},
            model::FunctionMarkers,
            value::{
                emit_condition, emit_i32_const, emit_i64_const, emit_immediate,
                emit_local_get, emit_local_set, emit_memarg, emit_operand,
                wasm_binary, wasm_compare, wasm_load, wasm_store,
            },
        },
    },
    error::{Error, ErrorKind, Result},
    graph::{
        ByteOrder, Function, Instruction, MemoryWidth, Terminator,
        UnaryOperator, ValueType,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

macro_rules! emit_internal_marker {
    ($output:expr, $markers:expr, |$offset:ident| $marker:expr, $results:expr) => {{
        let $offset = u32::try_from($output.len())
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        $markers.push($marker);
        // Core Wasm remains import-free and traps here. The internal runtime
        // replaces only this exact offset using the matching custom record.
        $output.push(0x00);
        for &result in $results.iter().rev() {
            emit_local_set(u32::from(result), $output);
        }
    }};
}

pub(super) fn emit_instruction(
    function: &Function,
    instruction: &Instruction,
    address_local: u32,
    memory_bytes: u64,
    markers: &mut FunctionMarkers,
    output: &mut Vec<u8>,
) -> Result<()> {
    match instruction {
        Instruction::Nop => output.push(0x01),
        Instruction::Const { dst, value } => {
            emit_immediate(*value, output);
            emit_local_set(u32::from(*dst), output);
        }
        Instruction::Move { dst, src } => {
            emit_local_get(u32::from(*src), output);
            emit_local_set(u32::from(*dst), output);
        }
        Instruction::Unary {
            operator,
            ty,
            dst,
            src,
        } => {
            match (operator, ty) {
                (UnaryOperator::Not, ValueType::I32 | ValueType::U32) => {
                    emit_local_get(u32::from(*src), output);
                    emit_i32_const(-1, output);
                    output.push(0x73);
                }
                (UnaryOperator::Not, ValueType::I64 | ValueType::U64) => {
                    emit_local_get(u32::from(*src), output);
                    emit_i64_const(-1, output);
                    output.push(0x85);
                }
                (UnaryOperator::Neg, ValueType::I32 | ValueType::U32) => {
                    emit_i32_const(0, output);
                    emit_local_get(u32::from(*src), output);
                    output.push(0x6b);
                }
                (UnaryOperator::Neg, ValueType::I64 | ValueType::U64) => {
                    emit_i64_const(0, output);
                    emit_local_get(u32::from(*src), output);
                    output.push(0x7d);
                }
                (UnaryOperator::Neg, ValueType::F32) => {
                    emit_local_get(u32::from(*src), output);
                    output.push(0x8c);
                }
                (UnaryOperator::Neg, ValueType::F64) => {
                    emit_local_get(u32::from(*src), output);
                    output.push(0x9a);
                }
                (UnaryOperator::Reinterpret(_), _) => {
                    emit_local_get(u32::from(*src), output);
                    output.push(
                        match (function.registers[src.to_usize()], *ty) {
                            (ValueType::F32, ValueType::U32) => 0xbc,
                            (ValueType::F64, ValueType::U64) => 0xbd,
                            (ValueType::U32, ValueType::F32) => 0xbe,
                            (ValueType::U64, ValueType::F64) => 0xbf,
                            _ => {
                                return Err(Error::new(
                                    ErrorKind::UnsupportedOpcode,
                                ));
                            }
                        },
                    );
                }
                _ => return Err(Error::new(ErrorKind::UnsupportedOpcode)),
            }
            emit_local_set(u32::from(*dst), output);
        }
        Instruction::Binary {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            emit_operand(*lhs, output);
            emit_operand(*rhs, output);
            output.push(wasm_binary(*operator, *ty)?);
            emit_local_set(u32::from(*dst), output);
        }
        Instruction::Compare {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            emit_operand(*lhs, output);
            emit_operand(*rhs, output);
            output.push(wasm_compare(*operator, *ty)?);
            emit_local_set(u32::from(*dst), output);
        }
        Instruction::Select {
            dst,
            condition,
            when_true,
            when_false,
            ..
        } => {
            emit_local_get(u32::from(*when_true), output);
            emit_local_get(u32::from(*when_false), output);
            emit_condition(function, *condition, output)?;
            output.push(0x1b);
            emit_local_set(u32::from(*dst), output);
        }
        Instruction::Load {
            order,
            ty,
            width,
            dst,
            address,
        } => {
            if *order == ByteOrder::Little || *width == MemoryWidth::U8 {
                emit_address(
                    function,
                    *address,
                    *width,
                    address_local,
                    memory_bytes,
                    output,
                )?;
                output.push(wasm_load(*ty, *width)?);
                emit_memarg(*width, output);
            } else {
                emit_big_load(
                    function,
                    *ty,
                    *width,
                    *address,
                    address_local,
                    memory_bytes,
                    output,
                )?;
            }
            emit_local_set(u32::from(*dst), output);
        }
        Instruction::Store {
            order,
            width,
            address,
            src,
        } => {
            let ty = function.registers[src.to_usize()];
            if *order == ByteOrder::Little || *width == MemoryWidth::U8 {
                emit_address(
                    function,
                    *address,
                    *width,
                    address_local,
                    memory_bytes,
                    output,
                )?;
                emit_local_get(u32::from(*src), output);
                output.push(wasm_store(ty, *width)?);
                emit_memarg(*width, output);
            } else {
                emit_big_store(
                    function,
                    ty,
                    *width,
                    *address,
                    *src,
                    address_local,
                    memory_bytes,
                    output,
                )?;
            }
        }
        Instruction::Call {
            function: callee,
            args,
            results,
        } => {
            for &arg in args {
                emit_local_get(u32::from(arg), output);
            }
            output.push(0x10);
            push_u32_leb(*callee, output);
            for &result in results.iter().rev() {
                emit_local_set(u32::from(result), output);
            }
        }
        Instruction::MemoryGrow { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
        Instruction::MemorySize { dst } => {
            output.extend_from_slice(&[0x3f, 0x00]);
            match function.registers[dst.to_usize()] {
                ValueType::I32 | ValueType::U32 => {}
                ValueType::I64 | ValueType::U64 => output.push(0xad),
                ValueType::F32 | ValueType::F64 => {
                    return Err(Error::new(ErrorKind::InvalidSignature));
                }
            }
            emit_local_set(u32::from(*dst), output);
        }
        Instruction::Atomic {
            order,
            operator,
            width,
            dst,
            address,
            src,
            expected,
        } => {
            emit_address(
                function,
                *address,
                *width,
                address_local,
                memory_bytes,
                output,
            )?;
            if operator.reads_source() {
                emit_local_get(u32::from(*src), output);
            }
            if let Some(expected) = expected {
                emit_local_get(u32::from(*expected), output);
            }
            emit_internal_marker!(
                output,
                markers.atomics,
                |offset| (offset, *operator, *width, *order),
                if operator.defines_destination() {
                    ::core::slice::from_ref(dst)
                } else {
                    &[]
                }
            );
        }
        Instruction::Syscall {
            number,
            args,
            results,
        } => {
            for &arg in args {
                emit_local_get(u32::from(arg), output);
            }
            emit_internal_marker!(
                output,
                markers.syscalls,
                |offset| (offset, *number),
                results
            );
        }
        Instruction::HeapAlloc { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
    }
    Ok(())
}

pub(super) fn emit_terminator(
    function: &Function,
    terminator: &Terminator,
    pc: u32,
    output: &mut Vec<u8>,
) -> Result<()> {
    match terminator {
        Terminator::Return(registers) => {
            for &register in registers {
                emit_local_get(u32::from(register), output);
            }
            output.push(0x0f);
        }
        Terminator::Jump(target) => {
            emit_i32_const(*target as i32, output);
            emit_local_set(pc, output);
            output.extend_from_slice(&[0x0c, 0x01]);
        }
        Terminator::Branch {
            condition,
            when_true,
            when_false,
        } => {
            emit_condition(function, *condition, output)?;
            output.extend_from_slice(&[0x04, 0x40]);
            emit_i32_const(*when_true as i32, output);
            emit_local_set(pc, output);
            output.push(0x05);
            emit_i32_const(*when_false as i32, output);
            emit_local_set(pc, output);
            output.push(0x0b);
            output.extend_from_slice(&[0x0c, 0x01]);
        }
        Terminator::PortableFallback { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
        Terminator::Unreachable => output.push(0x00),
    }
    Ok(())
}
