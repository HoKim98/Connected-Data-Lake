//! Instruction, side-effect, syscall, atomic, and terminator emission.

extern crate alloc;

use alloc::{format, string::String};
use core::fmt::Write;

use crate::{
    capability::{
        validate_module_call_types, validate_store_types,
        validate_syscall_types,
    },
    emit::rust::value::{
        rust_address, rust_binary, rust_compare, rust_immediate, rust_load,
        rust_register_bits, rust_type,
    },
    error::{Error, ErrorKind, Result},
    graph::{
        AtomicOperator, ByteOrder, Function, Instruction, MemoryWidth, Module,
        Terminator, UnaryOperator, ValueType,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

pub(super) fn emit_instruction(
    module: &Module,
    host_functions: &[bool],
    function: &Function,
    instruction: &Instruction,
    output: &mut String,
) -> Result<()> {
    match instruction {
        Instruction::Nop => output.push_str("                // nop\n"),
        Instruction::Const { dst, value } => {
            writeln!(
                output,
                "                r{dst} = {};",
                rust_immediate(*value)
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Move { dst, src } => {
            writeln!(output, "                r{dst} = r{src};")
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Unary {
            operator,
            ty,
            dst,
            src,
        } => {
            if ty.is_float() && *operator == UnaryOperator::Not {
                return Err(Error::new(ErrorKind::UnsupportedOpcode));
            }
            let expression = match operator {
                UnaryOperator::Not => format!("!r{src}"),
                UnaryOperator::Neg if ty.is_float() => format!("-r{src}"),
                UnaryOperator::Neg => format!("r{src}.wrapping_neg()"),
                UnaryOperator::Reinterpret(_) => {
                    match (function.registers[src.to_usize()], *ty) {
                        (ValueType::F32, ValueType::U32)
                        | (ValueType::F64, ValueType::U64) => {
                            format!("r{src}.to_bits()")
                        }
                        (ValueType::U32, ValueType::F32) => {
                            format!("f32::from_bits(r{src})")
                        }
                        (ValueType::U64, ValueType::F64) => {
                            format!("f64::from_bits(r{src})")
                        }
                        _ => {
                            return Err(Error::new(
                                ErrorKind::UnsupportedOpcode,
                            ));
                        }
                    }
                }
            };
            writeln!(output, "                r{dst} = {expression};")
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Binary {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            let expression = rust_binary(*operator, *ty, *lhs, *rhs)?;
            writeln!(output, "                r{dst} = {expression};")
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Compare {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            let expression = rust_compare(*operator, *ty, *lhs, *rhs)?;
            writeln!(
                output,
                "                r{dst} = u32::from({expression}) as {};",
                rust_type(function.registers[dst.to_usize()])
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Select {
            dst,
            condition,
            when_true,
            when_false,
            ..
        } => {
            writeln!(
                output,
                "                r{dst} = if r{condition} != 0 {{ r{when_true} }} else {{ r{when_false} }};"
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Load {
            order,
            ty,
            width,
            dst,
            address,
        } => {
            let address = rust_address(*address)?;
            let value = rust_load(*order, *ty, &address, width.bytes());
            writeln!(output, "                r{dst} = {value};")
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Store {
            order,
            width,
            address,
            src,
        } => {
            let ty = validate_store_types(function, *width, *src)?;
            let address = rust_address(*address)?;
            let value = rust_register_bits(*src, ty);
            let store = match order {
                ByteOrder::Little => "__polyasm_store",
                ByteOrder::Big => "__polyasm_store_big",
            };
            writeln!(
                output,
                "                {store}(__memory, {address}, {}, {value});",
                width.bytes(),
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        instruction @ Instruction::Atomic { .. } => {
            emit_atomic(instruction, output)?;
        }
        Instruction::Call {
            function: callee,
            args,
            results,
        } => {
            validate_module_call_types(
                module, function, *callee, args, results,
            )?;
            let callee_index = callee.to_usize();
            output.push_str("                ");
            match results.as_slice() {
                [] => {}
                [result] => write!(output, "r{result} = ")
                    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?,
                results => {
                    output.push('(');
                    for (index, result) in results.iter().enumerate() {
                        if index != 0 {
                            output.push_str(", ");
                        }
                        write!(output, "r{result}").map_err(|_| {
                            Error::new(ErrorKind::ArithmeticOverflow)
                        })?;
                    }
                    output.push_str(") = ");
                }
            }
            write!(
                output,
                "polyasm_fn_{callee}({}__memory",
                if host_functions[callee_index] {
                    "__host, "
                } else {
                    ""
                }
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
            for arg in args {
                write!(output, ", r{arg}")
                    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
            }
            output.push_str(");\n");
        }
        Instruction::MemorySize { dst } => {
            writeln!(
                output,
                "                r{dst} = {} as {};",
                module.memory_pages,
                rust_type(function.registers[dst.to_usize()])
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        }
        Instruction::Syscall {
            number,
            args,
            results,
        } => emit_syscall(function, *number, args, results, output)?,
        Instruction::MemoryGrow { .. } | Instruction::HeapAlloc { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
    }
    let _ = function;
    Ok(())
}

fn emit_syscall(
    function: &Function,
    number: u16,
    args: &[u16],
    results: &[u16],
    output: &mut String,
) -> Result<()> {
    let (syscall, result) =
        validate_syscall_types(function, number, args, results)?;
    let (memory, length) = syscall.memory_parameters();
    writeln!(output, "                {{")
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    writeln!(
        output,
        "                    let __address = usize::try_from(r{}).expect(\"PolyASM address exceeds usize\");",
        args[memory],
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    writeln!(
        output,
        "                    let __length = usize::try_from(r{}).expect(\"PolyASM length exceeds usize\");",
        args[length],
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    output.push_str(
        "                    let __range = __polyasm_range(__memory, __address, __length);\n",
    );
    let call = match syscall {
        ::polyasm::Syscall::EdmaRead => format!(
            "__host.edma_read(r{}, r{}, &mut __memory[__range])",
            args[0], args[1]
        ),
        ::polyasm::Syscall::EdmaWrite => format!(
            "__host.edma_write(r{}, r{}, &__memory[__range])",
            args[0], args[1]
        ),
        ::polyasm::Syscall::EpipeReceive => format!(
            "__host.epipe_receive(r{}, &mut __memory[__range])",
            args[0]
        ),
        ::polyasm::Syscall::EpipeSend => {
            format!("__host.epipe_send(r{}, &__memory[__range])", args[0])
        }
    };
    writeln!(
        output,
        "                    let __transferred = {call};\n                    assert!(__transferred <= r{}, \"host transferred too many bytes\");\n                    r{result} = __transferred;\n                }}",
        args[length],
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))
}

fn emit_atomic(instruction: &Instruction, output: &mut String) -> Result<()> {
    let Instruction::Atomic {
        order,
        operator,
        width,
        dst,
        address,
        src,
        expected,
    } = instruction
    else {
        unreachable!("emit_atomic is called only for atomic instructions");
    };
    let (order, operator, width, dst, address, src, expected) =
        (*order, *operator, *width, *dst, *address, *src, *expected);
    match width {
        MemoryWidth::U32 | MemoryWidth::U64 => {}
        MemoryWidth::U8 | MemoryWidth::U16 => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
    }
    let address = rust_address(address)?;
    let atomic = match order {
        ByteOrder::Little => "__polyasm_atomic",
        ByteOrder::Big => "__polyasm_atomic_big",
    };
    let (marker, expected) = match operator {
        AtomicOperator::Add => (0, String::from("None")),
        AtomicOperator::And => (1, String::from("None")),
        AtomicOperator::Or => (2, String::from("None")),
        AtomicOperator::Xor => (3, String::from("None")),
        AtomicOperator::Exchange => (4, String::from("None")),
        AtomicOperator::CompareExchange => {
            let expected =
                expected.ok_or(Error::new(ErrorKind::InvalidSignature))?;
            (5, format!("Some(r{expected} as u64)"))
        }
        AtomicOperator::Load => (6, String::from("None")),
        AtomicOperator::Store => (7, String::from("None")),
    };
    // A load names no source operand and a store names no destination, so the
    // generated call drops exactly the half the operator never uses.
    let value = if operator.reads_source() {
        format!("r{src} as u64")
    } else {
        String::from("0")
    };
    let (binding, cast) = if operator.defines_destination() {
        (format!("r{dst} = "), " as _")
    } else {
        (String::new(), "")
    };
    writeln!(
        output,
        "                {binding}{atomic}(__memory, {address}, {}, {value}, {expected}, {marker}){cast};",
        width.bytes(),
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    Ok(())
}

pub(super) fn emit_terminator(
    terminator: &Terminator,
    output: &mut String,
) -> Result<()> {
    match terminator {
        Terminator::Return(registers) => match registers.as_slice() {
            [] => output.push_str("                return;\n"),
            [register] => {
                writeln!(output, "                return r{register};")
                    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?
            }
            registers => {
                output.push_str("                return (");
                for (index, register) in registers.iter().enumerate() {
                    if index != 0 {
                        output.push_str(", ");
                    }
                    write!(output, "r{register}").map_err(|_| {
                        Error::new(ErrorKind::ArithmeticOverflow)
                    })?;
                }
                output.push_str(");\n");
            }
        },
        Terminator::Jump(target) => {
            writeln!(output, "                __pc = {target};")
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
            output.push_str("                continue;\n");
        }
        Terminator::Branch {
            condition,
            when_true,
            when_false,
        } => {
            writeln!(
                output,
                "                __pc = if r{condition} != 0 {{ {when_true} }} else {{ {when_false} }};"
            )
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
            output.push_str("                continue;\n");
        }
        Terminator::PortableFallback { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
        Terminator::Unreachable => {
            output.push_str("                core::unreachable!();\n");
        }
    }
    Ok(())
}
