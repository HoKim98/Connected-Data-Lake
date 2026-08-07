extern crate alloc;

use alloc::vec::Vec;

use crate::{
    capability::{
        AnalysisHints, FunctionAnalyzer, validate_module_call_types,
        validate_store_types, validate_syscall_types,
    },
    error::{Error, ErrorKind, Result},
    graph::{
        AtomicOperator, BinaryOperator, CompareOperator, Function, Immediate,
        Instruction, MemoryAddress, MemoryWidth, Module, Operand, Terminator,
        UnaryOperator, ValueType,
    },
};

use super::binary::{push_i32_leb, push_i64_leb, push_u32_leb};

const WASM_MAGIC: &[u8; 4] = b"\0asm";
const WASM_VERSION: &[u8; 4] = &[1, 0, 0, 0];
const WASM_MAX_PAGES: u32 = 65_536;
/// Custom-section name for import-free internal atomic markers.
pub const ATOMIC_SECTION: &[u8] = b"polyasm.atomics";
/// Custom-section name for the internal callable entry index.
pub const ENTRY_SECTION: &[u8] = b"polyasm.entry";
/// Custom-section name for import-free internal syscall markers.
pub const SYSCALL_SECTION: &[u8] = b"polyasm.syscalls";

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct AtomicMarker {
    function: u32,
    offset: u32,
    operator: AtomicOperator,
    width: MemoryWidth,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct SyscallMarker {
    function: u32,
    number: u16,
    offset: u32,
}

#[derive(Default)]
struct CodeMarkers {
    atomics: Vec<AtomicMarker>,
    syscalls: Vec<SyscallMarker>,
}

#[derive(Default)]
struct FunctionMarkers {
    atomics: Vec<(u32, AtomicOperator, MemoryWidth)>,
    syscalls: Vec<(u32, u16)>,
}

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

/// Emits a deterministic Wasm fallback module without imports.
#[derive(Copy, Clone, Debug, Default)]
pub struct WasmEmitter;

impl WasmEmitter {
    /// Emits a valid core Wasm binary with a fixed min=max linear memory.
    pub fn emit(&self, module: &Module) -> Result<Vec<u8>> {
        validate_module(module)?;
        let mut output = Vec::new();
        output.extend_from_slice(WASM_MAGIC);
        output.extend_from_slice(WASM_VERSION);
        emit_type_section(module, &mut output)?;
        emit_function_section(module, &mut output)?;
        emit_memory_section(module, &mut output)?;
        if let Some(entry) = module.entry {
            emit_entry_section(entry, &mut output)?;
            let signature = &module.functions[entry as usize].signature;
            if signature.params.is_empty() && signature.returns.is_empty() {
                emit_start_section(entry, &mut output)?;
            }
        }
        let markers = emit_code_section(module, &mut output)?;
        if !markers.atomics.is_empty() {
            emit_custom_section(
                ATOMIC_SECTION,
                &markers.atomics,
                &mut output,
                |marker, section| {
                    push_u32_leb(marker.function, section);
                    push_u32_leb(marker.offset, section);
                    push_u32_leb(marker.operator.wasm_marker(), section);
                    push_u32_leb(u32::from(marker.width.bytes()), section);
                },
            )?;
        }
        if !markers.syscalls.is_empty() {
            emit_custom_section(
                SYSCALL_SECTION,
                &markers.syscalls,
                &mut output,
                |marker, section| {
                    push_u32_leb(marker.function, section);
                    push_u32_leb(marker.offset, section);
                    push_u32_leb(u32::from(marker.number), section);
                },
            )?;
        }
        Ok(output)
    }
}

fn emit_type_section(module: &Module, output: &mut Vec<u8>) -> Result<()> {
    let mut section = Vec::new();
    push_len(module.functions.len(), &mut section)?;
    for function in &module.functions {
        section.push(0x60);
        push_len(function.signature.params.len(), &mut section)?;
        for &ty in &function.signature.params {
            section.push(wasm_type(ty));
        }
        push_len(function.signature.returns.len(), &mut section)?;
        for &ty in &function.signature.returns {
            section.push(wasm_type(ty));
        }
    }
    emit_section(1, &section, output)
}

fn emit_function_section(module: &Module, output: &mut Vec<u8>) -> Result<()> {
    let mut section = Vec::new();
    push_len(module.functions.len(), &mut section)?;
    for index in 0..module.functions.len() {
        push_u32_leb(
            u32::try_from(index)
                .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?,
            &mut section,
        );
    }
    emit_section(3, &section, output)
}

fn emit_memory_section(module: &Module, output: &mut Vec<u8>) -> Result<()> {
    let mut section = Vec::new();
    push_u32_leb(1, &mut section);
    section.push(0x01);
    push_u32_leb(module.memory_pages, &mut section);
    push_u32_leb(module.memory_pages, &mut section);
    emit_section(5, &section, output)
}

fn emit_entry_section(entry: u32, output: &mut Vec<u8>) -> Result<()> {
    let mut section = Vec::new();
    push_len(ENTRY_SECTION.len(), &mut section)?;
    section.extend_from_slice(ENTRY_SECTION);
    push_u32_leb(entry, &mut section);
    emit_section(0, &section, output)
}

fn emit_start_section(entry: u32, output: &mut Vec<u8>) -> Result<()> {
    let mut section = Vec::new();
    push_u32_leb(entry, &mut section);
    emit_section(8, &section, output)
}

fn emit_code_section(
    module: &Module,
    output: &mut Vec<u8>,
) -> Result<CodeMarkers> {
    let mut section = Vec::new();
    let mut output_markers = CodeMarkers::default();
    push_len(module.functions.len(), &mut section)?;
    let memory_bytes = u64::from(module.memory_pages) << 16;
    for (function_index, function) in module.functions.iter().enumerate() {
        let (body, markers) = emit_function(function, memory_bytes)?;
        let function = u32::try_from(function_index)
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        output_markers
            .atomics
            .extend(markers.atomics.into_iter().map(
                |(offset, operator, width)| AtomicMarker {
                    function,
                    offset,
                    operator,
                    width,
                },
            ));
        output_markers
            .syscalls
            .extend(markers.syscalls.into_iter().map(|(offset, number)| {
                SyscallMarker {
                    function,
                    number,
                    offset,
                }
            }));
        push_len(body.len(), &mut section)?;
        section.extend_from_slice(&body);
    }
    emit_section(10, &section, output)?;
    Ok(output_markers)
}

fn emit_function(
    function: &Function,
    memory_bytes: u64,
) -> Result<(Vec<u8>, FunctionMarkers)> {
    FunctionAnalyzer.analyze(function, AnalysisHints::default())?;
    let parameter_count = function.signature.params.len();
    let mut output = Vec::new();
    let mut markers = FunctionMarkers::default();
    let local_count = function
        .registers
        .len()
        .checked_sub(parameter_count)
        .and_then(|count| count.checked_add(2))
        .ok_or(Error::new(ErrorKind::InvalidSignature))?;
    push_len(local_count, &mut output)?;
    for &ty in &function.registers[parameter_count..] {
        push_u32_leb(1, &mut output);
        output.push(wasm_type(ty));
    }
    push_u32_leb(1, &mut output);
    output.push(wasm_type(ValueType::I32));
    push_u32_leb(1, &mut output);
    output.push(wasm_type(ValueType::I64));
    let pc = u32::try_from(function.registers.len())
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    let address = pc
        .checked_add(1)
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    emit_i32_const(function.entry as i32, &mut output);
    emit_local_set(pc, &mut output);

    output.extend_from_slice(&[0x02, 0x40]);
    output.extend_from_slice(&[0x03, 0x40]);
    for (block_index, block) in function.blocks.iter().enumerate() {
        emit_local_get(pc, &mut output);
        emit_i32_const(block_index as i32, &mut output);
        output.push(0x46);
        output.extend_from_slice(&[0x04, 0x40]);
        for (instruction_index, instruction) in
            block.instructions.iter().enumerate()
        {
            emit_instruction(
                function,
                instruction,
                address,
                memory_bytes,
                &mut markers,
                &mut output,
            )
            .map_err(|error| {
                error
                    .at_block(block_index as u32)
                    .at_instruction(instruction_index as u32)
            })?;
        }
        emit_terminator(function, &block.terminator, pc, &mut output)
            .map_err(|error| error.at_block(block_index as u32))?;
        output.push(0x0b);
    }
    output.extend_from_slice(&[0x00, 0x0b, 0x0b, 0x00, 0x0b]);
    Ok((output, markers))
}

fn emit_instruction(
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
            ty,
            width,
            dst,
            address,
        } => {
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
            emit_local_set(u32::from(*dst), output);
        }
        Instruction::Store {
            width,
            address,
            src,
        } => {
            emit_address(
                function,
                *address,
                *width,
                address_local,
                memory_bytes,
                output,
            )?;
            emit_local_get(u32::from(*src), output);
            output.push(wasm_store(function.registers[*src as usize], *width)?);
            emit_memarg(*width, output);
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
            match function.registers[*dst as usize] {
                ValueType::I32 | ValueType::U32 => {}
                ValueType::I64 | ValueType::U64 => output.push(0xad),
                ValueType::F32 | ValueType::F64 => {
                    return Err(Error::new(ErrorKind::InvalidSignature));
                }
            }
            emit_local_set(u32::from(*dst), output);
        }
        Instruction::Atomic {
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
            emit_local_get(u32::from(*src), output);
            if let Some(expected) = expected {
                emit_local_get(u32::from(*expected), output);
            }
            emit_internal_marker!(
                output,
                markers.atomics,
                |offset| (offset, *operator, *width),
                core::slice::from_ref(dst)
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

fn emit_terminator(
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
        Terminator::Unreachable => output.push(0x00),
    }
    Ok(())
}

fn emit_address(
    function: &Function,
    address: MemoryAddress,
    width: MemoryWidth,
    address_local: u32,
    memory_bytes: u64,
    output: &mut Vec<u8>,
) -> Result<()> {
    match address {
        MemoryAddress::Fixed(offset) => emit_i32_const(offset as i32, output),
        MemoryAddress::Register { base, offset, .. } => {
            emit_local_get(u32::from(base), output);
            match function.registers[base as usize] {
                ValueType::I32 | ValueType::U32 => output.push(0xad),
                ValueType::I64 | ValueType::U64 => {}
                ValueType::F32 | ValueType::F64 => {
                    return Err(Error::new(ErrorKind::InvalidMemory));
                }
            }
            emit_local_set(address_local, output);
            let magnitude = u64::from(offset.unsigned_abs());
            emit_local_get(address_local, output);
            if offset >= 0 {
                emit_i64_const((u64::MAX - magnitude) as i64, output);
                output.push(0x56);
            } else {
                emit_i64_const(magnitude as i64, output);
                output.push(0x54);
            }
            emit_trap_if(output);
            emit_local_get(address_local, output);
            emit_i64_const(magnitude as i64, output);
            output.push(if offset >= 0 { 0x7c } else { 0x7d });
            emit_local_tee(address_local, output);
            let maximum = memory_bytes
                .checked_sub(u64::from(width.bytes()))
                .ok_or(Error::new(ErrorKind::InvalidMemory))?;
            emit_i64_const(maximum as i64, output);
            output.push(0x56);
            emit_trap_if(output);
            emit_local_get(address_local, output);
            output.push(0xa7);
        }
        MemoryAddress::Stack(_) => {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
    }
    Ok(())
}

fn emit_trap_if(output: &mut Vec<u8>) {
    output.extend_from_slice(&[0x04, 0x40, 0x00, 0x0b]);
}

fn emit_immediate(value: Immediate, output: &mut Vec<u8>) {
    match value {
        Immediate::I32(value) => emit_i32_const(value, output),
        Immediate::I64(value) => emit_i64_const(value, output),
        Immediate::U32(value) => emit_i32_const(value as i32, output),
        Immediate::U64(value) => emit_i64_const(value as i64, output),
        Immediate::F32(value) => {
            output.push(0x43);
            output.extend_from_slice(&value.to_le_bytes());
        }
        Immediate::F64(value) => {
            output.push(0x44);
            output.extend_from_slice(&value.to_le_bytes());
        }
    }
}

fn emit_operand(operand: Operand, output: &mut Vec<u8>) {
    match operand {
        Operand::Register(register) => {
            emit_local_get(u32::from(register), output)
        }
        Operand::Immediate(value) => emit_immediate(value, output),
    }
}

fn emit_i32_const(value: i32, output: &mut Vec<u8>) {
    output.push(0x41);
    push_i32_leb(value, output);
}

fn emit_i64_const(value: i64, output: &mut Vec<u8>) {
    output.push(0x42);
    push_i64_leb(value, output);
}

fn emit_local_get(local: u32, output: &mut Vec<u8>) {
    output.push(0x20);
    push_u32_leb(local, output);
}

fn emit_condition(
    function: &Function,
    register: u16,
    output: &mut Vec<u8>,
) -> Result<()> {
    emit_local_get(u32::from(register), output);
    match function.registers[register as usize] {
        ValueType::I32 | ValueType::U32 => {}
        ValueType::I64 | ValueType::U64 => {
            emit_i64_const(0, output);
            output.push(0x52);
        }
        ValueType::F32 | ValueType::F64 => {
            return Err(Error::new(ErrorKind::InvalidSignature));
        }
    }
    Ok(())
}

fn emit_local_set(local: u32, output: &mut Vec<u8>) {
    output.push(0x21);
    push_u32_leb(local, output);
}

fn emit_local_tee(local: u32, output: &mut Vec<u8>) {
    output.push(0x22);
    push_u32_leb(local, output);
}

fn emit_memarg(width: MemoryWidth, output: &mut Vec<u8>) {
    push_u32_leb(width.bytes().ilog2(), output);
    push_u32_leb(0, output);
}

fn wasm_binary(operator: BinaryOperator, ty: ValueType) -> Result<u8> {
    use BinaryOperator as B;
    use ValueType as T;
    let ty = match ty {
        T::U32 => T::I32,
        T::U64 => T::I64,
        ty => ty,
    };
    match (operator, ty) {
        (B::Add, T::I32) => Ok(0x6a),
        (B::Sub, T::I32) => Ok(0x6b),
        (B::Mul, T::I32) => Ok(0x6c),
        (B::DivSigned, T::I32) => Ok(0x6d),
        (B::DivUnsigned, T::I32) => Ok(0x6e),
        (B::RemSigned, T::I32) => Ok(0x6f),
        (B::RemUnsigned, T::I32) => Ok(0x70),
        (B::And, T::I32) => Ok(0x71),
        (B::Or, T::I32) => Ok(0x72),
        (B::Xor, T::I32) => Ok(0x73),
        (B::ShiftLeft, T::I32) => Ok(0x74),
        (B::ShiftRightSigned, T::I32) => Ok(0x75),
        (B::ShiftRightUnsigned, T::I32) => Ok(0x76),
        (B::Add, T::I64) => Ok(0x7c),
        (B::Sub, T::I64) => Ok(0x7d),
        (B::Mul, T::I64) => Ok(0x7e),
        (B::DivSigned, T::I64) => Ok(0x7f),
        (B::DivUnsigned, T::I64) => Ok(0x80),
        (B::RemSigned, T::I64) => Ok(0x81),
        (B::RemUnsigned, T::I64) => Ok(0x82),
        (B::And, T::I64) => Ok(0x83),
        (B::Or, T::I64) => Ok(0x84),
        (B::Xor, T::I64) => Ok(0x85),
        (B::ShiftLeft, T::I64) => Ok(0x86),
        (B::ShiftRightSigned, T::I64) => Ok(0x87),
        (B::ShiftRightUnsigned, T::I64) => Ok(0x88),
        (B::Add, T::F32) => Ok(0x92),
        (B::Sub, T::F32) => Ok(0x93),
        (B::Mul, T::F32) => Ok(0x94),
        (B::DivSigned, T::F32) => Ok(0x95),
        (B::Add, T::F64) => Ok(0xa0),
        (B::Sub, T::F64) => Ok(0xa1),
        (B::Mul, T::F64) => Ok(0xa2),
        (B::DivSigned, T::F64) => Ok(0xa3),
        _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
    }
}

fn wasm_compare(operator: CompareOperator, ty: ValueType) -> Result<u8> {
    use CompareOperator as C;
    use ValueType as T;
    let ty = match ty {
        T::U32 => T::I32,
        T::U64 => T::I64,
        ty => ty,
    };
    match (operator, ty) {
        (C::Equal, T::I32) => Ok(0x46),
        (C::NotEqual, T::I32) => Ok(0x47),
        (C::LessSigned, T::I32) => Ok(0x48),
        (C::LessUnsigned, T::I32) => Ok(0x49),
        (C::GreaterSigned, T::I32) => Ok(0x4a),
        (C::GreaterUnsigned, T::I32) => Ok(0x4b),
        (C::LessOrEqualSigned, T::I32) => Ok(0x4c),
        (C::LessOrEqualUnsigned, T::I32) => Ok(0x4d),
        (C::GreaterOrEqualSigned, T::I32) => Ok(0x4e),
        (C::GreaterOrEqualUnsigned, T::I32) => Ok(0x4f),
        (C::Equal, T::I64) => Ok(0x51),
        (C::NotEqual, T::I64) => Ok(0x52),
        (C::LessSigned, T::I64) => Ok(0x53),
        (C::LessUnsigned, T::I64) => Ok(0x54),
        (C::GreaterSigned, T::I64) => Ok(0x55),
        (C::GreaterUnsigned, T::I64) => Ok(0x56),
        (C::LessOrEqualSigned, T::I64) => Ok(0x57),
        (C::LessOrEqualUnsigned, T::I64) => Ok(0x58),
        (C::GreaterOrEqualSigned, T::I64) => Ok(0x59),
        (C::GreaterOrEqualUnsigned, T::I64) => Ok(0x5a),
        (C::Equal, T::F32) => Ok(0x5b),
        (C::NotEqual, T::F32) => Ok(0x5c),
        (C::LessSigned | C::LessUnsigned, T::F32) => Ok(0x5d),
        (C::GreaterSigned | C::GreaterUnsigned, T::F32) => Ok(0x5e),
        (C::LessOrEqualSigned | C::LessOrEqualUnsigned, T::F32) => Ok(0x5f),
        (C::GreaterOrEqualSigned | C::GreaterOrEqualUnsigned, T::F32) => {
            Ok(0x60)
        }
        (C::Equal, T::F64) => Ok(0x61),
        (C::NotEqual, T::F64) => Ok(0x62),
        (C::LessSigned | C::LessUnsigned, T::F64) => Ok(0x63),
        (C::GreaterSigned | C::GreaterUnsigned, T::F64) => Ok(0x64),
        (C::LessOrEqualSigned | C::LessOrEqualUnsigned, T::F64) => Ok(0x65),
        (C::GreaterOrEqualSigned | C::GreaterOrEqualUnsigned, T::F64) => {
            Ok(0x66)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
    }
}

fn wasm_load(ty: ValueType, width: MemoryWidth) -> Result<u8> {
    use MemoryWidth as W;
    use ValueType as T;
    let ty = match ty {
        T::U32 => T::I32,
        T::U64 => T::I64,
        ty => ty,
    };
    match (ty, width) {
        (T::I32, W::U8) => Ok(0x2d),
        (T::I32, W::U16) => Ok(0x2f),
        (T::I32, W::U32) => Ok(0x28),
        (T::I64, W::U8) => Ok(0x31),
        (T::I64, W::U16) => Ok(0x33),
        (T::I64, W::U32) => Ok(0x35),
        (T::I64, W::U64) => Ok(0x29),
        (T::F32, W::U32) => Ok(0x2a),
        (T::F64, W::U64) => Ok(0x2b),
        _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
    }
}

fn wasm_store(ty: ValueType, width: MemoryWidth) -> Result<u8> {
    use MemoryWidth as W;
    use ValueType as T;
    let ty = match ty {
        T::U32 => T::I32,
        T::U64 => T::I64,
        ty => ty,
    };
    match (ty, width) {
        (T::I32, W::U8) => Ok(0x3a),
        (T::I32, W::U16) => Ok(0x3b),
        (T::I32, W::U32) => Ok(0x36),
        (T::I64, W::U8) => Ok(0x3c),
        (T::I64, W::U16) => Ok(0x3d),
        (T::I64, W::U32) => Ok(0x3e),
        (T::I64, W::U64) => Ok(0x37),
        (T::F32, W::U32) => Ok(0x38),
        (T::F64, W::U64) => Ok(0x39),
        _ => Err(Error::new(ErrorKind::UnsupportedOpcode)),
    }
}

fn wasm_type(ty: ValueType) -> u8 {
    match ty {
        ValueType::I32 | ValueType::U32 => 0x7f,
        ValueType::I64 | ValueType::U64 => 0x7e,
        ValueType::F32 => 0x7d,
        ValueType::F64 => 0x7c,
    }
}

fn emit_section(id: u8, section: &[u8], output: &mut Vec<u8>) -> Result<()> {
    output.push(id);
    push_len(section.len(), output)?;
    output.extend_from_slice(section);
    Ok(())
}

fn emit_custom_section<T>(
    name: &[u8],
    markers: &[T],
    output: &mut Vec<u8>,
    mut encode: impl FnMut(&T, &mut Vec<u8>),
) -> Result<()> {
    let mut section = Vec::new();
    push_len(name.len(), &mut section)?;
    section.extend_from_slice(name);
    push_len(markers.len(), &mut section)?;
    for marker in markers {
        encode(marker, &mut section);
    }
    emit_section(0, &section, output)
}

fn push_len(value: usize, output: &mut Vec<u8>) -> Result<()> {
    push_u32_leb(
        u32::try_from(value)
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?,
        output,
    );
    Ok(())
}

fn validate_module(module: &Module) -> Result<()> {
    if module.functions.is_empty() {
        return Err(Error::new(ErrorKind::EmptyModule));
    }
    if module.memory_pages == 0 || module.memory_pages > WASM_MAX_PAGES {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    if let Some(entry) = module.entry {
        module
            .functions
            .get(entry as usize)
            .ok_or(Error::new(ErrorKind::InvalidEntry))?;
    }
    let memory_bytes = u64::from(module.memory_pages) << 16;
    for (function_index, function) in module.functions.iter().enumerate() {
        FunctionAnalyzer
            .analyze(function, AnalysisHints::default())
            .map_err(|error| error.at_function(function_index as u32))?;
        for (block_index, block) in function.blocks.iter().enumerate() {
            for (instruction_index, instruction) in
                block.instructions.iter().enumerate()
            {
                validate_instruction(
                    module,
                    function,
                    instruction,
                    memory_bytes,
                )
                .map_err(|error| {
                    error
                        .at_function(function_index as u32)
                        .at_block(block_index as u32)
                        .at_instruction(instruction_index as u32)
                })?;
            }
        }
    }
    Ok(())
}

fn validate_instruction(
    module: &Module,
    function: &Function,
    instruction: &Instruction,
    memory_bytes: u64,
) -> Result<()> {
    match instruction {
        Instruction::Call {
            function: callee,
            args,
            results,
        } => {
            validate_module_call_types(
                module, function, *callee, args, results,
            )?;
        }
        Instruction::Load { width, address, .. } => {
            validate_address(*address, *width, memory_bytes)?;
        }
        Instruction::Store {
            width,
            address,
            src,
        } => {
            validate_store_types(function, *width, *src)?;
            validate_address(*address, *width, memory_bytes)?;
        }
        Instruction::Atomic {
            operator,
            width,
            dst,
            address,
            src,
            expected,
        } => {
            let ty = function.registers.get(*dst as usize).copied();
            let source = function.registers.get(*src as usize).copied();
            let expected_ty = expected
                .and_then(|register| function.registers.get(register as usize))
                .copied();
            let expected_valid = match operator {
                AtomicOperator::CompareExchange => expected_ty == ty,
                _ => expected.is_none(),
            };
            if !matches!(width, MemoryWidth::U32 | MemoryWidth::U64)
                || ty.is_none_or(ValueType::is_float)
                || ty != source
                || width.bytes() != ty.map_or(0, |ty| ty.width() / 8)
                || !expected_valid
            {
                return Err(Error::new(ErrorKind::InvalidSignature));
            }
            validate_address(*address, *width, memory_bytes)?;
        }
        Instruction::Syscall {
            number,
            args,
            results,
        } => {
            validate_syscall_types(function, *number, args, results)?;
        }
        Instruction::HeapAlloc { .. } | Instruction::MemoryGrow { .. } => {
            return Err(Error::new(ErrorKind::UnsupportedOpcode));
        }
        _ => {}
    }
    Ok(())
}

fn validate_address(
    address: MemoryAddress,
    width: MemoryWidth,
    memory_bytes: u64,
) -> Result<()> {
    let width = u64::from(width.bytes());
    let last = match address {
        MemoryAddress::Fixed(offset) => u64::from(offset).checked_add(width),
        MemoryAddress::Register { .. } => return Ok(()),
        MemoryAddress::Stack(_) => None,
    };
    if last.is_some_and(|last| last <= memory_bytes) {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::InvalidMemory))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::{vec, vec::Vec};
    use polyasm::Syscall;
    use std::{
        io::Write,
        process::{Command, Stdio},
        string::String,
    };

    use super::{ATOMIC_SECTION, ENTRY_SECTION, SYSCALL_SECTION, WasmEmitter};
    use crate::graph::{
        AtomicOperator, BasicBlock, BinaryOperator, Function, Instruction,
        MemoryAddress, MemoryWidth, Module, Operand, Signature, Terminator,
        ValueType,
    };

    #[test]
    fn emits_import_free_fixed_memory_module() {
        let mut function = Function::new("entry", Signature::default());
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![])));
        let module = Module {
            functions: vec![function],
            entry: Some(0),
            memory_pages: 2,
            debug: None,
        };
        let bytes = WasmEmitter.emit(&module).unwrap();
        assert_eq!(&bytes[..8], b"\0asm\x01\0\0\0");
        assert!(!section_ids(&bytes).iter().any(|id| matches!(id, 2 | 7)));
        assert!(bytes.windows(4).any(|window| window == [1, 1, 2, 2]));
        assert!(
            bytes
                .windows(ENTRY_SECTION.len())
                .any(|window| window == ENTRY_SECTION)
        );
        validate_with_wasm_tools(&bytes);
    }

    #[test]
    fn records_a_callable_typed_entry_without_imports_or_exports() {
        let mut function = Function::new(
            "add",
            Signature {
                params: vec![ValueType::I32, ValueType::I32],
                returns: vec![ValueType::I32],
            },
        );
        function.registers.push(ValueType::I32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Binary {
                operator: BinaryOperator::Add,
                ty: ValueType::I32,
                dst: 2,
                lhs: Operand::Register(0),
                rhs: Operand::Register(1),
            }],
            Terminator::Return(vec![2]),
        ));
        let module = Module {
            functions: vec![function],
            entry: Some(0),
            memory_pages: 1,
            debug: None,
        };
        let bytes = WasmEmitter.emit(&module).unwrap();
        assert!(
            bytes
                .windows(ENTRY_SECTION.len())
                .any(|window| window == ENTRY_SECTION)
        );
        assert!(!section_ids(&bytes).iter().any(|id| matches!(id, 2 | 7)));
        validate_with_wasm_tools(&bytes);
    }

    #[test]
    fn canonicalizes_i64_select_and_branch_conditions() {
        let mut function = Function::new(
            "wide_condition",
            Signature {
                params: vec![ValueType::U64],
                returns: vec![ValueType::I64],
            },
        );
        function.registers.extend([
            ValueType::I64,
            ValueType::I64,
            ValueType::I64,
        ]);
        function.blocks.push(BasicBlock::new(
            vec![
                Instruction::Const {
                    dst: 1,
                    value: crate::graph::Immediate::I64(20),
                },
                Instruction::Const {
                    dst: 2,
                    value: crate::graph::Immediate::I64(42),
                },
                Instruction::Select {
                    ty: ValueType::I64,
                    dst: 3,
                    condition: 0,
                    when_true: 2,
                    when_false: 1,
                },
            ],
            Terminator::Branch {
                condition: 0,
                when_true: 1,
                when_false: 2,
            },
        ));
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![3])));
        function
            .blocks
            .push(BasicBlock::new(vec![], Terminator::Return(vec![3])));
        let module = Module {
            functions: vec![function],
            entry: Some(0),
            memory_pages: 1,
            debug: None,
        };

        let bytes = WasmEmitter.emit(&module).unwrap();
        let canonical = [0x20, 0x00, 0x42, 0x00, 0x52];
        assert_eq!(
            bytes
                .windows(canonical.len())
                .filter(|window| *window == canonical)
                .count(),
            2
        );
        validate_with_wasm_tools(&bytes);

        let mut invalid_select = module.clone();
        invalid_select.functions[0].signature.params[0] = ValueType::F64;
        invalid_select.functions[0].registers[0] = ValueType::F64;
        assert!(WasmEmitter.emit(&invalid_select).is_err());

        let mut invalid_branch = invalid_select;
        let Instruction::Select { condition, .. } =
            &mut invalid_branch.functions[0].blocks[0].instructions[2]
        else {
            unreachable!()
        };
        *condition = 1;
        assert!(WasmEmitter.emit(&invalid_branch).is_err());
    }

    #[test]
    fn extends_wide_memory_size_results() {
        let functions = [ValueType::I64, ValueType::U64]
            .into_iter()
            .map(|ty| {
                let mut function = Function::new(
                    "wide_memory_size",
                    Signature {
                        params: vec![],
                        returns: vec![ty],
                    },
                );
                function.registers.push(ty);
                function.blocks.push(BasicBlock::new(
                    vec![Instruction::MemorySize { dst: 0 }],
                    Terminator::Return(vec![0]),
                ));
                function
            })
            .collect();
        let module = Module {
            functions,
            entry: Some(0),
            memory_pages: 2,
            debug: None,
        };

        let bytes = WasmEmitter.emit(&module).unwrap();
        let extension = [0x3f, 0x00, 0xad, 0x21, 0x00];
        assert_eq!(
            bytes
                .windows(extension.len())
                .filter(|window| *window == extension)
                .count(),
            2
        );
        validate_with_wasm_tools(&bytes);
    }

    #[test]
    fn guards_register_address_overflow_before_i32_narrowing() {
        let mut function = Function::new(
            "guarded_load",
            Signature {
                params: vec![ValueType::U32],
                returns: vec![ValueType::U32],
            },
        );
        function.registers.push(ValueType::U32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Load {
                ty: ValueType::U32,
                width: MemoryWidth::U32,
                dst: 1,
                address: MemoryAddress::Register {
                    base: 0,
                    offset: 1,
                    upper_bound: None,
                },
            }],
            Terminator::Return(vec![1]),
        ));
        let module = Module {
            functions: vec![function],
            entry: Some(0),
            memory_pages: 1,
            debug: None,
        };
        let bytes = WasmEmitter.emit(&module).unwrap();
        assert!(bytes.contains(&0xad), "i32 addresses must extend to i64");
        assert!(bytes.contains(&0x56), "bounds use unsigned i64 compare");
        assert!(
            bytes
                .windows(4)
                .any(|window| window == [0x04, 0x40, 0x00, 0x0b]),
            "failed address proofs must trap before narrowing"
        );
        validate_with_wasm_tools(&bytes);
    }

    #[test]
    fn emits_import_free_internal_syscall_metadata() {
        let mut function = Function::new(
            "epipe_receive",
            Signature {
                params: vec![ValueType::U64, ValueType::U64, ValueType::U64],
                returns: vec![ValueType::U64],
            },
        );
        function.registers.push(ValueType::U64);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Syscall {
                number: Syscall::EpipeReceive as u16,
                args: vec![0, 1, 2],
                results: vec![3],
            }],
            Terminator::Return(vec![3]),
        ));
        let module = Module {
            functions: vec![function],
            entry: Some(0),
            memory_pages: 1,
            debug: None,
        };

        let bytes = WasmEmitter.emit(&module).unwrap();
        assert!(
            bytes
                .windows(SYSCALL_SECTION.len())
                .any(|window| window == SYSCALL_SECTION)
        );
        let mut offset = 8;
        while offset < bytes.len() {
            let section = bytes[offset];
            offset += 1;
            let (len, encoded) = read_u32_leb(&bytes[offset..]);
            offset += encoded;
            assert_ne!(section, 2, "syscalls must not become Wasm imports");
            offset += len as usize;
        }
        validate_with_wasm_tools(&bytes);
    }

    #[test]
    fn emits_import_free_internal_atomic_metadata() {
        let mut function = Function::new(
            "atomic",
            Signature {
                params: vec![ValueType::U32],
                returns: vec![ValueType::U32],
            },
        );
        function.registers.push(ValueType::U32);
        function.blocks.push(BasicBlock::new(
            vec![Instruction::Atomic {
                operator: AtomicOperator::Add,
                width: MemoryWidth::U32,
                dst: 1,
                address: MemoryAddress::Fixed(0),
                src: 0,
                expected: None,
            }],
            Terminator::Return(vec![1]),
        ));
        let module = Module {
            functions: vec![function],
            entry: Some(0),
            memory_pages: 1,
            debug: None,
        };
        let bytes = WasmEmitter.emit(&module).unwrap();
        assert!(
            bytes
                .windows(ATOMIC_SECTION.len())
                .any(|window| window == ATOMIC_SECTION)
        );
        validate_with_wasm_tools(&bytes);
    }

    fn validate_with_wasm_tools(bytes: &[u8]) {
        let Ok(mut child) = Command::new("wasm-tools")
            .args(["validate", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return;
        };
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        let result = child.wait_with_output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    fn read_u32_leb(bytes: &[u8]) -> (u32, usize) {
        let mut output = 0_u32;
        for (index, &byte) in bytes.iter().enumerate() {
            output |= u32::from(byte & 0x7f) << (index * 7);
            if byte & 0x80 == 0 {
                return (output, index + 1);
            }
        }
        panic!("truncated section length")
    }

    fn section_ids(bytes: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        let mut offset = 8;
        while offset < bytes.len() {
            output.push(bytes[offset]);
            offset += 1;
            let (length, encoded) = read_u32_leb(&bytes[offset..]);
            offset += encoded + length as usize;
            assert!(offset <= bytes.len(), "Wasm section exceeds artifact");
        }
        output
    }
}
