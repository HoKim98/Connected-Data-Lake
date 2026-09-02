use crate::{
    capability::{
        AnalysisHints, FunctionAnalyzer, validate_module_call_types,
        validate_store_types, validate_syscall_types,
    },
    emit::wasm::model::WASM_MAX_PAGES,
    error::{Error, ErrorKind, Result},
    graph::{
        AtomicOperator, Function, Instruction, MemoryAddress, MemoryWidth,
        Module, ValueType,
    },
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

pub(super) fn validate_module(module: &Module) -> Result<()> {
    if module.functions.is_empty() {
        return Err(Error::new(ErrorKind::EmptyModule));
    }
    if module.memory_pages == 0 || module.memory_pages > WASM_MAX_PAGES {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    if let Some(entry) = module.entry {
        module
            .functions
            .get(entry.to_usize())
            .ok_or(Error::new(ErrorKind::InvalidEntry))?;
    }
    let memory_bytes = u64::from(module.memory_pages) << 16;
    for (function_index, function) in module.functions.iter().enumerate() {
        FunctionAnalyzer
            .analyze(function, AnalysisHints::default())
            .map_err(|error| error.at_function_index(function_index))?;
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
                        .at_function_index(function_index)
                        .at_block_index(block_index)
                        .at_instruction_index(instruction_index)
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
            ..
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
            ..
        } => {
            // A load names no source and a store names no destination, so the
            // shared type is taken from whichever register the operator uses.
            let value = if operator.defines_destination() {
                dst
            } else {
                src
            };
            let ty = function.registers.get(value.to_usize()).copied();
            let source = if operator.reads_source() {
                function.registers.get(src.to_usize()).copied()
            } else {
                ty
            };
            let expected_ty = expected
                .and_then(|register| function.registers.get(register.to_usize()))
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
