//! Structural module, entry, and function emission orchestration.

extern crate alloc;

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;

use crate::{
    capability::{AnalysisHints, FunctionAnalyzer},
    emit::rust::{
        instruction::{emit_instruction, emit_terminator},
        names::RegisterNames,
        value::{rust_type, rust_zero},
    },
    error::{Error, ErrorKind, Result},
    graph::{Function, Instruction, Module, ValueType},
};
use ::wasm_direct_core::primitive::ShortPrimitive;

pub(super) fn emit_structural(
    module: &Module,
    names: &[RegisterNames],
) -> Result<String> {
    if module.functions.is_empty() {
        return Err(Error::new(ErrorKind::EmptyModule));
    }
    let memory_len = (module.memory_pages.to_usize())
        .checked_mul(65_536)
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    let mut output = format!(
        "#![no_std]\n\nuse core::convert::TryFrom;\n\nconst __POLYASM_MEMORY_LEN: usize = {memory_len};\n\n"
    );
    output.push_str(
        "#[inline]\nfn __polyasm_address(base: u64, offset: i64) -> usize {\n    let address = if offset >= 0 { base.checked_add(offset as u64) } else { base.checked_sub(offset.unsigned_abs()) }.expect(\"PolyASM address overflow\");\n    usize::try_from(address).expect(\"PolyASM address exceeds usize\")\n}\n\n#[inline]\nfn __polyasm_range(memory: &[u8], address: usize, width: usize) -> core::ops::Range<usize> {\n    assert_eq!(memory.len(), __POLYASM_MEMORY_LEN, \"invalid fixed PolyASM memory\");\n    let end = address.checked_add(width).expect(\"PolyASM address overflow\");\n    assert!(end <= memory.len(), \"PolyASM memory access out of bounds\");\n    address..end\n}\n\n#[inline]\nfn __polyasm_load(memory: &[u8], address: usize, width: usize) -> u64 {\n    let range = __polyasm_range(memory, address, width);\n    let mut value = 0_u64;\n    for (shift, byte) in memory[range].iter().enumerate() { value |= u64::from(*byte) << (shift * 8); }\n    value\n}\n\n#[inline]\nfn __polyasm_store(memory: &mut [u8], address: usize, width: usize, value: u64) {\n    let range = __polyasm_range(memory, address, width);\n    memory[range].copy_from_slice(&value.to_le_bytes()[..width]);\n}\n\n#[inline]\nfn __polyasm_atomic(memory: &mut [u8], address: usize, width: usize, value: u64, expected: Option<u64>, operator: u8) -> u64 {\n    assert!(matches!(width, 4 | 8) && address % width == 0, \"unaligned PolyASM atomic\");\n    let previous = __polyasm_load(memory, address, width);\n    let next = match operator { 0 => previous.wrapping_add(value), 1 => previous & value, 2 => previous | value, 3 => previous ^ value, 4 | 5 | 7 => value, 6 => previous, _ => core::unreachable!() };\n    if operator != 6 && !matches!(expected, Some(expected) if expected != previous) { __polyasm_store(memory, address, width, next); }\n    previous\n}\n\n",
    );
    output.push_str(
        "#[inline]\nfn __polyasm_load_big(memory: &[u8], address: usize, width: usize) -> u64 {\n    let range = __polyasm_range(memory, address, width);\n    let mut bytes = [0_u8; 8];\n    bytes[8 - width..].copy_from_slice(&memory[range]);\n    u64::from_be_bytes(bytes)\n}\n\n#[inline]\nfn __polyasm_store_big(memory: &mut [u8], address: usize, width: usize, value: u64) {\n    let range = __polyasm_range(memory, address, width);\n    let bytes = value.to_be_bytes();\n    memory[range].copy_from_slice(&bytes[8 - width..]);\n}\n\n#[inline]\nfn __polyasm_atomic_big(memory: &mut [u8], address: usize, width: usize, value: u64, expected: Option<u64>, operator: u8) -> u64 {\n    assert!(matches!(width, 4 | 8) && address % width == 0, \"unaligned PolyASM atomic\");\n    let previous = __polyasm_load_big(memory, address, width);\n    let next = match operator { 0 => previous.wrapping_add(value), 1 => previous & value, 2 => previous | value, 3 => previous ^ value, 4 | 5 | 7 => value, 6 => previous, _ => core::unreachable!() };\n    if operator != 6 && !matches!(expected, Some(expected) if expected != previous) { __polyasm_store_big(memory, address, width, next); }\n    previous\n}\n\n",
    );
    let host_functions = host_functions(module)?;
    if host_functions.iter().any(|&required| required) {
        output.push_str(
            "pub trait PolytimeHost {\n    fn edma_read(&mut self, endpoint: u64, remote_offset: u64, memory: &mut [u8]) -> u64;\n    fn edma_write(&mut self, endpoint: u64, remote_offset: u64, memory: &[u8]) -> u64;\n    fn epipe_receive(&mut self, pipe: u64, memory: &mut [u8]) -> u64;\n    fn epipe_send(&mut self, pipe: u64, memory: &[u8]) -> u64;\n}\n\n",
        );
    }
    for (function_index, function) in module.functions.iter().enumerate() {
        FunctionAnalyzer
            .analyze(function, AnalysisHints::default())
            .map_err(|error| error.at_function_index(function_index))?;
        emit_function(
            module,
            &host_functions,
            function_index,
            function,
            names.get(function_index),
            &mut output,
        )?;
    }
    emit_entry(module, &host_functions, &mut output)?;
    Ok(output)
}

fn host_functions(module: &Module) -> Result<Vec<bool>> {
    let mut required = module
        .functions
        .iter()
        .map(|function| {
            function.blocks.iter().any(|block| {
                block.instructions.iter().any(|instruction| {
                    matches!(instruction, Instruction::Syscall { .. })
                })
            })
        })
        .collect::<Vec<_>>();
    loop {
        let mut changed = false;
        for (function_index, function) in module.functions.iter().enumerate() {
            if required[function_index] {
                continue;
            }
            for instruction in
                function.blocks.iter().flat_map(|block| &block.instructions)
            {
                let Instruction::Call { function, .. } = instruction else {
                    continue;
                };
                let callee = required
                    .get(function.to_usize())
                    .copied()
                    .ok_or(Error::new(ErrorKind::InvalidSignature))?;
                if callee {
                    required[function_index] = true;
                    changed = true;
                    break;
                }
            }
        }
        if !changed {
            return Ok(required);
        }
    }
}

fn emit_entry(
    module: &Module,
    host_functions: &[bool],
    output: &mut String,
) -> Result<()> {
    let function_index =
        module.entry.ok_or(Error::new(ErrorKind::InvalidEntry))?;
    let function = module
        .functions
        .get(function_index.to_usize())
        .ok_or(Error::new(ErrorKind::InvalidEntry))?;
    let host = host_functions
        .get(function_index.to_usize())
        .copied()
        .ok_or(Error::new(ErrorKind::InvalidEntry))?;
    writeln!(output, "pub const POLYASM_ENTRY: u32 = {function_index};\n")
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    write!(
        output,
        "pub fn polyasm_entry{}__memory: &mut [u8]",
        if host {
            "<H: PolytimeHost + ?Sized>(__host: &mut H, "
        } else {
            "("
        }
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    for (index, &ty) in function.signature.params.iter().enumerate() {
        write!(output, ", r{index}: {}", rust_type(ty))
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    output.push(')');
    emit_return_type(&function.signature.returns, output)?;
    write!(
        output,
        " {{\n    polyasm_fn_{function_index}({}__memory",
        if host { "__host, " } else { "" }
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    for index in 0..function.signature.params.len() {
        write!(output, ", r{index}")
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    output.push_str(")\n}\n");
    Ok(())
}

fn emit_function(
    module: &Module,
    host_functions: &[bool],
    function_index: usize,
    function: &Function,
    names: Option<&RegisterNames>,
    emitted: &mut String,
) -> Result<()> {
    writeln!(
        emitted,
        "// Original symbol: {}",
        function.name.escape_debug()
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    let mut body = String::new();
    let output = &mut body;
    write!(
        output,
        "pub fn polyasm_fn_{function_index}{}__memory: &mut [u8]",
        if host_functions[function_index] {
            "<H: PolytimeHost + ?Sized>(__host: &mut H, "
        } else {
            "("
        }
    )
    .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    for (index, &ty) in function.signature.params.iter().enumerate() {
        write!(
            output,
            ", {}r{index}: {}",
            if register_is_written(function, index as u16) {
                "mut "
            } else {
                ""
            },
            rust_type(ty)
        )
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    write!(output, ")")
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    emit_return_type(&function.signature.returns, output)?;
    output.push_str(" {\n");
    output.push_str(
        "    assert_eq!(__memory.len(), __POLYASM_MEMORY_LEN, \"invalid fixed PolyASM memory\");\n",
    );
    for (register, &ty) in function
        .registers
        .iter()
        .enumerate()
        .skip(function.signature.params.len())
    {
        writeln!(
            output,
            "    let mut r{register}: {} = {};",
            rust_type(ty),
            rust_zero(ty)
        )
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    }
    writeln!(output, "    let mut __pc: u32 = {};", function.entry)
        .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
    output.push_str("    loop {\n        match __pc {\n");
    for (block_index, block) in function.blocks.iter().enumerate() {
        writeln!(output, "            {block_index} => {{")
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?;
        for (instruction_index, instruction) in
            block.instructions.iter().enumerate()
        {
            emit_instruction(
                module,
                host_functions,
                function,
                instruction,
                output,
            )
            .map_err(|error| {
                error
                    .at_function_index(function_index)
                    .at_block_index(block_index)
                    .at_instruction_index(instruction_index)
            })?;
        }
        emit_terminator(&block.terminator, output)?;
        output.push_str("            }\n");
    }
    output.push_str(
        "            _ => core::unreachable!(),\n        }\n    }\n}\n\n",
    );
    let recovered = match names {
        Some(names) => names.apply(&body),
        None => body,
    };
    emitted.push_str(&recovered);
    Ok(())
}

fn register_is_written(function: &Function, register: u16) -> bool {
    function.blocks.iter().any(|block| {
        block.instructions.iter().any(|instruction| {
            let mut written = false;
            instruction.visit_outputs(|output| written |= output == register);
            written
        })
    })
}

fn emit_return_type(types: &[ValueType], output: &mut String) -> Result<()> {
    match types {
        [] => {}
        [ty] => write!(output, " -> {}", rust_type(*ty))
            .map_err(|_| Error::new(ErrorKind::ArithmeticOverflow))?,
        types => {
            output.push_str(" -> (");
            for (index, &ty) in types.iter().enumerate() {
                if index != 0 {
                    output.push_str(", ");
                }
                output.push_str(rust_type(ty));
            }
            output.push(')');
        }
    }
    Ok(())
}
