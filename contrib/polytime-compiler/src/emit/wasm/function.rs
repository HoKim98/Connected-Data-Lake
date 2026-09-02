extern crate alloc;

use alloc::vec::Vec;

use crate::{
    capability::{AnalysisHints, FunctionAnalyzer},
    emit::{
        binary::push_u32_leb,
        wasm::{
            instruction::{emit_instruction, emit_terminator},
            model::FunctionMarkers,
            value::{
                emit_i32_const, emit_local_get, emit_local_set, push_len,
                wasm_type,
            },
        },
    },
    error::{Error, ErrorKind, Result},
    graph::{Function, ValueType},
};

pub(super) fn emit_function(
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
