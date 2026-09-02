extern crate alloc;

use alloc::vec::Vec;

use crate::{
    emit::{
        binary::push_u32_leb,
        wasm::{
            function::emit_function,
            model::{AtomicMarker, CodeMarkers, ENTRY_SECTION, SyscallMarker},
            value::{push_len, wasm_type},
        },
    },
    error::{Error, ErrorKind, Result},
    graph::Module,
};

pub(super) fn emit_type_section(
    module: &Module,
    output: &mut Vec<u8>,
) -> Result<()> {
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

pub(super) fn emit_function_section(
    module: &Module,
    output: &mut Vec<u8>,
) -> Result<()> {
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

pub(super) fn emit_memory_section(
    module: &Module,
    output: &mut Vec<u8>,
) -> Result<()> {
    let mut section = Vec::new();
    push_u32_leb(1, &mut section);
    section.push(0x01);
    push_u32_leb(module.memory_pages, &mut section);
    push_u32_leb(module.memory_pages, &mut section);
    emit_section(5, &section, output)
}

pub(super) fn emit_entry_section(
    entry: u32,
    output: &mut Vec<u8>,
) -> Result<()> {
    let mut section = Vec::new();
    push_len(ENTRY_SECTION.len(), &mut section)?;
    section.extend_from_slice(ENTRY_SECTION);
    push_u32_leb(entry, &mut section);
    emit_section(0, &section, output)
}

pub(super) fn emit_start_section(
    entry: u32,
    output: &mut Vec<u8>,
) -> Result<()> {
    let mut section = Vec::new();
    push_u32_leb(entry, &mut section);
    emit_section(8, &section, output)
}

pub(super) fn emit_code_section(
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
                |(offset, operator, width, order)| AtomicMarker {
                    function,
                    offset,
                    operator,
                    width,
                    order,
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

fn emit_section(id: u8, section: &[u8], output: &mut Vec<u8>) -> Result<()> {
    output.push(id);
    push_len(section.len(), output)?;
    output.extend_from_slice(section);
    Ok(())
}

pub(super) fn emit_custom_section<T>(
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
