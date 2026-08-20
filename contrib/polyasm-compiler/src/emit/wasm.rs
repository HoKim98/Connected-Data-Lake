extern crate alloc;

mod function;
mod instruction;
mod memory;
mod model;
mod sections;
#[cfg(test)]
mod tests;
mod validation;
mod value;

use alloc::vec::Vec;

use crate::{error::Result, graph::Module};

use super::binary::push_u32_leb;

use self::{
    model::{WASM_MAGIC, WASM_VERSION},
    sections::{
        emit_code_section, emit_custom_section, emit_entry_section,
        emit_function_section, emit_memory_section, emit_start_section,
        emit_type_section,
    },
    validation::validate_module,
};

pub use self::model::{ATOMIC_SECTION, ENTRY_SECTION, SYSCALL_SECTION};

/// Emits a deterministic Wasm fallback module without imports.
#[derive(Copy, Clone, Debug, Default)]
pub struct WasmEmitter;

/// Wasm bytes paired with the exact Cranelift-normalized graph they encode.
#[derive(Clone, Debug)]
pub struct WasmEmission {
    bytes: Vec<u8>,
    graph: Module,
}

impl WasmEmission {
    /// Returns the emitted core Wasm bytes.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the exact normalized graph represented by [`Self::bytes`].
    #[inline]
    pub const fn graph(&self) -> &Module {
        &self.graph
    }

    /// Consumes the result without losing the graph-to-byte binding.
    #[inline]
    pub fn into_parts(self) -> (Vec<u8>, Module) {
        (self.bytes, self.graph)
    }
}

impl WasmEmitter {
    /// Emits a valid core Wasm binary with a fixed min=max linear memory.
    #[inline]
    pub fn emit(&self, module: &Module) -> Result<Vec<u8>> {
        Ok(self.emit_with_graph(module)?.into_parts().0)
    }

    /// Emits Wasm and returns the exact normalized graph used for emission.
    ///
    /// Consumers that attach instruction-scoped safety evidence must analyze
    /// this graph, rather than the mutable graph that preceded Cranelift
    /// normalization.
    pub fn emit_with_graph(&self, module: &Module) -> Result<WasmEmission> {
        let canonical = CanonicalModule::new(module)?;
        let bytes = self.emit_canonical(&canonical)?;
        Ok(WasmEmission {
            bytes,
            graph: canonical.module,
        })
    }

    fn emit_canonical(&self, canonical: &CanonicalModule) -> Result<Vec<u8>> {
        let module = &canonical.module;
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
                    push_u32_leb(marker.order as u32, section);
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

struct CanonicalModule {
    module: Module,
}

impl CanonicalModule {
    fn new(source: &Module) -> Result<Self> {
        let mut functions = Vec::with_capacity(source.functions.len());
        for (function_index, function) in source.functions.iter().enumerate() {
            let canonical =
                super::canonicalize_aot(function, source.memory_pages)
                    .map_err(|error| {
                        error.at_function(function_index as u32)
                    })?;
            functions.push(canonical.function().clone());
        }
        Ok(Self {
            module: Module {
                functions,
                entry: source.entry,
                memory_pages: source.memory_pages,
                debug: source.debug.clone(),
            },
        })
    }
}
