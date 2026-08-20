//! Canonical graph and exact-debug source validation.

extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{DebugSource, Module},
};

pub(super) struct CanonicalModule {
    module: Module,
}

impl CanonicalModule {
    pub(super) fn new(source: &Module) -> Result<Self> {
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
                debug: None,
            },
        })
    }

    #[inline]
    pub(super) fn module(&self) -> &Module {
        &self.module
    }
}

pub(super) fn emit_exact(module: &Module) -> Result<String> {
    let debug = module
        .debug
        .as_ref()
        .ok_or(Error::new(ErrorKind::InvalidEntry))?;
    validate_debug(module, debug)?;
    String::from_utf8(debug.rust.clone())
        .map_err(|_| Error::new(ErrorKind::Utf8))
}

fn validate_debug(module: &Module, debug: &DebugSource) -> Result<()> {
    for mapping in &debug.mappings {
        let function = module
            .functions
            .get(mapping.function as usize)
            .ok_or(Error::new(ErrorKind::InvalidEntry))?;
        let block = function
            .blocks
            .get(mapping.block as usize)
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
        if mapping.instruction as usize > block.instructions.len()
            || mapping.source_start > mapping.source_end
            || mapping.source_end as usize > debug.rust.len()
        {
            return Err(Error::new(ErrorKind::InvalidEntry));
        }
    }
    Ok(())
}
