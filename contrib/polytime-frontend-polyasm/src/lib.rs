//! The PolyASM frontend, whose source and target are PolyASM bytecode.
//!
//! As a source it reads a PolyASM image into PolyASM IR. As a target it
//! carries PolyASM IR straight into the emission of each machine, in the form
//! the backend defines, and the PolyASM machine writes every instruction as
//! its bytecode row.

#![no_std]

use ::polytime_core::{Result, frontend::Frontend, ir::Program};

/// The Frontend of PolyASM bytecode.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PolyasmFrontend;

impl Frontend for PolyasmFrontend {
    fn language(&self) -> &str {
        "polyasm"
    }

    fn translate(&self, source: &[u8]) -> Result<Program> {
        ::polyasm_format::decode(source)
    }
}
