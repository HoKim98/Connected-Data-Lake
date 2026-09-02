#![feature(auto_traits, const_destruct, const_trait_impl)]
#![cfg_attr(target_abi = "polyasm", feature(lang_items, rustc_attrs))]
#![cfg_attr(target_abi = "polyasm", allow(internal_features))]
#![no_std]

extern crate alloc;

pub extern crate polyasm_format;

// Bytecode
mod global;
mod block;
mod consts;
mod decode;
mod disassemble;
mod encode;
mod format;
mod instruction;
pub mod limits;
mod model;
#[cfg(feature = "guard-verify")]
mod verify;

// Errors & Result
pub mod error;
pub mod result {
    /// The result every PolyASM boundary answers with.
    ///
    /// Aliased in its own module rather than at the crate root so a caller writes
    /// `polyasm::result::Result` and does not shadow `core::result::Result` by
    /// importing the crate's prelude.
    pub type Result<T> = ::core::result::Result<T, super::error::Error>;
}

// Static properties
pub mod property;

pub use polyasm_format::{
    FORMAT_VERSION, HAS_SECTIONS, POLY_MAGIC, Section, SectionKind, executable,
};

pub use self::{
    decode::{Decoder, decode},
    disassemble::disassemble,
    encode::{Encoder, encode},
    error::{Error, ErrorKind},
    instruction::{
        ByteOrder, INSTRUCTION_SIZE, Instruction, Opcode, Register, Syscall,
        UNUSED_REGISTER, ValueType,
    },
    model::{
        AlwaysScope, AlwaysScopeKind, DebugLocation, DebugProjection,
        DebugRange, DebugScope, DebugVariable, Function, Hint, HintKind,
        Module, Source, SourceLanguage,
    },
    result::Result,
};

pub use self::block::always_block_starts;
#[cfg(feature = "guard-verify")]
pub use self::verify::{always_scopes, verify};

pub use crate::consts::{ALWAYS_CAPABILITY_MASK, LINEAR_MEMORY_BASE, PAGE_SIZE};

