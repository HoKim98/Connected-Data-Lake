#![feature(auto_traits, const_convert, const_destruct, const_trait_impl)]
#![cfg_attr(target_abi = "polyasm", feature(lang_items, rustc_attrs))]
#![cfg_attr(target_abi = "polyasm", allow(internal_features))]
#![no_std]

extern crate alloc;

pub extern crate polyasm_format;

mod block;
mod consts;
mod decode;
mod disassemble;
mod encode;
pub mod error;
mod format;
mod global;
mod instruction;
pub mod limits;
mod model;
pub mod property;
mod register;
mod verify;

pub mod result {
    /// The result every PolyASM boundary answers with.
    ///
    /// Aliased in its own module, so a caller
    /// writes `polyasm::result::Result` and does not shadow
    /// `core::result::Result` by importing the crate's prelude.
    pub type Result<T> = ::core::result::Result<T, super::error::Error>;
}

pub use polyasm_format::{POLY_MAGIC, Section, SectionKind, executable};

pub use self::{
    block::always_block_starts,
    decode::{Decoder, decode},
    disassemble::disassemble,
    encode::{Encoder, encode},
    error::{Error, ErrorKind},
    instruction::{
        ByteOrder, INSTRUCTION_SIZE, Instruction, Opcode, Syscall, ValueType,
    },
    model::{
        AlwaysScope, AlwaysScopeKind, DebugLocation, DebugProjection,
        DebugRange, DebugScope, DebugVariable, Definition, Function, Hint,
        HintKind, Module, Source, SourceLanguage,
    },
    register::Register,
    result::Result,
    verify::{always_scopes, verify},
};
pub use polyasm_format::record::ALWAYS_CAPABILITY_MASK;
