//! The PolyASM bytecode model: modules, functions and instructions read
//! from and written to `.poly`, the compiler's relocatable [`object`], and
//! the compiler property API.

#![cfg_attr(feature = "tracing", feature(macro_attr))]
#![cfg_attr(target_abi = "polyasm", feature(lang_items, rustc_attrs))]
#![cfg_attr(
    target_abi = "polyasm",
    allow(
        internal_features,
        reason = "the PolyASM target declares the lang items and diagnostic \
                  items its compiler reads"
    )
)]
#![feature(auto_traits)]
#![feature(const_convert)]
#![feature(const_destruct)]
#![feature(const_trait_impl)]
#![no_std]

extern crate alloc;

pub extern crate polyasm_format;

pub mod abi;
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
pub mod object;
pub mod property;
mod register;
mod verify;

/// The result every PolyASM boundary answers with.
pub mod result {
    /// The result every PolyASM boundary answers with.
    ///
    /// Aliased in its own module, so a caller writes
    /// `polyasm::result::Result` and keeps `core::result::Result` in scope.
    pub type Result<T> = ::core::result::Result<T, super::error::Error>;
}

pub use polyasm_format::{POLY_MAGIC, Section, SectionKind, executable};

/// Runtime-lent packet contexts and their dedicated intrinsic
/// instructions.
///
/// The API retains the executing machine's full pointer width. It has no
/// host emulation, 32-bit truncation or public context constructor.
#[cfg(all(target_abi = "polyasm", target_pointer_width = "64"))]
pub use core::polyasm::{PacketContext, packet};

pub use self::{
    block::always_block_starts,
    decode::{Decoder, decode, decode_structural},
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
