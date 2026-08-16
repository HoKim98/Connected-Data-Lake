#![feature(auto_traits, const_destruct, const_trait_impl)]
#![cfg_attr(target_abi = "polyasm", feature(lang_items, rustc_attrs))]
#![cfg_attr(target_abi = "polyasm", allow(internal_features))]
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub extern crate polyasm_format;
#[cfg(feature = "std")]
pub extern crate wasm_direct_core;

macro_rules! stable_enum {
    (
        $(#[$attribute:meta])*
        pub enum $name:ident: $repr:ty {
            $($variant:ident = $value:literal),+ $(,)?
        }
        $decoder:ident($input:ty), $documentation:literal
    ) => {
        $(#[$attribute])*
        #[repr($repr)]
        pub enum $name {
            $($variant = $value),+
        }

        impl $name {
            #[doc = $documentation]
            #[inline]
            pub const fn $decoder(value: $input) -> Option<Self> {
                match value {
                    $($value => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

// Bytecode
mod decode;
mod disassemble;
mod encode;
mod format;
mod instruction;
pub mod limits;
mod model;
mod verify;

// Errors & Result
pub mod error;
pub mod result {
    pub type Result<T> = ::core::result::Result<T, super::error::Error>;
}

// Static properties
pub mod property;

pub use self::result::Result;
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
        AlwaysScope, AlwaysScopeKind, DebugLocation, Function, Hint, HintKind,
        Module, Source, SourceLanguage,
    },
    verify::verify,
};
pub use polyasm_format::{
    FORMAT_VERSION, HAS_SECTIONS, MAGIC, Section, SectionKind, pulley,
};

/// Stable report bits allowed in serialized [`AlwaysScope`] metadata.
///
/// This mask validates the format only; it does not make reported bits trusted
/// proof evidence for execution or target admission.
pub const ALWAYS_CAPABILITY_MASK: u32 = u16::MAX as u32;

/// The fixed address used for hosted PolyASM guest memory.
///
/// The 64-bit address lies in the low canonical range of x86-64, AArch64
/// with a 39-bit userspace VA, and RISC-V Sv39.
pub const LINEAR_MEMORY_BASE: usize = if usize::BITS >= 64 {
    0x0000_0020_0000_0000_u64 as usize
} else {
    0x4000_0000
};

/// The WebAssembly-compatible virtual page size.
pub const PAGE_SIZE: usize = 65_536;

const _: () = {
    assert!(LINEAR_MEMORY_BASE.is_multiple_of(PAGE_SIZE));
    assert!(usize::BITS < 64 || LINEAR_MEMORY_BASE < 1_usize << 38);
};
