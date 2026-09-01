#![no_std]

#[cfg(feature = "clap")]
extern crate std;

/// Declares a little-endian cursor over one borrowed byte slice.
///
/// The container stores its integers little-endian, so every canonical
/// decoder reads one fail-closed cursor whose bounds and reported offsets
/// are described exactly once. A site names only the accessors it reads, so
/// no decoder carries a reader it never calls.
#[macro_export]
macro_rules! little_endian_cursor {
    (
        $(#[$attribute:meta])*
        struct $name:ident {
            $($accessor:ident),* $(,)?
        }
    ) => {
        $(#[$attribute])*
        struct $name<'a> {
            base: usize,
            bytes: &'a [u8],
            position: usize,
        }

        impl<'a> $name<'a> {
            #[inline]
            const fn new(bytes: &'a [u8], base: usize) -> Self {
                Self {
                    base,
                    bytes,
                    position: 0,
                }
            }

            #[inline]
            fn error(&self, kind: ErrorKind) -> Error {
                Error::at_offset(
                    kind,
                    self.position().min(u32::MAX as usize) as u32,
                )
            }

            #[inline]
            const fn position(&self) -> usize {
                self.base + self.position
            }

            #[inline]
            const fn remaining(&self) -> usize {
                self.bytes.len() - self.position
            }

            fn take(&mut self, len: usize) -> Result<&'a [u8]> {
                let end = self
                    .position
                    .checked_add(len)
                    .ok_or_else(|| self.error(ErrorKind::UnexpectedEnd))?;
                let bytes = self
                    .bytes
                    .get(self.position..end)
                    .ok_or_else(|| self.error(ErrorKind::UnexpectedEnd))?;
                self.position = end;
                Ok(bytes)
            }

            $($crate::little_endian_cursor!(@accessor $accessor);)*
        }
    };
    (@accessor byte) => {
        #[inline]
        fn byte(&mut self) -> Result<u8> {
            Ok(self.take(1)?[0])
        }
    };
    (@accessor count) => {
        fn count(&mut self, maximum: usize) -> Result<usize> {
            let count = self.len()?;
            if count > maximum {
                return Err(self.error(ErrorKind::LimitExceeded));
            }
            Ok(count)
        }
    };
    (@accessor i32) => { $crate::little_endian_cursor!(@integer i32, 4); };
    (@accessor i64) => { $crate::little_endian_cursor!(@integer i64, 8); };
    (@accessor len) => {
        fn len(&mut self) -> Result<usize> {
            usize::try_from(self.u32()?)
                .map_err(|_| self.error(ErrorKind::LimitExceeded))
        }
    };
    (@accessor string) => {
        fn string(&mut self, len: usize) -> Result<String> {
            String::from_utf8(self.take(len)?.to_vec())
                .map_err(|_| self.error(ErrorKind::InvalidSection))
        }
    };
    (@accessor u16) => { $crate::little_endian_cursor!(@integer u16, 2); };
    (@accessor u32) => { $crate::little_endian_cursor!(@integer u32, 4); };
    (@accessor u64) => { $crate::little_endian_cursor!(@integer u64, 8); };
    (@integer $integer:ident, $size:literal) => {
        #[inline]
        fn $integer(&mut self) -> Result<$integer> {
            Ok($integer::from_le_bytes(
                self.take($size)?.try_into().unwrap(),
            ))
        }
    };
}

/// Declares a little-endian writer over one owned byte buffer.
///
/// The encoding counterpart of [`little_endian_cursor`]: one appending
/// buffer whose integer spellings are declared exactly once, and whose
/// `with_capacity` reserves fallibly so an oversized section fails closed
/// before any byte is written.
#[macro_export]
macro_rules! little_endian_writer {
    (
        $(#[$attribute:meta])*
        struct $name:ident {
            $($accessor:ident),* $(,)?
        }
    ) => {
        $(#[$attribute])*
        struct $name(Vec<u8>);

        impl $name {
            #[inline]
            fn bytes(&mut self, bytes: &[u8]) {
                self.0.extend_from_slice(bytes)
            }

            $($crate::little_endian_writer!(@accessor $accessor);)*
        }
    };
    (@accessor byte) => {
        #[inline]
        fn byte(&mut self, value: u8) {
            self.0.push(value)
        }
    };
    (@accessor i32) => { $crate::little_endian_writer!(@integer i32); };
    (@accessor i64) => { $crate::little_endian_writer!(@integer i64); };
    (@accessor u16) => { $crate::little_endian_writer!(@integer u16); };
    (@accessor u32) => { $crate::little_endian_writer!(@integer u32); };
    (@accessor u64) => { $crate::little_endian_writer!(@integer u64); };
    (@accessor with_capacity) => {
        fn with_capacity(capacity: usize) -> Result<Self> {
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(capacity)
                .map_err(|_| Error::module(ErrorKind::LimitExceeded))?;
            Ok(Self(bytes))
        }
    };
    (@integer $integer:ident) => {
        #[inline]
        fn $integer(&mut self, value: $integer) {
            self.bytes(&value.to_le_bytes())
        }
    };
}

/// Applies the one supported-host predicate to every gated construct.
///
/// Compiler rule 7 admits Linux on x86_64, aarch64 and riscv64 alone, so
/// every compiler, runtime and `polytime` gate reads that architecture set
/// from this one definition: `all(..)` gates on it, `not(..)` on its
/// complement, an `all(..) not(..)` pair keeps the outer metas outside that
/// complement, and `cfg(..)` reads it as a `bool`.
#[macro_export]
macro_rules! polyasm_supported_host {
    (@gate $predicate:tt $block:block) => { #[cfg $predicate] $block };
    (@gate $predicate:tt $($item:item)*) => {
        $(#[cfg $predicate] $item)*
    };
    (
        [$($host:tt)*]
        all($($outer:meta),*) not($($inner:meta),*) $($rest:tt)*
    ) => {
        $crate::polyasm_supported_host! {
            @gate (all($($outer,)* not(all($($inner,)* $($host)*))))
            $($rest)*
        }
    };
    ([$($host:tt)*] not($($meta:meta),*) $($rest:tt)*) => {
        $crate::polyasm_supported_host! {
            @gate (not(all($($meta,)* $($host)*))) $($rest)*
        }
    };
    ([$($host:tt)*] all($($meta:meta),*) $($rest:tt)*) => {
        $crate::polyasm_supported_host! {
            @gate (all($($meta,)* $($host)*)) $($rest)*
        }
    };
    ([$($host:tt)*] cfg($($meta:meta),*)) => {
        cfg!(all($($meta,)* $($host)*))
    };
    ($($rest:tt)*) => {
        $crate::polyasm_supported_host! {
            [
                target_os = "linux",
                any(
                    target_arch = "aarch64",
                    target_arch = "riscv64",
                    target_arch = "x86_64"
                )
            ]
            $($rest)*
        }
    };
}

/// Declares a stable bytecode enum beside its byte-tag decoder.
///
/// Every PolyASM crate consumes this one definition, so a tag stays
/// described exactly once for the container format and the instruction
/// set alike.
#[macro_export]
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

pub mod board;
pub mod container;
pub mod error;
pub mod executable;
#[cfg(any(feature = "compiler-private", test))]
#[cfg_attr(not(test), allow(dead_code, unused_imports))]
mod interchange;
pub mod limits;
pub mod options;
mod section;
pub mod syscall;
pub mod work;

/// Compiler-private Cranelift interchange types.
///
/// These types can only describe the input to the one-way linker translator;
/// no standardized section or runtime accepts them as execution authority.
#[doc(hidden)]
#[cfg(any(feature = "compiler-private", test))]
pub mod compiler_private {
    pub use crate::interchange::{
        ATOMIC_FENCE_OPCODE, ATOMIC_OPCODE_BASE, AbiExtension, AbiParam,
        AbiPurpose, AbiType, AtomicAccess, AtomicInstruction, AtomicOperation,
        AtomicSpelling, ByteOrder, CallConv, Data, EXTENDED_OPCODE_ESCAPE,
        Function, Image, Linkage, NO_SYSCALL_ID, REGISTER_COUNT, Relocation,
        RelocationKind, RelocationTarget, VERSION, decode_atomic,
        encode_atomic, verify, verify_atomic,
    };
}

/// Results produced by canonical wire-format codecs.
pub mod result {
    /// A canonical wire-format result.
    pub type Result<T> = ::core::result::Result<T, super::error::Error>;
}

pub use self::{
    container::{
        HEADER_SIZE, Header, SECTION_HEADER_SIZE, View, decode_container,
        decode_sections, encode_container, encode_sections,
    },
    error::{Error, ErrorKind},
    section::{Section, SectionKind},
};

/// The Cranelift shared settings every PolyASM lane compiles under.
///
/// These are the complete set the engine this project is measured against
/// gives its own Cranelift: `enable_verifier` and `opt_level` in
/// `crates/cranelift/src/builder.rs` and `enable_probestack` in
/// `crates/cranelift/src/isa_builder.rs`. Every other shared setting is left
/// at the Cranelift default there, so it is left at the default here too, and
/// one table serves both lanes so the two cannot drift apart.
pub const CLIF_SHARED_SETTINGS: [(&str, &str); 3] = [
    ("enable_probestack", "false"),
    ("enable_verifier", "false"),
    ("opt_level", "speed"),
];

/// The `.poly` container format version.
pub const FORMAT_VERSION: u16 = 6;

/// Header flag declaring the canonical section table in a v6 payload.
pub const HAS_SECTIONS: u16 = 1;

/// The `.poly` file magic.
pub const MAGIC: [u8; 4] = *b"POLY";
