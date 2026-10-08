#![feature(const_convert)]
#![feature(const_index)]
#![feature(const_trait_impl)]
#![no_std]

pub use crate::consts::{CLIF_SHARED_SETTINGS, POLY_MAGIC, SCHEMA_SLOTS};

#[cfg(feature = "clap")]
extern crate std;

/// Declares a little-endian cursor over one borrowed byte slice.
///
/// The container stores its integers little-endian, so every canonical
/// decoder reads one fail-closed cursor whose bounds and reported offsets
/// are described exactly once. A site names only the accessors it reads, so
/// no decoder carries a reader it never calls.
///
/// A decoder opens one by writing the literal. There is no constructor,
/// because the two things it would take are a slice and a number and a
/// signature holding both accepts them in either order without a word — and
/// the number is the offset every error this cursor reports is measured
/// from, so a caller that handed the wrong one would move every reported
/// offset of a whole section.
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
            /// The offset within the image this cursor's own zero sits at.
            base: usize,

            /// The bytes this walks.
            bytes: &'a [u8],

            /// How far into [`Self::bytes`] the walk has reached.
            position: usize,
        }

        impl<'a> $name<'a> {
            #[inline]
            fn error(&self, kind: ErrorKind) -> Error {
                u32::try_from(self.position()).map_or_else(
                    |_| Error::module(kind),
                    |offset| Error::at_offset(kind, offset),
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
            let byte = self.take(1)?.first().copied();
            match byte {
                Some(byte) => Ok(byte),
                None => Err(self.error(ErrorKind::UnexpectedEnd)),
            }
        }
    };
    (@accessor count) => {
        /// Reads a record count and refuses one the bytes left cannot hold.
        ///
        /// The bound is `record_bytes`, the fewest bytes any one record of
        /// this kind occupies, so a count is bounded by what is present. That
        /// is the whole bound: a ceiling on top of it would be a policy, and
        /// a plugin owns every policy that refuses an image.
        ///
        /// A record of no bytes has no quotient, so the division is checked
        /// and answers the same refusal.
        fn count(&mut self, record_bytes: usize) -> Result<usize> {
            let count = self.len()?;
            match self.remaining().checked_div(record_bytes) {
                Some(fits) if count <= fits => Ok(count),
                _ => Err(self.error(ErrorKind::UnexpectedEnd)),
            }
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
            let bytes: ::core::option::Option<[u8; $size]> =
                self.take($size)?.try_into().ok();
            match bytes {
                Some(bytes) => Ok($integer::from_le_bytes(bytes)),
                None => Err(self.error(ErrorKind::UnexpectedEnd)),
            }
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
                    target_arch = "arm",
                    target_arch = "aarch64",
                    target_arch = "riscv64",
                    target_arch = "x86_64"
                )
            ]
            $($rest)*
        }
    };
}

/// Declares a stable bytecode enum beside its byte-tag codec.
///
/// Every PolyASM crate consumes this one definition, so a tag stays
/// described exactly once for the container format and the instruction
/// set alike. Naming an encoder after the decoder adds the other direction as
/// a match over every variant, which is what lets a caller spell a tag
/// without an `as` cast: `as` on an enum reads the `repr` silently and would
/// keep answering a number after a variant is renumbered, while an
/// exhaustive match stops compiling until the new variant is given one.
///
/// **One list writes every direction.** The variants, the discriminants, the
/// decoder and the encoder all come out of the single list a caller writes,
/// so the numbers exist once and a variant added or renumbered moves every
/// path at the same moment. That is the property a hand-written table beside
/// an enum lacks, and it is why a caller states its numbers here.
///
/// The `num_enum` derives put the same two directions under the workspace's
/// standard traits, so a consumer holding a `u8` reaches for `TryFrom` and a
/// consumer holding a variant reaches for `Into` without knowing this macro
/// exists. The named `const fn` pair stays beside them because `TryFrom` is
/// not a const trait and this format decodes inside `const` items: the
/// registry's own layout assertions run at compile time and call the
/// decoder there.
#[macro_export]
macro_rules! stable_enum {
    (
        $(
            $(#[$attribute:meta])*
            pub enum $name:ident: $repr:ty {
                $($variant:ident = $value:literal),+ $(,)?
            }
            $decoder:ident($input:ty), $documentation:literal,
            $encoder:ident() -> $output:ty, $encoder_documentation:literal
        )+
    ) => {
        $(
            $(#[$attribute])*
            #[derive(
                ::num_enum::IntoPrimitive,
                ::num_enum::TryFromPrimitive,
                ::num_enum::UnsafeFromPrimitive,
            )]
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

                #[doc = $encoder_documentation]
                #[inline]
                pub const fn $encoder(self) -> $output {
                    match self {
                        $(Self::$variant => $value,)+
                    }
                }
            }
        )+
    };
}

pub mod access;
pub mod answer;
pub mod bank;
pub mod board;
pub mod cell;
pub mod census;
pub mod compose;
mod consts;
pub mod container;
pub mod convert;
pub mod decode;
pub mod error;
pub mod executable;
pub mod fault;
pub mod frame;
mod global;
pub mod idle;
pub mod immediate;
pub mod ir;
pub mod library;
pub mod limits;
pub mod operands;
pub mod operator;
pub mod options;
pub mod packed;
pub mod packet;
pub mod place;
pub mod plugin;
pub mod port;
pub mod record;
pub mod register;
pub mod saved;
mod section;
pub mod signature;
pub mod spill;
pub mod syscall;
pub mod transfer;
pub mod width;
pub mod wire;
pub mod work;
pub mod written;

/// Results produced by canonical wire-format codecs.
pub mod result {
    /// A canonical wire-format result.
    pub type Result<T> = ::core::result::Result<T, super::error::Error>;
}

pub use self::{
    container::{
        CONTAINER_HEADER_SIZE, Container, Header, SECTION_HEADER_SIZE, Spanned,
        View, decode_container, decode_sections, encode_container,
        encode_sections,
    },
    error::{Error, ErrorKind},
    section::{Section, SectionKind},
};
