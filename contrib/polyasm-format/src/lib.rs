#![no_std]

#[cfg(feature = "std")]
extern crate std;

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
mod checksum;
pub mod container;
pub mod error;
pub mod limits;
pub mod native;
pub mod pulley;
mod section;
pub mod syscall;
pub mod work;

/// Results produced by canonical wire-format codecs.
pub mod result {
    /// A canonical wire-format result.
    pub type Result<T> = ::core::result::Result<T, super::error::Error>;
}

pub use self::{
    checksum::checksum,
    container::{
        HEADER_SIZE, Header, SECTION_HEADER_SIZE, View, decode_container,
        decode_sections, encode_container, encode_sections,
    },
    error::{Error, ErrorKind},
    section::{Section, SectionKind},
};

/// The `.poly` container format version.
pub const FORMAT_VERSION: u16 = 5;

/// Header flag declaring the canonical section table in a v5 payload.
pub const HAS_SECTIONS: u16 = 1;

/// The `.poly` file magic.
pub const MAGIC: [u8; 4] = *b"POLY";
