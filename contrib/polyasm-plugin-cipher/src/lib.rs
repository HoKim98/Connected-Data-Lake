//! The cipher extension instruction set of PolyASM: the rounds of the AES block
//! cipher of FIPS 197 and of the ChaCha stream cipher of RFC 8439, and the
//! CRC-32 of ISO-HDLC.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions, is its fallback:
//! a machine spells each function it accelerates with an engine of its own and
//! every other one through that body. A [`Block`] holds the sixteen bytes of
//! one AES state, column after column, as FIPS 197 orders them. A machine that
//! accelerates this set spells an engine for every [`Name`].

#![feature(const_clone)]
#![feature(const_cmp)]
#![feature(const_trait_impl)]
#![feature(derive_const)]
#![feature(macro_metavar_expr_concat)]
#![no_std]

mod aes;
mod cha_cha;
pub mod consts;
mod crc32;
mod intrinsics;

pub use self::aes::Aes;
pub use self::cha_cha::ChaCha;
pub use self::crc32::Crc32;
pub use self::intrinsics::{Block, Name};
