//! Canonical interchange section reader and writer.

mod reader;
mod writer;

pub use self::{
    reader::{decode, decode_atomic},
    writer::{encode, encode_atomic},
};

pub(super) const ABI_PARAM_SIZE: usize = 8;
pub(super) const DATA_HEADER_SIZE: usize = 16;
pub(super) const FUNCTION_HEADER_SIZE: usize = 24;
pub(super) const HEADER_SIZE: usize = 16;
pub(super) const RELOCATION_HEADER_SIZE: usize = 24;
