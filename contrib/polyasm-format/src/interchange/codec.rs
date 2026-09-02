//! Canonical interchange section reader and writer.

mod reader;
mod writer;

pub use self::{
    reader::{decode, decode_atomic},
    writer::{encode, encode_atomic},
};
pub(super) use crate::consts::{
    ABI_PARAM_SIZE, DATA_HEADER_SIZE, FUNCTION_HEADER_SIZE,
    INTERCHANGE_HEADER_SIZE, RELOCATION_HEADER_SIZE,
};
