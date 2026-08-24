#![no_std]

use byte_unit::Byte;
use serde::{Serialize, Serializer};
use wasm_direct_core::{epipe::Node, path::PathBuf, primitive::U64Primitive};

fn serialize_chunk_size<S>(
    value: &usize,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    Byte::from_u64(value.to_u64()).serialize(serializer)
}

/// A legacy file source configuration backed by the core static element.
#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct FileSrc {
    pub path: PathBuf,

    #[serde(serialize_with = "serialize_chunk_size")]
    pub chunk_size: usize,
}

impl Node for FileSrc {
    type Builder = wasm_direct_core::epipe::builtins::FileSrcBuilder;
}
