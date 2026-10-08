//! Checkpoint containers and checked tensor payloads. Numeric conversion and
//! inference live in `wasm_direct_core::math`; every parser is this crate's
//! own.
#![no_std]

pub mod bpe;
pub mod chat;
pub mod consts;
pub mod encode;
mod external;
pub mod gguf;
pub mod index;
pub mod json;
pub mod layer;
pub mod merges;
pub mod onnx;
pub mod payload;
pub mod pretoken;
mod protobuf;
pub mod qwen3;
pub mod safetensors;
pub mod source;
pub mod token;
pub mod unicode;
pub mod vocabulary;

/// Fills an empty slot with `value`, and answers `None` where the slot
/// already holds one, so a field a document spells twice stops the parse.
pub(crate) fn once<T>(slot: &mut Option<T>, value: T) -> Option<()> {
    slot.is_none().then(|| *slot = Some(value))
}
