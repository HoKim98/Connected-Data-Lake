#![no_std]

use serde::Serialize;
use wasm_direct_core::epipe::Node;

/// A legacy SHA-256 stream node backed by the core static element.
#[derive(Serialize)]
pub struct Sha256Sum {}

impl Node for Sha256Sum {
    type Builder = wasm_direct_core::epipe::builtins::Sha256SumBuilder;

    const FINISH_AFTER_EOF_OUTPUT: bool = true;
}
