//! Model-agnostic serving front for plain PolyASM guests.
//!
//! A guest emitted from any autoregressive model links this library and
//! answers the OpenAI routes through [`step::serve`]. Everything the front
//! knows about a model comes from data: the deployment record, the
//! checkpoint's `tokenizer.json`, `tokenizer_config.json`, chat template,
//! `config.json` and `generation_config.json`, all read through
//! wasm-direct-fs, and the model's own [`step::Step`] (logits of the last
//! position and the positions its state holds).
#![no_std]

extern crate alloc;

pub mod openai;
pub mod regex;
pub mod sampler;
pub mod step;
pub mod template;
pub mod tokenizer;
pub mod unicode;

use alloc::string::String;

/// A refusal the client sees: HTTP status, OpenAI error type and message.
#[derive(Clone, Debug)]
pub struct Fault {
    pub status: u16,
    pub kind: &'static str,
    pub message: String,
}

impl Fault {
    pub fn new(status: u16, kind: &'static str, message: impl Into<String>) -> Self {
        Self { status, kind, message: message.into() }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, "invalid_request_error", message)
    }

    pub fn server(message: impl Into<String>) -> Self {
        Self::new(500, "server_error", message)
    }
}

impl From<wasm_direct_core::error::Error> for Fault {
    fn from(error: wasm_direct_core::error::Error) -> Self {
        Self::server(alloc::format!("{:?}", error.kind()))
    }
}
