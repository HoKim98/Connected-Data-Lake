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

mod consts;
pub mod openai;
pub mod regex;
pub mod sampler;
pub mod step;
pub mod template;
pub mod tokenizer;
pub mod unicode;

use alloc::string::String;

/// An error the client sees: HTTP status, OpenAI error type and message.
#[derive(Clone, Debug)]
pub struct Fault {
    /// The HTTP status.
    pub status: u16,
    /// The OpenAI error type.
    pub kind: &'static str,
    /// The human-readable message.
    pub message: String,
}

impl Fault {
    /// An error with `status`, `kind` and `message`.
    pub fn new(
        status: u16,
        kind: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            kind,
            message: message.into(),
        }
    }

    /// An `invalid_request_error` with status 400.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, "invalid_request_error", message)
    }

    /// A `server_error` with status 500.
    pub fn server(message: impl Into<String>) -> Self {
        Self::new(500, "server_error", message)
    }
}

impl From<wasm_direct_core::error::Error> for Fault {
    fn from(error: wasm_direct_core::error::Error) -> Self {
        Self::server(alloc::format!("{:?}", error.kind()))
    }
}
