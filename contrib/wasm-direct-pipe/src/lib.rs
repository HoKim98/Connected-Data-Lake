#![no_std]

pub use wasm_direct_core::epipe::{Node, NodeInstance};

/// Common legacy stream imports.
pub mod prelude {
    pub use bytes::Bytes;
    pub use wasm_direct_core::{epipe::Node, futures::Stream};
}
