//! The Default Root of the file store of Connected Data Lake on
//! wasm-direct-core eDMA.
#![no_std]

extern crate alloc;

// 교시: "wasm-direct-store, wasm-direct-tls, wasm-direct-webui 도 다 니놈들이
// 만든 것이다. 원칙을 적용하도록 처음부터 다시 작성해라."
pub mod attached_root;
pub mod default_root;
