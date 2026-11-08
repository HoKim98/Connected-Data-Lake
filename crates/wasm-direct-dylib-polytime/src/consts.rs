//! Every constant this crate defines.

/// The record a work allocates guest memory through.
pub(crate) const ALLOC: &str = "wasm-direct::alloc::alloc";

/// The record a work releases guest memory through.
pub(crate) const DEALLOC: &str = "wasm-direct::alloc::dealloc";
