//! Every constant this crate defines.

/// The record a work allocates guest memory through.
pub(crate) const ALLOC: &str = "wasm-direct::alloc::alloc";

/// The record a work releases guest memory through.
pub(crate) const DEALLOC: &str = "wasm-direct::alloc::dealloc";

/// The vertex the host machine stands on where the polylogy graph names zero
/// free machine vertices.
pub(crate) const HOME: &str = "host";
