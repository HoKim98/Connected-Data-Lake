//! The queue of the root owner.

/// The outcomes the pipe of the root owner holds at once, one for each
/// subsystem owner and room beside them (the worker pipe of wasm-direct-core
/// `thread::pool` holds 64 signals).
pub(super) const QUEUE: i32 = 64;
