//! Every constant this crate defines.

/// Bytes of one block.
pub const BLOCK: usize = 4096;

/// Bytes of one request header.
pub const HEADER: usize = 24;

/// Largest message: a header and sixteen blocks.
pub const MAX_MESSAGE: usize = HEADER + 16 * BLOCK;
