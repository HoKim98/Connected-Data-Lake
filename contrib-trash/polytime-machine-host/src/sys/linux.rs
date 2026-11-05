//! What the Linux kernel answers, and nothing that reads a row or a chip.
//!
//! This module calls the kernel: it reserves, commits, protects and releases
//! the virtual memory a guest runs in, and lays out the load segments of a
//! standalone executable. Every number those calls are spelled with (the call
//! numbers, the flag words of an `mmap`, the protection bits a page carries)
//! is read off the kernel's own headers and stands in [`crate::consts`] under
//! `sys::linux`, beside the numbers of the instruction sets and apart from
//! them.

pub(crate) mod executable;
pub(crate) mod syscall;
pub mod virtual_memory;

use wasm_direct_core::error::Error;

/// A Linux host operation result.
pub(crate) type Result<T> = ::core::result::Result<T, Error>;
