//! Records, leases and host mirrors on the content-addressed [`Filesystem`].
//!
//! A [`Volume`] pairs one Filesystem with the host data path its root stands
//! for: paths under that data path name Filesystem files directly, and every
//! other path mirrors a host file (reads import it first, writes export it
//! afterwards). [`Store`] keeps one revisioned JSON record per file at
//! `collections/<collection>/<id>`, and [`Lock`] serializes one read,
//! compare and publish sequence across instances with a lease file under
//! `locks/`.
//!
//! Every host operation goes through `wasm-direct-core`; the same source
//! builds for PolyASM guests and, with `std`, for the host.
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod consts;
mod lock;
mod store;
mod volume;

use alloc::string::String;
use core::fmt::Write;

use sha2::{Digest, Sha256};
use wasm_direct_core::{error::bail, result::Result};
pub use wasm_direct_fs::Filesystem;

pub use crate::{lock::Lock, store::Store, volume::Volume};

/// Writes bytes as lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Returns the SHA-256 of the exact bytes as lowercase hex.
pub fn sha256(bytes: &[u8]) -> String {
    hex(Sha256::digest(bytes).as_slice())
}

/// The SHA-256 of bytes fed in pieces, as the same lowercase hex as
/// [`sha256`] over their concatenation.
#[derive(Clone, Default)]
pub struct ContentSum {
    state: Sha256,
}

impl ContentSum {
    /// An empty running sum.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds the next piece.
    pub fn update(&mut self, bytes: &[u8]) {
        self.state.update(bytes);
    }

    /// The lowercase hex of the sum over every piece fed.
    pub fn finish(self) -> String {
        hex(self.state.finalize().as_slice())
    }
}

/// Accepts one collection or record key: 1 to 160 bytes of ASCII letters,
/// digits, `_`, `-` and `.`, other than `.`, `..` and `.index`.
pub fn check_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.len() > 160
        || key == "."
        || key == ".."
        || key == ".index"
        || !key.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
        })
    {
        bail!(InvalidInput, "invalid collection or record key");
    }
    Ok(())
}
