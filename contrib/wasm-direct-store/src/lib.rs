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

use wasm_direct_core::{error::bail, result::Result};
pub use wasm_direct_fs::{ContentKey, Filesystem, hex};

pub use crate::{lock::Lock, store::Store, volume::Volume};

/// Returns the SHA-256 of the exact bytes as lowercase hex.
pub fn sha256(bytes: &[u8]) -> String {
    hex(&ContentKey::of(bytes))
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
        bail!(
            InvalidInput,
            "a key requires 1 to 160 bytes of `[A-Za-z0-9_.-]` other than `.`, `..` and `.index`"
        );
    }
    Ok(())
}
