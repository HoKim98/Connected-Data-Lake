//! Stored files through wasm-direct-fs: the root a request names, and the
//! payloads the store medium carries.

use alloc::{string::String, vec::Vec};

use wasm_direct_core::result::Result;
use wasm_direct_fs::Filesystem;

/// Opens the wasm-direct-fs root of one request; the root name lives as
/// long as the work, the lifetime wasm-direct-fs names it for.
pub fn open(root: &str) -> Filesystem {
    Filesystem::new(String::from(root).leak())
}

/// Carries `framed` over the store medium and answers the bytes the
/// receiver reads back: the sender writes the file `name` of `files` and the
/// receiver reads it.
pub async fn carry(
    files: Filesystem,
    name: &str,
    framed: &[u8],
) -> Result<Vec<u8>> {
    files.write(name, framed).await?;
    files.read(name).await
}
