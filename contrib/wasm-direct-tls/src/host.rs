//! Whole reads of host files: the resolver configuration and the trust
//! bundle.

use alloc::vec::Vec;

use wasm_direct_core::{fs, path::PathBuf, result::Result};

/// Reads a whole host file.
pub(crate) async fn read(path: &str) -> Result<Vec<u8>> {
    fs::read(&PathBuf::try_from(path)?).await
}
