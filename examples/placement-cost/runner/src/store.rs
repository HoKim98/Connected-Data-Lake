//! The wasm-direct-fs root of one run and the fresh directory its store
//! medium writes into.

use std::path::{self, Path};

use wasm_direct_core::{error::error, result::Result};

use crate::consts::DIRECTORY_LABEL;

/// Makes the root `path` and answers it as an absolute path, the form a
/// guest in another working directory reads.
pub(crate) fn root(path: &Path) -> Result<String> {
    let path = path::absolute(path)?;
    std::fs::create_dir_all(&path)?;
    path.into_os_string()
        .into_string()
        .map_err(|_| error!(InvalidInput, "the root path is UTF-8 text"))
}

/// Answers the directory of this run under the root, named after the
/// process.
pub(crate) fn directory() -> String {
    format!("{DIRECTORY_LABEL}-{}", std::process::id())
}
