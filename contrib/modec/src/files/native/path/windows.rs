//! policy/windows.rs::canonical, without sandbox-name restrictions.
//! File addresses are confined by their final handle path after resolution.

use alloc::{string::String, vec::Vec};

use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, IntoRawFd},
    fs::{File, FileMetadata, FileOptions},
    path::PathBuf,
    result::Result,
};

use crate::policy::{ResolvedPath, path::from_handle};

pub(super) async fn resolve(path: &str) -> Result<Option<ResolvedPath>> {
    if !crate::process::windows::absolute(path) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let file = match builtins::fs::open_file(
        &PathBuf::try_from(path)?,
        FileOptions::default().read_only(),
    )
    .await
    {
        Ok(file) => file,
        Err(_) => return Ok(None),
    };
    let fd = file.into_raw_fd();
    let result = from_handle(fd, path).map(Some);
    let closed = builtins::pipe::close(fd).await;
    closed?;
    result
}

/// wasm-direct-core::fs::read, retaining the opened file for both scope
/// validation and data transfer. A junction cannot change the checked file
/// between final-path lookup and a second open for reading.
pub(super) async fn read(
    root: &str,
    name: &str,
) -> anyhow::Result<(String, FileMetadata, Vec<u8>)> {
    anyhow::ensure!(
        crate::process::windows::absolute(name),
        "File path must be absolute"
    );
    let options = FileOptions::default().read_only();
    let file = File::open(&PathBuf::try_from(name)?, options).await?;
    let result = async {
        let resolved = from_handle(file.as_raw_fd(), name)?;
        let identity = String::from_utf8(resolved.identity)?;
        anyhow::ensure!(
            super::contains(root, &identity),
            "Filesystem address escaped the explicitly mounted root"
        );
        let bytes = if file.metadata.is_file() {
            file.read().await?
        } else {
            Vec::new()
        };
        Ok((identity, file.metadata, bytes))
    }
    .await;
    file.close().await?;
    result
}
