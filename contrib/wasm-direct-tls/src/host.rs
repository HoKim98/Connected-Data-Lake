//! Whole reads of host files: the resolver configuration and the trust
//! bundle.

use alloc::vec::Vec;

use wasm_direct_core::{
    builtins,
    fd::IntoRawFd,
    fs::FileOptions,
    path::PathBuf,
    result::Result,
};

/// The bytes one host read moves at most.
const CHUNK: u64 = 1 << 16;

/// Reads a whole host file: a `pread` loop whose offset follows the bytes
/// read so far and ends on the first empty read.
pub(crate) async fn read(path: &str) -> Result<Vec<u8>> {
    let path = PathBuf::try_from(path)?;
    let fd = builtins::fs::open_file(&path, FileOptions::default().read_only())
        .await?
        .into_raw_fd();
    let read = async {
        let mut bytes = Vec::new();
        loop {
            let offset = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
            if builtins::pipe::pread(fd, offset, &mut bytes, CHUNK, false).await? == 0 {
                return Ok::<_, wasm_direct_core::error::Error>(bytes);
            }
        }
    }
    .await;
    let closed = builtins::pipe::close(fd).await;
    let bytes = read?;
    closed?;
    Ok(bytes)
}
