//! File transfers ordered by awaited eDMA completions.
use alloc::vec::Vec;
use wasm_direct_core::{
    builtins,
    fs::{self, File},
    path::PathBuf,
    result::Result,
};

pub async fn read(path: &str) -> Result<Vec<u8>> {
    fs::read(&PathBuf::try_from(path)?).await
}

pub async fn write(path: &str, bytes: &[u8]) -> Result<()> {
    let file = File::create(&PathBuf::try_from(path)?, true).await?;
    let result = async {
        file.write_all(bytes).await?;
        file.flush().await
    }
    .await;
    let closed = file.close().await;
    result?;
    closed
}

pub async fn publish(path: &str, temporary: &str, bytes: &[u8]) -> Result<()> {
    write(temporary, bytes).await?;
    builtins::fs::rename(
        &PathBuf::try_from(temporary)?,
        &PathBuf::try_from(path)?,
    )
    .await
}
