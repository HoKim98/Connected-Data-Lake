use alloc::{format, string::String};

use serde::{Serialize, de::DeserializeOwned};
use wasm_direct_core::{
    error::{Error, ErrorKind, bail},
    result::Result,
};
use wasm_direct_fs::Filesystem;

#[cfg(windows)]
mod access;

pub fn owner_root(subject: &str) -> Result<String> {
    if subject.is_empty() {
        bail!(InvalidInput, "journal owner is required");
    }
    Ok(format!(
        "users/{}/modec",
        crate::request::digest(subject.as_bytes())
    ))
}

pub async fn read<T: DeserializeOwned>(
    fs: Filesystem,
    path: &str,
) -> Result<(Option<T>, Option<String>)> {
    #[cfg(windows)]
    let access = access::record(fs, path).await;
    #[cfg(windows)]
    let _access = access.lock().await;

    // Read
    match fs.read_keyed(path).await {
        Ok((bytes, key)) => {
            Ok((Some(serde_json::from_slice(&bytes)?), Some(key)))
        }
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok((None, None)),
        Err(error) => Err(error),
    }
}

pub async fn write<T: Serialize>(
    fs: Filesystem,
    path: &str,
    value: &T,
    key: Option<&str>,
) -> Result<()> {
    // Encode
    let bytes = serde_json::to_vec(value)?;

    #[cfg(windows)]
    let access = access::record(fs, path).await;
    #[cfg(windows)]
    let _access = access.lock().await;

    // Publish
    if fs.write_if(path, &bytes, key).await?.is_null() {
        bail!(AlreadyExists, "record changed during publication");
    }
    fs.flush().await
}

pub fn retry(error: &Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::AlreadyExists
            | ErrorKind::ResourceBusy
            | ErrorKind::WouldBlock
    )
}
