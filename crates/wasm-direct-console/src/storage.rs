//! Typed rows published through the filesystem's conditional write operation.
use crate::{Document, model::tenant};
use alloc::{
    format,
    string::{String, ToString},
};
use serde::{Serialize, de::DeserializeOwned};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};
use wasm_direct_fs::Filesystem;

pub async fn read<T: DeserializeOwned>(
    fs: Filesystem,
    path: &str,
) -> Result<(Option<T>, Option<String>)> {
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
    // JSON is the YAML 1.2 flow form; the entire row has one CAS object key.
    write_encoded(fs, path, &serde_json::to_vec(value)?, key).await
}

/// Publish an already encoded JSON row without decoding its data plane.
pub async fn write_encoded(
    fs: Filesystem,
    path: &str,
    bytes: &[u8],
    key: Option<&str>,
) -> Result<()> {
    if fs.write_if(path, bytes, key).await?.is_null() {
        bail!(
            AlreadyExists,
            "stored data changed; retry with its current key"
        );
    }
    // 교시: "모든 기능은 즉각적으로, 막힘없이, 무제한의 권한으로,
    // 최고의 성능으로, 최고의 디자인으로 동작해야 한다."
    // write_if publishes the row. Filesystem batches its statistics;
    // publishing those batches is not part of this row's response.
    Ok(())
}

pub async fn load_document(
    fs: Filesystem,
    subject: &str,
) -> Result<(Document, Option<String>)> {
    let (document, key) = read::<Document>(
        fs,
        &format!("users/{}/polylogy.yaml", tenant(subject)),
    )
    .await?;
    let mut document = document.unwrap_or_else(|| Document {
        owner: subject.to_string(),
        ..Document::default()
    });
    document.validate(subject)?;
    Ok((document, key))
}

pub async fn save_document(
    fs: Filesystem,
    document: &mut Document,
    key: Option<&str>,
) -> Result<()> {
    document.validate(&document.owner.clone())?;
    document.revision = document.revision.saturating_add(1);
    write(
        fs,
        &format!("users/{}/polylogy.yaml", tenant(&document.owner)),
        document,
        key,
    )
    .await
}
