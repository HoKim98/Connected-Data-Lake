//! The original sorted source fingerprint, using core Directory and File works.
//! files/native.rs supplies the owned directory stream and recursive walk.

use alloc::{boxed::Box, string::String, vec::Vec};

use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use wasm_direct_core::{builtins, fs, futures::StreamExt, path::PathBuf};

async fn walk(path: &[u8], hash: &mut Sha256) -> Result<()> {
    let root = PathBuf::try_from(path)?;
    let mut stream = builtins::fs_stream::listdir(&root).await?;
    let mut entries = Vec::new();
    while let Some(entry) = stream.next().await {
        let entry = entry?;
        let name = entry.name()?.to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        ensure!(
            !entry.is_symlink(),
            "Source symlinks are outside the learning write scope"
        );
        let mut child = path.to_vec();
        if !child.ends_with(b"/")
            && !cfg_select! {
                windows => child.ends_with(b"\\"),
                _ => false,
            }
        {
            child.push(cfg_select! {
                windows => b'\\',
                _ => b'/',
            });
        }
        child.extend_from_slice(name);
        entries.push((child, entry.is_dir()));
    }
    drop(stream);
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    for (path, directory) in entries {
        hash.update(&path);
        if directory {
            Box::pin(walk(&path, hash)).await?;
        } else {
            hash.update(fs::read(&PathBuf::try_from(path)?).await?);
        }
    }
    Ok(())
}

pub async fn read(path: &str) -> Result<String> {
    let mut hash = Sha256::new();
    walk(path.as_bytes(), &mut hash).await?;
    Ok(wasm_direct_fs::hex(&hash.finalize()))
}
