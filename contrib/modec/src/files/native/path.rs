//! Canonical identities and component containment from modec's policy paths.

use alloc::{format, string::String, vec::Vec};

use anyhow::{Result, ensure};
use wasm_direct_core::fs;
#[cfg(not(windows))]
use wasm_direct_core::{builtins, path::PathBuf};

#[cfg(windows)]
mod windows;

pub(super) async fn canonical(path: &str) -> Result<String> {
    cfg_select! {
        windows => {
            let resolved = windows::resolve(path)
                .await?
                .ok_or_else(|| anyhow::anyhow!("Filesystem path is absent"))?;
            Ok(String::from_utf8(resolved.name)?)
        }
        _ => crate::policy::canonical_file(path).await,
    }
}

/// The caller has already resolved this root's I/O name. Windows additionally
/// compares its normalized NT identity, independent of DOS drive visibility.
pub(super) async fn identity(canonical: &str) -> Result<String> {
    cfg_select! {
        windows => {
            let resolved = windows::resolve(canonical)
                .await?
                .ok_or_else(|| anyhow::anyhow!("Filesystem path is absent"))?;
            Ok(String::from_utf8(resolved.identity)?)
        }
        _ => Ok(canonical.into()),
    }
}

pub(super) async fn read(
    root: &str,
    file: &str,
) -> Result<(String, fs::FileMetadata, Vec<u8>)> {
    cfg_select! {
        windows => windows::read(root, file).await,
        _ => {
            let canonical = canonical(file).await?;
            ensure!(
                contains(root, &canonical),
                "Filesystem address escaped the explicitly mounted root"
            );
            let name = PathBuf::try_from(canonical.as_str())?;
            let metadata = builtins::fs::statx(&name).await?;
            let bytes = if metadata.is_file() {
                fs::read(&name).await?
            } else {
                Vec::new()
            };
            Ok((canonical, metadata, bytes))
        }
    }
}

fn components(path: &str) -> impl Iterator<Item = &str> {
    path.split(|character| {
        character == '/'
            || cfg_select! {
                windows => character == '\\',
                _ => false,
            }
    })
    .filter(|part| !part.is_empty() && *part != ".")
}

#[cfg_attr(not(windows), allow(unused_variables))]
pub(super) fn contains(root: &str, path: &str) -> bool {
    if root.starts_with('/') != path.starts_with('/')
        || cfg_select! {
            windows => root.starts_with("\\\\") != path.starts_with("\\\\"),
            _ => false,
        }
    {
        return false;
    }
    let mut path = components(path);
    components(root).enumerate().all(|(index, part)| {
        path.next().is_some_and(|next| {
            part == next
                || cfg_select! {
                    windows => {
                        index == 0
                            && part.len() == 2
                            && part.ends_with(':')
                            && part.eq_ignore_ascii_case(next)
                    }
                    _ => false,
                }
        })
    })
}

pub(super) fn join(root: &str, name: &str) -> Result<String> {
    ensure!(
        !root.contains('\0') && !name.contains('\0'),
        "File path contains a delimiter"
    );
    cfg_select! {
        windows => {
            if crate::process::windows::absolute(name) {
                return Ok(name.into());
            }
            if name.starts_with(['/', '\\']) {
                let bytes = root.as_bytes();
                ensure!(
                    bytes.get(1) == Some(&b':'),
                    "Rooted file address requires a drive"
                );
                return Ok(format!("{}{name}", &root[..2]));
            }
            // A drive-relative address retains that drive; it cannot acquire a
            // different drive's working directory through this scoped
            // operation.
            if name.as_bytes().get(1) == Some(&b':') {
                ensure!(
                    root.get(..2).is_some_and(
                        |drive| drive.eq_ignore_ascii_case(&name[..2])
                    ),
                    "File address escaped the explicitly mounted root"
                );
                return join(root, &name[2..]);
            }
        }
        _ => {
            if name.starts_with('/') {
                return Ok(name.into());
            }
        }
    }
    if root.is_empty() {
        return Ok(name.into());
    }
    let delimiter = cfg_select! {
        windows => '\\',
        _ => '/',
    };
    Ok(if root.ends_with(delimiter) {
        format!("{root}{name}")
    } else {
        format!("{root}{delimiter}{name}")
    })
}
