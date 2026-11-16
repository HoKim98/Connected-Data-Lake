//! Native filesystem names and identities on the host's existing file engine.

use alloc::string::String;
#[cfg(unix)]
use wasm_direct_core::error::bail;
use wasm_direct_core::{error::ErrorKind, path::PathBuf, result::Result};

cfg_select! {
    unix => {
        mod unix;
        pub(crate) use unix::publish;
        use unix::resolve;
    }
    windows => {
        mod windows;
        use windows::resolve;
        pub(crate) use windows::{publish, reparse};
    }
}

struct Resolved {
    name: String,
    #[cfg(unix)]
    identity: String,
}

#[cfg(unix)]
fn components(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(|ch| {
            ch == '/'
                || cfg_select! {
                    windows => ch == '\\',
                    _ => false,
                }
        })
        .filter(|part| !part.is_empty())
}

#[cfg(unix)]
pub(crate) fn contains(root: &str, path: &str) -> bool {
    let mut path = components(path);
    components(root).all(|part| path.next() == Some(part))
}

pub(crate) struct Scoped {
    /// Preserve the entry name for rename and unlink, including symlinks.
    pub entry: PathBuf,
    /// The followed name is used by callers that explicitly read the target.
    pub target: PathBuf,
}

/// Resolve both the named entry and its native target for this operation.
pub(crate) async fn within(
    root: &PathBuf,
    relative: &str,
    create: bool,
) -> Result<Scoped> {
    if relative.contains(['\0', '\\', ':'])
        || relative.starts_with('/')
        || relative.split('/').any(|part| matches!(part, "." | ".."))
    {
        return Err(ErrorKind::InvalidInput.into());
    }
    let root = resolve(root, false).await?;
    let root_path = PathBuf::try_from(root.name)?;
    if relative.is_empty() {
        return Ok(Scoped {
            entry: root_path.clone(),
            target: root_path,
        });
    }
    let entry = cfg_select! {
        unix => root_path.join(relative),
        windows => PathBuf::try_from(alloc::format!(
            "{}\\{}",
            root_path.trim_end_matches(['/', '\\']),
            relative.replace('/', "\\"),
        ))?,
    };
    let target = resolve(&entry, create).await?;
    // 교시: "컨트롤러는 무제한의 권한을 가지고 있어야 하므로"
    // Windows follows the host's junctions and links across volume roots.
    #[cfg(unix)]
    if !contains(&root.identity, &target.identity) {
        bail!(PermissionDenied, "file path escapes its location");
    }
    Ok(Scoped {
        entry,
        target: PathBuf::try_from(target.name)?,
    })
}
