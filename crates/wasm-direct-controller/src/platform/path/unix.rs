//! The modec Unix canonical walk on core's File Status and Link Read.

use alloc::{collections::VecDeque, string::String, vec, vec::Vec};
use wasm_direct_core::{
    builtins, error::ErrorKind, path::PathBuf, result::Result,
};

use super::Resolved;

// 교시: "브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지 검증해야"
// Keep publication atomic on FUSE volumes without requiring hard links.
pub(crate) fn publish(
    source: &wasm_direct_core::path::Path,
    destination: &wasm_direct_core::path::Path,
) -> Result<()> {
    // SAFETY: core paths own terminated native filenames for this call.
    let result = cfg_select! {
        target_os = "linux" => unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                source.as_ptr(),
                libc::AT_FDCWD,
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        },
        target_os = "macos" => unsafe {
            libc::renamex_np(
                source.as_ptr(),
                destination.as_ptr(),
                libc::RENAME_EXCL,
            )
        },
    };
    if result != 0 {
        return Err(wasm_direct_core::error::Error::last_os_error());
    }
    Ok(())
}

async fn link(path: &PathBuf) -> Result<Option<String>> {
    let mut bytes = vec![0; 256];
    loop {
        // Submit. Reacquire pointers after every output-buffer resize.
        let count = unsafe {
            builtins::fs::read_link_raw(
                path.as_ptr(),
                path.len_with_nul() as u64,
                bytes.as_mut_ptr().cast(),
                bytes.len() as u64,
            )
            .await
        };
        // Complete
        let count = match count {
            Ok(count) => {
                usize::try_from(count).map_err(|_| ErrorKind::InvalidData)?
            }
            Err(error) if *error.kind() == ErrorKind::InvalidInput => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if count > bytes.len() {
            return Err(ErrorKind::InvalidData.into());
        }
        if count < bytes.len() {
            bytes.truncate(count);
            return String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| ErrorKind::InvalidData.into());
        }
        let length =
            bytes.len().checked_mul(2).ok_or(ErrorKind::OutOfMemory)?;
        bytes.resize(length, 0);
    }
}

pub(super) async fn resolve(path: &str, create: bool) -> Result<Resolved> {
    let absolute;
    let path = if path.starts_with('/') {
        path
    } else {
        absolute = crate::platform::absolute_path(path).await?;
        &absolute
    };
    let mut pending: VecDeque<String> = path
        .split('/')
        .filter(|part| !part.is_empty())
        .map(String::from)
        .collect();
    let mut resolved = Vec::<String>::new();
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == "." {
            continue;
        }
        if part == ".." {
            resolved.pop();
            continue;
        }
        let mut candidate = String::from("/");
        for parent in &resolved {
            candidate.push_str(parent);
            candidate.push('/');
        }
        candidate.push_str(&part);
        let candidate = PathBuf::try_from(candidate)?;
        match link(&candidate).await {
            Ok(Some(target)) => {
                links += 1;
                if links > 40 {
                    return Err(ErrorKind::Other.into());
                }
                if target.starts_with('/') {
                    resolved.clear();
                }
                for part in
                    target.split('/').filter(|part| !part.is_empty()).rev()
                {
                    pending.push_front(part.into());
                }
            }
            Ok(None) => {
                // A following dot must not turn "file/.." into a directory.
                if pending
                    .front()
                    .is_some_and(|part| matches!(part.as_str(), "." | ".."))
                    && !builtins::fs::statx(&candidate).await?.is_dir()
                {
                    return Err(ErrorKind::NotADirectory.into());
                }
                resolved.push(part);
            }
            Err(error) if create && *error.kind() == ErrorKind::NotFound => {
                resolved.push(part);
            }
            Err(error) => return Err(error),
        }
    }
    let name = alloc::format!("/{}", resolved.join("/"));
    if !create {
        builtins::fs::statx(&PathBuf::try_from(name.as_str())?).await?;
    }
    Ok(Resolved {
        identity: name.clone(),
        name,
    })
}
