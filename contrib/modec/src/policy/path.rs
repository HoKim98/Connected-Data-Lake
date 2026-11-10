//! Unix process paths, using the existing eDMA File Status and Link Read.

use alloc::{collections::VecDeque, ffi::CString, vec, vec::Vec};

use wasm_direct_core::{builtins, error::ErrorKind, result::Result};

pub(super) fn components(
    path: &[u8],
) -> impl DoubleEndedIterator<Item = &[u8]> {
    path.split(|byte| *byte == b'/')
        .filter(|part| !part.is_empty() && *part != b".")
}

// Match the component-based Path::starts_with checks in the original policy.
// Parent components stay in place until the filesystem resolves the path.
pub(super) fn contains(root: &[u8], path: &[u8]) -> bool {
    if root.starts_with(b"/") != path.starts_with(b"/") {
        return false;
    }
    let mut path = components(path);
    components(root).all(|part| path.next() == Some(part))
}

// wasm-direct-core/src/builtins/fs.rs::read_link, with the pointers acquired
// again after every resize. Keep byte paths, including non-UTF-8 link targets.
async fn read_link(path: &[u8]) -> Result<Option<Vec<u8>>> {
    let path = CString::new(path)?;
    let mut bytes = vec![0; 256];
    loop {
        // Submit. Both regions remain alive until this request completes.
        let read = unsafe {
            builtins::fs::read_link_raw(
                path.as_ptr(),
                path.as_bytes_with_nul().len() as u64,
                bytes.as_mut_ptr().cast(),
                bytes.len() as u64,
            )
            .await
        };

        // Complete
        let read = match read {
            Ok(read) => {
                usize::try_from(read).map_err(|_| ErrorKind::InvalidData)?
            }
            Err(error) if *error.kind() == ErrorKind::InvalidInput => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if read > bytes.len() {
            return Err(ErrorKind::InvalidData.into());
        }
        if read < bytes.len() {
            bytes.truncate(read);
            return Ok(Some(bytes));
        }
        let length =
            bytes.len().checked_mul(2).ok_or(ErrorKind::OutOfMemory)?;
        bytes.resize(length, 0);
    }
}

/// The original policy checks Path::exists before canonicalize. Missing,
/// inaccessible and dangling paths keep that same absence result. Errors
/// during an existing path's resolution are returned to the caller.
pub(super) async fn canonical(path: &str) -> Result<Option<Vec<u8>>> {
    let Ok(encoded) = CString::new(path) else {
        // Path::exists also reports an invalid kernel path as absent.
        return Ok(None);
    };
    // SAFETY: The zero-terminated path remains alive through completion.
    let status = unsafe {
        builtins::fs::statx_raw(
            encoded.as_ptr(),
            encoded.as_bytes_with_nul().len() as u64,
        )
        .await
    };
    if status.is_err() {
        return Ok(None);
    }
    if !path.starts_with('/') {
        return Err(ErrorKind::InvalidInput.into());
    }
    let mut pending: VecDeque<Vec<u8>> =
        components(path.as_bytes()).map(Vec::from).collect();
    let mut resolved = Vec::<Vec<u8>>::new();
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == b".." {
            resolved.pop();
            continue;
        }
        let mut candidate = vec![b'/'];
        for parent in &resolved {
            candidate.extend_from_slice(parent);
            candidate.push(b'/');
        }
        candidate.extend_from_slice(&part);
        match read_link(&candidate).await? {
            None => resolved.push(part),
            Some(target) => {
                links += 1;
                if links > 40 {
                    return Err(ErrorKind::Other.into());
                }
                if target.starts_with(b"/") {
                    resolved.clear();
                }
                for part in components(&target).rev() {
                    pending.push_front(part.to_vec());
                }
            }
        }
    }
    let mut result = vec![b'/'];
    for (index, part) in resolved.iter().enumerate() {
        if index > 0 {
            result.push(b'/');
        }
        result.extend_from_slice(part);
    }
    Ok(Some(result))
}
