//! The core Windows File Open/Close sequence with final-handle path lookup.
//! Resolve junctions before binding grants; never substitute lexical cleanup
//! for the kernel's file identity. Keep case-sensitive directory names exact.

use alloc::{string::String, vec, vec::Vec};
use core::ptr;

use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{IntoRawFd, RawFd},
    fs::FileOptions,
    path::PathBuf,
    result::Result,
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ACCESS_DENIED, ERROR_BUFFER_OVERFLOW, ERROR_INVALID_DATA,
        GetLastError,
    },
    Storage::FileSystem::{GetFinalPathNameByHandleW, VOLUME_NAME_NT},
};

use super::ResolvedPath;

pub(super) fn components(
    path: &[u8],
) -> impl DoubleEndedIterator<Item = &[u8]> {
    path.split(|byte| matches!(*byte, b'/' | b'\\'))
        .filter(|part| !part.is_empty() && *part != b".")
}

pub(crate) fn scoped(path: &str) -> bool {
    if !crate::process::windows::absolute(path) {
        return false;
    }
    let parts: Vec<_> = components(path.as_bytes()).collect();
    let drive = path.as_bytes().get(1) == Some(&b':');
    if parts.len() <= if drive { 1 } else { 2 } {
        return false;
    }
    parts.iter().enumerate().all(|(index, part)| {
        if drive && index == 0 {
            return part.len() == 2;
        }
        if *part == b".."
            || part.ends_with(b".")
            || part.ends_with(b" ")
            || part
                .iter()
                .any(|byte| *byte < 32 || b":*?\"<>|".contains(byte))
        {
            return false;
        }
        let name = part.split(|byte| *byte == b'.').next().unwrap_or_default();
        ![b"CON".as_slice(), b"PRN", b"AUX", b"NUL"]
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(reserved))
            && !(name.len() == 4
                && (name[..3].eq_ignore_ascii_case(b"COM")
                    || name[..3].eq_ignore_ascii_case(b"LPT"))
                && name[3].is_ascii_digit())
    })
}

// Only the drive designator is case-insensitive. Folding directory names can
// grant a different tree when NTFS case-sensitive directories are enabled.
pub(super) fn contains(root: &[u8], path: &[u8]) -> bool {
    if root.starts_with(b"\\\\") != path.starts_with(b"\\\\") {
        return false;
    }
    let mut path = components(path);
    components(root).enumerate().all(|(index, part)| {
        path.next().is_some_and(|next| {
            part == next
                || (index == 0
                    && part.len() == 2
                    && part[1] == b':'
                    && part.eq_ignore_ascii_case(next))
        })
    })
}

pub(super) async fn canonical(path: &str) -> Result<Option<Vec<u8>>> {
    Ok(resolved(path).await?.map(|path| path.name))
}

pub(super) async fn resolved(path: &str) -> Result<Option<ResolvedPath>> {
    if !scoped(path) {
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
    let result = from_handle(fd, path).and_then(|path| {
        let name = core::str::from_utf8(&path.name)
            .map_err(|_| ErrorKind::InvalidData)?;
        if !scoped(name) {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(Some(path))
    });
    let closed = builtins::pipe::close(fd).await;
    closed?;
    result
}

/// File authorization uses the normalized NT name of the open handle. DOS
/// drive lookup can be denied inside LPAC; the submitted name then remains
/// an I/O address only and must never replace this physical identity.
pub(crate) fn from_handle(fd: RawFd, submitted: &str) -> Result<ResolvedPath> {
    let error = |code| {
        wasm_direct_core::error::error!(
            Other,
            "Windows final file path lookup failed ({code})"
        )
    };
    let identity = final_name(fd, VOLUME_NAME_NT).map_err(error)?;
    let name = match final_name(fd, 0) {
        Ok(path) => {
            if let Some(tail) = path.strip_prefix("\\\\?\\UNC\\") {
                alloc::format!("\\\\{tail}")
            } else {
                path.strip_prefix("\\\\?\\").unwrap_or(&path).into()
            }
        }
        Err(ERROR_ACCESS_DENIED) => submitted.replace('/', "\\"),
        Err(code) => return Err(error(code)),
    };
    Ok(ResolvedPath {
        name: name.into_bytes(),
        identity: identity.into_bytes(),
    })
}

fn final_name(fd: RawFd, flags: u32) -> core::result::Result<String, u32> {
    // edma/windows/iocp.rs::handle: non-stdio RawFd is the unsigned HANDLE.
    let handle = ptr::without_provenance_mut(fd.cast_unsigned() as usize);
    let mut buffer = vec![0u16; 512];
    loop {
        let count = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                flags,
            )
        } as usize;
        if count == 0 {
            return Err(unsafe { GetLastError() });
        }
        if count >= buffer.len() {
            if count > 32768 {
                return Err(ERROR_BUFFER_OVERFLOW);
            }
            buffer.resize(count + 1, 0);
            continue;
        }
        return String::from_utf16(&buffer[..count])
            .map_err(|_| ERROR_INVALID_DATA);
    }
}
