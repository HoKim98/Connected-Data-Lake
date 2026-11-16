//! Native metadata opens resolve Windows names and creation paths.
//! Missing creation paths are resolved through junctions and symbolic links.

use alloc::{collections::VecDeque, format, string::String, vec, vec::Vec};
use core::{mem, ptr};
use wasm_direct_core::{
    error::{Error, ErrorKind},
    fd::{AsRawFd, FromRawFd, OwnedFd},
    result::Result,
};
use windows_sys::Win32::{
    Foundation::*,
    Storage::FileSystem::*,
    System::{IO::DeviceIoControl, Ioctl::FSCTL_GET_REPARSE_POINT},
};

use super::Resolved;
mod consts;
use consts::*;

fn failure(code: u32) -> Error {
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => {
            ErrorKind::NotFound.into()
        }
        ERROR_ACCESS_DENIED => ErrorKind::PermissionDenied.into(),
        ERROR_DIRECTORY => ErrorKind::NotADirectory.into(),
        ERROR_INVALID_NAME | ERROR_BAD_PATHNAME => {
            ErrorKind::InvalidFilename.into()
        }
        _ => Error::from_raw_os_error(code as i32),
    }
}

fn handle(file: &OwnedFd) -> HANDLE {
    ptr::without_provenance_mut(file.as_raw_fd().cast_unsigned() as usize)
}

fn open(path: &str, follow: bool) -> Result<OwnedFd> {
    if path.contains('\0') {
        return Err(ErrorKind::InvalidInput.into());
    }
    let path = path
        .replace('/', "\\")
        .encode_utf16()
        .chain([0])
        .collect::<Vec<_>>();
    // Match core's statx access and sharing. Path lookup needs no file data
    // access; requesting GENERIC_READ here would reject traversable folders.
    let file = unsafe {
        CreateFileW(
            path.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS
                | if follow {
                    0
                } else {
                    FILE_FLAG_OPEN_REPARSE_POINT
                },
            ptr::null_mut(),
        )
    };
    if file == INVALID_HANDLE_VALUE {
        return Err(failure(unsafe { GetLastError() }));
    }
    // SAFETY: transfer the newly opened metadata handle to core's owner.
    let owned = i32::try_from(file.addr())
        .map_err(|_| ErrorKind::InvalidInput.into())
        .and_then(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
    match owned {
        Ok(file) => Ok(file),
        Err(error) => {
            unsafe { CloseHandle(file) };
            Err(error)
        }
    }
}

fn final_name(file: &OwnedFd, flags: u32) -> core::result::Result<String, u32> {
    let mut buffer = vec![0u16; NAME_UNITS];
    loop {
        let count = unsafe {
            GetFinalPathNameByHandleW(
                handle(file),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                flags,
            )
        } as usize;
        if count == 0 {
            return Err(unsafe { GetLastError() });
        }
        if count >= buffer.len() {
            if count > MAX_NAME_UNITS {
                return Err(ERROR_BUFFER_OVERFLOW);
            }
            buffer.resize(count + 1, 0);
            continue;
        }
        return String::from_utf16(&buffer[..count])
            .map_err(|_| ERROR_INVALID_DATA);
    }
}

fn io_name(name: &str) -> String {
    if let Some(tail) = name.strip_prefix("\\\\?\\UNC\\") {
        format!("\\\\{tail}")
    } else if let Some(tail) = name.strip_prefix("\\\\?\\")
        && tail.as_bytes().get(1) == Some(&b':')
    {
        tail.into()
    } else {
        name.into()
    }
}

// 교시: "브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지 검증해야"
// Publish the staged file without a hard link or replacing an existing name.
pub(crate) fn publish(
    source: &wasm_direct_core::path::Path,
    destination: &wasm_direct_core::path::Path,
) -> Result<()> {
    let wide = |path: &str| {
        path.replace('/', "\\")
            .encode_utf16()
            .chain([0])
            .collect::<Vec<_>>()
    };
    let source = wide(source);
    let destination = wide(destination);
    // SAFETY: both terminated names remain live through the native rename.
    if unsafe { MoveFileExW(source.as_ptr(), destination.as_ptr(), 0) } == 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

async fn existing(path: &str) -> Result<(Resolved, bool)> {
    let file = open(path, true)?;
    let result = (|| {
        let name = match final_name(&file, 0) {
            Ok(name) => io_name(&name),
            // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
            // WinFsp can publish a drive without Mount Manager. Retain its
            // opened drive path when no DOS volume name was published.
            Err(ERROR_PATH_NOT_FOUND | ERROR_UNRECOGNIZED_VOLUME) => {
                path.replace('/', "\\")
            }
            // The opened name remains an address to the same native handle.
            Err(ERROR_ACCESS_DENIED) => path.replace('/', "\\"),
            Err(code) => return Err(failure(code)),
        };
        let mut metadata =
            mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
        if unsafe {
            GetFileInformationByHandle(handle(&file), metadata.as_mut_ptr())
        } == 0
        {
            return Err(failure(unsafe { GetLastError() }));
        }
        let directory = unsafe { metadata.assume_init_ref() }.dwFileAttributes
            & FILE_ATTRIBUTE_DIRECTORY
            != 0;
        Ok((Resolved { name }, directory))
    })();
    let closed = file.close().await;
    let result = result?;
    closed?;
    Ok(result)
}

// FSCTL_GET_REPARSE_POINT uses the same bounded record as mount/windows.rs.
struct Link {
    name: String,
    relative: bool,
}

fn target(bytes: &[u8]) -> Result<Link> {
    if bytes.len() < HEADER_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    let tag = u32::from_le_bytes(bytes[..TAG_BYTES].try_into().unwrap());
    let start = match tag {
        MOUNT_POINT => MOUNT_NAME_DATA,
        SYMBOLIC_LINK => SYMBOLIC_NAME_DATA,
        _ => return Err(ErrorKind::InvalidData.into()),
    };
    let data = usize::from(u16::from_le_bytes(
        bytes[DATA_LENGTH..DATA_LENGTH + UTF16_BYTES]
            .try_into()
            .unwrap(),
    ));
    if data + HEADER_BYTES > bytes.len() || data + HEADER_BYTES < start {
        return Err(ErrorKind::InvalidData.into());
    }
    let flags = if start == SYMBOLIC_NAME_DATA {
        u32::from_le_bytes(
            bytes[FLAGS_OFFSET..SYMBOLIC_NAME_DATA].try_into().unwrap(),
        )
    } else {
        0
    };
    if flags & !RELATIVE != 0 {
        return Err(ErrorKind::InvalidData.into());
    }
    let offset = usize::from(u16::from_le_bytes(
        bytes[NAME_OFFSET..NAME_OFFSET + UTF16_BYTES]
            .try_into()
            .unwrap(),
    ));
    let length = usize::from(u16::from_le_bytes(
        bytes[NAME_LENGTH..NAME_LENGTH + UTF16_BYTES]
            .try_into()
            .unwrap(),
    ));
    if offset % UTF16_BYTES != 0
        || length == 0
        || length % UTF16_BYTES != 0
        || start + offset + length > data + HEADER_BYTES
    {
        return Err(ErrorKind::InvalidData.into());
    }
    let units = bytes[start + offset..start + offset + length]
        .chunks_exact(UTF16_BYTES)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    let name =
        String::from_utf16(&units).map_err(|_| ErrorKind::InvalidData)?;
    let relative = flags & RELATIVE != 0;
    let name = if relative {
        name
    } else if let Some(tail) = name.strip_prefix("\\??\\UNC\\") {
        format!("\\\\{tail}")
    } else if let Some(tail) = name.strip_prefix("\\??\\") {
        io_name(&format!("\\\\?\\{tail}"))
    } else if name.starts_with('\\') && !name.starts_with("\\\\") {
        format!("\\\\?\\GLOBALROOT{name}")
    } else {
        name
    };
    Ok(Link { name, relative })
}

// 교시: "파일시스템과 파일 목록의 접근 실패를 해결하라."
// Carry the native link record through the filesystem submission queue.
pub(crate) async fn reparse(path: &str) -> Result<Vec<u8>> {
    let file = open(path, false)?;
    let mut bytes = vec![0; REPARSE_BYTES];
    let mut length = 0;
    let result = if unsafe {
        DeviceIoControl(
            handle(&file),
            FSCTL_GET_REPARSE_POINT,
            ptr::null(),
            0,
            bytes.as_mut_ptr().cast(),
            bytes.len() as u32,
            &mut length,
            ptr::null_mut(),
        )
    } == 0
    {
        let code = unsafe { GetLastError() };
        if code == ERROR_NOT_A_REPARSE_POINT {
            Err(ErrorKind::NotFound.into())
        } else {
            Err(failure(code))
        }
    } else {
        bytes.truncate(length as usize);
        Ok(bytes)
    };
    let closed = file.close().await;
    let result = result?;
    closed?;
    Ok(result)
}

async fn link(path: &str) -> Result<Option<Link>> {
    match reparse(path).await {
        Ok(bytes) => target(&bytes).map(Some),
        Err(error) if *error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn parent(path: &str) -> Option<(&str, &str)> {
    let (head, tail) = path.trim_end_matches('\\').rsplit_once('\\')?;
    if head.len() == DRIVE_BYTES && head.as_bytes()[1] == b':' {
        Some((&path[..3], tail))
    } else if head.is_empty() || tail.is_empty() {
        None
    } else {
        Some((head, tail))
    }
}

pub(super) async fn resolve(path: &str, create: bool) -> Result<Resolved> {
    let mut path = path.replace('/', "\\");
    let mut pending = VecDeque::<String>::new();
    let mut links = 0;
    loop {
        match existing(&path).await {
            Ok((mut resolved, directory)) => {
                if !pending.is_empty() && !directory {
                    return Err(ErrorKind::NotADirectory.into());
                }
                for part in pending {
                    resolved.name = format!(
                        "{}\\{part}",
                        resolved.name.trim_end_matches('\\')
                    );
                }
                return Ok(resolved);
            }
            Err(error) if create && *error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        if let Some(target) = link(&path).await? {
            links += 1;
            if links > MAX_LINKS {
                return Err(ErrorKind::InvalidInput.into());
            }
            let target = if target.relative {
                let (head, _) = parent(&path).ok_or(ErrorKind::InvalidInput)?;
                format!("{head}\\{}", target.name)
            } else {
                target.name
            };
            // Windows expands relative symbolic-link targets before opening.
            path =
                String::from(&**crate::platform::absolute_path(&target).await?);
            continue;
        }
        let (head, tail) = parent(&path).ok_or(ErrorKind::NotFound)?;
        pending.push_front(tail.into());
        path = head.into();
    }
}
