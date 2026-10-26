//! Inspect Windows volume junctions in the one-shot mount probe. Opening a
//! volume must not occupy the resident runtime serving its filesystem queues.
mod consts;
use alloc::{format, string::String, vec::Vec};
use core::ptr;
use wasm_direct_core::{
    error::{Error, ErrorKind},
    result::Result,
};
use windows_sys::Win32::{
    Foundation::*,
    Storage::FileSystem::*,
    System::{IO::DeviceIoControl, Ioctl::FSCTL_GET_REPARSE_POINT},
};

struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

// 교시: "Windows 에서는 D: 와 같이 드라이브로"
pub(super) fn locations() -> Result<Vec<String>> {
    // SAFETY: the drive mask query receives no pointers or handles.
    let drives = unsafe { GetLogicalDrives() };
    if drives == 0 {
        return Err(Error::last_os_error());
    }
    Ok((consts::DRIVE_FIRST..=consts::DRIVE_LAST)
        .filter(|letter| drives & (1 << (letter - consts::DRIVE_BASE)) == 0)
        .map(|letter| format!("{}:", char::from(letter)))
        .collect())
}

/// Both Mount Manager volumes and WinFsp's device junctions are OS mounts.
pub fn snapshot(target: &str) -> Result<bool> {
    super::validate_target(target)?;
    let target = target.replace('/', "\\");
    if target.len() == super::consts::DRIVE_LENGTH {
        let drives = unsafe { GetLogicalDrives() };
        if drives == 0 {
            return Err(Error::last_os_error());
        }
        let index =
            target.as_bytes()[0].to_ascii_uppercase() - consts::DRIVE_BASE;
        return Ok(drives & (1 << index) != 0);
    }
    let point = format!("{}\\", target.trim_end_matches('\\'));
    let point = point.encode_utf16().chain([0]).collect::<Vec<_>>();
    let mut volume = [0u16; consts::VOLUME_NAME_UNITS];
    if unsafe {
        GetVolumeNameForVolumeMountPointW(
            point.as_ptr(),
            volume.as_mut_ptr(),
            volume.len() as u32,
        )
    } != 0
    {
        return Ok(true);
    }
    let target = target
        .trim_end_matches('\\')
        .encode_utf16()
        .chain([0])
        .collect::<Vec<_>>();
    let handle = unsafe {
        CreateFileW(
            target.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return match unsafe { GetLastError() } {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(false),
            // 교시: "모든 검증은 실행을 통해 확인환다."
            error => Err(Error::from_raw_os_error(error as i32)),
        };
    }
    let handle = Handle(handle);
    let mut bytes = [0; consts::REPARSE_BYTES];
    let mut length = 0;
    if unsafe {
        DeviceIoControl(
            handle.0,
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
        return match unsafe { GetLastError() } {
            ERROR_NOT_A_REPARSE_POINT | ERROR_INVALID_FUNCTION => Ok(false),
            error => Err(Error::from_raw_os_error(error as i32)),
        };
    }
    volume_junction(bytes.get(..length as usize).ok_or(ErrorKind::InvalidData)?)
}

fn volume_junction(bytes: &[u8]) -> Result<bool> {
    if bytes.len() < consts::HEADER_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    // IO_REPARSE_TAG_MOUNT_POINT, followed by MOUNT_POINT_REPARSE_BUFFER.
    if bytes[..consts::TAG_BYTES] != consts::REPARSE_TAG.to_le_bytes() {
        return Ok(false);
    }
    let data = usize::from(u16::from_le_bytes([
        bytes[consts::DATA_LENGTH],
        bytes[consts::DATA_LENGTH + 1],
    ]));
    if data < consts::HEADER_BYTES || bytes.len() < data + consts::HEADER_BYTES
    {
        return Err(ErrorKind::InvalidData.into());
    }
    let offset = usize::from(u16::from_le_bytes([
        bytes[consts::NAME_OFFSET],
        bytes[consts::NAME_OFFSET + 1],
    ]));
    let length = usize::from(u16::from_le_bytes([
        bytes[consts::NAME_LENGTH],
        bytes[consts::NAME_LENGTH + 1],
    ]));
    if offset % consts::UTF16_BYTES != 0
        || length % consts::UTF16_BYTES != 0
        || consts::NAME_DATA + offset + length > data + consts::HEADER_BYTES
    {
        return Err(ErrorKind::InvalidData.into());
    }
    let units = bytes
        [consts::NAME_DATA + offset..consts::NAME_DATA + offset + length]
        .chunks_exact(consts::UTF16_BYTES)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect::<Vec<_>>();
    let name = String::from_utf16(&units)
        .map_err(|_| ErrorKind::InvalidData)?
        .to_ascii_lowercase();
    let name = name.trim_end_matches('\\');
    let guid = consts::GUID_PREFIXES
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))
        .and_then(|name| name.strip_suffix('}'));
    Ok(guid.is_some_and(|guid| {
        guid.len() == consts::GUID_BYTES
            && guid.bytes().enumerate().all(|(index, byte)| {
                if consts::GUID_DASHES.contains(&index) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            })
    }))
}
