//! The external items of Windows that `WinFsp` must use.

use alloc::{string::String, vec, vec::Vec};
use core::{ffi::c_void, ptr, slice};

use wasm_direct_core::{
    error::{ErrorKind, bail},
    path::PathBuf,
    result::Result,
};

// The shell resolves the registered System folder. The filesystem and
// process builtins take that path as input.
#[repr(C)]
struct FolderId(u32, u16, u16, [u8; 8]);

const SYSTEM: FolderId = FolderId(
    0x1AC1_4E77,
    0x02E7,
    0x4E5D,
    [0xB7, 0x44, 0x2E, 0xB1, 0xAE, 0x51, 0x98, 0xB7],
);

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(
        id: *const FolderId,
        flags: u32,
        token: *mut c_void,
        path: *mut *mut u16,
    ) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(path: *mut c_void);
}

// WinFsp records the selected side-by-side directory in the machine's
// 32-bit registry view. The filesystem builtins cannot read registry values.
#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegGetValueW(
        root: isize,
        key: *const u16,
        value: *const u16,
        flags: u32,
        kind: *mut u32,
        data: *mut c_void,
        bytes: *mut u32,
    ) -> i32;
}

pub(crate) fn winfsp_sxs_directory() -> Result<String> {
    const LOCAL_MACHINE: isize = -2_147_483_646;
    const STRING_IN_32_BIT_VIEW: u32 = 0x0002_0002;
    const FILE_NOT_FOUND: i32 = 2;
    const PATH_NOT_FOUND: i32 = 3;

    let key: Vec<u16> = "Software\\WinFsp\0".encode_utf16().collect();
    let value: Vec<u16> = "SxsDir\0".encode_utf16().collect();
    let read = |data, bytes| -> Result<()> {
        // SAFETY: Both names are NUL-terminated. The data pointer is null
        // for the size query or points to storage of at least `*bytes` bytes.
        let status = unsafe {
            RegGetValueW(
                LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                STRING_IN_32_BIT_VIEW,
                ptr::null_mut(),
                data,
                bytes,
            )
        };
        match status {
            0 => Ok(()),
            FILE_NOT_FOUND | PATH_NOT_FOUND => Err(ErrorKind::NotFound.into()),
            _ => bail!(Other, "WinFsp SxsDir registry query returned {status}"),
        }
    };
    let mut bytes = 0;
    read(ptr::null_mut(), &mut bytes)?;
    let mut units = vec![0_u16; (bytes as usize).div_ceil(2)];
    read(units.as_mut_ptr().cast(), &mut bytes)?;
    let path = units
        .get(..bytes as usize / 2)
        .and_then(|units| units.strip_suffix(&[0]))
        .filter(|units| bytes % 2 == 0 && !units.contains(&0))
        .ok_or(ErrorKind::InvalidData)?;
    String::from_utf16(path).map_err(|_| ErrorKind::InvalidData.into())
}

pub(crate) fn system_directory() -> Result<PathBuf> {
    known_folder(&SYSTEM)
}

/// The tests need a free DOS drive letter. Windows reports assigned letters,
/// including mapped drives that cannot currently be opened.
#[cfg(test)]
pub(crate) fn free_drive_letter() -> Result<char> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLogicalDrives() -> u32;
    }

    // SAFETY: GetLogicalDrives takes no arguments and accesses no Rust memory.
    let assigned = unsafe { GetLogicalDrives() };
    if assigned == 0 {
        return Err(ErrorKind::NotFound.into());
    }
    (b'A'..=b'Z')
        .rev()
        .find(|&letter| assigned & (1 << (letter - b'A')) == 0)
        .map(char::from)
        .ok_or_else(|| ErrorKind::NotFound.into())
}

fn known_folder(id: &FolderId) -> Result<PathBuf> {
    let mut path = ptr::null_mut();
    // SAFETY: The null token selects the caller and `path` is the output slot.
    let status =
        unsafe { SHGetKnownFolderPath(id, 0, ptr::null_mut(), &mut path) };
    let result = if status < 0 || path.is_null() {
        Err(ErrorKind::NotFound.into())
    } else {
        // SAFETY: On success the shell supplies a NUL-terminated UTF-16 path.
        let units = unsafe {
            let mut length = 0;
            while *path.add(length) != 0 {
                length += 1;
            }
            slice::from_raw_parts(path, length)
        };
        String::from_utf16(units)
            .map_err(|_| ErrorKind::InvalidFilename.into())
            .and_then(PathBuf::try_from)
    };
    // SAFETY: The shell allocates the output through the task allocator.
    unsafe { CoTaskMemFree(path.cast()) };
    result
}

// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라." and "Windows 에서는 D: 와
// 같이 드라이브로" and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern
// import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core
// 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한
// 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: a drive of WinFsp takes its letter only once the object manager
// holds the name `X:` as a link to the name of the volume, and only
// DefineDosDeviceW with `DDD_RAW_TARGET_PATH` makes that link for the logon
// session of the caller, the way the WinFsp 2.1 library names a drive
// `X:` (winfsp-x64.dll 0x18000ec4b-0x18000ec50) and removes it with
// `DDD_RAW_TARGET_PATH | DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE`
// (0x18000f547-0x18000f54c). wasm-direct-core offers no work that names a
// device: its builtins are clock, epipe, fs, fs_stream, pipe, process,
// process_pipe, socket, socket_stream, stdio and time, and the names
// DefineDosDevice and DosDevice answer zero lines in its source. Its
// `device_control` work reaches the other route, the mount manager the
// WinFsp driver asks itself (`FSP_FSCTL_MOUNTMGR`, 0x921B4 on the volume),
// which answered `PermissionDenied` to an administrator at the high
// mandatory level in DataPond-VM (rebuild-winmount-windows-1.log) and names
// a drive for every session of the machine, where the drive of a mount
// belongs to the user whose controller holds it.
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Defines, or with `DDD_REMOVE_DEFINITION` among `flags` removes, the
    /// device name `name` as a link to `target` for the logon session of the
    /// caller; answers zero on a failure (DefineDosDeviceW).
    pub(crate) unsafe fn DefineDosDeviceW(
        flags: u32,
        name: *const u16,
        target: *const u16,
    ) -> i32;

    /// The code of the last failure of the calling thread, which the
    /// `last_os_error` of wasm-direct-core reads on unix and macOS alone
    /// (GetLastError).
    pub(crate) unsafe fn GetLastError() -> u32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHChangeNotify(
        event: i32,
        flags: u32,
        item: *const u16,
        other: *const u16,
    );
}

/// Explorer can retain the drive icon after its DOS device link is removed.
/// The shell notification updates open Explorer windows in the same session.
pub(crate) fn notify_drive_removed(device: &[u16]) {
    const SHCNE_DRIVEREMOVED: i32 = 0x0000_0080;
    const SHCNF_PATHW: u32 = 0x0005;
    let [letter, colon, 0] = device else {
        return;
    };
    let root = [*letter, *colon, u16::from(b'\\'), 0];
    // SAFETY: PATHW takes a NUL-terminated UTF-16 root. DRIVEREMOVED
    // takes no second item.
    unsafe {
        SHChangeNotify(
            SHCNE_DRIVEREMOVED,
            SHCNF_PATHW,
            root.as_ptr(),
            core::ptr::null(),
        );
    }
}
