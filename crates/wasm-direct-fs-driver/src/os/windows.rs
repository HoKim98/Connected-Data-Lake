//! The external items of Windows that `WinFsp` must use.

use alloc::string::String;
use core::{ffi::c_void, ptr, slice};

use wasm_direct_core::{error::ErrorKind, path::PathBuf, result::Result};

// The shell resolves the registered Program Files (x86) and System folders.
// The filesystem and process builtins take those paths as input.
#[repr(C)]
struct FolderId(u32, u16, u16, [u8; 8]);

const PROGRAM_FILES_X86: FolderId = FolderId(
    0x7C5A_40EF,
    0xA0FB,
    0x4BFC,
    [0x87, 0x4A, 0xC0, 0xF2, 0xE0, 0xB9, 0xFA, 0x8E],
);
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

pub(crate) fn program_files_x86() -> Result<PathBuf> {
    known_folder(&PROGRAM_FILES_X86)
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
