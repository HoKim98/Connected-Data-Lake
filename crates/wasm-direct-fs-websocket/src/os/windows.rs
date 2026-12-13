//! The external items of Windows that `Controller` must use.

use core::ffi::c_void;

#[cfg(test)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetWindowsDirectoryW(path: *mut u16, capacity: u32) -> u32;
}

/// The filesystem test reads the volume Windows is installed on. The
/// filesystem builtins need that volume's path as input.
#[cfg(test)]
pub(crate) fn system_volume()
-> wasm_direct_core::result::Result<alloc::string::String> {
    use wasm_direct_core::error::ErrorKind;

    // SAFETY: The null buffer queries the size including the terminator.
    let capacity = unsafe { GetWindowsDirectoryW(core::ptr::null_mut(), 0) };
    if capacity == 0 {
        return Err(ErrorKind::NotFound.into());
    }
    let mut path = alloc::vec![0; capacity as usize];
    // SAFETY: The buffer provides capacity writable UTF-16 units.
    let length = unsafe { GetWindowsDirectoryW(path.as_mut_ptr(), capacity) };
    if length < 3 || length >= capacity {
        return Err(ErrorKind::InvalidFilename.into());
    }
    let letter =
        u8::try_from(path[0]).map_err(|_| ErrorKind::InvalidFilename)?;
    if !letter.is_ascii_alphabetic() || path[1] != u16::from(b':') {
        return Err(ErrorKind::InvalidFilename.into());
    }
    Ok(alloc::format!("{}:/", char::from(letter)))
}

// 교시: "당연히 브라우저에서 '마운트'를 누르고 읽기/쓰기가 잘 작동되는지
// 검증해야 하며" and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern
// import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core
// 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한
// 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: a mount writes a shorter file in place, as an editor saves one, so
// the `RESIZE` command sets the size of a file. wasm-direct-core offers no
// work that sets the size of a file: its builtins are clock, epipe, fs,
// fs_stream, pipe, process, process_pipe, socket, socket_stream, stdio and
// time, and its `FileOptions::truncate` opens a file at zero bytes alone. Its
// process route starts `fsutil file seteof` for each resize: 21,988 us a
// resize from 4 KiB to 2 KiB and back in DataPond-VM beyond the cmd builtins
// of the same loop, 20 starts in one ssh. Its file route reads the kept head
// into memory, opens the file at zero bytes and writes the head back, the
// whole kept head through memory for each resize. The `controller` case, its
// 16 commands with three calls of SetFileInformationByHandle among them,
// finishes in 10 to 30 ms in DataPond-VM, three runs.
//
// Ground: a mount keeps the time of each file a copy names, as cp -a, rsync
// -a, gio copy and tar x set it, so the `TIMES` command sets the last write
// time of a file through the same SetFileInformationByHandle with the class
// `FileBasicInfo`. wasm-direct-core offers no work that sets a time, and its
// file route sets the time of its own write alone; the commands of the
// Windows base system set the time of the moment alone (`copy /b <file> +,,`),
// so its process route reaches a given time only through a script host. The
// `controller` case, its commands with two calls of SetFileInformationByHandle
// with `FileBasicInfo` among them, finishes in 20 to 30 ms in DataPond-VM,
// three runs.
//
// Ground: a mount gives a file the second name ln and tar x ask, so the `LINK`
// command links a file. wasm-direct-core offers no work that links a file,
// and its file route copies the bytes into a second file of its own. Its
// process route starts `cmd /c mklink /H` for each link: 63,380 us a start in
// DataPond-VM against 45,661 us of an empty `cmd /c rem`, 20 starts each in
// one ssh (the mklink of that run found no source, so its figure counts the
// start and the call). A failed link answers its error through GetLastError,
// since the `Error::last_os_error` of wasm-direct-core stands for unix alone
// (E0599 on the Windows build of this mod), so a taken name reaches its
// caller as `AlreadyExists`.
//
// Ground: a mount makes the symbolic link ln -s and tar x ask, so the
// `SYMLINK` command makes a link through CreateSymbolicLinkW, the user
// controller of DataPond-VM holding `SeCreateSymbolicLinkPrivilege` Enabled.
// wasm-direct-core offers no work that makes a symbolic link (its
// `builtins::fs` holds flock, fsync, mkdir, open_file, open_file_with_statx,
// read_link, rmdir, rename, statx and unlink). Its process route starts
// `cmd /c mklink` for each link: 44,709 us a start in DataPond-VM against
// 40,476 us of an empty `cmd /c rem`, 20 starts each in one ssh. A link target
// of forward slashes stays as written in its reparse point and opens nowhere
// (`type` through a link to `g-sub/x` answers "The system cannot find the
// file specified", through a link to `g-sub\x` the bytes of the file), while
// every path of wasm-direct-core names `/` as its one delimiter (path.rs
// `file_name`, `parent` and `join`), so the target takes backslashes here.
// The `links_of_a_mount` case, its four calls of CreateSymbolicLinkW, its ten
// reads of a reparse point and its seven calls of GetFileAttributesW among 30
// commands, finishes in 10 ms in DataPond-VM, two runs.
//
// Ground: a mount reads the target readlink and ls -l ask, so the `READLINK`
// command reads the reparse point of a link through FSCTL_GET_REPARSE_POINT
// of DeviceIoControl on a handle of CreateFileW with
// `FILE_FLAG_OPEN_REPARSE_POINT`, closed through CloseHandle. The `read_link`
// work of wasm-direct-core answers `Unsupported` on Windows (its Windows
// `read_link_raw`), and its `File::open` opens with
// `FILE_FLAG_BACKUP_SEMANTICS` alone, so its handle reaches the target of a
// link and a dangling link answers `NotFound`. Its process route starts
// `cmd /c dir /AL`, which prints the target in brackets: 59,689 us a start in
// DataPond-VM, 20 starts in one ssh. The same handle of the link itself
// carries the time of a `TIMES` command, as utimensat(2) with
// `AT_SYMLINK_NOFOLLOW` does on Linux and macOS, where the open of
// wasm-direct-core would set the time of the target.
//
// Ground: a mount removes the link of a directory rm asks, and that link
// carries `SYMBOLIC_LINK_FLAG_DIRECTORY` so a program of Windows walks into
// it, so the `REMOVE` command reads the attributes of the path itself through
// GetFileAttributesW. The `statx` work of wasm-direct-core reads every
// reparse point as a link (mode 0o120000), so a link of a directory took the
// `unlink` work, whose DeleteFileW answered `PermissionDenied` (the link case
// in DataPond-VM, three runs), while the `rmdir` work removes it.
// GetFileAttributesW reads `FILE_ATTRIBUTE_DIRECTORY` of the link itself in
// one call, where the `statx` work takes three (CreateFileW,
// GetFileInformationByHandle and CloseHandle).
//
// Ground: a user who swaps a directory of a command path for a link or a
// junction after the drive looks the path up would carry the command beyond
// the drive, so each command holds every directory of its parent through
// CreateFileW under `FILE_TRAVERSE`, which the sharing of a handle counts as
// a read, with `FILE_SHARE_READ | FILE_SHARE_WRITE` and no
// `FILE_SHARE_DELETE`, so no rename or remove of a held directory opens, and
// reads the attributes of each held directory through GetFileAttributesW,
// a reparse point answering `NotADirectory`; CloseHandle ends each hold. The
// `File::open` of wasm-direct-core opens with delete sharing and reaches the
// target of a link, its `statx` work reads a reparse point as a link through
// three calls on a handle it closes at once, and Windows holds no open of a
// name beneath a held directory beside them (its relative open lives in
// ntdll alone). The `controller` and `record` cases, a read beyond the link
// of a directory among them, finish in 0.02 s in DataPond-VM, two runs,
// against 0.03 s before the holds.
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Closes the handle `handle`, or answers zero on a failure
    /// (CloseHandle of handleapi.h).
    pub(crate) unsafe fn CloseHandle(handle: *mut c_void) -> i32;

    /// Opens the file `name` under `access`, `share` and `flags` with the
    /// `disposition`, or answers `INVALID_HANDLE_VALUE` on a failure
    /// (CreateFileW of fileapi.h).
    pub(crate) unsafe fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: *mut c_void,
    ) -> *mut c_void;

    /// Gives the file `existing` the second name `name`, or answers zero on
    /// a failure (CreateHardLinkW of winbase.h).
    pub(crate) unsafe fn CreateHardLinkW(
        name: *const u16,
        existing: *const u16,
        security: *mut c_void,
    ) -> i32;

    /// Makes the symbolic link `link` to `target` under `flags`, or answers
    /// zero on a failure (CreateSymbolicLinkW of winbase.h).
    pub(crate) unsafe fn CreateSymbolicLinkW(
        link: *const u16,
        target: *const u16,
        flags: u32,
    ) -> u8;

    /// Sends the control `code` to the file of `handle` with the `input`
    /// bytes, writing its answer into the `output` bytes and their count
    /// into `returned`, or answers zero on a failure (DeviceIoControl of
    /// ioapiset.h).
    pub(crate) unsafe fn DeviceIoControl(
        handle: *mut c_void,
        code: u32,
        input: *const c_void,
        input_bytes: u32,
        output: *mut c_void,
        output_bytes: u32,
        returned: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;

    /// Answers the attributes of the file `name` itself, or
    /// `INVALID_FILE_ATTRIBUTES` on a failure (GetFileAttributesW of
    /// fileapi.h).
    pub(crate) unsafe fn GetFileAttributesW(name: *const u16) -> u32;

    /// Reads filesystem capacity and free space for a directory. The eDMA
    /// file metadata describes entries and carries no filesystem space.
    pub(crate) unsafe fn GetDiskFreeSpaceExW(
        directory: *const u16,
        available: *mut u64,
        total: *mut u64,
        free: *mut u64,
    ) -> i32;

    /// Answers the error of the last failed call of this thread
    /// (GetLastError of errhandlingapi.h).
    pub(crate) unsafe fn GetLastError() -> u32;

    /// Sets the information of the class `class` of the file of `handle`
    /// from the `bytes` at `information`, or answers zero on a failure
    /// (SetFileInformationByHandle of fileapi.h).
    pub(crate) unsafe fn SetFileInformationByHandle(
        handle: *mut c_void,
        class: i32,
        information: *const c_void,
        bytes: u32,
    ) -> i32;
}
