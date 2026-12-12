//! The external items of Windows that the installer must use.

use alloc::{string::String, vec, vec::Vec};
use core::{ffi::c_void, ptr, slice};

use wasm_direct_core::{
    error::{ErrorKind, bail},
    path::PathBuf,
    result::Result,
};

use super::consts::{
    E_NOINTERFACE, ERROR_IO_PENDING, OFF_PORT, S_OK, WITHOUT_LIMIT,
};

// The Windows APIs resolve system and application directories on the installed
// volumes. The process and filesystem builtins take paths as input.
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(path: *mut u16, capacity: u32) -> u32;
    fn GetWindowsDirectoryW(path: *mut u16, capacity: u32) -> u32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(
        id: *const Guid,
        flags: u32,
        token: *mut c_void,
        path: *mut *mut u16,
    ) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(path: *mut c_void);
}

pub(crate) fn program_files() -> Result<PathBuf> {
    const PROGRAM_FILES: Guid = Guid(
        0x905E_63B6,
        0xC1BF,
        0x494E,
        [0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A],
    );
    let mut path = ptr::null_mut();
    // SAFETY: `path` is the output slot and the null token selects the caller.
    let status = unsafe {
        SHGetKnownFolderPath(&PROGRAM_FILES, 0, ptr::null_mut(), &mut path)
    };
    let result = if status < 0 || path.is_null() {
        Err(ErrorKind::NotFound.into())
    } else {
        // SAFETY: A successful lookup returns a NUL-terminated UTF-16 path.
        let units = unsafe {
            let mut length = 0;
            while *path.add(length) != 0 {
                length += 1;
            }
            slice::from_raw_parts(path, length)
        };
        directory_path(units)
    };
    // SAFETY: The shell allocates the output using the task allocator.
    unsafe { CoTaskMemFree(path.cast()) };
    result
}

pub(crate) fn system_directory() -> Result<PathBuf> {
    windows_directory(GetSystemDirectoryW)
}

pub(crate) fn windows_home() -> Result<PathBuf> {
    windows_directory(GetWindowsDirectoryW)
}

fn windows_directory(
    query: unsafe extern "system" fn(*mut u16, u32) -> u32,
) -> Result<PathBuf> {
    // SAFETY: A null path with zero capacity queries the required size.
    let capacity = unsafe { query(ptr::null_mut(), 0) };
    if capacity == 0 {
        return Err(ErrorKind::NotFound.into());
    }
    let mut path = vec![0; capacity as usize];
    // SAFETY: The buffer provides `capacity` writable UTF-16 units.
    let length = unsafe { query(path.as_mut_ptr(), capacity) };
    if length == 0 || length >= capacity {
        return Err(ErrorKind::InvalidFilename.into());
    }
    directory_path(&path[..length as usize])
}

pub(crate) fn package_directory(full_name: &str) -> Result<PathBuf> {
    let name: Vec<u16> = full_name.encode_utf16().chain([0]).collect();
    let mut capacity = 0;
    // SAFETY: A null path queries the required size for the NUL-terminated
    // name.
    let status = unsafe {
        GetStagedPackagePathByFullName(
            name.as_ptr(),
            &mut capacity,
            ptr::null_mut(),
        )
    };
    if status != ERROR_INSUFFICIENT_BUFFER || capacity == 0 {
        bail!(NotFound, "the package {full_name}, status {status}");
    }
    let mut path = vec![0; capacity as usize];
    // SAFETY: The buffer holds the number of writable units passed to Windows.
    let status = unsafe {
        GetStagedPackagePathByFullName(
            name.as_ptr(),
            &mut capacity,
            path.as_mut_ptr(),
        )
    };
    if status != 0 {
        bail!(NotFound, "the package {full_name}, status {status}");
    }
    let length = capacity.saturating_sub(1) as usize;
    directory_path(path.get(..length).ok_or(ErrorKind::InvalidFilename)?)
}

fn directory_path(path: &[u16]) -> Result<PathBuf> {
    if path.is_empty() {
        return Err(ErrorKind::InvalidFilename.into());
    }
    let path =
        String::from_utf16(path).map_err(|_| ErrorKind::InvalidFilename)?;
    PathBuf::try_from(path)
}

// 교시: "Winget 은 Microsoft 공식 MSIX 설치/삭제 절차를 따르는 것을 원칙으로
// 한다. 즉, 설치 프로그램은 .msix 프로그램이다. 로컬엔 서명 없는 Winget
// 패키지를 강제로 설치해 로컬엔 반드시 컨트롤러가 설치되어야 한다." and
// "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두 그
// "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나
// 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: Microsoft deploys an MSIX package through the package manager of
// the Windows Runtime alone (Windows.Management.Deployment.PackageManager,
// AddPackageByUriAsync with AddPackageOptions.AllowUnsigned for a package
// without a signature); the Add-AppxPackage command of PowerShell wraps that
// same class. wasm-direct-core offers no work that deploys a package or
// reaches the Windows Runtime: its builtins are clock, epipe, fs, fs_stream,
// pipe, process, process_pipe, socket, socket_stream, stdio and time, and
// the names PackageManager, Appx, RoActivateInstance and HSTRING answer zero
// lines in it; a start of PowerShell through the process builtins carries a
// script text, which the orders keep out of every program of ours. The
// Windows Runtime reaches its classes through the activation and string
// calls of runtimeobject.lib and through the tables of functions of its
// interfaces below, laid out as the Windows SDK 10.0.26100.0 headers
// windows.management.deployment.h and windows.foundation.h declare them.
#[link(name = "runtimeobject")]
unsafe extern "system" {
    /// Activates the Windows Runtime class `class` with its default
    /// constructor into `instance` (RoActivateInstance).
    pub(crate) unsafe fn RoActivateInstance(
        class: *mut c_void,
        instance: *mut *mut c_void,
    ) -> i32;

    /// Writes the factory of the Windows Runtime class `class` with the
    /// interface `id` into `factory` (RoGetActivationFactory).
    pub(crate) unsafe fn RoGetActivationFactory(
        class: *mut c_void,
        id: *const Guid,
        factory: *mut *mut c_void,
    ) -> i32;

    /// Enters the Windows Runtime on the calling thread in the apartment
    /// `kind` (RoInitialize).
    pub(crate) unsafe fn RoInitialize(kind: i32) -> i32;

    /// Writes a string of the Windows Runtime holding the `length` UTF-16
    /// units of `source` into `string` (WindowsCreateString).
    pub(crate) unsafe fn WindowsCreateString(
        source: *const u16,
        length: u32,
        string: *mut *mut c_void,
    ) -> i32;

    /// Ends the string `string` of the Windows Runtime (WindowsDeleteString).
    pub(crate) unsafe fn WindowsDeleteString(string: *mut c_void) -> i32;

    /// Answers the UTF-16 units of the string `string` of the Windows Runtime
    /// and writes their count into `length` (WindowsGetStringRawBuffer).
    pub(crate) unsafe fn WindowsGetStringRawBuffer(
        string: *mut c_void,
        length: *mut u32,
    ) -> *const u16;
}

// 교시: "Windows 에서 무서명 MSIX 을 Winget 으로 설치하는 것이 원천
// 불가능하면, msix 대신 exe 설치 파일로 구성한다." and "반드시 사용해야만
// 하는 OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시" 사용해야
// 하는 근거를 ... 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과
// 함께 정의되어야 한다."
//
// Ground: the installer reads the package it carries behind its own program
// file, so it needs the path of that file. Windows keeps that path in the
// loader data of the process alone; no file names it (`\proc` stands absent
// in DataPond-VM). wasm-direct-core offers no work that names the executable
// of the calling process: its builtins are clock, epipe, fs, fs_stream, pipe,
// process, process_pipe, socket, socket_stream, stdio and time, and the names
// current_exe, self/exe and GetModuleFileName answer zero lines in its public
// works; the parse of Clap keeps the file name of the program alone (the same
// ground and item as src/os/windows.rs of wasm-direct-controller).
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Writes the path of the executable of `module`, the calling process
    /// for null, into `name` of `size` UTF-16 units with its NUL and answers
    /// its length, or `size` when the path is cut (GetModuleFileNameW).
    pub(crate) unsafe fn GetModuleFileNameW(
        module: *mut c_void,
        name: *mut u16,
        size: u32,
    ) -> u32;
}

// 교시: "사용자 입장에선 패키지 설치 혹은 설치 스크립트 외엔 다른 설치 과정이
// 일절 없어야 한다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern
// import 등은 모두 그 "반드시" 사용해야 하는 근거를 ... 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: the drivers of the controller (WinFsp, TAP-Windows6) stand inside
// the package the installer deploys, in the directory Windows chose for that
// package (`C:\Program Files\WindowsApps\<full name>` by default, another
// volume when the user moved the store of applications), and the programs of
// Windows that install a driver read it from a path. Windows keeps that
// directory in its store of packages alone, named through the package APIs
// of appmodel.h; `GetStagedPackagePathByFullName` answers it for a package
// staged and for one registered, so a package whose registration waits on
// the running controller answers it too. wasm-direct-core offers no work
// that names a package or its directory: its builtins are clock, epipe, fs,
// fs_stream, pipe, process, process_pipe, socket, socket_stream, stdio and
// time, and the names Package, Appx and WindowsApps answer zero lines in its
// public works.
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Writes the directory of the package `name`, staged or registered,
    /// UTF-16 with its NUL, into `path` of `length` units and writes its
    /// length with its NUL into `length`, or answers a nonzero status on a
    /// failure (GetStagedPackagePathByFullName).
    pub(crate) unsafe fn GetStagedPackagePathByFullName(
        name: *const u16,
        length: *mut u32,
        path: *mut u16,
    ) -> i32;
}

// 교시: "Winget 은 Microsoft 공식 MSIX 설치/삭제 절차를 따르는 것을 원칙으로
// 한다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은
// 모두 그 "반드시" 사용해야 하는 근거를 ... 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: Windows removes a package through its own procedure, which runs
// no program of the package, so the kept installer that a removal wakes
// learns whether the package of Data Pond still stands for the account from
// the store of packages of Windows, named through the package APIs of
// appmodel.h alone; `GetPackagesByPackageFamily` counts the packages of one
// family registered for the account of the calling process. wasm-direct-core
// offers no work that names a package: its builtins are clock, epipe, fs,
// fs_stream, pipe, process, process_pipe, socket, socket_stream, stdio and
// time, and the names Package, Appx and WindowsApps answer zero lines in its
// public works.
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Writes into `count` how many packages of the family `family`, UTF-16
    /// with its NUL, stand registered for the account of the calling
    /// process, their full names into `names` and `buffer` of `length`
    /// units, and answers 0, or `ERROR_INSUFFICIENT_BUFFER` while `length`
    /// falls short of those names, or another status on a failure
    /// (GetPackagesByPackageFamily).
    pub(crate) unsafe fn GetPackagesByPackageFamily(
        family: *const u16,
        count: *mut u32,
        names: *mut *mut u16,
        length: *mut u32,
        buffer: *mut u16,
    ) -> i32;
}

// 교시: "Winget 은 Microsoft 공식 MSIX 설치/삭제 절차를 따르는 것을 원칙으로
// 한다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은
// 모두 그 "반드시" 사용해야 하는 근거를 ... 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: the task of a removal runs the kept installer itself, and Windows
// keeps the file of a running program as its image, so the unlink of
// wasm-direct-core leaves that file in place (a run on DataPond-VM: after the
// removal of package 2026.11.448.0 both tasks stand ended while the kept
// directory still lists wasm-direct-installer.exe). wasm-direct-core offers
// no work that ends a file after its program ends: its builtins are clock,
// epipe, fs, fs_stream, pipe, process, process_pipe, socket, socket_stream,
// stdio and time, and the names MoveFileEx and DELAY_UNTIL_REBOOT answer zero
// lines in its public works. Windows ends such a file, and then its emptied
// directory, at its next start through `MoveFileExW` with
// `MOVEFILE_DELAY_UNTIL_REBOOT`, the path Windows Installer takes for a file
// in use.
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Marks the file or empty directory `existing`, UTF-16 with its NUL, for
    /// removal at the next start of Windows while `new` stands null and
    /// `flags` holds `MOVEFILE_DELAY_UNTIL_REBOOT`, and answers nonzero once
    /// it stands marked (MoveFileExW).
    pub(crate) unsafe fn MoveFileExW(
        existing: *const u16,
        new: *const u16,
        flags: u32,
    ) -> i32;
}

/// The status of a call whose buffer falls short of what it answers
/// (ERROR_INSUFFICIENT_BUFFER).
pub(crate) const ERROR_INSUFFICIENT_BUFFER: i32 = 122;

/// The flag of `MoveFileExW` that leaves the move to the next start of
/// Windows (MOVEFILE_DELAY_UNTIL_REBOOT).
pub(crate) const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 4;

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." and "반드시 사용해야만 하는 OS-의존성 외부
// 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는 근거를 ... 명확히
// 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: the installer makes the interface of the network of the account
// only while no interface carries its name, since each make adds one more
// device. The name of an interface that Windows shows reaches the system
// only through the IP helper, `ConvertInterfaceAliasToLuid` (the same ground
// and item as src/os/windows.rs of wasm-direct-tun). wasm-direct-core offers
// no work that names an interface: its builtins are clock, epipe, fs,
// fs_stream, pipe, process, process_pipe, socket, socket_stream, stdio and
// time, and its one control work, `builtins::fs::device_control`, runs on a
// descriptor the eDMA open already holds.
#[link(name = "iphlpapi")]
unsafe extern "system" {
    /// Writes the locally unique identifier of the interface named `alias`,
    /// UTF-16 with its NUL, into `luid`, or answers a nonzero status on a
    /// failure (ConvertInterfaceAliasToLuid).
    pub(crate) unsafe fn ConvertInterfaceAliasToLuid(
        alias: *const u16,
        luid: *mut u64,
    ) -> u32;
}

// 교시: "사용자 입장에선 패키지 설치 혹은 설치 스크립트 외엔 다른 설치 과정이
// 일절 없어야 한다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern
// import 등은 모두 그 "반드시" 사용해야 하는 근거를 ... 명확히 입증한 다음
// src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: the mount of the controller on Windows stands on WinFsp, whose
// Windows Installer package rides inside the package of the controller, and
// Windows installs such a package only through the Windows Installer
// service, reached by a program through msi.h or through msiexec.exe.
// wasm-direct-core offers no work that names the Windows Installer: its
// builtins are clock, epipe, fs, fs_stream, pipe, process, process_pipe,
// socket, socket_stream, stdio and time. Its process start writes every
// argument in the quoted C runtime form, and msiexec.exe reads its own
// command line and answers a quoted switch with its usage dialog: in
// DataPond-VM, msiexec started through `builtins::process::spawn` with
// "/i", the package path and "/qn" held that dialog 40 s and more and
// installed nothing (lane step 320). `MsiInstallProductW` installs the
// package with zero windows after `MsiSetInternalUI` turns the user
// interface off, and it holds its calling thread until the installation
// ends, so the driver mod calls it on a worker of `PoolBuilder` of
// wasm-direct-core.
#[link(name = "msi")]
unsafe extern "system" {
    /// Installs the Windows Installer package at `path`, UTF-16 with its
    /// NUL, with the properties of `command`, UTF-16 with its NUL, and
    /// answers the code the installation ends in (MsiInstallProductW).
    pub(crate) unsafe fn MsiInstallProductW(
        path: *const u16,
        command: *const u16,
    ) -> u32;

    /// Sets the user interface level of the installations of the calling
    /// process to `level` with `window` as their owner, and answers the
    /// level before the call (MsiSetInternalUI).
    pub(crate) unsafe fn MsiSetInternalUI(
        level: i32,
        window: *mut *mut c_void,
    ) -> i32;
}

/// The user interface level of an installation without any window
/// (INSTALLUILEVEL_NONE).
pub(crate) const INSTALLUILEVEL_NONE: i32 = 2;

/// The identity of an interface (GUID).
#[derive(PartialEq)]
#[repr(C)]
pub(crate) struct Guid(
    pub(crate) u32,
    pub(crate) u16,
    pub(crate) u16,
    pub(crate) [u8; 8],
);

/// The three functions that open the table of every interface (IUnknown).
#[repr(C)]
pub(crate) struct Unknown {
    /// Writes the interface `id` of the object into `object`.
    pub(crate) query_interface: unsafe extern "system" fn(
        *mut c_void,
        *const Guid,
        *mut *mut c_void,
    ) -> i32,
    /// Counts one more holder of the object.
    pub(crate) add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    /// Counts one holder of the object less.
    pub(crate) release: unsafe extern "system" fn(*mut c_void) -> u32,
}

/// The table of IAddPackageOptions up to
/// SetDeferRegistrationWhenPackagesAreInUse.
#[repr(C)]
pub(crate) struct AddPackageOptions {
    /// IUnknown.
    pub(crate) unknown: Unknown,
    /// The three functions of IInspectable and DependencyPackageUris through
    /// ForceTargetAppShutdown.
    _functions: [usize; 18],
    /// Ends the running processes of the package the deployment updates.
    pub(crate) set_force_target_shutdown:
        unsafe extern "system" fn(*mut c_void, bool) -> i32,
    /// Gets ForceUpdateFromAnyVersion.
    _force_update_from_any_version: usize,
    /// Allows explicit installation of an older package version.
    pub(crate) set_force_update_from_any_version:
        unsafe extern "system" fn(*mut c_void, bool) -> i32,
    /// InstallAllResources through AllowUnsigned.
    _options: [usize; 9],
    /// Allows a package without a signature.
    pub(crate) set_allow_unsigned:
        unsafe extern "system" fn(*mut c_void, bool) -> i32,
    /// DeferRegistrationWhenPackagesAreInUse.
    _defer_registration: usize,
    /// Registers the package once the processes of the package it updates
    /// end, so a running package keeps running through the deployment.
    pub(crate) set_defer_registration:
        unsafe extern "system" fn(*mut c_void, bool) -> i32,
}

/// The table of IAsyncOperationWithProgress<DeploymentResult,
/// DeploymentProgress> up to GetResults.
#[repr(C)]
pub(crate) struct AsyncOperation {
    /// IUnknown.
    pub(crate) unknown: Unknown,
    /// The three functions of IInspectable, Progress and its setter.
    _functions: [usize; 5],
    /// Hands the delegate the operation calls once it ends.
    pub(crate) set_completed:
        unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
    /// The getter of that delegate.
    _completed: usize,
    /// Writes the DeploymentResult of the ended operation.
    pub(crate) get_results:
        unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
}

/// The table of IDeploymentResult.
#[repr(C)]
pub(crate) struct DeploymentResult {
    /// IUnknown.
    pub(crate) unknown: Unknown,
    /// The three functions of IInspectable.
    _functions: [usize; 3],
    /// Writes the text of the fault of the deployment.
    pub(crate) error_text:
        unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    /// The getter of the activity of the deployment.
    _activity: usize,
    /// Writes the fault code of the deployment, zero for none.
    pub(crate) extended_error_code:
        unsafe extern "system" fn(*mut c_void, *mut i32) -> i32,
}

/// The table of IDeploymentResult2.
#[repr(C)]
pub(crate) struct DeploymentResult2 {
    /// IUnknown.
    pub(crate) unknown: Unknown,
    /// The three functions of IInspectable.
    _functions: [usize; 3],
    /// Writes whether the package stands registered, false while its
    /// registration waits for its running processes to end.
    pub(crate) is_registered:
        unsafe extern "system" fn(*mut c_void, *mut bool) -> i32,
}

/// The table of IPackageManager9 up to AddPackageByUriAsync.
#[repr(C)]
pub(crate) struct PackageManager {
    /// IUnknown.
    pub(crate) unknown: Unknown,
    /// The three functions of IInspectable and FindProvisionedPackages.
    _functions: [usize; 4],
    /// Starts the deployment of the package at a URI with its options.
    pub(crate) add_package_by_uri_async: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut *mut c_void,
    ) -> i32,
}

/// The table of IPackageManager2 up to RemovePackageWithOptionsAsync.
#[repr(C)]
pub(crate) struct PackageManager2 {
    /// IUnknown.
    pub(crate) unknown: Unknown,
    /// The three functions of IInspectable.
    _functions: [usize; 3],
    /// Starts the removal of the package of a full name with its options.
    pub(crate) remove_package_with_options_async: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        u32,
        *mut *mut c_void,
    ) -> i32,
}

/// The option of a removal that removes the package for every account of
/// the machine (RemovalOptions.RemoveForAllUsers).
pub(crate) const REMOVE_FOR_ALL_USERS: u32 = 524_288;

/// The table of IUriRuntimeClassFactory up to CreateUri.
#[repr(C)]
pub(crate) struct UriFactory {
    /// IUnknown.
    pub(crate) unknown: Unknown,
    /// The three functions of IInspectable.
    _functions: [usize; 3],
    /// Writes the URI of a string.
    pub(crate) create_uri: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *mut *mut c_void,
    ) -> i32,
}

// 교시: "블로킹 같은 개 좆병신 같은 짓은 영구금지라고 했다." and "전용 task 는
// SQ 비동기 대기를 eDMA 의 recv 로 하는데, 작업이 없으면 스케줄러가 CPU를
// 할당하지 않고"
//
// Ground: an operation of the Windows Runtime ends only by calling the
// delegate handed to it, on a thread of the Windows Runtime; it names no
// handle or completion port the eDMA runtime could await. wasm-direct-core
// awaits a pipe read as one eDMA work, and the Windows kind opens both ends
// of its pipe2 overlapped on its completion port with
// FILE_SKIP_COMPLETION_PORT_ON_SUCCESS (edma/windows/pipe.rs, iocp.rs
// attach). So the delegate below writes one byte, the status of the
// operation, into the sending end through WriteFile with an event whose low
// bit keeps that write off the completion port (the documented form of
// GetQueuedCompletionStatus), waits on that event on its own thread only when
// the write stays pending, and the installer awaits the byte on the eDMA
// read of the receiving end with zero CPU and zero blocking of its runtime
// thread. The Windows Runtime holds and releases the delegate on its own
// thread after the call, so the delegate keeps no count of holders and lives
// to the end of the process.
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Ends the handle `handle` (CloseHandle).
    unsafe fn CloseHandle(handle: *mut c_void) -> i32;

    /// Makes an event, reset by hand when `manual` and set when `initial`
    /// (CreateEventW).
    unsafe fn CreateEventW(
        attributes: *const c_void,
        manual: i32,
        initial: i32,
        name: *const u16,
    ) -> *mut c_void;

    /// Answers the fault of the last call of the thread (GetLastError).
    unsafe fn GetLastError() -> u32;

    /// Waits until `handle` is set or `milliseconds` pass
    /// (WaitForSingleObject).
    unsafe fn WaitForSingleObject(
        handle: *mut c_void,
        milliseconds: u32,
    ) -> u32;

    /// Writes `length` bytes of `source` into `file` (WriteFile).
    unsafe fn WriteFile(
        file: *mut c_void,
        source: *const c_void,
        length: u32,
        written: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
}

/// The state of one overlapped work (OVERLAPPED).
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u64,
    event: *mut c_void,
}

/// The table of AsyncOperationWithProgressCompletedHandler<DeploymentResult,
/// DeploymentProgress>.
#[repr(C)]
struct CompletionTable {
    unknown: Unknown,
    invoke: unsafe extern "system" fn(*mut c_void, *mut c_void, i32) -> i32,
}

/// The table of every completion.
static COMPLETION: CompletionTable = CompletionTable {
    unknown: Unknown {
        query_interface,
        add_ref: hold,
        release: hold,
    },
    invoke,
};

/// The delegate that writes the status of an ended operation into the
/// sending end `tx` of an eDMA pipe under the event `event` of its write.
#[repr(C)]
pub(crate) struct Completion {
    table: &'static CompletionTable,
    ids: &'static [Guid],
    tx: *mut c_void,
    event: *mut c_void,
}

impl Completion {
    /// The delegate answering the interfaces `ids` that writes into the
    /// sending end `tx`, the event of its write made ahead, so a machine
    /// out of events answers here, before the operation holds the delegate.
    pub(crate) fn new(ids: &'static [Guid], tx: *mut c_void) -> Result<Self> {
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            bail!(OutOfMemory, "an event answers {}", unsafe {
                GetLastError()
            });
        }
        Ok(Self {
            table: &COMPLETION,
            ids,
            tx,
            event,
        })
    }
}

/// Writes the delegate `this` into `object` for one of its interfaces.
unsafe extern "system" fn query_interface(
    this: *mut c_void,
    id: *const Guid,
    object: *mut *mut c_void,
) -> i32 {
    let completion = unsafe { &*this.cast::<Completion>() };
    let found = completion.ids.contains(unsafe { &*id });
    unsafe { *object = if found { this } else { ptr::null_mut() } };
    if found { S_OK } else { E_NOINTERFACE }
}

/// Answers one holder for the delegate that lives to the end of the process.
unsafe extern "system" fn hold(_: *mut c_void) -> u32 {
    1
}

/// Writes the status `status` of the ended operation into the pipe.
unsafe extern "system" fn invoke(
    this: *mut c_void,
    _: *mut c_void,
    status: i32,
) -> i32 {
    let completion = unsafe { &*this.cast::<Completion>() };
    let event = completion.event;
    let mut overlapped = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        event: event.map_addr(|event| event | OFF_PORT),
    };
    let status = status.to_le_bytes();
    let source = ptr::from_ref(&status[0]).cast();
    let written = unsafe {
        WriteFile(completion.tx, source, 1, ptr::null_mut(), &mut overlapped)
    };
    if written == 0 && unsafe { GetLastError() } == ERROR_IO_PENDING {
        unsafe { WaitForSingleObject(event, WITHOUT_LIMIT) };
    }
    unsafe { CloseHandle(event) };
    S_OK
}
