//! The external items of Windows that the controller must use.

use core::ffi::c_void;

// File metadata cannot distinguish an unused drive letter from an assigned
// drive that is currently unreachable. Windows exposes those assignments.
#[cfg(feature = "mount")]
pub(crate) fn assigned_drive_letters() -> wasm_direct_core::result::Result<u32>
{
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLogicalDrives() -> u32;
        fn GetLastError() -> u32;
    }

    // SAFETY: GetLogicalDrives takes no arguments and accesses no Rust memory.
    let assigned = unsafe { GetLogicalDrives() };
    if assigned == 0 {
        // SAFETY: This reads only the calling thread's Win32 error code.
        let code = unsafe { GetLastError() };
        wasm_direct_core::error::bail!(
            Other,
            "GetLogicalDrives answered {code}"
        );
    }
    Ok(assigned)
}

// Windows supplies the directory of its trusted system executables. The
// process builtins take a path and do not resolve that system directory.
#[cfg(any(
    feature = "update",
    feature = "filesystem",
    all(test, feature = "mount")
))]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetSystemDirectoryW(path: *mut u16, capacity: u32) -> u32;
    #[cfg(feature = "update")]
    fn GetWindowsDirectoryW(path: *mut u16, capacity: u32) -> u32;
    #[cfg(feature = "filesystem")]
    fn GetSystemWindowsDirectoryW(path: *mut u16, capacity: u32) -> u32;
    #[cfg(any(feature = "update", feature = "filesystem"))]
    fn GetTempPathW(capacity: u32, path: *mut u16) -> u32;
}

// The Windows API resolves the temporary path from the process environment
// and system directory when Clap supplies no override. The filesystem
// builtins require an already resolved path.
#[cfg(any(feature = "update", feature = "filesystem"))]
pub(crate) fn temporary_directory()
-> wasm_direct_core::result::Result<alloc::string::String> {
    unsafe extern "system" fn query(path: *mut u16, capacity: u32) -> u32 {
        // SAFETY: The caller supplies the buffer and capacity for GetTempPathW.
        unsafe { GetTempPathW(capacity, path) }
    }

    directory(query)
}

#[cfg(any(
    feature = "update",
    feature = "filesystem",
    all(test, feature = "mount")
))]
pub(crate) fn system_program(
    name: &str,
) -> wasm_direct_core::result::Result<alloc::string::String> {
    let directory = directory(GetSystemDirectoryW)?;
    Ok(alloc::format!(r"{directory}\{name}"))
}

#[cfg(feature = "update")]
pub(crate) fn windows_program(
    name: &str,
) -> wasm_direct_core::result::Result<alloc::string::String> {
    let directory = directory(GetWindowsDirectoryW)?;
    Ok(alloc::format!(r"{directory}\{name}"))
}

#[cfg(feature = "filesystem")]
pub(crate) fn system_windows_directory()
-> wasm_direct_core::result::Result<alloc::string::String> {
    directory(GetSystemWindowsDirectoryW)
}

#[cfg(feature = "filesystem")]
pub(crate) fn system_program_in(
    name: &str,
    root: &str,
) -> wasm_direct_core::result::Result<alloc::string::String> {
    use wasm_direct_core::error::ErrorKind;

    let windows = system_windows_directory()?;
    let path = system_program(name)?;
    let windows = windows.trim_end_matches('\\');
    let (_, suffix) = path
        .split_at_checked(windows.len())
        .filter(|(prefix, suffix)| {
            prefix.eq_ignore_ascii_case(windows) && suffix.starts_with('\\')
        })
        .ok_or(ErrorKind::InvalidFilename)?;
    let root = root.trim_end_matches(['\\', '/']);
    Ok(alloc::format!("{root}{suffix}"))
}

#[cfg(any(
    feature = "update",
    feature = "filesystem",
    all(test, feature = "mount")
))]
fn directory(
    query: unsafe extern "system" fn(*mut u16, u32) -> u32,
) -> wasm_direct_core::result::Result<alloc::string::String> {
    use alloc::{string::String, vec};
    use wasm_direct_core::error::ErrorKind;

    // SAFETY: A null buffer and zero capacity query the required size.
    let capacity = unsafe { query(core::ptr::null_mut(), 0) };
    if capacity == 0 {
        return Err(ErrorKind::NotFound.into());
    }
    let mut path = vec![0; capacity as usize];
    // SAFETY: The API writes at most `capacity` UTF-16 units.
    let length = unsafe { query(path.as_mut_ptr(), capacity) };
    if length == 0 || length >= capacity {
        return Err(ErrorKind::InvalidFilename.into());
    }
    String::from_utf16(&path[..length as usize])
        .map_err(|_| ErrorKind::InvalidFilename.into())
}

// The GStreamer D3D11 source counts displays in DXGI output order. The
// DXGI factory and User32 expose that ordering and virtual desktop bounds.
#[cfg(feature = "desktop")]
#[repr(C)]
pub(crate) struct DisplayRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[cfg(feature = "desktop")]
#[repr(C)]
pub(crate) struct DisplayInfo {
    pub size: u32,
    pub area: DisplayRect,
    pub work: DisplayRect,
    pub flags: u32,
}

#[cfg(feature = "desktop")]
#[repr(C)]
pub(crate) struct DxgiOutput {
    pub name: [u16; 32],
    pub area: DisplayRect,
    pub attached: i32,
    pub rotation: i32,
    pub monitor: *mut c_void,
}

#[cfg(feature = "desktop")]
#[link(name = "dxgi")]
unsafe extern "system" {
    pub(crate) fn CreateDXGIFactory1(
        interface: *const c_void,
        factory: *mut *mut c_void,
    ) -> i32;
}

#[cfg(feature = "desktop")]
#[link(name = "user32")]
unsafe extern "system" {
    pub(crate) fn GetMonitorInfoW(
        monitor: *mut c_void,
        info: *mut DisplayInfo,
    ) -> i32;

    /// Switches the calling thread to physical per-monitor coordinates for
    /// DXGI display discovery and cursor placement on mixed-DPI desktops.
    pub(crate) fn SetThreadDpiAwarenessContext(context: isize) -> isize;
}

// 교시: "버전은 get.mobilex.kr 에서 공표하며, 컨트롤러는 30분 단위 주기로
// 버전을 확인해 무중단 롤아웃을 한다. 이때 버전값은 당연하겠지만 콘솔에
// 하드코딩해선 안 된다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들,
// extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: the update owner names its own release by the SHA-256 of the
// executable it runs, the value each row of the manifest at get.mobilex.kr
// carries, so it needs the path of that executable. Windows keeps that path
// in the loader data of the process alone; no file names it (`\proc` stands
// absent in DataPond-VM). wasm-direct-core offers no work that names the
// executable or the id of the calling process: its builtins are clock,
// epipe, fs, fs_stream, pipe, process, process_pipe, socket, socket_stream,
// stdio and time, and the names current_exe, self/exe, GetModuleFileName
// and GetCurrentProcessId answer zero lines in its public works (one line of
// edma/windows/pipe.rs names the pipe of a spawn), so even a start of
// `tasklist` through the process builtins has no process id to ask for. The
// Clap parse of the controller keeps zero trace of the name the process
// started under.
#[cfg(any(feature = "mount", feature = "tray", feature = "update"))]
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

#[cfg(feature = "mount")]
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Reports the package identity of this process, or the required buffer
    /// size when queried with a null name.
    pub(crate) fn GetCurrentPackageFullName(
        length: *mut u32,
        name: *mut u16,
    ) -> i32;
}

// AppModel supplies the installed package directory and application ID of the
// current process. Neither the executable path nor a filesystem query
// identifies the package that Windows assigned to the process.
#[cfg(feature = "update")]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentPackagePath(length: *mut u32, path: *mut u16) -> i32;
    fn GetCurrentApplicationUserModelId(length: *mut u32, id: *mut u16) -> i32;
}

#[cfg(feature = "update")]
pub(crate) fn current_package_path()
-> wasm_direct_core::result::Result<Option<alloc::string::String>> {
    package_property(GetCurrentPackagePath)
}

#[cfg(feature = "update")]
pub(crate) fn current_application_id()
-> wasm_direct_core::result::Result<Option<alloc::string::String>> {
    package_property(GetCurrentApplicationUserModelId)
}

#[cfg(feature = "update")]
fn package_property(
    query: unsafe extern "system" fn(*mut u32, *mut u16) -> i32,
) -> wasm_direct_core::result::Result<Option<alloc::string::String>> {
    use alloc::{string::String, vec};
    use wasm_direct_core::error::{ErrorKind, bail};

    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    const APPMODEL_ERROR_NO_PACKAGE: i32 = 15_700;
    const APPMODEL_ERROR_NO_APPLICATION: i32 = 15_703;
    let mut length = 0;
    // SAFETY: AppModel uses a null output to query the size including NUL.
    let status = unsafe { query(&mut length, core::ptr::null_mut()) };
    if matches!(
        status,
        APPMODEL_ERROR_NO_PACKAGE | APPMODEL_ERROR_NO_APPLICATION
    ) {
        return Ok(None);
    }
    if status != ERROR_INSUFFICIENT_BUFFER || length == 0 {
        bail!(Other, "AppModel size query answered {status}");
    }
    let mut value = vec![0; length as usize];
    // SAFETY: The buffer is writable for the supplied UTF-16 capacity.
    let status = unsafe { query(&mut length, value.as_mut_ptr()) };
    if status != 0 {
        bail!(Other, "AppModel property query answered {status}");
    }
    let Some([text @ .., 0]) =
        value.get(..length as usize).filter(|value| value.len() > 1)
    else {
        return Err(ErrorKind::InvalidData.into());
    };
    Ok(Some(
        String::from_utf16(text).map_err(|_| ErrorKind::InvalidData)?,
    ))
}

// Explorer reads drive verbs from the Windows registry. The file and
// device-control works cannot register a verb on a fixed WinFsp volume.
#[cfg(feature = "mount")]
#[link(name = "advapi32")]
unsafe extern "system" {
    /// Removes a per-drive Explorer verb and its command subkey.
    pub(crate) fn RegDeleteTreeW(key: isize, subkey: *const u16) -> i32;

    pub(crate) fn RegSetKeyValueW(
        key: isize,
        subkey: *const u16,
        name: *const u16,
        kind: u32,
        data: *const c_void,
        bytes: u32,
    ) -> i32;
}

#[cfg(feature = "mount")]
#[link(name = "shell32")]
unsafe extern "system" {
    pub(crate) fn SHChangeNotify(
        event: i32,
        flags: u32,
        first: *const c_void,
        second: *const c_void,
    );
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
//
// Ground: the engine library names its own release by the SHA-256 of the
// library it runs from, and the loader keeps the path of a library in the
// loader data of the process alone, reached through the handle of that
// library; the library knows no handle of its own but an address inside it,
// which `GetModuleHandleExW` turns into that handle. wasm-direct-core offers
// zero works that name a loaded library.
#[cfg(feature = "engine")]
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Writes into `module` the handle of the library that holds the address
    /// `name` under `GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS` in `flags`, or
    /// of the loaded file name `name` without it, leaving its count of loads
    /// under `GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT`, and answers a
    /// value other than zero while it stays loaded (GetModuleHandleExW).
    pub(crate) unsafe fn GetModuleHandleExW(
        flags: u32,
        name: *const u16,
        module: *mut *mut c_void,
    ) -> i32;
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
//
// Ground: the engine that took over runs on a thread of its own, and a
// return from the main function of the resident ends the process with every
// thread in it, that engine among them; the end of the main thread alone
// keeps the process, which Windows ends with its last thread.
// wasm-direct-core offers zero works that end one thread.
#[cfg(feature = "resident")]
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Ends the calling thread with the exit code `code`, and the process
    /// with it when it is the last thread (ExitThread).
    pub(crate) unsafe fn ExitThread(code: u32) -> !;

    /// Starts an engine on a native thread with its own reserved stack.
    /// The engine raises its runtime on that thread.
    pub(crate) unsafe fn CreateThread(
        attributes: *const c_void,
        stack: usize,
        entry: unsafe extern "system" fn(*mut c_void) -> u32,
        argument: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> *mut c_void;
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
//
// Ground: an engine that handed over to a follower in its process keeps its
// thread and its runtime, since the queue of its eDMA works stands in the
// storage of that thread, which Windows frees at its end while the kernel
// still completes works into it; the engine that ends with zero follower
// then ends the process, those threads among it. wasm-direct-core offers
// zero works that end a process.
#[cfg(feature = "engine")]
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Ends the process with the exit code `code`, every thread in it
    /// (ExitProcess).
    pub(crate) unsafe fn ExitProcess(code: u32) -> !;
}

// 교시: "결함은 늘 우리 코드 탓"
//
// Ground: the watch of the controller ends a controller whose local HTTP
// owner or relay sessions stand answering nothing, and the restart task of
// the package starts it again on the `Application Error` event 1000 of its
// image alone (update/consts.rs). The watch ended through `panic!`, whose
// release build unwinds (the release profile sets no `panic = "abort"`), so
// it ended the thread of the watch alone: DataPond-ARM 643 stood from
// 2026-12-11 11:06 KST on with 110 connections of 127.0.0.1:17832 never
// accepted and its process alive past 12:00 KST. wasm-direct-core offers
// zero works that end a process; RaiseFailFastException ends it at once
// past every handler and reports it to Windows Error Reporting, the event
// the restart task takes.
#[cfg(feature = "http")]
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Ends the process at once as a crash of its image, past every
    /// exception handler (RaiseFailFastException).
    pub(crate) unsafe fn RaiseFailFastException(
        record: *const core::ffi::c_void,
        context: *const core::ffi::c_void,
        flags: u32,
    ) -> !;
}

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는 트레이
// 아이콘을 가져야 한다. 트레이 메뉴는 "Open" (콘솔 열기), "About", "Stop" 을
// 순서대로 두어야 한다. About 창 등 트레이 일체를 영어로 작성한다." and "반드시
// 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시"
// 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이
// 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서
// 근거 주석과 함께 정의되어야 한다."
//
// Ground: the taskbar of Windows takes an icon only through
// Shell_NotifyIconW for a window of the calling process, and hands each
// click on it to that window as its callback message; a window takes its
// messages only on the queue of the thread that made it, through
// GetMessageW and the window procedure of its class. wasm-direct-core offers
// no work that makes a window, a menu or an icon or waits on the message
// queue of a thread: its builtins are clock, epipe, fs, fs_stream, pipe,
// process, process_pipe, socket, socket_stream, stdio and time, and the
// names Shell_NotifyIcon, CreateWindowEx, GetMessage, TrackPopupMenu and
// MessageBox answer zero lines in its public works. The tray owner therefore
// runs on a worker of `PoolBuilder` of wasm-direct-core, the form of the
// WinFsp volume owner, whose thread GetMessageW holds while no message
// arrives, so the tray spends zero CPU at rest; its file read and its start
// of the console go through the eDMA builtins of wasm-direct-core.
cfg_select! {
    feature = "tray" => {
        /// The size of an icon for the small form (SM_CXSMICON), the
        /// icon of the notification area.
        pub(crate) const SM_CXSMICON: i32 = 49;

        /// The arrival of a device, a volume among them, in the `wParam` of
        /// WM_DEVICECHANGE (DBT_DEVICEARRIVAL).
        pub(crate) const DBT_DEVICEARRIVAL: usize = 0x8000;

        /// The removal of a device, a volume among them, in the `wParam` of
        /// WM_DEVICECHANGE (DBT_DEVICEREMOVECOMPLETE).
        pub(crate) const DBT_DEVICEREMOVECOMPLETE: usize = 0x8004;

        /// The version of the icon form CreateIconFromResourceEx reads.
        pub(crate) const ICON_VERSION: u32 = 0x0003_0000;

        /// The information icon of a message box (MB_ICONINFORMATION).
        pub(crate) const MB_ICONINFORMATION: u32 = 0x0000_0040;

        /// A menu item of text (MF_STRING).
        pub(crate) const MF_STRING: u32 = 0x0000_0000;

        /// The flags of the notification area icon: its callback message,
        /// its icon and its tip (NIF_MESSAGE | NIF_ICON | NIF_TIP).
        pub(crate) const NIF_ALL: u32 = 0x0000_0007;

        /// Adds the icon to the notification area (NIM_ADD).
        pub(crate) const NIM_ADD: u32 = 0;

        /// Removes the icon from the notification area (NIM_DELETE).
        pub(crate) const NIM_DELETE: u32 = 2;

        /// The menu answers the identifier of the chosen item and sends no
        /// notice of it (TPM_RETURNCMD | TPM_NONOTIFY).
        pub(crate) const TPM_RETURNCMD: u32 = 0x0000_0180;

        /// The close of a window (WM_CLOSE).
        pub(crate) const WM_CLOSE: u32 = 0x0010;

        /// The change of the devices that Windows sends to every top-level
        /// window of the session (WM_DEVICECHANGE): the one notice of a
        /// change of the volumes that reaches the session of the user, since
        /// the open of the mount manager answers permission denied there
        /// (ground a14 651) and wasm-direct-core holds no device notice.
        pub(crate) const WM_DEVICECHANGE: u32 = 0x0219;

        /// The release of the left mouse button (WM_LBUTTONUP).
        pub(crate) const WM_LBUTTONUP: u32 = 0x0202;

        /// The notice of the shell that the window posts back to its own
        /// queue: its message in `wParam` and its `lParam` (WM_APP + 1).
        pub(crate) const WM_NOTICE: u32 = 0x8001;

        /// The first message of the range RegisterWindowMessageW hands out.
        pub(crate) const WM_REGISTERED: u32 = 0xC000;

        /// The release of the right mouse button (WM_RBUTTONUP).
        pub(crate) const WM_RBUTTONUP: u32 = 0x0205;

        /// The callback message of the icon of the controller (WM_APP).
        pub(crate) const WM_TRAY: u32 = 0x8000;

        /// The window procedure of a window (WNDPROC).
        pub(crate) type WindowProcedure =
            unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize;

        /// A message of a thread queue (MSG).
        #[repr(C)]
        pub(crate) struct Message {
            pub(crate) window: *mut c_void,
            pub(crate) message: u32,
            pub(crate) wparam: usize,
            pub(crate) lparam: isize,
            pub(crate) time: u32,
            pub(crate) point: Point,
            pub(crate) private: u32,
        }

        /// The icon of the notification area in its first form
        /// (NOTIFYICONDATAW of NOTIFYICONDATA_V1_SIZE).
        #[repr(C)]
        pub(crate) struct NotifyIconData {
            pub(crate) size: u32,
            pub(crate) window: *mut c_void,
            pub(crate) id: u32,
            pub(crate) flags: u32,
            pub(crate) callback: u32,
            pub(crate) icon: *mut c_void,
            pub(crate) tip: [u16; 64],
        }

        /// A point of the screen (POINT).
        #[repr(C)]
        pub(crate) struct Point {
            pub(crate) x: i32,
            pub(crate) y: i32,
        }

        /// The class of a window (WNDCLASSW).
        #[repr(C)]
        pub(crate) struct WindowClass {
            pub(crate) style: u32,
            pub(crate) procedure: Option<WindowProcedure>,
            pub(crate) class_extra: i32,
            pub(crate) window_extra: i32,
            pub(crate) instance: *mut c_void,
            pub(crate) icon: *mut c_void,
            pub(crate) cursor: *mut c_void,
            pub(crate) background: *mut c_void,
            pub(crate) menu: *const u16,
            pub(crate) name: *const u16,
        }

        #[link(name = "shell32")]
        unsafe extern "system" {
            /// Adds, changes or removes the icon `data` of the notification
            /// area (Shell_NotifyIconW).
            pub(crate) unsafe fn Shell_NotifyIconW(
                message: u32,
                data: *const NotifyIconData,
            ) -> i32;
        }

        #[link(name = "user32")]
        unsafe extern "system" {
            /// Adds the item `id` of the text `item` to `menu`.
            pub(crate) unsafe fn AppendMenuW(
                menu: *mut c_void,
                flags: u32,
                id: usize,
                item: *const u16,
            ) -> i32;

            /// Makes an icon of `size` bytes in the icon form, PNG among
            /// them, at its own size for zero `width` and `height`.
            pub(crate) unsafe fn CreateIconFromResourceEx(
                bytes: *const u8,
                size: u32,
                icon: i32,
                version: u32,
                width: i32,
                height: i32,
                flags: u32,
            ) -> *mut c_void;

            /// Makes an empty menu of the shortcut form.
            pub(crate) unsafe fn CreatePopupMenu() -> *mut c_void;

            /// Makes a window of the class `class` on the calling thread.
            pub(crate) unsafe fn CreateWindowExW(
                extended: u32,
                class: *const u16,
                name: *const u16,
                style: u32,
                x: i32,
                y: i32,
                width: i32,
                height: i32,
                parent: *mut c_void,
                menu: *mut c_void,
                instance: *mut c_void,
                parameter: *mut c_void,
            ) -> *mut c_void;

            /// The default handling of a message of a window.
            pub(crate) unsafe fn DefWindowProcW(
                window: *mut c_void,
                message: u32,
                wparam: usize,
                lparam: isize,
            ) -> isize;

            /// Frees an icon CreateIconFromResourceEx made.
            pub(crate) unsafe fn DestroyIcon(icon: *mut c_void) -> i32;

            /// Frees a menu CreatePopupMenu made.
            pub(crate) unsafe fn DestroyMenu(menu: *mut c_void) -> i32;

            /// Ends a window the calling thread made.
            pub(crate) unsafe fn DestroyWindow(window: *mut c_void) -> i32;

            /// Hands `message` to the window procedure of its window.
            pub(crate) unsafe fn DispatchMessageW(
                message: *const Message,
            ) -> isize;

            /// Writes the position of the cursor into `point`.
            pub(crate) unsafe fn GetCursorPos(point: *mut Point) -> i32;

            /// Waits for the next message of the queue of the calling thread
            /// and writes it into `message`; answers zero for WM_QUIT.
            pub(crate) unsafe fn GetMessageW(
                message: *mut Message,
                window: *mut c_void,
                first: u32,
                last: u32,
            ) -> i32;

            /// Answers a measure of the system, such as SM_CXSMICON.
            pub(crate) unsafe fn GetSystemMetrics(index: i32) -> i32;

            /// Shows the modal window of `text` under `caption` over
            /// `window` and answers its chosen button.
            pub(crate) unsafe fn MessageBoxW(
                window: *mut c_void,
                text: *const u16,
                caption: *const u16,
                kind: u32,
            ) -> i32;

            /// Places `message` on the queue of the thread of `window`.
            pub(crate) unsafe fn PostMessageW(
                window: *mut c_void,
                message: u32,
                wparam: usize,
                lparam: isize,
            ) -> i32;

            /// Places WM_QUIT on the queue of the calling thread.
            pub(crate) unsafe fn PostQuitMessage(code: i32);

            /// Registers the window class `class`.
            pub(crate) unsafe fn RegisterClassW(
                class: *const WindowClass,
            ) -> u16;

            /// Answers the message the name `name` registers, such as
            /// `TaskbarCreated`.
            pub(crate) unsafe fn RegisterWindowMessageW(
                name: *const u16,
            ) -> u32;

            /// Brings `window` to the foreground, so a menu over it closes
            /// on a click elsewhere.
            pub(crate) unsafe fn SetForegroundWindow(
                window: *mut c_void,
            ) -> i32;

            /// Shows `menu` at `x`, `y` and answers the identifier of the
            /// chosen item, or zero.
            pub(crate) unsafe fn TrackPopupMenu(
                menu: *mut c_void,
                flags: u32,
                x: i32,
                y: i32,
                reserved: i32,
                window: *mut c_void,
                rectangle: *const c_void,
            ) -> i32;

            /// Removes the window class `class`.
            pub(crate) unsafe fn UnregisterClassW(
                class: *const u16,
                instance: *mut c_void,
            ) -> i32;
        }

        /// The window procedure of the tray window: the shell sends the
        /// callback message of the icon and its registered messages, such
        /// as `TaskbarCreated`, and Windows the arrival and the removal of a
        /// device, to the window outside its queue, so each one goes back
        /// to the queue as `WM_NOTICE` for the tray owner; the
        /// close posts WM_QUIT, which ends the menu, the About window and
        /// the queue loop of the thread alike; every other message takes
        /// DefWindowProcW.
        pub(crate) unsafe extern "system" fn notice(
            window: *mut c_void,
            message: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize {
            let notice = usize::try_from(message).unwrap_or_default();
            match message {
                WM_CLOSE => unsafe { PostQuitMessage(0) },
                WM_DEVICECHANGE
                    if matches!(
                        wparam,
                        DBT_DEVICEARRIVAL | DBT_DEVICEREMOVECOMPLETE
                    ) =>
                unsafe {
                    PostMessageW(window, WM_NOTICE, notice, lparam);
                },
                WM_TRAY | WM_REGISTERED.. => unsafe {
                    PostMessageW(window, WM_NOTICE, notice, lparam);
                },
                _ => {
                    return unsafe {
                        DefWindowProcW(window, message, wparam, lparam)
                    };
                }
            }
            0
        }
    }
    _ => {}
}

// 교시: "원격 리소스 간 직접 연결이 불가능한 경우, 반드시 홀펀칭해 고성능 VPN
// 을 뚫어 사용하라고 했다." and "반드시 사용해야만 하는 OS-의존성 외부
// 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: a hole punch sends every datagram of the machine from the one UDP
// port its peers name (RFC 5128 clause 3.3), and wasm-direct-core offers no
// send to an address: `builtins::socket::send` writes to the peer of a
// connected socket alone and `connect_udp` makes a new socket at a port the
// kernel picks, the ground of `sendto` on Linux and macOS, which the vpn case
// shows there. Windows holds no per-call `MSG_DONTWAIT`, so the `FIONBIO`
// request of ioctlsocket turns the endpoint to answer `WSAEWOULDBLOCK` at
// once while its send buffer stays full, which keeps the runtime thread free
// as `MSG_DONTWAIT` does. The candidate endpoints of a machine name the IPv4
// addresses of its interfaces; Linux reads them through the eDMA read of
// /proc/net/fib_trie and macOS through getifaddrs(3), and Windows holds them
// only in the tables of the IP helper, since wasm-direct-core names no
// interface. Its process route starts ipconfig for the listing: 51,315 us a
// start in DataPond-VM against 52,581 us of an empty `cmd /c rem`, 20 starts
// each in one ssh, and that start runs GetAdaptersAddresses of the same IP
// helper inside it (the iphlpapi imports of ipconfig.exe), so the route
// spends one start of a process beyond the one call of GetIpAddrTable that
// answers the table inside the controller.
#[cfg(feature = "vpn")]
#[link(name = "ws2_32")]
unsafe extern "system" {
    /// Sends `len` bytes at `buf` from the socket `s` under `flags` to the
    /// socket address of `tolen` bytes at `to`, or answers -1 on a failure
    /// (sendto of winsock2.h).
    pub(crate) unsafe fn sendto(
        s: usize,
        buf: *const u8,
        len: i32,
        flags: i32,
        to: *const u8,
        tolen: i32,
    ) -> i32;

    /// Runs the control `cmd` of the socket `s` on the value at `argp`, or
    /// answers -1 on a failure (ioctlsocket of winsock2.h).
    pub(crate) unsafe fn ioctlsocket(s: usize, cmd: i32, argp: *mut u32)
    -> i32;
}

#[cfg(feature = "vpn")]
#[link(name = "iphlpapi")]
unsafe extern "system" {
    /// Writes the table of the IPv4 addresses of the interfaces into the
    /// `size` bytes at `table`, or answers `ERROR_INSUFFICIENT_BUFFER` with
    /// the bytes it needs in `size` (GetIpAddrTable of iphlpapi.h).
    pub(crate) unsafe fn GetIpAddrTable(
        table: *mut u8,
        size: *mut u32,
        order: i32,
    ) -> u32;
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다."
//
// Ground: a capture pipeline connects to the loopback listener of its owner
// on a port of `PORTS` of the desktop mod, the first port free taken; the
// sockets of wasm-direct-core on Windows carry SO_REUSEADDR, under which
// Windows binds and listens on a port another listener holds with zero
// fault, so the bind answers no `AddrInUse` and two captures (two engines
// of one process, two controllers of a handover, two sessions) take one
// port and a pipeline reaches the listener of another. The listeners of the
// machine stand in the TCP table of the kernel alone, which
// wasm-direct-core reads in zero works.
#[cfg(feature = "desktop")]
#[link(name = "iphlpapi")]
unsafe extern "system" {
    /// Writes the table of the TCP listeners of the address family `family`
    /// under the class `class`, its count in its first `u32` and rows of six
    /// `u32` after it, into the `size` bytes at `table`, or answers
    /// `ERROR_INSUFFICIENT_BUFFER` with the bytes it needs in `size`
    /// (GetExtendedTcpTable of iphlpapi.h).
    pub(crate) unsafe fn GetExtendedTcpTable(
        table: *mut u8,
        size: *mut u32,
        order: i32,
        family: u32,
        class: i32,
        reserved: u32,
    ) -> u32;
}

// 교시: "남은일같은소리하네복구다끝냈냐고" and "반드시 사용해야만 하는
// OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시" 사용해야 하는
// 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을
// 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과
// 함께 정의되어야 한다."
//
// Ground: the IPv4 routes of the machine and the alias of each interface
// stand in the kernel alone; no file and no registry value holds the live
// table, and wasm-direct-core offers no routing work (its builtins listed
// above; `socket` opens sockets alone). The process builtins reach the table
// through a start of `route print` alone, a start for each read of the
// Routing view, which answers text of the console language of the machine.
#[link(name = "iphlpapi")]
unsafe extern "system" {
    /// Writes the table of the IPv4 routes, its count in its first `u32`
    /// and rows of 56 bytes after it, into the `size` bytes at `table`, or
    /// answers `ERROR_INSUFFICIENT_BUFFER` with the bytes it needs in `size`
    /// (GetIpForwardTable of iphlpapi.h).
    pub(crate) unsafe fn GetIpForwardTable(
        table: *mut u8,
        size: *mut u32,
        order: i32,
    ) -> u32;

    /// Answers in `*table` a `MIB_IF_TABLE2` the call allocates, its count
    /// in its first `u32` and its rows of 1,352 bytes from byte 8, and
    /// answers zero, else a fault (GetIfTable2 of netioapi.h).
    pub(crate) unsafe fn GetIfTable2(table: *mut *mut u8) -> u32;

    /// Frees a table GetIfTable2 allocated (FreeMibTable of netioapi.h).
    pub(crate) unsafe fn FreeMibTable(table: *mut u8);
}

// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가 즉각
// 가능하게 한다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들, extern
// import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히 wasm-direct-core
// 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을 명확히 입증한
// 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야 한다."
//
// Ground: the pointer and the keys of a viewer reach the desktop of the
// signed-in user only through the input stream of that desktop, which
// SendInput fills and whose cursor SetCursorPos places; no file, socket or
// pipe leads there, since the drivers of the keyboard and the pointer take
// their input from the devices alone. wasm-direct-core offers no work that
// reaches an input stream: its builtins are clock, epipe, fs, fs_stream,
// pipe, process, process_pipe, socket, socket_stream, stdio, tests and time,
// and the names SendInput, SetCursorPos, keybd_event and mouse_event answer
// zero lines in its sources. Each call returns as soon as the system queues
// its input, so it holds the runtime thread for no wait.
cfg_select! {
    feature = "desktop" => {
        /// The input of a key (INPUT_KEYBOARD).
        pub(crate) const INPUT_KEYBOARD: u32 = 1;

        /// The input of a pointer (INPUT_MOUSE).
        pub(crate) const INPUT_MOUSE: u32 = 0;

        /// A key of the extended set, after the prefix 0xE0 of its scan
        /// code (KEYEVENTF_EXTENDEDKEY).
        pub(crate) const KEYEVENTF_EXTENDEDKEY: u32 = 0x0001;

        /// The release of a key (KEYEVENTF_KEYUP).
        pub(crate) const KEYEVENTF_KEYUP: u32 = 0x0002;

        /// A key named by its scan code alone (KEYEVENTF_SCANCODE).
        pub(crate) const KEYEVENTF_SCANCODE: u32 = 0x0008;

        /// The press of the left button (MOUSEEVENTF_LEFTDOWN).
        pub(crate) const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;

        /// The release of the left button (MOUSEEVENTF_LEFTUP).
        pub(crate) const MOUSEEVENTF_LEFTUP: u32 = 0x0004;

        /// The press of the middle button (MOUSEEVENTF_MIDDLEDOWN).
        pub(crate) const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;

        /// The release of the middle button (MOUSEEVENTF_MIDDLEUP).
        pub(crate) const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;

        /// The press of the right button (MOUSEEVENTF_RIGHTDOWN).
        pub(crate) const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;

        /// The release of the right button (MOUSEEVENTF_RIGHTUP).
        pub(crate) const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;

        /// The turn of the wheel by its signed data (MOUSEEVENTF_WHEEL).
        pub(crate) const MOUSEEVENTF_WHEEL: u32 = 0x0800;

        /// The turn of the wheel by one notch away from the user
        /// (WHEEL_DELTA).
        pub(crate) const WHEEL_DELTA: i32 = 120;

        /// The event of an input (the union of INPUT).
        #[repr(C)]
        pub(crate) union Event {
            pub(crate) key: KeyInput,
            pub(crate) mouse: MouseInput,
        }

        /// An input of the input stream (INPUT).
        #[repr(C)]
        pub(crate) struct Input {
            pub(crate) kind: u32,
            pub(crate) event: Event,
        }

        /// The event of a key (KEYBDINPUT).
        #[derive(Clone, Copy)]
        #[repr(C)]
        pub(crate) struct KeyInput {
            pub(crate) key: u16,
            pub(crate) scan: u16,
            pub(crate) flags: u32,
            pub(crate) time: u32,
            pub(crate) extra: usize,
        }

        /// The event of a pointer (MOUSEINPUT), the signed turn of the wheel
        /// in `data`.
        #[derive(Clone, Copy)]
        #[repr(C)]
        pub(crate) struct MouseInput {
            pub(crate) dx: i32,
            pub(crate) dy: i32,
            pub(crate) data: i32,
            pub(crate) flags: u32,
            pub(crate) time: u32,
            pub(crate) extra: usize,
        }

        #[link(name = "user32")]
        unsafe extern "system" {
            /// Queues the `count` inputs at `inputs` of `size` bytes each on
            /// the input stream of the desktop of the calling thread and
            /// answers the number it queued (SendInput).
            pub(crate) unsafe fn SendInput(
                count: u32,
                inputs: *const Input,
                size: i32,
            ) -> u32;

            /// Moves the cursor to the point `x`, `y` of the screen, or
            /// answers zero (SetCursorPos).
            pub(crate) unsafe fn SetCursorPos(x: i32, y: i32) -> i32;
        }
    }
    _ => {}
}

// 교시: "원격 데스크톱에서 클립보드는 항상 동기화되어야 하므로" and "반드시
// 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시"
// 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이
// 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서
// 근거 주석과 함께 정의되어야 한다."
//
// Ground: the clipboard of the desktop of the signed-in user is an object of
// its window station, which takes and gives its text only through
// OpenClipboard, GetClipboardData, EmptyClipboard, SetClipboardData and
// CloseClipboard over a global memory block (GlobalAlloc, GlobalLock,
// GlobalUnlock, GlobalSize, GlobalFree); no file, socket or pipe holds it.
// wasm-direct-core offers no work that reaches a window station: its builtins
// are clock, epipe, fs, fs_stream, pipe, process, process_pipe, socket,
// socket_stream, stdio, tests and time, and the names OpenClipboard,
// GetClipboardData and SetClipboardData answer zero lines in its sources; a
// start of PowerShell Get-Clipboard through its process work at each read of
// a viewer, every 650 ms, would cost a process of hundreds of milliseconds
// each time. Each call returns once the window station answers, so it holds
// the runtime thread for no wait.
cfg_select! {
    feature = "desktop" => {
        /// The format of the text of the clipboard in UTF-16 with its NUL
        /// (CF_UNICODETEXT).
        pub(crate) const CF_UNICODETEXT: u32 = 13;

        /// A global memory block the clipboard can own (GMEM_MOVEABLE).
        pub(crate) const GMEM_MOVEABLE: u32 = 0x0002;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            /// Allocates a global memory block of `bytes` bytes with the
            /// flags `flags`, or answers null (GlobalAlloc).
            pub(crate) unsafe fn GlobalAlloc(
                flags: u32,
                bytes: usize,
            ) -> *mut c_void;

            /// Frees the global memory block `memory` and answers null
            /// (GlobalFree).
            pub(crate) unsafe fn GlobalFree(memory: *mut c_void)
            -> *mut c_void;

            /// Locks the global memory block `memory` and answers its first
            /// byte, or null (GlobalLock).
            pub(crate) unsafe fn GlobalLock(memory: *mut c_void)
            -> *mut c_void;

            /// Answers the bytes of the global memory block `memory`, or zero
            /// (GlobalSize).
            pub(crate) unsafe fn GlobalSize(memory: *mut c_void) -> usize;

            /// Unlocks the global memory block `memory` (GlobalUnlock).
            pub(crate) unsafe fn GlobalUnlock(memory: *mut c_void) -> i32;
        }

        #[link(name = "user32")]
        unsafe extern "system" {
            /// Closes the clipboard (CloseClipboard).
            pub(crate) unsafe fn CloseClipboard() -> i32;

            /// Empties the clipboard the calling thread opened
            /// (EmptyClipboard).
            pub(crate) unsafe fn EmptyClipboard() -> i32;

            /// Answers the global memory block of the format `format` of the
            /// clipboard, or null (GetClipboardData).
            pub(crate) unsafe fn GetClipboardData(format: u32) -> *mut c_void;

            /// Opens the clipboard for the window `owner`, the calling task
            /// for null, or answers zero while another task holds it
            /// (OpenClipboard).
            pub(crate) unsafe fn OpenClipboard(owner: *mut c_void) -> i32;

            /// Hands the global memory block `memory` to the clipboard as its
            /// format `format`, or answers null (SetClipboardData).
            pub(crate) unsafe fn SetClipboardData(
                format: u32,
                memory: *mut c_void,
            ) -> *mut c_void;
        }
    }
    _ => {}
}

// 교시: "파일 또한 드래그 앤 드롭으로 업로드할 수 있어야 하며" and "반드시
// 사용해야만 하는 OS-의존성 외부 함수들, extern import 등은 모두 그 "반드시"
// 사용해야 하는 근거를, 특히 wasm-direct-core 로는 절대 불가능하거나 비용이
// 비싼 (성능을 해치는) 경우임을 명확히 입증한 다음 src/os/<platform>.rs 에서
// 근거 주석과 함께 정의되어야 한다."
//
// Ground: the folder of the desktop of the signed-in user is a known folder
// of the shell, which the user or OneDrive moves out of the profile (such as
// %USERPROFILE%\OneDrive\Desktop) through the shell folders of the registry;
// only SHGetKnownFolderPath answers where it stands, in a string the task
// allocator owns (CoTaskMemFree). wasm-direct-core offers no work that reads
// the registry or the shell: its builtins are clock, epipe, fs, fs_stream,
// pipe, process, process_pipe, socket, socket_stream, stdio, tests and time,
// and the names SHGetKnownFolderPath, RegQueryValueEx and FOLDERID answer
// zero lines in its sources. The call reads the shell folders of the user
// once for each viewer that joins.
// Startup uses that same API when the Program Files override is absent.
cfg_select! {
    windows => {
        /// An identifier of the shell (GUID).
        #[repr(C)]
        pub(crate) struct Guid {
            pub(crate) data1: u32,
            pub(crate) data2: u16,
            pub(crate) data3: u16,
            pub(crate) data4: [u8; 8],
        }

        /// The known folder of the desktop of the user (FOLDERID_Desktop,
        /// B4BFCC3A-DB2C-424C-B029-7FE99A87C641).
        #[cfg(feature = "desktop")]
        pub(crate) const FOLDERID_DESKTOP: Guid = Guid {
            data1: 0xB4BF_CC3A,
            data2: 0xDB2C,
            data3: 0x424C,
            data4: [0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41],
        };

        /// The folder of programs of the machine, on whatever volume it
        /// installed to (FOLDERID_ProgramFiles,
        /// 905E63B6-C1BF-494E-B29C-65B732D3D21A).
        pub(crate) const FOLDERID_PROGRAM_FILES: Guid = Guid {
            data1: 0x905E_63B6,
            data2: 0xC1BF,
            data3: 0x494E,
            data4: [0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A],
        };

        /// The user's Local AppData folder (FOLDERID_LocalAppData).
        #[cfg(feature = "desktop")]
        pub(crate) const FOLDERID_LOCAL_APP_DATA: Guid = Guid {
            data1: 0xF1B3_2785,
            data2: 0x6FBA,
            data3: 0x4FCF,
            data4: [0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91],
        };

        #[link(name = "ole32")]
        unsafe extern "system" {
            /// Frees the memory `memory` of the task allocator
            /// (CoTaskMemFree).
            pub(crate) unsafe fn CoTaskMemFree(memory: *mut c_void);
        }

        #[link(name = "shell32")]
        unsafe extern "system" {
            /// Writes the path of the known folder `id` of the calling user
            /// into `path`, a string of the task allocator in UTF-16 with its
            /// NUL, and answers zero (SHGetKnownFolderPath).
            pub(crate) unsafe fn SHGetKnownFolderPath(
                id: *const Guid,
                flags: u32,
                token: *mut c_void,
                path: *mut *mut u16,
            ) -> i32;
        }
    }
    _ => {}
}

pub(crate) fn program_files()
-> wasm_direct_core::result::Result<alloc::string::String> {
    use alloc::string::String;
    use core::{ptr, slice};
    use wasm_direct_core::error::ErrorKind;

    let mut path = ptr::null_mut();
    // SAFETY: The null token selects the calling user and path is an output
    // slot.
    let status = unsafe {
        SHGetKnownFolderPath(
            &FOLDERID_PROGRAM_FILES,
            0,
            ptr::null_mut(),
            &mut path,
        )
    };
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
        String::from_utf16(units).map_err(|_| ErrorKind::InvalidFilename.into())
    };
    // SAFETY: The shell allocated the path through the task allocator.
    unsafe { CoTaskMemFree(path.cast()) };
    result
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들,
// extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: the view of a screen of another machine reaches this controller
// over one TCP connection through the network of the account, and a
// controller of that machine that ends behind that network sends no end, so
// the view stands silent for `SILENT` (DataPond-VM at release 517: 90 s with
// zero pictures at its update). The keepalive of TCP ends such a connection
// at the reset or the silence of its peer within seconds while a live peer
// answers each probe. wasm-direct-core sets REUSEADDR, the buffers and
// NODELAY on each stream socket it makes (edma/windows/socket.rs
// `set_option`) and its `builtins::socket` holds no work that sets another
// option of a socket.
#[cfg(feature = "desktop")]
#[link(name = "ws2_32")]
unsafe extern "system" {
    /// Sets the option `optname` of the level `level` of the socket `s` to
    /// the `optlen` bytes at `optval`, or answers -1 on a failure (setsockopt
    /// of winsock2.h).
    pub(crate) unsafe fn setsockopt(
        s: usize,
        level: i32,
        optname: i32,
        optval: *const u8,
        optlen: i32,
    ) -> i32;
}

// 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이 끊기지 않게
// 하는 것을 포함한다." and "반드시 사용해야만 하는 OS-의존성 외부 함수들,
// extern import 등은 모두 그 "반드시" 사용해야 하는 근거를, 특히
// wasm-direct-core 로는 절대 불가능하거나 비용이 비싼 (성능을 해치는) 경우임을
// 명확히 입증한 다음 src/os/<platform>.rs 에서 근거 주석과 함께 정의되어야
// 한다."
//
// Ground: the stop of a handover names the id of the process of the
// successor, under which a controller of an earlier release copies the
// handles of its TAP device and its UDP endpoint into that process; those
// copies hold the device, which Windows opens once at a time (a second open
// of the device of DataPond-VM answers "A device attached to the system is
// not functioning" while a handle stands), so the successor ends them
// through CloseHandle ahead of its own open. wasm-direct-core offers no work
// that names the id of the calling process or ends a handle it never
// opened: its builtins are clock, epipe, fs, fs_stream, pipe, process,
// process_pipe, socket, socket_stream, stdio and time.
#[cfg(feature = "vpn")]
#[link(name = "kernel32")]
unsafe extern "system" {
    /// The id of the calling process (GetCurrentProcessId).
    pub(crate) unsafe fn GetCurrentProcessId() -> u32;
}

#[cfg(any(feature = "resident", feature = "vpn"))]
#[link(name = "kernel32")]
unsafe extern "system" {
    /// Releases the handle `handle` (CloseHandle).
    pub(crate) unsafe fn CloseHandle(handle: *mut c_void) -> i32;
}
