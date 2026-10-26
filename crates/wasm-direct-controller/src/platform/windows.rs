//! Native Windows notification-area icon and desktop message loop.
use super::consts;
use alloc::vec::Vec;
use core::ptr;
use wasm_direct_core::{error::ErrorKind, result::Result};
use windows_sys::Win32::{
    Foundation::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::{Shell::*, WindowsAndMessaging::*},
};

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(core::iter::once(0)).collect()
}

// 교시: "컨트롤러도 마찬가지로 내 화면에 터미널 따위를 띄우는 일이
// 없게 하라."
// The resident retains Winsock until its runtimes and workers have joined.
// Closing their final sockets must leave the provider available while the
// remaining native handles are released.
pub struct Host;

impl Host {
    pub fn open() -> Result<Self> {
        use windows_sys::Win32::{
            Networking::WinSock::WSAStartup,
            System::Diagnostics::Debug::{
                SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
                SEM_NOOPENFILEERRORBOX, SetErrorMode,
            },
        };

        // SAFETY: the process owns its error mode and the WSADATA output.
        unsafe {
            SetErrorMode(
                SEM_FAILCRITICALERRORS
                    | SEM_NOGPFAULTERRORBOX
                    | SEM_NOOPENFILEERRORBOX,
            );
        }
        let mut data = core::mem::MaybeUninit::uninit();
        let code =
            unsafe { WSAStartup(consts::WINSOCK_VERSION, data.as_mut_ptr()) };
        if code != 0 {
            return Err(wasm_direct_core::error::Error::from_raw_os_error(
                code,
            ));
        }
        Ok(Self)
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        unsafe { windows_sys::Win32::Networking::WinSock::WSACleanup() };
    }
}

// 교시: "모든 검증은 Chrome headless 로 console.mobilex.kr 에 ho.kim 계정으로
// 접속해서 직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
// Important diagnostics have one bounded owner. Unstructured stdio never
// creates an additional file for the scheduled GUI resident.
pub fn logs(_directory: &str) -> Result<()> {
    use windows_sys::Win32::{
        Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_CHAR, GetFileType,
            OPEN_EXISTING,
        },
        System::Console::{GetStdHandle, SetStdHandle},
    };
    for slot in consts::STANDARD_STREAMS {
        let inherited = unsafe { GetStdHandle(slot) };
        // 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
        // Task Scheduler can supply NUL handles to a GUI application.
        if !inherited.is_null()
            && inherited != INVALID_HANDLE_VALUE
            && unsafe { GetFileType(inherited) } != FILE_TYPE_CHAR
        {
            continue;
        }
        let path = wide(consts::NULL_DEVICE);
        // SAFETY: the filename lives through CreateFileW; SetStdHandle owns
        // this process-lifetime device handle after the successful call.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                core::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(wasm_direct_core::error::Error::last_os_error());
        }
        if unsafe { SetStdHandle(slot, handle) } == 0 {
            let error = wasm_direct_core::error::Error::last_os_error();
            unsafe { CloseHandle(handle) };
            return Err(error);
        }
    }
    Ok(())
}

pub fn open(url: &str) -> Result<()> {
    let operation = wide("open");
    let url = wide(url);
    // SAFETY: both UTF-16 strings remain owned until ShellExecuteW returns.
    let result = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            operation.as_ptr(),
            url.as_ptr(),
            ptr::null(),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if result.addr() <= 32 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(feature = "lifecycle")]
unsafe extern "system" fn procedure(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe { DefWindowProcW(window, message, wparam, lparam) }
}

#[cfg(feature = "lifecycle")]
fn menu(window: HWND) -> Result<usize> {
    // SAFETY: the tray task owns this invisible window and its transient menu.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return Err(wasm_direct_core::error::Error::last_os_error());
        }
        let result = (|| {
            for (id, label) in consts::TRAY_MENU {
                if AppendMenuW(menu, MF_STRING, id, wide(label).as_ptr()) == 0 {
                    return Err(wasm_direct_core::error::Error::last_os_error());
                }
            }
            let mut cursor = POINT { x: 0, y: 0 };
            GetCursorPos(&mut cursor);
            SetForegroundWindow(window);
            Ok(TrackPopupMenu(
                menu,
                TPM_RETURNCMD,
                cursor.x,
                cursor.y,
                0,
                window,
                ptr::null(),
            ) as usize)
        })();
        DestroyMenu(menu);
        result
    }
}

// 교시: "서비스 데몬 형태로 동작하며, 데스크톱 환경인 경우 트레이 아이콘을
// 지원해 상주해야 함." The core task owns the icon, window and settings;
// callbacks share no state.
#[cfg(feature = "lifecycle")]
pub async fn tray(
    console_origin: &str,
    shutdown: &crate::shutdown::Signal,
) -> Result<()> {
    let class = wide(consts::TRAY_CLASS);
    unsafe {
        let instance = GetModuleHandleW(ptr::null());
        let mut pixels = super::icon::resource();
        let artwork = CreateIconFromResourceEx(
            pixels.as_mut_ptr(),
            pixels.len() as u32,
            1,
            consts::ICON_VERSION,
            consts::ICON_PIXELS,
            consts::ICON_PIXELS,
            LR_DEFAULTCOLOR,
        );
        if artwork.is_null() {
            return Err(wasm_direct_core::error::Error::last_os_error());
        }
        let mut definition: WNDCLASSW = core::mem::zeroed();
        definition.lpfnWndProc = Some(procedure);
        definition.hInstance = instance;
        definition.hIcon = artwork;
        definition.lpszClassName = class.as_ptr();
        if RegisterClassW(&definition) == 0 {
            let error = wasm_direct_core::error::Error::last_os_error();
            DestroyIcon(artwork);
            return Err(error);
        }
        let window = CreateWindowExW(
            0,
            class.as_ptr(),
            class.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            instance,
            ptr::null(),
        );
        if window.is_null() {
            let error = wasm_direct_core::error::Error::last_os_error();
            UnregisterClassW(class.as_ptr(), instance);
            DestroyIcon(artwork);
            return Err(error);
        }
        let mut icon: NOTIFYICONDATAW = core::mem::zeroed();
        icon.cbSize = core::mem::size_of_val(&icon) as u32;
        icon.hWnd = window;
        icon.uID = consts::TRAY_OPEN as u32;
        icon.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        icon.uCallbackMessage = consts::TRAY;
        icon.hIcon = artwork;
        let tooltip = wide(consts::TRAY_TOOLTIP);
        icon.szTip[..tooltip.len()].copy_from_slice(&tooltip);
        let result = async {
            if Shell_NotifyIconW(NIM_ADD, &icon) == 0 {
                return Err(wasm_direct_core::error::Error::last_os_error());
            }
            let mut message: MSG = core::mem::zeroed();
            while !shutdown.stopped().await? {
                while PeekMessageW(
                    &mut message,
                    ptr::null_mut(),
                    0,
                    0,
                    PM_REMOVE,
                ) > 0
                {
                    if message.message == WM_QUIT {
                        shutdown.request().await?;
                        break;
                    }
                    if message.hwnd == window && message.message == consts::TRAY
                    {
                        let selected =
                            if message.lParam == WM_LBUTTONDBLCLK as isize {
                                consts::TRAY_OPEN
                            } else if message.lParam == WM_RBUTTONUP as isize {
                                menu(window)?
                            } else {
                                0
                            };
                        if selected == consts::TRAY_OPEN {
                            open(console_origin)?;
                        }
                        if selected == consts::TRAY_EXIT {
                            shutdown.request().await?;
                        }
                    } else {
                        TranslateMessage(&message);
                        DispatchMessageW(&message);
                    }
                }
                crate::time::sleep(core::time::Duration::from_millis(
                    consts::TRAY_POLL_MILLISECONDS,
                ))
                .await?;
            }
            Ok(())
        }
        .await;
        Shell_NotifyIconW(NIM_DELETE, &icon);
        DestroyWindow(window);
        UnregisterClassW(class.as_ptr(), instance);
        DestroyIcon(artwork);
        result
    }
}
