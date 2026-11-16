//! Native tray operations retain the resident's window across engine changes.

mod about;
mod consts;

use alloc::{format, string::String, vec::Vec};
use core::{cell::Cell, ptr, time::Duration};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    result::Result,
};
use windows_sys::Win32::{
    Foundation::{
        GetLastError, HWND, LPARAM, LRESULT, POINT, RECT, SetLastError, WPARAM,
    },
    Graphics::Gdi::{
        GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO,
        MonitorFromPoint,
    },
    System::{
        LibraryLoader::GetModuleFileNameW,
        Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_DWORD,
            RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW, RegGetValueW,
            RegOpenKeyExW, RegSetKeyValueW,
        },
        SystemInformation::GetWindowsDirectoryW,
    },
    UI::Shell::{
        DefSubclassProc, NOTIFYICONIDENTIFIER, RemoveWindowSubclass,
        SetWindowSubclass, Shell_NotifyIconGetRect,
    },
    UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, DestroyMenu, DispatchMessageW,
        FindWindowW, GetCursorPos, GetPropW, GetSystemMetrics, MF_STRING, MSG,
        PM_REMOVE, PeekMessageW, PostMessageW, SM_MENUDROPALIGNMENT,
        SetForegroundWindow, SetPropW, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
        TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTALIGN, TPM_RIGHTBUTTON,
        TPM_VERTICAL, TPM_WORKAREA, TPMPARAMS, TrackPopupMenuEx,
        TranslateMessage, WM_COMMAND, WM_CONTEXTMENU, WM_NULL, WM_QUIT,
        WM_UNINITMENUPOPUP,
    },
};

// 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
// 순서대로 두어야 한다."
#[repr(usize)]
pub enum Command {
    Open = consts::MENU_OPEN,
    About = consts::MENU_ABOUT,
    Stop = consts::MENU_STOP,
}

// 교시: "표준 메뉴를 지좆대로 무시하고 쳐 만드네?"
// Windows owns popup tracking, keyboard navigation and outside-click
// dismissal on the tray's dedicated worker.
pub(crate) fn menu(window: usize, x: i32, y: i32) -> usize {
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return 0;
    }
    let opened = (|| {
        for (command, label) in [
            (Command::Open, consts::MENU_OPEN_LABEL),
            (Command::About, consts::MENU_ABOUT_LABEL),
            (Command::Stop, consts::MENU_STOP_LABEL),
        ] {
            let label: Vec<u16> = label.encode_utf16().chain(Some(0)).collect();
            if unsafe {
                AppendMenuW(menu, MF_STRING, command as usize, label.as_ptr())
            } == 0
            {
                return false;
            }
        }
        let window = window as HWND;
        // 교시: "트레이 메뉴창이 하단바에 먹히는 좆같은 구현은 누가 쳐 했지?"
        // The icon anchors the system menu; the monitor's work area keeps
        // every item above the taskbar, including on secondary monitors.
        let identifier = NOTIFYICONIDENTIFIER {
            cbSize: size_of::<NOTIFYICONIDENTIFIER>() as u32,
            hWnd: window,
            uID: consts::ICON_ID,
            ..Default::default()
        };
        let mut icon = RECT::default();
        let result = unsafe { Shell_NotifyIconGetRect(&identifier, &mut icon) };
        if result < 0 {
            unsafe { SetLastError(result as u32) };
            return false;
        }
        let anchor = POINT {
            x: x.clamp(icon.left, icon.right),
            y: y.clamp(icon.top, icon.bottom),
        };
        let monitor =
            unsafe { MonitorFromPoint(anchor, MONITOR_DEFAULTTONEAREST) };
        let mut information = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if unsafe { GetMonitorInfoW(monitor, &mut information) } == 0 {
            return false;
        }
        let work = information.rcWork;
        let x = ((icon.left + icon.right) / 2).clamp(work.left, work.right);
        let y = icon.top.clamp(work.top, work.bottom);
        let parameters = TPMPARAMS {
            cbSize: size_of::<TPMPARAMS>() as u32,
            rcExclude: icon,
        };
        let alignment =
            if unsafe { GetSystemMetrics(SM_MENUDROPALIGNMENT) } != 0 {
                TPM_RIGHTALIGN
            } else {
                TPM_LEFTALIGN
            };
        unsafe {
            SetForegroundWindow(window);
            SetLastError(0);
        }
        let command = unsafe {
            TrackPopupMenuEx(
                menu,
                TPM_RIGHTBUTTON
                    | alignment
                    | TPM_BOTTOMALIGN
                    | TPM_VERTICAL
                    // 교시: "트레이 메뉴창이 하단바에 먹히는 좆같은 구현은
                    // 누가 쳐 했지?" System placement uses the work area.
                    | TPM_WORKAREA
                    | TPM_RETURNCMD
                    | TPM_NONOTIFY,
                x,
                y,
                window,
                &parameters,
            )
        };
        let code = if command == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        // The resident receives ownership when this call returns. Queue
        // dismissal afterwards so that it releases the completed popup.
        unsafe {
            SetPropW(window, consts::MENU_ERROR, code as usize as _);
            PostMessageW(window, WM_UNINITMENUPOPUP, menu as usize, 0);
            PostMessageW(window, WM_NULL, 0, 0);
            if command != 0 {
                PostMessageW(window, WM_COMMAND, command as usize, 0);
            }
        }
        true
    })();
    if opened {
        menu as usize
    } else {
        let code = unsafe { GetLastError() };
        unsafe {
            DestroyMenu(menu);
            SetLastError(code);
        }
        0
    }
}

// 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
// 순서대로 두어야 한다."
// The shell callback opens and releases its popup on the window's thread.
// Its stack-owned callback remains installed only while this engine pumps
// messages, so an automatic update can unload the completed engine.
unsafe extern "system" fn procedure(
    window: HWND,
    message: u32,
    word: WPARAM,
    parameter: LPARAM,
    _subclass: usize,
    reference: usize,
) -> LRESULT {
    if message == consts::CALLBACK && parameter as u16 as u32 == WM_CONTEXTMENU
    {
        let tracking = unsafe { &*(reference as *const Cell<bool>) };
        if tracking.replace(true) {
            return 0;
        }
        let requests = unsafe { GetPropW(window, consts::REQUESTS) } as usize;
        unsafe {
            SetPropW(window, consts::REQUESTS, requests.saturating_add(1) as _);
        }
        let mut point = POINT::default();
        unsafe { GetCursorPos(&mut point) };
        let popup = menu(window as usize, point.x, point.y);
        if popup != 0 {
            unsafe { DestroyMenu(popup as _) };
        } else {
            unsafe {
                SetPropW(
                    window,
                    consts::MENU_ERROR,
                    GetLastError() as usize as _,
                );
            }
        }
        tracking.set(false);
        return 0;
    }
    if message == WM_COMMAND
        && parameter == 0
        && word as u16 as usize == Command::About as usize
    {
        if let Err(code) = about::open(window) {
            unsafe { SetPropW(window, consts::MENU_ERROR, code as usize as _) };
        }
        return 0;
    }
    unsafe { DefSubclassProc(window, message, word, parameter) }
}

// 교시: "Windows 에서 Data Pond (즉 컨트롤러) 는 항상 패널 아이콘이
// 있어야 한다." Explorer records each notification icon by executable path;
// a new package path stays in the overflow area until its entry is promoted.
// The package manifest disables registry write virtualization, so the value
// reaches the user's own NotifyIconSettings entry.
fn promote() -> bool {
    let mut module = [0u16; consts::SYSTEM_PATH_UNITS];
    let length = unsafe {
        GetModuleFileNameW(
            ptr::null_mut(),
            module.as_mut_ptr(),
            module.len() as u32,
        )
    } as usize;
    if length == 0 || length >= module.len() {
        return false;
    }
    let Ok(module) = String::from_utf16(&module[..length]) else {
        return false;
    };
    // The package directory and file name identify this icon's shell entry.
    let start = module
        .rmatch_indices('\\')
        .nth(consts::SETTINGS_COMPONENTS - 1)
        .map_or(0, |(index, _)| index);
    let executable = &module[start..];
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: the terminated subkey name and the output handle outlive the
    // call.
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            consts::SETTINGS,
            0,
            KEY_READ | KEY_SET_VALUE,
            &mut key,
        )
    } != 0
    {
        return false;
    }
    let mut done = false;
    let mut index = 0;
    let mut name = [0u16; consts::SETTINGS_NAME_UNITS];
    let mut value = [0u16; consts::SETTINGS_PATH_UNITS];
    loop {
        let mut units = name.len() as u32;
        // SAFETY: the opened key and the unit-counted name buffer are live.
        if unsafe {
            RegEnumKeyExW(
                key,
                index,
                name.as_mut_ptr(),
                &mut units,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        } != 0
        {
            break;
        }
        index += 1;
        let mut bytes = size_of_val(&value) as u32;
        // SAFETY: the enumerated name is terminated and the value buffer is
        // byte-counted.
        if unsafe {
            RegGetValueW(
                key,
                name.as_ptr(),
                consts::SETTINGS_PATH,
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                value.as_mut_ptr().cast(),
                &mut bytes,
            )
        } != 0
        {
            continue;
        }
        let end = value
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(value.len());
        let Ok(recorded) = String::from_utf16(&value[..end]) else {
            continue;
        };
        if !recorded
            .get(recorded.len().saturating_sub(executable.len())..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(executable))
        {
            continue;
        }
        let flag = 1u32;
        // SAFETY: the enumerated name and the DWORD value outlive the call.
        done = unsafe {
            RegSetKeyValueW(
                key,
                name.as_ptr(),
                consts::SETTINGS_PROMOTED,
                REG_DWORD,
                ptr::from_ref(&flag).cast(),
                size_of::<u32>() as u32,
            )
        } == 0;
        break;
    }
    // SAFETY: the key was opened above and closes once.
    unsafe { RegCloseKey(key) };
    done
}

struct Dispatch(HWND);

impl Drop for Dispatch {
    fn drop(&mut self) {
        unsafe {
            RemoveWindowSubclass(self.0, Some(procedure), consts::SUBCLASS);
        }
    }
}

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
// 트레이 아이콘을 가져야 한다."
// The caller owns this thread's window. The engine dispatches its messages
// without replacing the window, icon or controller process.
pub(crate) fn dispatch() -> bool {
    let window = unsafe { FindWindowW(consts::CLASS, ptr::null()) };
    // 교시: "Windows 에서 Data Pond (즉 컨트롤러) 는 항상 패널 아이콘이
    // 있어야 한다."
    // Explorer creates the entry after the icon appears. The window keeps
    // the promotion across automatic engine updates.
    if unsafe { GetPropW(window, consts::PROMOTED) }.is_null() && promote() {
        unsafe { SetPropW(window, consts::PROMOTED, 1usize as _) };
    }
    let tracking = Cell::new(false);
    let attached = unsafe {
        SetWindowSubclass(
            window,
            Some(procedure),
            consts::SUBCLASS,
            &tracking as *const Cell<bool> as usize,
        )
    };
    if attached == 0 {
        unsafe {
            SetPropW(window, consts::MENU_ERROR, GetLastError() as usize as _);
        }
        return true;
    }
    let _dispatch = Dispatch(window);
    unsafe { SetPropW(window, consts::HANDLER, attached as usize as _) };
    let mut message = MSG::default();
    for _ in 0..consts::MESSAGES {
        if unsafe {
            PeekMessageW(&mut message, ptr::null_mut(), 0, 0, PM_REMOVE)
        } == 0
        {
            break;
        }
        if message.message == WM_QUIT {
            return false;
        }
        unsafe {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    true
}

// 교시: "모든 검증은 Chrome headless 로 console.mobilex.kr 에 ho.kim
// 계정으로 접속해서 직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
// The console reads actual shell delivery and the native menu's last error.
pub(crate) fn status(window: HWND) -> serde_json::Value {
    serde_json::json!({
        "handler": !unsafe { GetPropW(window, consts::HANDLER) }.is_null(),
        "requests": unsafe { GetPropW(window, consts::REQUESTS) } as usize,
        "error": unsafe { GetPropW(window, consts::MENU_ERROR) } as usize,
    })
}

// 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
// 예외는 없다."
pub(crate) async fn open(console: &str) -> Result<()> {
    let mut path = [0u16; consts::SYSTEM_PATH_UNITS];
    let length =
        unsafe { GetWindowsDirectoryW(path.as_mut_ptr(), path.len() as u32) }
            as usize;
    if length == 0 || length >= path.len() {
        return Err(Error::last_os_error());
    }
    let directory = String::from_utf16(&path[..length])
        .map_err(|_| ErrorKind::InvalidData)?;
    let program = format!("{directory}\\{}", consts::URL_PROGRAM);
    // 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
    // 순서대로 두어야 한다."
    // Explorer dispatches the single quoted URL through its shell owner.
    let process =
        builtins::process::spawn(&program, &[console], &directory, "", "")
            .await?;
    let answer = loop {
        match builtins::process::status(process).await {
            Ok(consts::PROCESS_RUNNING) => {
                builtins::time::sleep(Duration::from_millis(
                    consts::POLL_MILLISECONDS,
                ))
                .await?;
            }
            // 교시: "트레이 메뉴는 \"Open\" (콘솔 열기), \"About\", \"Stop\" 을
            // 순서대로 두어야 한다."
            // Explorer has handed the URL to the browser when it completes.
            Ok(_) => break Ok(()),
            Err(error) => break Err(error),
        }
    };
    let released = builtins::process::release(process).await;
    answer.and(released)
}
