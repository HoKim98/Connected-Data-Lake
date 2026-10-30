//! Native ownership of the controller's user-session notification window.

mod consts;

use core::{mem, ptr};
use serde_json::{Value, json};
use wasm_direct_core::{error::Error, result::Result};
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, HANDLE, POINT},
    Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    },
    System::{
        RemoteDesktop::ProcessIdToSessionId,
        StationsAndDesktops::{
            CloseDesktop, DESKTOP_READOBJECTS, GetProcessWindowStation,
            GetThreadDesktop, GetUserObjectInformationW, OpenInputDesktop,
            UOI_NAME,
        },
        Threading::{
            GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId,
            OpenProcessToken,
        },
    },
    UI::WindowsAndMessaging::{
        FindWindowW, GetCursorPos, GetWindowThreadProcessId, IsHungAppWindow,
    },
};

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
// 트레이 아이콘을 가져야 한다."
pub(crate) fn status() -> Result<Value> {
    let process = unsafe { GetCurrentProcessId() };
    let mut session = 0;
    if unsafe { ProcessIdToSessionId(process, &mut session) } == 0 {
        return Err(Error::last_os_error());
    }
    let window = unsafe { FindWindowW(consts::CLASS, ptr::null()) };
    let mut owner = 0;
    let thread = unsafe { GetWindowThreadProcessId(window, &mut owner) };
    Ok(json!({
        "process": process,
        "session": session,
        "thread": unsafe { GetCurrentThreadId() },
        "desktop": desktop()?,
        "tray": {
            "process": owner,
            "thread": thread,
            "responsive": !window.is_null()
                && unsafe { IsHungAppWindow(window) } == 0,
            "menu": crate::tray::status(window),
        },
    }))
}

// 교시: "직접 화면과 로그를 보면서 제어하는 방식만 허용한다."
// Native desktop ownership accompanies the resident's existing status.
fn desktop() -> Result<Value> {
    let mut token = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        == 0
    {
        return Err(Error::last_os_error());
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut length = 0;
    let result = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            mem::size_of_val(&elevation) as u32,
            &mut length,
        )
    };
    let error = (result == 0).then(Error::last_os_error);
    unsafe { CloseHandle(token) };
    if let Some(error) = error {
        return Err(error);
    }
    let mut point = POINT { x: 0, y: 0 };
    let cursor = unsafe { GetCursorPos(&mut point) };
    let cursor_error = if cursor == 0 {
        unsafe { GetLastError() }
    } else {
        0
    };
    let input = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
    let value = json!({
        "elevated": elevation.TokenIsElevated != 0,
        "station": object_name(unsafe { GetProcessWindowStation() }),
        "thread": object_name(unsafe { GetThreadDesktop(GetCurrentThreadId()) }),
        "input": object_name(input),
        "cursor": {"x":point.x,"y":point.y,"error":cursor_error},
    });
    if !input.is_null() {
        unsafe { CloseDesktop(input) };
    }
    Ok(value)
}

fn object_name(handle: HANDLE) -> Value {
    let mut name = [0u16; consts::OBJECT_NAME_UNITS];
    let read = unsafe {
        GetUserObjectInformationW(
            handle,
            UOI_NAME,
            name.as_mut_ptr().cast(),
            mem::size_of_val(&name) as u32,
            ptr::null_mut(),
        )
    };
    if read == 0 {
        return json!({"error":unsafe { GetLastError() }});
    }
    let count = name
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(name.len());
    json!(String::from_utf16_lossy(&name[..count]))
}
