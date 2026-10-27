//! Native ownership of the controller's user-session notification window.

mod consts;

use core::ptr;
use serde_json::{Value, json};
use wasm_direct_core::{error::Error, result::Result};
use windows_sys::Win32::{
    System::{
        RemoteDesktop::ProcessIdToSessionId,
        Threading::{GetCurrentProcessId, GetCurrentThreadId},
    },
    UI::WindowsAndMessaging::{
        FindWindowW, GetWindowThreadProcessId, IsHungAppWindow,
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
        "tray": {
            "process": owner,
            "thread": thread,
            "responsive": !window.is_null()
                && unsafe { IsHungAppWindow(window) } == 0,
            "menu": crate::tray::status(window),
        },
    }))
}
