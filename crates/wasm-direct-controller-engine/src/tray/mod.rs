//! Native tray operations retain the resident's window across engine changes.

mod consts;

use alloc::{format, string::String, vec::Vec};
use core::{ptr, time::Duration};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    result::Result,
};
use windows_sys::Win32::{
    Foundation::{GetLastError, HWND, SetLastError},
    System::SystemInformation::GetSystemDirectoryW,
    UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, DestroyMenu, DispatchMessageW, MENUINFO,
        MF_STRING, MIM_STYLE, MNS_MODELESS, MSG, PM_REMOVE, PeekMessageW,
        SetForegroundWindow, SetMenuInfo, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
        TPM_RIGHTBUTTON, TrackPopupMenuEx, TranslateMessage, WM_QUIT,
    },
};

// 교시: "트레이 아이콘 우클릭 menu"
#[repr(usize)]
pub enum Command {
    Open = consts::MENU_OPEN,
    Stop = consts::MENU_STOP,
}

// 교시: "모든 기능에 지연이 없어야 한다니까?"
// A modeless menu returns to the owning core task immediately. Its native
// commands and dismissal arrive through that same window's message queue.
pub(crate) fn menu(window: usize, x: i32, y: i32) -> usize {
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return 0;
    }
    let style = MENUINFO {
        cbSize: size_of::<MENUINFO>() as u32,
        fMask: MIM_STYLE,
        dwStyle: MNS_MODELESS,
        ..Default::default()
    };
    let opened = (|| {
        if unsafe { SetMenuInfo(menu, &style) } == 0 {
            return false;
        }
        for (command, label) in [
            (Command::Open, consts::MENU_OPEN_LABEL),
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
        unsafe { SetForegroundWindow(window) };
        unsafe {
            TrackPopupMenuEx(
                menu,
                TPM_RIGHTBUTTON | TPM_LEFTALIGN | TPM_BOTTOMALIGN,
                x,
                y,
                window,
                ptr::null(),
            ) != 0
        }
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

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
// 트레이 아이콘을 가져야 한다."
// The caller owns this thread's window. The engine dispatches its messages
// without replacing the window, icon or controller process.
pub(crate) fn dispatch() -> bool {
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

// 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
// 예외는 없다."
pub(crate) async fn open(console: &str) -> Result<()> {
    let mut path = [0u16; consts::SYSTEM_PATH_UNITS];
    let length =
        unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) }
            as usize;
    if length == 0 || length >= path.len() {
        return Err(Error::last_os_error());
    }
    let directory = String::from_utf16(&path[..length])
        .map_err(|_| ErrorKind::InvalidData)?;
    let program = format!("{directory}\\{}", consts::URL_PROGRAM);
    let process = builtins::process::spawn(
        &program,
        &[consts::URL_ARGUMENT, console],
        &directory,
        "",
        "",
    )
    .await?;
    let answer = loop {
        match builtins::process::status(process).await {
            Ok(consts::PROCESS_RUNNING) => {
                builtins::time::sleep(Duration::from_millis(
                    consts::POLL_MILLISECONDS,
                ))
                .await?;
            }
            Ok(0) => break Ok(()),
            Ok(_) => break Err(ErrorKind::ConnectionAborted.into()),
            Err(error) => break Err(error),
        }
    };
    let released = builtins::process::release(process).await;
    answer.and(released)
}
