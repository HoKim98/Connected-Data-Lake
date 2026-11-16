//! Native ownership of the controller's user-session notification window.

mod consts;

use alloc::vec::Vec;
use core::{mem, ptr};
use serde_json::{Value, json};
use wasm_direct_core::{error::Error, result::Result};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_NO_MORE_FILES, ERROR_SUCCESS, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, POINT,
    },
    Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    },
    Storage::Packaging::Appx::{
        GetPackageFamilyName, PackageFamilyNameFromFullName,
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
            OpenProcess, OpenProcessToken,
        },
    },
    UI::WindowsAndMessaging::{
        FindWindowW, GetCursorPos, GetWindowThreadProcessId, IsHungAppWindow,
    },
};

// 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
// OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
// The Windows process snapshot accompanies the native tray ownership query.
#[repr(C)]
struct ProcessEntry {
    size: u32,
    usage: u32,
    process: u32,
    heap: usize,
    module: u32,
    threads: u32,
    parent: u32,
    priority: i32,
    flags: u32,
    name: [u16; consts::PROCESS_NAME_UNITS],
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, process: u32) -> HANDLE;
    fn Process32FirstW(snapshot: HANDLE, entry: *mut ProcessEntry) -> i32;
    fn Process32NextW(snapshot: HANDLE, entry: *mut ProcessEntry) -> i32;
}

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
        "instances": instances()?,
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

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
// Windows reports every installed resident through the existing lifecycle
// response. Reading the native snapshot leaves every process untouched.
fn instances() -> Result<Vec<u32>> {
    let snapshot =
        unsafe { CreateToolhelp32Snapshot(consts::PROCESS_SNAPSHOT, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(Error::last_os_error());
    }
    let result = (|| {
        // The ABI record contains integer fields and an owned UTF-16 buffer.
        let mut entry: ProcessEntry = unsafe { mem::zeroed() };
        entry.size = mem::size_of::<ProcessEntry>() as u32;
        let mut instances = Vec::new();
        let mut found = unsafe { Process32FirstW(snapshot, &mut entry) };
        while found != 0 {
            let length = entry
                .name
                .iter()
                .position(|unit| *unit == 0)
                .unwrap_or(entry.name.len());
            let name = String::from_utf16_lossy(&entry.name[..length]);
            if name.eq_ignore_ascii_case(consts::RESIDENT) {
                instances.push(entry.process);
            }
            found = unsafe { Process32NextW(snapshot, &mut entry) };
        }
        if unsafe { GetLastError() } != ERROR_NO_MORE_FILES {
            return Err(Error::last_os_error());
        }
        Ok(instances)
    })();
    unsafe { CloseHandle(snapshot) };
    result
}

// 교시: "컨트롤러가 죽어있는 등 무중단 배포가 불가능한 경우에만
// 수동 업데이트를 허가한다."
// The native snapshot opens every other process that carries the package
// family of this full name. The caller owns each returned handle.
pub(crate) fn members(full_name: &str) -> Result<Vec<usize>> {
    let name: Vec<u16> = full_name.encode_utf16().chain(Some(0)).collect();
    let mut family = [0u16; consts::FAMILY_NAME_UNITS];
    let mut length = family.len() as u32;
    let status = unsafe {
        PackageFamilyNameFromFullName(
            name.as_ptr(),
            &mut length,
            family.as_mut_ptr(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(Error::from_raw_os_error(status as i32));
    }
    let snapshot =
        unsafe { CreateToolhelp32Snapshot(consts::PROCESS_SNAPSHOT, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(Error::last_os_error());
    }
    let current = unsafe { GetCurrentProcessId() };
    let mut members = Vec::new();
    // The ABI record contains integer fields and an owned UTF-16 buffer.
    let mut entry: ProcessEntry = unsafe { mem::zeroed() };
    entry.size = mem::size_of::<ProcessEntry>() as u32;
    let mut found = unsafe { Process32FirstW(snapshot, &mut entry) };
    while found != 0 {
        let process = match entry.process == current {
            true => ptr::null_mut(),
            false => unsafe {
                OpenProcess(consts::MEMBER_ACCESS, 0, entry.process)
            },
        };
        if !process.is_null() {
            let mut name = [0u16; consts::FAMILY_NAME_UNITS];
            let mut length = name.len() as u32;
            let status = unsafe {
                GetPackageFamilyName(process, &mut length, name.as_mut_ptr())
            };
            match status == ERROR_SUCCESS && name == family {
                true => members.push(process.addr()),
                false => unsafe {
                    CloseHandle(process);
                },
            }
        }
        found = unsafe { Process32NextW(snapshot, &mut entry) };
    }
    unsafe { CloseHandle(snapshot) };
    Ok(members)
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
