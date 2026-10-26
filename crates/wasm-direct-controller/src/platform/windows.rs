//! Native Windows process host and standard diagnostic streams.
use super::consts;
use alloc::vec::Vec;
use wasm_direct_core::result::Result;
use windows_sys::Win32::Foundation::*;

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
