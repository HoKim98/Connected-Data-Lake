//! Native networking lasts until the final mount worker has stopped.
use wasm_direct_core::{error::Error, result::Result};
use windows_sys::Win32::{
    Networking::WinSock::{WSACleanup, WSAStartup},
    System::Diagnostics::Debug::{
        SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
        SetErrorMode,
    },
};

// 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
// Concurrent handle cleanup still queries socket metadata after the last
// WebSocket closes. Retain its provider through every runtime's teardown.
pub struct Network;

impl Network {
    pub fn open() -> Result<Self> {
        // 교시: "그 어떤 경우에도 내 화면에 터미널 창 따위를 띄우는 일이
        // 없어야 한다."
        unsafe {
            SetErrorMode(
                SEM_FAILCRITICALERRORS
                    | SEM_NOGPFAULTERRORBOX
                    | SEM_NOOPENFILEERRORBOX,
            );
        }
        let mut data = core::mem::MaybeUninit::uninit();
        let code = unsafe { WSAStartup(0x0202, data.as_mut_ptr()) };
        if code != 0 {
            return Err(Error::from_raw_os_error(code));
        }
        Ok(Self)
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        unsafe { WSACleanup() };
    }
}
