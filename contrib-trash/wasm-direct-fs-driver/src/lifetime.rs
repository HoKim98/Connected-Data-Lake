//! A native mount ends when its creating controller process exits.
// 교시: "파일 마운트, VPN 등 일체는 컨트롤러 종료 시 자동으로
// 제거되도록 하라."
use wasm_direct_core::{error::Error, result::Result};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0},
    System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    },
};

pub(crate) struct Owner(HANDLE);

impl Owner {
    pub(crate) fn open(id: Option<u32>) -> Result<Self> {
        let Some(id) = id else {
            return Ok(Self(core::ptr::null_mut()));
        };
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, id) };
        if handle.is_null() {
            return Err(Error::last_os_error());
        }
        Ok(Self(handle))
    }

    pub(crate) fn stopped(&self) -> bool {
        !self.0.is_null()
            && unsafe { WaitForSingleObject(self.0, 0) } == WAIT_OBJECT_0
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}
