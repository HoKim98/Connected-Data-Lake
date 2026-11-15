//! Native worker lifetime observed before its core pool is released.

use super::consts;
use core::{ptr, time::Duration};
use wasm_direct_core::{builtins, error::Error, result::Result};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    System::Threading::{
        GetCurrentProcess, GetCurrentThread, WaitForSingleObject,
    },
};

pub struct Retirement(pub(super) usize);

impl Retirement {
    // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
    // OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
    // Core owns worker creation. This Windows lifetime handle observes the
    // existing worker without creating a thread or managing a process.
    pub fn current() -> Result<Self> {
        let process = unsafe { GetCurrentProcess() };
        let mut thread = ptr::null_mut();
        if unsafe {
            DuplicateHandle(
                process,
                GetCurrentThread(),
                process,
                &mut thread,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        } == 0
        {
            return Err(Error::last_os_error());
        }
        Ok(Self(thread.addr()))
    }

    // 교시: "무중단 배포에는 마운트나 VPN, 원격 접속 등 일체 연결이
    // 끊기지 않게 하는 것을 포함한다."
    // A reply precedes runtime teardown. Keep the resident's scheduler free
    // until Windows reports the worker ended; core pool release then joins an
    // already completed thread. Every interval is an eDMA timer.
    pub async fn wait(self) -> Result<()> {
        loop {
            match unsafe {
                WaitForSingleObject(ptr::without_provenance_mut(self.0), 0)
            } {
                WAIT_OBJECT_0 => return Ok(()),
                WAIT_TIMEOUT => {
                    builtins::time::sleep(Duration::from_millis(
                        consts::RETIREMENT_MILLISECONDS,
                    ))
                    .await?;
                }
                _ => return Err(Error::last_os_error()),
            }
        }
    }
}

impl Drop for Retirement {
    fn drop(&mut self) {
        unsafe { CloseHandle(ptr::without_provenance_mut(self.0)) };
    }
}
