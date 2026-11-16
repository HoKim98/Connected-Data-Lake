//! Native file access uses the installed controller's backup and restore
//! rights.
use super::consts::FILE_PRIVILEGES;
use core::ptr;
use wasm_direct_core::{error::Error, result::Result};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS, GetLastError, LUID,
    },
    Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
        SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

// 교시: "사용자는 컨트롤러를 설치하는 것으로, 해당 PC 의 모든 권한을
// 제공하는 것에 동의한 것이다. 모든 권한과 기능이 콘솔에서 제어할 수
// 있어야 하며"
pub(super) fn enable() -> Result<()> {
    let mut token = ptr::null_mut();
    // SAFETY: the returned process token is retained until every adjustment
    // completes. No privilege is removed and no file ACL is rewritten.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES,
            &mut token,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    let result = (|| {
        for name in FILE_PRIVILEGES {
            let mut luid = LUID::default();
            if unsafe { LookupPrivilegeValueW(ptr::null(), name, &mut luid) }
                == 0
            {
                return Err(Error::last_os_error());
            }
            let privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            if unsafe {
                AdjustTokenPrivileges(
                    token,
                    0,
                    &privileges,
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            } == 0
            {
                return Err(Error::last_os_error());
            }
            // 교시: "Windows 에서 Data Pond (즉 컨트롤러) 는 항상 패널
            // 아이콘이 있어야 한다."
            // The logon task and the app execution alias start the resident
            // with the user's token. The resident keeps the rights it holds.
            let error = unsafe { GetLastError() };
            if error != ERROR_SUCCESS && error != ERROR_NOT_ALL_ASSIGNED {
                return Err(Error::from_raw_os_error(error as i32));
            }
        }
        Ok(())
    })();
    unsafe { CloseHandle(token) };
    result
}
