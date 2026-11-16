//! The current native executable owns its helpers and installation.

use alloc::string::String;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

// 교시: "상태 저장소, 설치 경로, 빌드 출력과 브라우저 프로필을 분리한다."
/// The helper must be the same executable as its authenticated parent.
pub async fn executable() -> Result<String> {
    cfg_select! {
        target_os = "linux" => {
            let path =
                wasm_direct_core::path::PathBuf::try_from("/proc/self/exe")?;
            crate::platform::link(&path).await
        }
        windows => {
            use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
            let mut path = [0u16; 32768];
            // SAFETY: the buffer belongs to this call; NULL names this
            // executable.
            let count = unsafe {
                GetModuleFileNameW(
                    core::ptr::null_mut(),
                    path.as_mut_ptr(),
                    path.len() as u32,
                )
            } as usize;
            if count == 0 || count >= path.len() {
                bail!(InvalidData, "invalid capture executable path");
            }
            String::from_utf16(&path[..count])
                .map_err(|_| ErrorKind::InvalidData.into())
        }
        target_os = "macos" => {
            unsafe extern "C" {
                fn _NSGetExecutablePath(
                    path: *mut core::ffi::c_char,
                    size: *mut u32,
                ) -> i32;
            }
            let mut path = [0u8; 16384];
            let mut size = path.len() as u32;
            // SAFETY: dyld writes at most the declared size, including the NUL.
            if unsafe {
                _NSGetExecutablePath(path.as_mut_ptr().cast(), &mut size)
            } != 0
            {
                bail!(InvalidData, "capture executable path is too long");
            }
            let path = core::ffi::CStr::from_bytes_until_nul(&path)
                .map_err(|_| ErrorKind::InvalidData)?;
            Ok(path.to_str().map_err(|_| ErrorKind::InvalidData)?.into())
        }
        _ => Err(ErrorKind::NotFound.into()),
    }
}
