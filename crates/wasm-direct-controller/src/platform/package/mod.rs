//! Package identity and application data stores owned by Windows.
//!
//! 교시: "로그 정보, JSON 설정 파일도 Microsoft 가 정의한 데이터
//! 디렉토리에서 관리해야 하고"

mod consts;
mod user;
#[cfg(feature = "lifecycle")]
pub use wasm_direct_controller_engine::package::install;

use alloc::{string::String, vec, vec::Vec};
use core::ptr::null_mut;
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    path::PathBuf,
    result::Result,
};
use windows_sys::Win32::{
    Foundation::{APPMODEL_ERROR_NO_PACKAGE, ERROR_SUCCESS},
    Storage::Packaging::Appx::{
        GetCurrentPackageFamilyName, GetCurrentPackageFullName,
        GetCurrentPackagePath,
    },
    System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
        RRF_SUBKEY_WOW6464KEY, RegGetValueW,
    },
};

pub struct Package {
    pub full_name: String,
    pub installation: PathBuf,
    pub state: PathBuf,
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

fn string(buffer: &[u16]) -> Result<String> {
    let length = buffer
        .iter()
        .position(|unit| *unit == 0)
        .ok_or(ErrorKind::InvalidData)?;
    String::from_utf16(&buffer[..length])
        .map_err(|_| ErrorKind::InvalidData.into())
}

impl Package {
    pub fn current() -> Result<Option<Self>> {
        let mut buffer = vec![0; consts::PATH_UNITS];
        let mut length = buffer.len() as u32;
        let status = unsafe {
            GetCurrentPackageFamilyName(&mut length, buffer.as_mut_ptr())
        };
        if status == APPMODEL_ERROR_NO_PACKAGE {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let family = string(&buffer)?;
        length = buffer.len() as u32;
        let status = unsafe {
            GetCurrentPackageFullName(&mut length, buffer.as_mut_ptr())
        };
        if status != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let full_name = string(&buffer)?;
        length = buffer.len() as u32;
        let status =
            unsafe { GetCurrentPackagePath(&mut length, buffer.as_mut_ptr()) };
        if status != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let installation =
            PathBuf::try_from(string(&buffer)?.replace('\\', "/"))?;
        if !user::is_system()? {
            return Ok(Some(Self {
                full_name,
                installation,
                state: user::state(&family)?,
            }));
        }
        length = (buffer.len() * size_of::<u16>()) as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                wide(consts::REPOSITORY_KEY).as_ptr(),
                wide(consts::REPOSITORY_VALUE).as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_SUBKEY_WOW6464KEY,
                null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut length,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let state = PathBuf::try_from(string(&buffer)?.replace('\\', "/"))?
            .join(consts::FAMILIES)
            .join(&family)
            .join(consts::MACHINE);
        Ok(Some(Self {
            full_name,
            installation,
            state,
        }))
    }

    pub async fn validate_state(&self) -> Result<()> {
        // This directory belongs to deployment. Creating it here would lose
        // the package's uninstall cleanup and access-control guarantees.
        let metadata = builtins::fs::statx(&self.state).await?;
        if !metadata.is_dir() {
            return Err(ErrorKind::NotADirectory.into());
        }
        Ok(())
    }

    pub fn template(&self) -> PathBuf {
        self.installation.join(consts::TEMPLATE)
    }
}
