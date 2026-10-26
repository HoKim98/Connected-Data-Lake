//! Package identity and the machine store provisioned by Windows deployment.

mod consts;
#[cfg(feature = "lifecycle")]
mod install;
#[cfg(feature = "lifecycle")]
pub use install::install;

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
        GetCurrentPackageFamilyName, GetCurrentPackagePath,
    },
    System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
        RRF_SUBKEY_WOW6464KEY, RegGetValueW,
    },
};

pub struct Package {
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
        let status =
            unsafe { GetCurrentPackagePath(&mut length, buffer.as_mut_ptr()) };
        if status != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let installation =
            PathBuf::try_from(string(&buffer)?.replace('\\', "/"))?;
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

