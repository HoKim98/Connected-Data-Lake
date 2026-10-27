//! Package identity and application data stores owned by Windows.
//!
//! 교시: "로그 정보, JSON 설정 파일도 Microsoft 가 정의한 데이터
//! 디렉토리에서 관리해야 하고"
//! 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
//! 트레이 아이콘을 가져야 한다."

mod consts;
mod user;
#[cfg(feature = "lifecycle")]
pub use wasm_direct_controller_engine::package::install;

use alloc::{string::String, vec, vec::Vec};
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
        GetCurrentPackagePath, GetStagedPackagePathByFullName,
    },
};

pub struct Package {
    pub full_name: String,
    pub installation: PathBuf,
    pub state: PathBuf,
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
    // 교시: "자동 업데이트를 위한 dll 파일은 최대 1개까지 데이터 공간
    // 점유를 허가한며"
    // Windows owns staged package files independently of the app data store.
    pub(crate) fn staged(full_name: &str) -> Result<PathBuf> {
        let name: Vec<u16> = full_name.encode_utf16().chain(Some(0)).collect();
        let mut buffer = vec![0; consts::PATH_UNITS];
        let mut length = buffer.len() as u32;
        let status = unsafe {
            GetStagedPackagePathByFullName(
                name.as_ptr(),
                &mut length,
                buffer.as_mut_ptr(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(Error::from_raw_os_error(status as i32));
        }
        PathBuf::try_from(string(&buffer)?.replace('\\', "/"))
    }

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
        Ok(Some(Self {
            full_name,
            installation,
            state: user::state(&family)?,
        }))
    }

    pub async fn validate_state(&self) -> Result<()> {
        // Windows owns the package user's application data directory.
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
