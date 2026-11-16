//! Package identity and application data stores owned by Windows.
//!
//! 교시: "로그 정보, JSON 설정 파일도 Microsoft 가 정의한 데이터
//! 디렉토리에서 관리해야 하고"
//! 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱 환경에서는
//! 트레이 아이콘을 가져야 한다."

mod consts;
// 교시: "Windows 추가/제거 창에서 컨트롤러 '수정'이 아닌 '제거'를 눌렀을
// 경우, 별도의 창을 띄워 확인하지 않고 즉시 제거한다."
#[cfg(feature = "lifecycle")]
mod removal;
mod user;
#[cfg(feature = "lifecycle")]
pub(crate) use removal::Removal;
#[cfg(feature = "lifecycle")]
pub use wasm_direct_controller_engine::package::install;

use alloc::{string::String, vec, vec::Vec};
use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind},
    futures::TryStreamExt,
    path::PathBuf,
    result::Result,
};
use windows_sys::Win32::{
    Foundation::{APPMODEL_ERROR_NO_PACKAGE, ERROR_SUCCESS},
    Storage::Packaging::Appx::{
        GetCurrentPackageFamilyName, GetCurrentPackageFullName,
        GetStagedPackagePathByFullName,
    },
    System::LibraryLoader::GetModuleFileNameW,
};

pub struct Package {
    pub full_name: String,
    // 교시: "자동 업데이트 기능 구현 후에는 자동 업데이트 기능으로
    // 컨트롤러를 무중단 배포하라."
    // The package version whose folder holds this executable. A successor
    // resident runs the staged version under the registered identity.
    pub running: String,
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
    pub fn staged(full_name: &str) -> Result<PathBuf> {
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
        // SAFETY: the buffer belongs to this call; NULL names this executable.
        let count = unsafe {
            GetModuleFileNameW(
                core::ptr::null_mut(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
            )
        } as usize;
        if count == 0 || count >= buffer.len() {
            return Err(Error::last_os_error());
        }
        let executable = String::from_utf16(&buffer[..count])
            .map_err(|_| ErrorKind::InvalidData)?;
        let (directory, _) =
            executable.rsplit_once('\\').ok_or(ErrorKind::InvalidData)?;
        let (_, running) =
            directory.rsplit_once('\\').ok_or(ErrorKind::InvalidData)?;
        Ok(Some(Self {
            running: running.into(),
            full_name,
            installation: PathBuf::try_from(directory.replace('\\', "/"))?,
            state: user::state(&family)?,
        }))
    }

    // 교시: "초기화 버튼을 눌러 설정과 로그를 사용자가 직접 삭제할 수
    // 있어야 하고"
    // A reset clears the Data Pond JSON configuration and the lifecycle logs
    // from the package user's application data store while the package stays
    // registered. Windows Settings counts that store toward the app's data
    // usage, so clearing it releases that usage.
    pub async fn reset(&self) -> Result<()> {
        let config = self.state.join(crate::consts::CONFIG);
        match builtins::fs::unlink(&config).await {
            Ok(()) => {}
            Err(error) if *error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let logs = self.state.join(consts::LOGS);
        let mut listing = match builtins::fs_stream::listdir(&logs).await {
            Ok(listing) => listing,
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        while let Some(entry) = listing.try_next().await? {
            if !entry.is_file() {
                continue;
            }
            let name = entry.name().map_err(|_| ErrorKind::InvalidData)?;
            let name = name.to_str().map_err(|_| ErrorKind::InvalidData)?;
            builtins::fs::unlink(&logs.join(name)).await?;
        }
        match builtins::fs::rmdir(&logs).await {
            Err(error) if *error.kind() == ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }

    pub fn template(&self) -> PathBuf {
        self.installation.join(consts::TEMPLATE)
    }
}
