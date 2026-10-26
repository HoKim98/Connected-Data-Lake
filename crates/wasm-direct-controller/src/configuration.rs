//! The resident reads one small JSON configuration and the installed catalog.

use crate::consts;
#[cfg(windows)]
use alloc::string::ToString;
use alloc::vec::Vec;
use wasm_direct_console::Config;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    fs::{self, File, FileOptions},
    path::{Path, PathBuf},
    result::Result,
};

pub struct Loaded {
    pub config: Config,
    pub update_secs: u64,
    pub logging: crate::platform::DiagnosticOptions,
}

// 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
// 파일밖에 없어야 한다. JSON 설정 파일은 4KiB 를 초과할 수 없다."
pub async fn load(path: &Path) -> Result<Loaded> {
    #[cfg(windows)]
    let package = crate::platform::package::Package::current()?;
    #[cfg(windows)]
    if let Some(package) = &package {
        package.validate_state().await?;
    }
    #[cfg(windows)]
    let mut initialize = false;
    let bytes = match read(path).await {
        Ok(bytes) => bytes,
        #[cfg(windows)]
        Err(error) if *error.kind() == ErrorKind::NotFound => {
            let Some(package) = &package else {
                return Err(error);
            };
            if &*package.state.join(consts::CONFIG) != path {
                return Err(error);
            }
            initialize = true;
            read(&package.template()).await?
        }
        Err(error) => return Err(error),
    };
    if bytes.len() > consts::CONFIG_BYTES {
        bail!(InvalidData, "controller configuration exceeds 4 KiB");
    }
    let mut value: serde_json::Value = serde_json::from_slice(&bytes)?;
    let fields = value.as_object_mut().ok_or(ErrorKind::InvalidData)?;
    // 교시: "최대 로그 파일 수인 5개 등 일체 설정값은 사용자가 JSON 단일
    // 파일에서 수정가능하다."
    let update_secs = fields
        .remove(consts::CONFIG_UPDATE_INTERVAL)
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or(consts::UPDATE_SECONDS);
    if update_secs == 0 {
        bail!(InvalidInput, "updateIntervalSeconds must be positive");
    }
    let logging = fields
        .remove(consts::CONFIG_LOGGING)
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    let config: Config = serde_json::from_value(value)?;
    #[cfg(windows)]
    let config = {
        let mut config = config;
        if let Some(package) = &package {
            let installation = config
                .controller_installation
                .as_mut()
                .ok_or(ErrorKind::InvalidData)?;
            installation.state = package.state.to_string();
            installation.bin = package.installation.to_string();
            config.data_root = package.state.join(consts::DATA).to_string();
        }
        let installation = config
            .controller_installation
            .as_ref()
            .ok_or(ErrorKind::InvalidData)?;
        let manifest = PathBuf::try_from(installation.bin.replace('\\', "/"))?
            .join(consts::CONFIG_MANIFEST);
        // 교시: "설치 중에는 인터넷에 접근하는 일이 없어야 한다. 즉,
        // 설치는 오프라인 air-gapped 설치를 원칙으로 한다."
        config.drivers = serde_json::from_slice(&fs::read(&manifest).await?)?;
        config
    };
    config.validate()?;
    #[cfg(windows)]
    if initialize {
        wasm_direct_console::io::write(path, &bytes).await?;
    }
    Ok(Loaded {
        config,
        update_secs,
        logging,
    })
}

pub(crate) async fn read(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path, FileOptions::default().read_only()).await?;
    let result = async {
        if file.metadata.size > consts::CONFIG_BYTES as u64 {
            bail!(InvalidData, "controller configuration exceeds 4 KiB");
        }
        file.read().await
    }
    .await;
    let closed = file.close().await;
    result.and_then(|bytes| closed.map(|()| bytes))
}
