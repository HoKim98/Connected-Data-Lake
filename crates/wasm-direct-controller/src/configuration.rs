//! The resident reads one small JSON configuration and the installed catalog.
mod consts;
mod owner;
pub use owner::Owner;
#[cfg(all(unix, feature = "lifecycle"))]
pub mod package;

#[cfg(windows)]
use alloc::string::ToString;
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use wasm_direct_console::{Config, model::Profile};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::AsRawFd,
    fs::{self, File, FileOptions},
    path::{Path, PathBuf},
    result::Result,
};

pub struct Loaded {
    pub config: Config,
    pub update_secs: u64,
    pub logging: crate::platform::DiagnosticOptions,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Account {
    #[serde(skip_serializing_if = "disabled")]
    pub cloud: bool,
    // 교시: "각 서브시스템은 반드시 cfg feature 로 gated 되어야 한다."
    // Stored credentials survive builds that leave their network owner out.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub relay: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Resident {
    // 교시: "등록한 계정 관리 시스템의 공유하기 버튼을 눌러서 익명링크를
    // 얻는다."
    #[cfg(feature = "accounts")]
    #[serde(skip_serializing_if = "accounts_empty")]
    pub federation: wasm_direct_console::oidc::Accounts,
    // 교시: "각 에이전트가 절대 충돌할 일이 없도록 구현할 수 있다."
    // An inactive subsystem retains its saved values without opening an owner.
    #[cfg(not(feature = "accounts"))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub federation: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<crate::relay::Identity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub accounts: BTreeMap<String, Account>,
    #[cfg(feature = "vpn")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn: Option<crate::vpn::Stored>,
    #[cfg(not(feature = "vpn"))]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn: Option<serde_json::Value>,
}

#[derive(Deserialize, Serialize)]
struct Document {
    #[serde(default)]
    controller: Resident,
    #[serde(flatten)]
    options: serde_json::Map<String, serde_json::Value>,
}

fn disabled(value: &bool) -> bool {
    !value
}

#[cfg(feature = "accounts")]
fn accounts_empty(value: &wasm_direct_console::oidc::Accounts) -> bool {
    value.providers.is_empty() && value.links.is_empty()
}

pub async fn load(path: &Path) -> Result<Loaded> {
    #[cfg(windows)]
    let package = crate::platform::package::Package::current()?;
    let bytes = match read(path).await {
        Ok(bytes) => bytes,
        #[cfg(windows)]
        Err(error) if *error.kind() == ErrorKind::NotFound => {
            let Some(package) = &package else {
                return Err(error);
            };
            if &*package.state.join(crate::consts::CONFIG) != path {
                return Err(error);
            }
            read(&package.template()).await?
        }
        Err(error) => return Err(error),
    };
    if bytes.len() > crate::consts::CONFIG_BYTES {
        bail!(InvalidData, "controller configuration exceeds 4 KiB");
    }
    let document: Document = serde_json::from_slice(&bytes)?;
    let mut fields = document.options;
    let update_secs = fields
        .remove(crate::consts::CONFIG_UPDATE_INTERVAL)
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or(crate::consts::UPDATE_SECONDS);
    if update_secs == 0 {
        bail!(InvalidInput, "updateIntervalSeconds must be positive");
    }
    let logging: crate::platform::DiagnosticOptions = fields
        .remove(crate::consts::CONFIG_LOGGING)
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    logging.validate()?;
    let config: Config =
        serde_json::from_value(serde_json::Value::Object(fields))?;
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
            config.data_root =
                package.state.join(crate::consts::DATA).to_string();
        }
        let installation = config
            .controller_installation
            .as_ref()
            .ok_or(ErrorKind::InvalidData)?;
        let manifest = PathBuf::try_from(installation.bin.replace('\\', "/"))?
            .join(crate::consts::CONFIG_MANIFEST);
        config.drivers = serde_json::from_slice(&fs::read(&manifest).await?)?;
        config
    };
    config.validate()?;
    Ok(Loaded {
        config,
        update_secs,
        logging,
    })
}

// 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고"
// Only the owner of the local listener creates the initial configuration.
// Concurrent app activation reads the installed template to open the console.
#[cfg(windows)]
pub(crate) async fn initialize(path: &Path) -> Result<()> {
    match builtins::fs::statx(path).await {
        Ok(_) => Ok(()),
        Err(error) if *error.kind() == ErrorKind::NotFound => {
            let Some(package) = crate::platform::package::Package::current()?
            else {
                return Err(error);
            };
            if &*package.state.join(crate::consts::CONFIG) != path {
                return Err(error);
            }
            let bytes = read(&package.template()).await?;
            wasm_direct_console::io::write(path, &bytes).await
        }
        Err(error) => Err(error),
    }
}

pub(crate) async fn state(path: &Path) -> Result<Resident> {
    Ok(serde_json::from_slice::<Document>(&read(path).await?)?.controller)
}

pub(crate) async fn change<T>(
    path: &Path,
    update: impl FnOnce(&mut Resident) -> Result<T>,
) -> Result<T> {
    let stored = read(path).await?;
    let mut document: Document = serde_json::from_slice(&stored)?;
    let previous = serde_json::to_vec(&document.controller)?;
    let result = update(&mut document.controller)?;
    if previous == serde_json::to_vec(&document.controller)? {
        return Ok(result);
    }
    let mut bytes = serde_json::to_vec(&document)?;
    if bytes.len() > crate::consts::CONFIG_BYTES {
        bail!(InvalidData, "controller configuration exceeds 4 KiB");
    }
    bytes.resize(bytes.len().max(stored.len()), b' ');
    let file = File::open(path, FileOptions::default().write_only()).await?;
    let written = async {
        let mut offset = 0;
        while offset < bytes.len() {
            let count =
                file.write_to(offset as i64, &bytes[offset..]).await? as usize;
            if count == 0 {
                return Err(ErrorKind::WriteZero.into());
            }
            offset += count;
        }
        file.flush().await
    }
    .await;
    written.and(file.close().await)?;
    Ok(result)
}

// 교시: "항상 내가 console.mobilex.kr 에서 내 Windows PC 의 모든 제어가
// 즉각 가능하게 한다." The console registers 64-digit controller channel
// ids; the machine UUID travels in the controller information.
// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를 지원하는
// 경우 그 값을 그대로 사용하고, 그렇지 않다면 식별가능하고 불변하며 고유한
// 물리적 값들을 활용해 재현가능한 UUID 를 사용하라."
// The channel id follows from the machine UUID, so a reinstall on the same
// machine answers the same controller; the credential stays with the state.
pub(crate) async fn identity(path: &Path) -> Result<crate::relay::Identity> {
    let machine = cfg_select! {
        any(target_os = "linux", target_os = "macos") => {
            crate::platform::machine_uuid().await
        }
        _ => crate::platform::machine_id().await,
    };
    let id = wasm_direct_console::control::digest(
        alloc::format!("{}{machine}", crate::consts::CONTROLLER_IDENTITY_KIND)
            .as_bytes(),
    );
    if let Some(identity) = state(path).await?.identity
        && identity.id == id
        && wasm_direct_console::control::valid_id(&identity.secret)
    {
        return Ok(identity);
    }
    let mut random = [0u8; 32];
    builtins::clock::fill_random(&mut random).await?;
    let identity = crate::relay::Identity {
        id,
        secret: wasm_direct_fs::hex(&random),
    };
    change(path, move |state| {
        let stored = state.identity.take().filter(|stored| {
            stored.id == identity.id
                && wasm_direct_console::control::valid_id(&stored.secret)
        });
        Ok(state.identity.insert(stored.unwrap_or(identity)).clone())
    })
    .await
}

pub(crate) async fn read(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path, FileOptions::default().read_only()).await?;
    let result = async {
        if file.metadata.size > crate::consts::CONFIG_BYTES as u64 {
            bail!(InvalidData, "controller configuration exceeds 4 KiB");
        }
        let mut bytes = Vec::with_capacity(crate::consts::CONFIG_BYTES + 1);
        loop {
            let remaining = crate::consts::CONFIG_BYTES + 1 - bytes.len();
            let count = builtins::pipe::pread(
                file.as_raw_fd(),
                bytes.len() as i64,
                &mut bytes,
                remaining as u64,
                false,
            )
            .await?;
            if bytes.len() > crate::consts::CONFIG_BYTES {
                bail!(InvalidData, "controller configuration exceeds 4 KiB");
            }
            if count == 0 {
                return Ok(bytes);
            }
        }
    }
    .await;
    let closed = file.close().await;
    result.and_then(|bytes| closed.map(|()| bytes))
}
