//! The resident reads one small JSON configuration and the installed catalog.
mod owner;
pub use owner::Owner;

use crate::consts;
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
    #[cfg(feature = "relay")]
    #[serde(skip_serializing_if = "String::is_empty")]
    pub relay: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<Profile>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Resident {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<crate::relay::Identity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub accounts: BTreeMap<String, Account>,
    #[cfg(feature = "vpn")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn: Option<crate::vpn::Stored>,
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

pub async fn load(path: &Path) -> Result<Loaded> {
    #[cfg(windows)]
    let package = crate::platform::package::Package::current()?;
    #[cfg(windows)]
    if let Some(package) = &package {
        package.validate_state().await?;
    }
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
            read(&package.template()).await?
        }
        Err(error) => return Err(error),
    };
    if bytes.len() > consts::CONFIG_BYTES {
        bail!(InvalidData, "controller configuration exceeds 4 KiB");
    }
    let document: Document = serde_json::from_slice(&bytes)?;
    let mut fields = document.options;
    let update_secs = fields
        .remove(consts::CONFIG_UPDATE_INTERVAL)
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or(consts::UPDATE_SECONDS);
    if update_secs == 0 {
        bail!(InvalidInput, "updateIntervalSeconds must be positive");
    }
    let logging: crate::platform::DiagnosticOptions = fields
        .remove(consts::CONFIG_LOGGING)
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
            config.data_root = package.state.join(consts::DATA).to_string();
        }
        let installation = config
            .controller_installation
            .as_ref()
            .ok_or(ErrorKind::InvalidData)?;
        let manifest = PathBuf::try_from(installation.bin.replace('\\', "/"))?
            .join(consts::CONFIG_MANIFEST);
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
            if &*package.state.join(consts::CONFIG) != path {
                return Err(error);
            }
            let bytes = read(&package.template()).await?;
            wasm_direct_console::io::write(path, &bytes).await
        },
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
    if bytes.len() > consts::CONFIG_BYTES {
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

pub(crate) async fn identity(path: &Path) -> Result<crate::relay::Identity> {
    if let Some(identity) = state(path).await?.identity {
        return Ok(identity);
    }
    let mut random = [0u8; 48];
    builtins::clock::fill_random(&mut random).await?;
    let machine = crate::platform::machine_id().await;
    let id = match wasm_direct_console::identity::native(&machine) {
        Some(id) => id,
        None => {
            random[6] = (random[6] & 0x0f) | 0x40;
            random[8] = (random[8] & 0x3f) | 0x80;
            wasm_direct_console::identity::native(&wasm_direct_fs::hex(
                &random[..16],
            ))
            .ok_or(ErrorKind::InvalidData)?
        }
    };
    let identity = crate::relay::Identity {
        id,
        secret: wasm_direct_fs::hex(&random[16..]),
    };
    change(path, move |state| {
        Ok(state.identity.get_or_insert(identity).clone())
    })
    .await
}

pub(crate) async fn read(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path, FileOptions::default().read_only()).await?;
    let result = async {
        if file.metadata.size > consts::CONFIG_BYTES as u64 {
            bail!(InvalidData, "controller configuration exceeds 4 KiB");
        }
        let mut bytes = Vec::with_capacity(consts::CONFIG_BYTES + 1);
        loop {
            let remaining = consts::CONFIG_BYTES + 1 - bytes.len();
            let count = builtins::pipe::pread(
                file.as_raw_fd(),
                bytes.len() as i64,
                &mut bytes,
                remaining as u64,
                false,
            )
            .await?;
            if bytes.len() > consts::CONFIG_BYTES {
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
