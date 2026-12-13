//! Resolve the console settings from the service and account environment.

use alloc::{format, string::String, vec::Vec};

use wasm_direct_console::config::Config;
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::AsRawFd,
    fs::{self, File, FileOptions},
    path::PathBuf,
    result::Result,
};

const APPLICATION: &str = "wasm-direct-console";
const FILE: &str = "config.json";

async fn environment() -> Result<Vec<u8>> {
    let path = PathBuf::try_from("/proc/self/environ")?;
    let file = File::open(&path, FileOptions::default().read_only()).await?;
    let read: Result<Vec<u8>> = async {
        let mut bytes = Vec::new();
        loop {
            let Ok(offset) = i64::try_from(bytes.len()) else {
                bail!(InvalidInput, "Process environment is too large");
            };
            if builtins::pipe::pread(
                file.as_raw_fd(),
                offset,
                &mut bytes,
                4096,
                false,
            )
            .await?
                == 0
            {
                return Ok(bytes);
            }
        }
    }
    .await;
    let closed = file.close().await;
    let bytes = read?;
    closed?;
    Ok(bytes)
}

fn value<'a>(environment: &'a [u8], key: &str) -> Option<&'a str> {
    environment.split(|byte| *byte == 0).find_map(|entry| {
        let (name, value) =
            core::str::from_utf8(entry).ok()?.split_once('=')?;
        (name == key).then_some(value)
    })
}

pub(crate) async fn load() -> Result<Config> {
    let environment = environment().await.unwrap_or_default();
    let setting = |key| value(&environment, key);
    if let Some(path) =
        setting("WASM_DIRECT_CONSOLE_CONFIG").filter(|path| !path.is_empty())
    {
        if !path.starts_with('/') {
            bail!(InvalidInput, "WASM_DIRECT_CONSOLE_CONFIG must be absolute");
        }
        return fs::read_to_json(&PathBuf::try_from(path)?).await;
    }

    let systemd = setting("CONFIGURATION_DIRECTORY")
        .into_iter()
        .flat_map(|directories| directories.split(':'))
        .filter(|root| root.starts_with('/'))
        .map(|root| format!("{}/{FILE}", root.trim_end_matches('/')));
    let account = setting("XDG_CONFIG_HOME")
        .filter(|root| root.starts_with('/'))
        .map(String::from)
        .or_else(|| {
            setting("HOME")
                .filter(|root| root.starts_with('/'))
                .map(|root| format!("{}/.config", root.trim_end_matches('/')))
        });
    let roots = setting("XDG_CONFIG_DIRS")
        .into_iter()
        .flat_map(|directories| directories.split(':'))
        .filter(|root| root.starts_with('/'));
    // Existing service mounts are under the OS system configuration root.
    let installed = roots.chain(core::iter::once("/etc"));
    let candidates =
        account.as_deref().into_iter().chain(installed).map(|root| {
            format!("{}/{APPLICATION}/{FILE}", root.trim_end_matches('/'))
        });

    for path in systemd.chain(candidates) {
        match fs::read_to_json(&PathBuf::try_from(path.as_str())?).await {
            Ok(config) => return Ok(config),
            Err(error) if *error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    bail!(NotFound, "Console configuration file was not found")
}
