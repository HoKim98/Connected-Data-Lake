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
const PROCFS: &str = "/proc";

async fn read_process_file(path: &str) -> Result<Vec<u8>> {
    let path = PathBuf::try_from(path)?;
    let file = File::open(&path, FileOptions::default().read_only()).await?;
    let read: Result<Vec<u8>> = async {
        let mut bytes = Vec::new();
        loop {
            let Ok(offset) = i64::try_from(bytes.len()) else {
                bail!(InvalidInput, "Process file is too large");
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

fn mount_path(path: &str) -> String {
    path.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Resolves a full procfs mount, preferring the one that supplied the table.
fn procfs(table: &[u8]) -> String {
    let mut mounts = table.split(|byte| *byte == b'\n').filter_map(|line| {
        let (mount, filesystem) =
            core::str::from_utf8(line).ok()?.split_once(" - ")?;
        let mut fields = mount.split_ascii_whitespace().skip(3);
        if filesystem.split_ascii_whitespace().next()? != "proc"
            || fields.next()? != "/"
        {
            return None;
        }
        fields.next().filter(|path| path.starts_with('/'))
    });
    let first = mounts.next().unwrap_or(PROCFS);
    if first == PROCFS || mounts.any(|path| path == PROCFS) {
        String::from(PROCFS)
    } else {
        mount_path(first)
    }
}

/// Finds read-only configuration files mounted by the service. The chart
/// mounts the file as a subpath of a volume, with a separate mount entry.
fn mounted_configurations(table: &[u8]) -> impl Iterator<Item = String> + '_ {
    let suffix = format!("/{APPLICATION}/{FILE}");
    table.split(|byte| *byte == b'\n').filter_map(move |line| {
        let (mount, _) = core::str::from_utf8(line).ok()?.split_once(" - ")?;
        let mut fields = mount.split_ascii_whitespace().skip(3);
        let (_, name) = fields.next()?.rsplit_once('/')?;
        let path = fields.next()?;
        let options = fields.next()?;
        if name != FILE
            || !path.starts_with('/')
            || !path.ends_with(&suffix)
            || !options.split(',').any(|option| option == "ro")
        {
            return None;
        }
        Some(mount_path(path))
    })
}

async fn read_configurations(
    paths: impl IntoIterator<Item = String>,
) -> Result<Option<Config>> {
    for path in paths {
        match fs::read_to_json(&PathBuf::try_from(path.as_str())?).await {
            Ok(config) => return Ok(Some(config)),
            Err(error) if *error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

pub(crate) async fn load() -> Result<Config> {
    let table = read_process_file(&format!("{PROCFS}/self/mountinfo"))
        .await
        .unwrap_or_default();
    let root = procfs(&table);
    let environment = read_process_file(&format!(
        "{}/self/environ",
        root.trim_end_matches('/')
    ))
    .await
    .unwrap_or_default();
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
    let candidates = account.as_deref().into_iter().chain(roots).map(|root| {
        format!("{}/{APPLICATION}/{FILE}", root.trim_end_matches('/'))
    });
    if let Some(config) = read_configurations(systemd.chain(candidates)).await?
    {
        return Ok(config);
    }

    if let Some(config) =
        read_configurations(mounted_configurations(&table)).await?
    {
        return Ok(config);
    }
    bail!(NotFound, "Console configuration file was not found")
}
