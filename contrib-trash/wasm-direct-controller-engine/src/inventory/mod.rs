//! Existing Windows Kubernetes settings feed the native inventory owner.
mod consts;

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::{Parser, Subcommand, ValueEnum};
use core::{ptr, time::Duration};
use polylogy_probe::{kube::Access, sysfs::read_bytes};
use serde_json::{Value, json};
use wasm_direct_core::{
    error::{Error, ErrorKind, error},
    path::PathBuf,
    result::Result,
};
use windows_sys::Win32::{
    System::Com::CoTaskMemFree,
    UI::Shell::{FOLDERID_Profile, KF_FLAG_DEFAULT, SHGetKnownFolderPath},
};

pub(crate) use consts::PROGRAM;

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
#[derive(Parser)]
struct Options {
    #[arg(long, env = consts::ENV_KUBECONFIG, global = true)]
    kubeconfig: Option<String>,
    #[arg(long, global = true)]
    context: Option<String>,
    #[arg(long, global = true)]
    namespace: Option<String>,
    #[arg(long, default_value = consts::REQUEST_TIMEOUT, global = true)]
    request_timeout: String,
    #[arg(short = 'o', global = true)]
    output: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    Get {
        #[arg(value_enum)]
        resource: Resource,
        name: Option<String>,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    View,
    GetContexts,
}

#[derive(Clone, ValueEnum)]
enum Resource {
    Namespace,
    Nodes,
    Storageclasses,
    Persistentvolumes,
    Persistentvolumeclaims,
}

struct Configuration {
    current: String,
    clusters: BTreeMap<String, Value>,
    contexts: BTreeMap<String, Value>,
    users: BTreeMap<String, Value>,
}

// 교시: "클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침 따위를
// 사용자가 직접 하는 경우가 없어야 한다."
fn profile() -> Result<PathBuf> {
    let mut value = ptr::null_mut();
    // SAFETY: Windows owns the returned terminated profile path until freed.
    let status = unsafe {
        SHGetKnownFolderPath(
            &FOLDERID_Profile,
            KF_FLAG_DEFAULT as u32,
            ptr::null_mut(),
            &mut value,
        )
    };
    if status < 0 {
        return Err(Error::from_raw_os_error(status));
    }
    let path = unsafe {
        let mut length = 0;
        while *value.add(length) != 0 {
            length += 1;
        }
        let path =
            String::from_utf16(core::slice::from_raw_parts(value, length));
        CoTaskMemFree(value.cast());
        path.map_err(|_| ErrorKind::InvalidData)?
    };
    PathBuf::try_from(path.replace('\\', "/"))
}

fn absolute(value: &str) -> bool {
    let bytes = value.as_bytes();
    (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\'))
        || value.starts_with("\\\\")
        || value.starts_with("//")
}

// 교시: "모든 I/O 와 프로세스 작업은 오직 eDMA 를 통해서만 가능하고"
async fn credential(
    value: &mut Value,
    directory: &PathBuf,
    file: &str,
    data: &str,
) -> Result<()> {
    if value[data].as_str().is_some_and(|value| !value.is_empty()) {
        return Ok(());
    }
    if let Some(path) = value[file].as_str() {
        let path = if absolute(path) {
            PathBuf::try_from(path.replace('\\', "/"))?
        } else {
            directory.join(&path.replace('\\', "/"))
        };
        let bytes = read_bytes(&path).await?;
        value[data] = Value::String(STANDARD.encode(bytes));
        value
            .as_object_mut()
            .ok_or(ErrorKind::InvalidData)?
            .remove(file);
    }
    Ok(())
}

impl Configuration {
    async fn read(kubeconfig: Option<&str>) -> Result<Self> {
        let paths = match kubeconfig {
            Some(paths) => paths
                .split(';')
                .filter(|path| !path.is_empty())
                .map(|path| PathBuf::try_from(path.replace('\\', "/")))
                .collect::<Result<Vec<_>>>()?,
            None => alloc::vec![
                profile()?.join(consts::DIRECTORY).join(consts::CONFIG),
            ],
        };
        let mut result = Self {
            current: String::new(),
            clusters: BTreeMap::new(),
            contexts: BTreeMap::new(),
            users: BTreeMap::new(),
        };
        for path in paths {
            let bytes = match read_bytes(&path).await {
                Ok(bytes) => bytes,
                Err(error) if *error.kind() == ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let document: Value = serde_yaml::from_slice(&bytes)
                .map_err(|cause| error!(InvalidData, "{cause}"))?;
            if result.current.is_empty() {
                result.current = document["current-context"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
            }
            let directory = PathBuf::try_from(
                path.parent().ok_or(ErrorKind::InvalidInput)?,
            )?;
            for (field, body, destination) in [
                ("clusters", "cluster", &mut result.clusters),
                ("contexts", "context", &mut result.contexts),
                ("users", "user", &mut result.users),
            ] {
                for entry in document[field].as_array().into_iter().flatten() {
                    let name =
                        entry["name"].as_str().ok_or(ErrorKind::InvalidData)?;
                    if destination.contains_key(name) {
                        continue;
                    }
                    let mut value = entry[body].clone();
                    if body == "cluster" {
                        credential(
                            &mut value,
                            &directory,
                            "certificate-authority",
                            "certificate-authority-data",
                        )
                        .await?;
                    } else if body == "user" {
                        credential(
                            &mut value,
                            &directory,
                            "client-certificate",
                            "client-certificate-data",
                        )
                        .await?;
                        credential(
                            &mut value,
                            &directory,
                            "client-key",
                            "client-key-data",
                        )
                        .await?;
                    }
                    destination.insert(name.to_string(), value);
                }
            }
        }
        Ok(result)
    }

    fn access(&self, context: &str) -> Result<Access> {
        let context = self.contexts.get(context).ok_or(ErrorKind::NotFound)?;
        let cluster =
            context["cluster"].as_str().ok_or(ErrorKind::InvalidData)?;
        let user = context["user"].as_str().unwrap_or_default();
        let view = json!({
            "clusters":[{"cluster":self.clusters.get(cluster)}],
            "users":[{"user":self.users.get(user).cloned().unwrap_or_else(|| json!({}))}],
        });
        Access::from_view(&view.to_string())
            .map_err(|cause| error!(InvalidData, "{cause}"))
    }
}

// 교시: "모든 코드는 Rust 로 작성해야만 한다."
// Inventory requests execute in the selected DLL over the resident eDMA
// owner; the installed controller supplies the existing request vocabulary.
pub(crate) async fn execute(arguments: &[String]) -> Result<String> {
    let options = Options::try_parse_from(
        core::iter::once(consts::PROGRAM)
            .chain(arguments.iter().map(String::as_str)),
    )
    .map_err(|cause| error!(InvalidInput, "{cause}"))?;
    let config = Configuration::read(options.kubeconfig.as_deref()).await?;
    match options.command {
        Command::Config {
            command: ConfigCommand::GetContexts,
        } => Ok(config
            .contexts
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")),
        Command::Config {
            command: ConfigCommand::View,
        } => {
            let rows = |items: BTreeMap<String, Value>, field: &str| {
                items
                    .into_iter()
                    .map(|(name, value)| json!({"name":name,field:value}))
                    .collect::<Vec<_>>()
            };
            Ok(json!({
                "current-context":config.current,
                "clusters":rows(config.clusters,"cluster"),
                "contexts":rows(config.contexts,"context"),
                "users":rows(config.users,"user"),
            })
            .to_string())
        }
        Command::Get { resource, name } => {
            let nodes = matches!(resource, Resource::Nodes);
            let context = options.context.as_deref().unwrap_or(&config.current);
            let access = config.access(context)?;
            let namespace = options
                .namespace
                .as_deref()
                .or_else(|| {
                    config
                        .contexts
                        .get(context)
                        .and_then(|context| context["namespace"].as_str())
                })
                .unwrap_or("default");
            let path = match resource {
                Resource::Namespace => format!(
                    "{}/{}",
                    consts::NAMESPACES,
                    name.as_deref().ok_or(ErrorKind::InvalidInput)?
                ),
                Resource::Nodes => consts::NODES.into(),
                Resource::Storageclasses => consts::STORAGE_CLASSES.into(),
                Resource::Persistentvolumes => consts::VOLUMES.into(),
                Resource::Persistentvolumeclaims => format!(
                    "{}/{}/{}",
                    consts::NAMESPACES,
                    namespace,
                    consts::CLAIMS
                ),
            };
            let seconds = options
                .request_timeout
                .strip_suffix('s')
                .and_then(|value| value.parse().ok())
                .unwrap_or(consts::REQUEST_SECONDS);
            let body = access
                .get(&path, Duration::from_secs(seconds))
                .await
                .map_err(|cause| error!(ConnectionAborted, "{cause}"))?;
            if nodes {
                let mut document: Value = serde_json::from_str(&body)
                    .map_err(|cause| error!(InvalidData, "{cause}"))?;
                for item in
                    document["items"].as_array_mut().into_iter().flatten()
                {
                    // 교시: "모든 UI/UX 는 KISS 철학에 맞춰 최소화되어야 한다."
                    // NodeList omits each item's type. Supply it for the
                    // existing node projection, retaining capacity and health.
                    item["kind"] = Value::String(consts::NODE_KIND.into());
                    if let Some(labels) =
                        item["metadata"]["labels"].as_object_mut()
                    {
                        // Hardware feature flags repeat device capabilities
                        // in labels; capacity carries the resource inventory.
                        labels.retain(|name, _| {
                            !name.starts_with(consts::NODE_FEATURE_LABEL)
                        });
                    }
                }
                return Ok(document.to_string());
            }
            Ok(body)
        }
    }
}
