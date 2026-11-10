//! The scanner reads existing cluster settings and owns native TLS requests.
mod consts;

use crate::Settings;
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Parser;
use core::time::Duration;
use polylogy_probe::{kube::Access, sysfs::read_bytes};
use serde_json::{Value, json};
use wasm_direct_console::ResourceKind;
use wasm_direct_core::{
    error::{ErrorKind, error},
    path::PathBuf,
    result::Result,
};

// 교시: "모든 환경변수와 CLI 인자는 Clap 을 통해서 받아야만 한다."
#[derive(Parser)]
struct Inputs {
    #[arg(long, env = consts::ENV_KUBECONFIG)]
    kubeconfig: Option<String>,
}

pub(super) struct Configuration {
    pub current: String,
    pub clusters: BTreeMap<String, Value>,
    pub contexts: BTreeMap<String, Value>,
    users: BTreeMap<String, Value>,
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
        let path = if std::path::Path::new(path).is_absolute() {
            PathBuf::try_from(path.replace('\\', "/"))?
        } else {
            directory.join(&path.replace('\\', "/"))
        };
        value[data] = Value::String(STANDARD.encode(read_bytes(&path).await?));
        value
            .as_object_mut()
            .ok_or(ErrorKind::InvalidData)?
            .remove(file);
    }
    Ok(())
}

// 교시: "설정 가져오기, 새로고침 따위를 사용자가 직접 하는 경우가
// 없어야 한다."
fn home(settings: &Settings) -> Result<Option<PathBuf>> {
    if let Some(home) = settings.environment.home.as_deref() {
        return PathBuf::try_from(home.replace('\\', "/")).map(Some);
    }
    cfg_select! {
        windows => {
            use core::ptr;
            use windows_sys::Win32::{
                System::Com::CoTaskMemFree,
                UI::Shell::{
                    FOLDERID_Profile, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
                },
            };
            let mut value = ptr::null_mut();
            // SAFETY: Windows owns the terminated profile path until freed here.
            let status = unsafe {
                SHGetKnownFolderPath(
                    &FOLDERID_Profile,
                    KF_FLAG_DEFAULT as u32,
                    ptr::null_mut(),
                    &mut value,
                )
            };
            if status < 0 {
                return Err(wasm_direct_core::error::Error::from_raw_os_error(
                    status,
                ));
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
            PathBuf::try_from(path.replace('\\', "/")).map(Some)
        }
        _ => Ok(None),
    }
}

impl Configuration {
    // 교시: "클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침
    // 따위를 사용자가 직접 하는 경우가 없어야 한다."
    pub(super) async fn read(settings: &Settings) -> Result<Self> {
        let inputs = Inputs::try_parse_from([consts::PROGRAM])
            .map_err(|cause| error!(InvalidInput, "{cause}"))?;
        let paths = match inputs.kubeconfig.as_deref() {
            Some(paths) => paths
                .split(consts::PATH_SEPARATOR)
                .filter(|path| !path.is_empty())
                .map(|path| PathBuf::try_from(path.replace('\\', "/")))
                .collect::<Result<Vec<_>>>()?,
            None => home(settings)?
                .map(|home| home.join(consts::DIRECTORY).join(consts::CONFIG))
                .into_iter()
                .collect(),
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
                        if let Some(file) = value["tokenFile"].as_str() {
                            let file =
                                if std::path::Path::new(file).is_absolute() {
                                    PathBuf::try_from(file.replace('\\', "/"))?
                                } else {
                                    directory.join(file)
                                };
                            value["token"] = Value::String(
                                String::from_utf8(read_bytes(&file).await?)
                                    .map_err(|_| ErrorKind::InvalidData)?
                                    .trim()
                                    .to_string(),
                            );
                        }
                    }
                    destination.insert(name.to_string(), value);
                }
            }
        }
        Ok(result)
    }

    // 교시: "kubectl 사용을 금한다. wasm-direct-tls 가 있는데 감히?"
    pub(super) fn access(&self, context: &str) -> Result<Access> {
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

// 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며"
pub(super) async fn get(access: &Access, path: &str) -> Result<Value> {
    let body = access
        .get(path, Duration::from_secs(consts::REQUEST_SECONDS))
        .await
        .map_err(|cause| error!(ConnectionAborted, "{cause}"))?;
    let mut value: Value = serde_json::from_str(&body)?;
    if let Some(kind) = value["kind"]
        .as_str()
        .and_then(|kind| kind.strip_suffix("List"))
    {
        let kind = kind.to_string();
        for item in value["items"].as_array_mut().into_iter().flatten() {
            item["kind"] = Value::String(kind.clone());
        }
    }
    Ok(value)
}

pub(super) fn namespace(name: &str) -> String {
    format!("{}/{name}", consts::NAMESPACES)
}

pub(super) fn resources(namespace: &str) -> [(String, ResourceKind); 4] {
    [
        (consts::NODES.into(), ResourceKind::Node),
        (consts::STORAGE_CLASSES.into(), ResourceKind::StorageClass),
        (consts::VOLUMES.into(), ResourceKind::PersistentVolume),
        (
            format!("{}/{namespace}/{}", consts::NAMESPACES, consts::CLAIMS),
            ResourceKind::PersistentVolumeClaim,
        ),
    ]
}
