//! Commands cross a process boundary without Rust object layouts.
// 교시: "버전 차이에 따른 마이그레이션은 없다고 했다. 통신 상황에서도
// 마찬가지로, 상대방이 나와 같은 버전을 사용하고 있으므로 호환성을
// 챙겨야 할 이유가 전혀 없음을 항상 가정한다."
use alloc::{string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_direct_core::{error::ErrorKind, result::Result};

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Action {
    Workspace,
    Profile,
    Catalog,
    WorkspaceRead,
    Modec,
    Status,
    Desktop,
    Telemetry,
    DesktopCreate,
    DesktopRemove,
    DesktopStart,
    DesktopStop,
    Peer,
    Vpn,
    Remote,
    FilesExport,
    FilesCreate,
    Shutdown,
    Files,
    Shares,
    Mount,
    Unmount,
    Resources,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Request {
    pub path: String,
    pub method: String,
    pub body: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Plan {
    pub action: Action,
    pub path: String,
    pub method: String,
    pub body: Vec<u8>,
}

// 교시: "로컬 컨트롤러의 무중단 롤아웃이 가능해야 한다."
// This decision runs in the selected executable, while already admitted
// native operations and streams remain in their single resident owners.
pub(crate) fn prepare(request: Request) -> Result<Plan> {
    let Request { path, method, body } = request;
    let action = match (method.as_str(), path.as_str()) {
        (_, "/v1/dashboards" | "/v1/notifications") => Action::Workspace,
        (_, path) if path.starts_with("/v1/notifications/") => {
            Action::Workspace
        }
        ("PUT", "/v1/profile") => Action::Profile,
        (_, path) if path.starts_with("/v1/catalog/controllers") => {
            Action::Catalog
        }
        ("GET", "/v1/workspace") => Action::WorkspaceRead,
        ("POST", "/v1/modec") => Action::Modec,
        ("GET", "/v1/status") => Action::Status,
        ("GET", "/v1/desktop") => Action::Desktop,
        ("GET", "/v1/telemetry") => Action::Telemetry,
        ("POST", "/v1/desktop/sessions") => Action::DesktopCreate,
        ("DELETE", path) if path.starts_with("/v1/desktop/sessions/") => {
            Action::DesktopRemove
        }
        ("POST", "/v1/desktop/start") => Action::DesktopStart,
        ("POST", "/v1/desktop/stop") => Action::DesktopStop,
        ("GET", "/v1/peer") => Action::Peer,
        ("POST", "/v1/vpn") => Action::Vpn,
        ("POST", "/v1/remote") => Action::Remote,
        ("POST", "/v1/files/export") => Action::FilesExport,
        ("POST", "/v1/files/sessions") => Action::FilesCreate,
        ("POST", "/v1/shutdown") => Action::Shutdown,
        ("POST", "/v1/files") => Action::Files,
        ("GET", "/v1/shares") => Action::Shares,
        ("POST", "/v1/mount") => Action::Mount,
        ("POST", "/v1/umount") => Action::Unmount,
        ("GET", "/v1/resources" | "/v1/local") => Action::Resources,
        _ => return Err(ErrorKind::NotFound.into()),
    };
    let body = if body.is_empty() {
        body
    } else {
        // A complete command is decoded before it reaches a native owner.
        serde_json::to_vec(&serde_json::from_slice::<Value>(&body)?)?
    };
    Ok(Plan {
        action,
        path,
        method,
        body,
    })
}
