//! Each controller generation executes API orchestration through resource
//! calls.

use alloc::{format, string::String, vec::Vec};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_controller_api::{Operation, Profile};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

pub trait Resources {
    fn call(&mut self, call: Call) -> super::ValueAnswer<'_>;
}

#[derive(Deserialize, Serialize)]
pub struct Request {
    pub path: String,
    pub method: String,
    pub body: Vec<u8>,
    pub controller: String,
    pub console_origin: String,
}

#[derive(Deserialize, Serialize)]
pub enum Call {
    Workspace {
        path: String,
        method: String,
        body: Vec<u8>,
    },
    WorkspaceRead,
    #[cfg(all(windows, feature = "routing"))]
    Routing {
        method: String,
        body: Vec<u8>,
    },
    Profile(Value),
    Label {
        id: String,
        label: String,
    },
    Fetch {
        address: String,
        method: String,
        body: Vec<u8>,
    },
    Document,
    Activity,
    Reporting,
    Modec {
        command: Value,
        refresh: bool,
        enroll: bool,
    },
    DesktopCapabilities,
    Telemetry,
    DesktopCreate(Value),
    DesktopStart(Value),
    DesktopRemove(String),
    DesktopStop(String),
    DesktopProxy {
        remote: Value,
        address: String,
    },
    PeerAddress(String),
    Peer,
    VpnConnect(Value),
    VpnConfigure(Value),
    VpnAgree(Value),
    VpnPrepare(Option<Value>),
    RecordVpn,
    RemoteDesktop(String),
    FilesExport {
        location: String,
        path: String,
        read_only: bool,
    },
    FilesCreate(Value),
    PeerFilesystem {
        controller: String,
        location: String,
    },
    Files(Value),
    SharedRead {
        root: usize,
        name: String,
    },
    Shares,
    Mount(Value),
    Unmount(String),
}

fn string(value: &Value) -> Result<&str> {
    value.as_str().ok_or_else(|| ErrorKind::InvalidInput.into())
}

// 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
// Snapshot replies already have the public response representation. Forward
// the resident's bytes without rebuilding the resource and topology trees.
pub(crate) fn snapshot(request: &Request) -> Option<Call> {
    if request.method != crate::consts::GET {
        return None;
    }
    match request.path.as_str() {
        crate::consts::LOCAL | crate::consts::RESOURCES => Some(Call::Document),
        crate::consts::WORKSPACE => Some(Call::WorkspaceRead),
        _ => None,
    }
}

pub async fn execute(
    owner: &mut dyn Resources,
    request: Request,
) -> Result<Value> {
    let Request {
        path,
        method,
        body,
        controller,
        console_origin,
    } = request;
    // 교시: "콘솔에 라우팅 탭을 연결하고 로컬 컨트롤러의 실제 라우팅
    // 정보를 표시·제어한다."
    #[cfg(all(windows, feature = "routing"))]
    if path == crate::consts::ROUTING_PATH {
        return owner.call(Call::Routing { method, body }).await;
    }
    if path == "/v1/healthz" && method == "GET" {
        return Ok(json!({"controller":true}));
    }
    if path == "/v1/dashboards"
        || path == "/v1/notifications"
        || path.starts_with("/v1/notifications/")
    {
        return owner.call(Call::Workspace { path, method, body }).await;
    }
    if path == "/v1/profile" && method == "PUT" {
        let profile: Profile = serde_json::from_slice(&body)?;
        owner
            .call(Call::Profile(serde_json::to_value(&profile)?))
            .await?;
        return Ok(json!({"profile":profile}));
    }
    if path.starts_with("/v1/catalog/controllers") {
        // 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은
        // stateless frontend 일 뿐이다."
        if method == "GET"
            && path == format!("/v1/catalog/controllers/{controller}/status")
        {
            let workspace = owner.call(Call::WorkspaceRead).await?;
            let local = &workspace["document"]["controllers"][&controller];
            return Ok(json!({
                "lastSeen": local["lastSeen"],
                "stopped": local["stopped"],
                "revoked": local["revoked"],
            }));
        }
        if method == "PUT"
            && let Some(id) = path.strip_prefix("/v1/catalog/controllers/")
        {
            let request: Value = serde_json::from_slice(&body)?;
            return owner
                .call(Call::Label {
                    id: id.into(),
                    label: string(&request["label"])?.into(),
                })
                .await;
        }
        return owner
            .call(Call::Fetch {
                address: format!("{console_origin}/api/{}", &path[12..]),
                method,
                body,
            })
            .await;
    }
    #[cfg(feature = "modec")]
    if path == "/v1/modec" && method == "POST" {
        let command: Value = serde_json::from_slice(&body)?;
        let operation = command["operation"].as_str();
        let refresh = matches!(operation, Some("talk" | "start" | "resume"));
        let enroll = matches!(operation, Some("start" | "resume"));
        return owner
            .call(Call::Modec {
                command,
                refresh,
                enroll,
            })
            .await;
    }
    if path == "/v1/status" && method == "GET" {
        let mut status = owner.call(Call::Activity).await?;
        status["reporting"] = owner.call(Call::Reporting).await?;
        #[cfg(all(windows, feature = "lifecycle"))]
        {
            status["resident"] = crate::lifecycle::status()?;
        }
        return Ok(status);
    }
    #[cfg(feature = "desktop")]
    if path == "/v1/desktop" && method == "GET" {
        return owner.call(Call::DesktopCapabilities).await;
    }
    #[cfg(feature = "inventory")]
    if path == "/v1/telemetry" && method == "GET" {
        return owner.call(Call::Telemetry).await;
    }
    #[cfg(feature = "desktop")]
    if path == "/v1/desktop/sessions" && method == "POST" {
        let value: Value = serde_json::from_slice(&body)?;
        let target = string(&value["controller"])?;
        if target == controller {
            let mut created = owner.call(Call::DesktopCreate(value)).await?;
            let result = created["result"].take();
            if let Err(error) = owner
                .call(Call::DesktopStart(created["start"].take()))
                .await
            {
                if let Some(id) = result["session"].as_str() {
                    let _ = owner.call(Call::DesktopRemove(id.into())).await;
                }
                return Err(error);
            }
            return Ok(result);
        }
        let address = owner.call(Call::PeerAddress(target.into())).await?;
        let address = string(&address)?.to_string();
        let remote = owner
            .call(Call::Fetch {
                address: format!("{address}/v1/desktop/sessions"),
                method,
                body,
            })
            .await?;
        return owner.call(Call::DesktopProxy { remote, address }).await;
    }
    #[cfg(feature = "desktop")]
    if method == "DELETE"
        && let Some(id) = path.strip_prefix("/v1/desktop/sessions/")
    {
        let value: Value = serde_json::from_slice(&body)?;
        let target = string(&value["controller"])?;
        owner.call(Call::DesktopRemove(id.into())).await?;
        if target == controller {
            return owner.call(Call::DesktopStop(id.into())).await;
        }
        let address = owner.call(Call::PeerAddress(target.into())).await?;
        return owner
            .call(Call::Fetch {
                address: format!("{}{path}", string(&address)?),
                method,
                body,
            })
            .await;
    }
    #[cfg(feature = "desktop")]
    if path == "/v1/desktop/start" && method == "POST" {
        return owner
            .call(Call::DesktopStart(serde_json::from_slice(&body)?))
            .await;
    }
    #[cfg(feature = "desktop")]
    if path == "/v1/desktop/stop" && method == "POST" {
        let value: Value = serde_json::from_slice(&body)?;
        return owner
            .call(Call::DesktopStop(string(&value["session"])?.into()))
            .await;
    }
    if path == "/v1/peer" && method == "GET" {
        return owner.call(Call::Peer).await;
    }
    #[cfg(feature = "vpn")]
    if path == "/v1/vpn" && method == "POST" {
        let mut value: Value = serde_json::from_slice(&body)?;
        let call = match value["operation"].as_str() {
            Some("connect") => Call::VpnConnect(value["peer"].take()),
            Some("configure") => Call::VpnConfigure(value["options"].take()),
            Some("agree") => Call::VpnAgree(value["agreement"].take()),
            Some("prepare") => Call::VpnPrepare(value.get("config").cloned()),
            _ => bail!(InvalidInput, "invalid VPN operation"),
        };
        let result = owner.call(call).await;
        owner.call(Call::RecordVpn).await?;
        return result;
    }
    if path == "/v1/remote" && method == "POST" {
        let value: Value = serde_json::from_slice(&body)?;
        let operation: Operation =
            serde_json::from_value(value["operation"].clone())?;
        let address = owner
            .call(Call::PeerAddress(string(&value["controller"])?.into()))
            .await?;
        let address = string(&address)?.to_string();
        #[cfg(feature = "desktop")]
        if operation == Operation::Desktop {
            return owner.call(Call::RemoteDesktop(address)).await;
        }
        let (method, path) = operation.route();
        return owner
            .call(Call::Fetch {
                address: format!("{address}{path}"),
                method: method.into(),
                body: serde_json::to_vec(&value["body"])?,
            })
            .await;
    }
    #[cfg(feature = "filesystem")]
    if path == "/v1/files/export" && method == "POST" {
        let value: Value = serde_json::from_slice(&body)?;
        return owner
            .call(Call::FilesExport {
                location: string(&value["location"])?.into(),
                path: value["path"].as_str().unwrap_or_default().into(),
                read_only: value["readOnly"].as_bool().unwrap_or(false),
            })
            .await;
    }
    #[cfg(feature = "filesystem")]
    if path == "/v1/files/sessions" && method == "POST" {
        let mut value: Value = serde_json::from_slice(&body)?;
        let target = string(&value["controller"])?;
        let local = target == controller;
        if !local {
            let session = owner
                .call(Call::PeerFilesystem {
                    controller: target.into(),
                    location: string(&value["location"])?.into(),
                })
                .await?;
            value["connections"] =
                serde_json::to_value(filesystem_connections(&session)?)?;
        }
        #[cfg(windows)]
        if local {
            // 교시: "모든 마운트 버튼은 현재 로컬 컨트롤러에 대한
            // 마운트여야 한다."
            // The resident session retains its registered source owner. Its
            // pathname identifies the mounted native drive for every command.
            let document = owner.call(Call::Document).await?;
            if let Some(mount) = document["mounts"]
                .get(string(&value["location"])?)
                .filter(|mount| {
                    mount["state"] == crate::consts::MOUNTED
                        && mount["path"]
                            .as_str()
                            .is_some_and(|path| !path.is_empty())
                })
            {
                let target = string(&mount["target"])?;
                let path = value["path"].as_str().unwrap_or_default();
                let path = if path.is_empty() {
                    target.into()
                } else {
                    format!("{target}/{path}")
                };
                value["location"] = mount["resource"].clone();
                value["path"] = Value::String(path);
            }
        }
        return owner.call(Call::FilesCreate(value)).await;
    }
    if path == "/v1/shutdown" && method == "POST" {
        return Ok(json!({"shutdown":true}));
    }
    #[cfg(feature = "filesystem")]
    if path == "/v1/files" && method == "POST" {
        let value: Value = serde_json::from_slice(&body)?;
        if value.get("operation").is_some() {
            return owner.call(Call::Files(value)).await;
        }
        let root = value["root"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(ErrorKind::InvalidInput)?;
        let name = string(&value["path"])?.to_string();
        return owner.call(Call::SharedRead { root, name }).await;
    }
    #[cfg(feature = "filesystem")]
    if path == "/v1/shares" && method == "GET" {
        return Ok(json!({"shares":owner.call(Call::Shares).await?}));
    }
    #[cfg(feature = "filesystem")]
    if path == "/v1/mount" && method == "POST" {
        return owner
            .call(Call::Mount(serde_json::from_slice(&body)?))
            .await;
    }
    #[cfg(feature = "filesystem")]
    if path == "/v1/umount" && method == "POST" {
        let value: Value = serde_json::from_slice(&body)?;
        return owner
            .call(Call::Unmount(string(&value["id"])?.into()))
            .await;
    }
    Err(ErrorKind::NotFound.into())
}

// 교시: "모든 백엔드 기능 또한 로컬 컨트롤러가 맡으며, 콘솔은 stateless
// frontend 일 뿐이다."
pub fn filesystem_connections(session: &Value) -> Result<Vec<Value>> {
    let queues = session["queues"].as_u64().ok_or(ErrorKind::InvalidData)?;
    Ok((1..=queues).map(|id| json!({
        "url":session["url"],
        "authentication":{"role":"mount","session":session["session"],"secret":session["secret"],"queue":id},
        "parameters":{"id":id,"depth":session["depth"],"bytes":session["bytes"]},
        "namespace":session["namespace"],
    })).collect())
}
