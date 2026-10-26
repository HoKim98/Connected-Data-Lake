//! Controller reports and ordered commands carried by the gateway.
pub mod transport;

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use polylogy_graph::Graph;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    result::Result,
};

use crate::{
    Document, Resource,
    model::{Cluster, Mount},
};

pub const ONLINE_SECONDS: i64 = 90;
pub const HISTORY_LIMIT: usize = 64;

pub fn valid_id(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn digest(bytes: &[u8]) -> String {
    use core::fmt::Write;
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

pub fn verify_credential(secret: &str, expected: &str) -> Result<()> {
    if !valid_id(secret) || !valid_id(expected) {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let actual = digest(secret.as_bytes());
    if actual
        .bytes()
        .zip(expected.bytes())
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        != 0
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ControllerInfo {
    pub id: String,
    pub machine: String,
    pub name: String,
    pub platform: String,
    pub arch: String,
}

impl ControllerInfo {
    pub fn validate(&self) -> Result<()> {
        if !valid_id(&self.id)
            || self.machine.is_empty()
            || self.machine.len() > 1024
            || self.name.len() > 256
            || !matches!(self.platform.as_str(), "windows" | "linux" | "macos")
            || self.arch.is_empty()
            || self.arch.len() > 64
        {
            bail!(InvalidInput, "invalid controller identity");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Snapshot {
    pub revision: u64,
    pub captured_at: i64,
    pub graph: Graph,
    pub resources: BTreeMap<String, Resource>,
    pub clusters: Vec<Cluster>,
    pub mounts: BTreeMap<String, Mount>,
}

impl Snapshot {
    pub fn from_document(document: &Document, now: i64) -> Self {
        Self {
            revision: document.revision,
            captured_at: now,
            graph: document.graph.clone(),
            resources: document.resources.clone(),
            clusters: document.clusters.clone(),
            mounts: document.mounts.clone(),
        }
    }

    pub fn document(&self, owner: &str) -> Document {
        Document {
            owner: owner.into(),
            revision: self.revision,
            graph: self.graph.clone(),
            resources: self.resources.clone(),
            clusters: self.clusters.clone(),
            mounts: self.mounts.clone(),
            ..Document::default()
        }
    }

    pub fn validate(&mut self, owner: &str) -> Result<()> {
        let mut document = self.document(owner);
        document.validate(owner)?;
        self.graph = document.graph;
        self.clusters = document.clusters;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnapshotRef {
    pub revision: u64,
    pub captured_at: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Controller {
    pub info: ControllerInfo,
    pub label: String,
    pub last_seen: i64,
    pub revoked: bool,
    pub stopped: bool,
    pub snapshot: Snapshot,
    pub history: Vec<SnapshotRef>,
    pub telemetry: Option<crate::telemetry::Sample>,
}

impl Controller {
    pub fn online(&self, now: i64) -> bool {
        !self.revoked
            && !self.stopped
            && self.last_seen > 0
            && now >= self.last_seen
            && now - self.last_seen <= ONLINE_SECONDS
    }
}

// 교시: "클러스터 등록이나 파일시스템 등록, 설정 가져오기, 새로고침
// 따위를 사용자가 직접 하는 경우가 없어야 한다."
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Operation {
    Resources,
    Mount,
    Umount,
    Shares,
    Files,
    Shutdown,
    Desktop,
    DesktopStart,
    DesktopStop,
    FilesystemStart,
    FilesystemExport,
    PeerInfo,
    Vpn,
    Modec,
}

impl Operation {
    pub const fn route(self) -> (&'static str, &'static str) {
        match self {
            Self::Resources => ("GET", "/v1/resources"),
            Self::Mount => ("POST", "/v1/mount"),
            Self::Umount => ("POST", "/v1/umount"),
            Self::Shares => ("GET", "/v1/shares"),
            Self::Files => ("POST", "/v1/files"),
            Self::Shutdown => ("POST", "/v1/shutdown"),
            Self::Desktop => ("GET", "/v1/desktop"),
            Self::DesktopStart => ("POST", "/v1/desktop/start"),
            Self::DesktopStop => ("POST", "/v1/desktop/stop"),
            Self::FilesystemStart => ("POST", "/v1/files/start"),
            Self::FilesystemExport => ("POST", "/v1/files/export"),
            Self::PeerInfo => ("GET", "/v1/peer"),
            Self::Vpn => ("POST", "/v1/vpn"),
            Self::Modec => ("POST", "/v1/modec"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommandRequest {
    pub operation: Operation,
    #[serde(default)]
    pub body: Value,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CommandState {
    Queued,
    Running,
    Succeeded,
    Failed,
    Uncertain,
    Cancelled,
}

impl CommandState {
    pub fn terminal(self) -> bool {
        !matches!(self, Self::Queued | Self::Running)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Command {
    pub id: String,
    pub sequence: u64,
    pub request: CommandRequest,
    pub state: CommandState,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Outcome {
    pub id: String,
    pub state: CommandState,
    #[serde(default)]
    pub result: Value,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Registration {
    pub info: ControllerInfo,
    pub credential_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Report {
    pub info: ControllerInfo,
    #[serde(default)]
    pub snapshot: Option<Snapshot>,
    #[serde(default)]
    pub outcomes: Vec<Outcome>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Reply {
    pub command: Option<Command>,
    pub acknowledged: Vec<String>,
    pub drivers: Vec<crate::config::Driver>,
}

/// A command result already published as an immutable controller snapshot.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnapshotResult {
    pub snapshot_revision: u64,
}
