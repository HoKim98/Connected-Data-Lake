//! Single Polylogy document with discovered graph identities and sorted
//! records.
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use polylogy_graph::Graph;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use wasm_direct_core::{error::bail, result::Result};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct User {
    pub sub: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub email: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    pub display_name: String,
    pub group_by: String,
}

#[derive(
    Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord,
)]
#[serde(rename_all = "kebab-case")]
pub enum ResourceKind {
    Node,
    Network,
    Kubernetes,
    StorageClass,
    PersistentVolume,
    PersistentVolumeClaim,
    BlockDevice,
    Cephfs,
    WasmDirectFs,
}

impl ResourceKind {
    pub fn mountable(&self) -> bool {
        matches!(self, Self::Cephfs | Self::WasmDirectFs | Self::BlockDevice)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Resource {
    pub id: String,
    // 교시: "이 UUID 는 마운트 시의 디렉토리명 등 충돌이 발생하지 않아야 하는
    // 모든 곳에 사용하되, 별칭이나 human-readable UI/UX 등 표현법과는
    // 구분하라."
    #[serde(default)]
    pub uuid: String,
    pub kind: ResourceKind,
    pub name: String,
    #[serde(default)]
    pub group: String,
    #[serde(default = "default_namespace")]
    pub namespace: String,
    #[serde(default)]
    pub machine: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub details: Value,
}

pub fn default_namespace() -> String {
    String::from("default")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Cluster {
    pub context: String,
    #[serde(default = "default_namespace")]
    pub namespace: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Mount {
    pub id: String,
    pub resource: String,
    // 교시: "파일시스템에서 마운트가능한 디렉토리 및 장치는 우측 탭에
    // '열기' 뿐만 아니라 '마운트' 버튼도 추가한다."
    #[serde(default)]
    pub path: String,
    pub target: String,
    pub machine: String,
    pub read_only: bool,
    // 교시: "마운트 드라이버는 NVMe-over-WebSocket, FS-over-WebSocket 만
    // 허용하고, 예외는 없다."
    #[serde(default)]
    pub block: bool,
    pub state: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Document {
    pub api_version: String,
    pub revision: u64,
    pub owner: String,
    pub profile: Profile,
    pub graph: Graph,
    pub resources: BTreeMap<String, Resource>,
    pub clusters: Vec<Cluster>,
    pub mounts: BTreeMap<String, Mount>,
    pub controllers: BTreeMap<String, crate::control::Controller>,
}

impl Default for Document {
    fn default() -> Self {
        Self {
            api_version: String::from("polylogy/v1"),
            revision: 0,
            owner: String::new(),
            profile: Profile::default(),
            graph: Graph::default(),
            resources: BTreeMap::new(),
            clusters: Vec::new(),
            mounts: BTreeMap::new(),
            controllers: BTreeMap::new(),
        }
    }
}

impl Document {
    pub fn unregister_cluster(
        &mut self,
        context: &str,
        namespace: &str,
    ) -> Result<()> {
        let prefix = alloc::format!("kube:{context}/{namespace}/");
        let cluster = alloc::format!("cluster:{context}/{namespace}");
        if self.mounts.values().any(|mount| {
            mount.state == "mounted" && mount.resource.starts_with(&prefix)
        }) {
            bail!(
                AlreadyExists,
                "unmount cluster filesystems before removing their registration"
            );
        }
        if !self
            .clusters
            .iter()
            .any(|c| c.context == context && c.namespace == namespace)
        {
            bail!(NotFound, "cluster registration is absent");
        }
        self.clusters
            .retain(|c| c.context != context || c.namespace != namespace);
        self.resources
            .retain(|id, _| id != &cluster && !id.starts_with(&prefix));
        if !self.clusters.iter().any(|c| c.context == context) {
            let identity = polylogy_graph::id::cluster(context);
            self.graph.vertices.retain(|v|v.id!=identity && !matches!(&v.body,
                polylogy_graph::Body::Machine(m) if m.cluster.as_deref()==Some(&identity) && !v.realm.is_owned()));
            for vertex in &mut self.graph.vertices {
                if let polylogy_graph::Body::Machine(machine) = &mut vertex.body
                    && machine.cluster.as_deref() == Some(&identity)
                {
                    machine.cluster = None;
                    machine.node = None;
                }
            }
            self.graph
                .edges
                .retain(|edge| edge.from != identity && edge.to != identity);
            let present = self
                .graph
                .vertices
                .iter()
                .map(|vertex| vertex.id.clone())
                .collect::<alloc::collections::BTreeSet<_>>();
            self.graph.edges.retain(|edge| {
                present.contains(&edge.from) && present.contains(&edge.to)
            });
        }
        self.graph.normalize();
        Ok(())
    }

    pub fn validate(&mut self, owner: &str) -> Result<()> {
        if self.api_version != "polylogy/v1"
            || self.owner != owner
            || self.resources.len() > 100_000
            || self.clusters.len() > 64
            || self.controllers.len() > 256
        {
            bail!(
                PermissionDenied,
                "Polylogy document owner or schema differs"
            );
        }
        for (id, resource) in &self.resources {
            if id != &resource.id
                || id.is_empty()
                || id.len() > 1024
                || !valid_namespace(&resource.namespace)
            {
                bail!(InvalidInput, "invalid resource identity or namespace");
            }
        }
        for cluster in &self.clusters {
            if cluster.context.is_empty()
                || !valid_namespace(&cluster.namespace)
            {
                bail!(
                    InvalidInput,
                    "cluster context and namespace are required"
                );
            }
        }
        for (id, controller) in &mut self.controllers {
            controller.info.validate()?;
            if id != &controller.info.id
                || controller.label.len() > 256
                || controller.history.len() > crate::control::HISTORY_LIMIT
            {
                bail!(InvalidInput, "invalid controller record");
            }
            controller.snapshot.validate(owner)?;
        }
        self.graph.normalize();
        self.clusters.sort_by(|a, b| {
            (&a.context, &a.namespace).cmp(&(&b.context, &b.namespace))
        });
        self.clusters.dedup_by(|a, b| {
            a.context == b.context && a.namespace == b.namespace
        });
        Ok(())
    }

    pub fn merge(&mut self, mut incoming: Self) -> Result<()> {
        incoming.validate(&self.owner)?;
        self.graph.merge(incoming.graph);
        self.graph.normalize();
        self.resources.extend(incoming.resources);
        self.clusters.extend(incoming.clusters);
        self.mounts.extend(incoming.mounts);
        self.validate(&self.owner.clone())
    }
}

pub fn valid_namespace(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && value.as_bytes()[0] != b'-'
        && !value.ends_with('-')
}

/// Only tenant directory names are hashed; graph identities remain discovered.
pub fn tenant(subject: &str) -> String {
    let digest = Sha256::digest(subject.as_bytes());
    digest.iter().fold(String::new(), |mut out, byte| {
        use core::fmt::Write;
        let _ = write!(out, "{byte:02x}");
        out
    })
}
