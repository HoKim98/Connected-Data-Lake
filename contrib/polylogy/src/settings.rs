//! The node configuration, read once and handed to each library as its own
//! view.
//!
//! The file carries the control fields (`state`, `sysfs`, `toolDirs`, …),
//! the probe's `snmp` object, the `kube` object and the fields below. An
//! absent file yields service and account defaults.

use alloc::{string::String, vec::Vec};

use polylogy_control::{Config, attr, config::configuration_path};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use wasm_direct_core::error::ErrorKind;

use crate::Result;
pub use crate::consts::settings::HOLDER_IMAGE;

/// The fields of this crate.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Own {
    /// Gateways (`address:port`) of the other polylogy nodes; their graphs
    /// merge into this node's cluster graph.
    pub peers: Vec<String>,
    /// The node agent.
    pub agent: Agent,
    /// The global namespace ([`crate::Namespace`]).
    pub namespace: NamespaceOptions,
}

/// What the global namespace merges and how its claims hold.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NamespaceOptions {
    /// `cluster` merges the graph of every peer gateway; `local` keeps this
    /// machine alone.
    pub scope: crate::node::Scope,
    /// Adds the SNMP crawl fragment.
    pub network: bool,
    /// Reads VFIO groups by opening their devices.
    pub open_probe: bool,
    /// Graph fragment files (JSON) merged into the namespace, such as a
    /// saved Kubernetes or route fragment.
    pub fragments: Vec<String>,
    /// The Kubernetes namespace of the holder objects a claim creates on a
    /// context the `kubernetes` section marks writable (its kubeconfig and
    /// kubectl reach that context).
    pub kube_namespace: String,
    /// The container image of those holder Pods.
    pub holder_image: String,
    /// The lease lifetime of a claim another process or machine holds;
    /// absent takes the configured lease TTL.
    pub ttl_ms: Option<u64>,
    /// The holder name a claim records; absent takes `polylogy <pid>`.
    pub holder: Option<String>,
}

impl Default for NamespaceOptions {
    fn default() -> Self {
        Self {
            scope: crate::node::Scope::Cluster,
            network: false,
            open_probe: true,
            fragments: Vec::new(),
            kube_namespace: String::from("default"),
            holder_image: String::from(HOLDER_IMAGE),
            ttl_ms: None,
            holder: None,
        }
    }
}

/// The node agent (the kubelet role).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Agent {
    /// The Kubernetes node name; absent takes the host name.
    pub node_name: Option<String>,
    /// The gateway (`address:port`) of the control plane; absent writes the
    /// store under this node's `<state>/kube`.
    pub api: Option<String>,
    /// Seconds between two heartbeats.
    pub heartbeat_secs: u64,
    /// Heartbeats between two availability rescans.
    pub rescan_every: u64,
    /// Milliseconds between two pod polls.
    pub poll_ms: u64,
    /// The guest module a `polylogy-work` container names when its image is
    /// a path.
    pub modules_dir: Option<String>,
    /// Heartbeats the agent runs before it ends; zero runs endlessly.
    pub beats: u64,
    /// Reads VFIO groups by opening their devices.
    pub open_probe: bool,
}

impl Default for Agent {
    fn default() -> Self {
        Self {
            node_name: None,
            api: None,
            heartbeat_secs: 10,
            rescan_every: 6,
            poll_ms: 1000,
            modules_dir: None,
            beats: 0,
            open_probe: true,
        }
    }
}

/// Every view of the configuration file.
#[derive(Clone, Debug)]
pub struct Settings {
    pub control: Config,
    pub kube: polylogy_kube::settings::Settings,
    pub own: Own,
    /// The raw file, for the views a request names.
    pub raw: ::serde_json::Value,
}

impl Settings {
    /// Reads the service or account configuration, or uses defaults.
    pub async fn load() -> Result<Self> {
        Self::read_from(configuration_path().await?.as_deref()).await
    }

    /// Reads one configuration file, or the defaults when it is absent.
    pub async fn load_from(path: &str) -> Result<Self> {
        Self::read_from(Some(path)).await
    }

    async fn read_from(path: Option<&str>) -> Result<Self> {
        let mut settings = if let Some(path) = path {
            match attr::read(path).await {
                Ok(bytes) => Self::parse(&bytes)?,
                Err(fault) if *fault.kind() == ErrorKind::NotFound => {
                    Self::parse(b"{}")?
                }
                Err(fault) => return Err(fault),
            }
        } else {
            Self::parse(b"{}")?
        };
        settings.control.resolve_host_defaults().await?;
        settings.kube.state.clone_from(&settings.control.state);
        settings.kube.resolve_host_defaults().await;
        Ok(settings)
    }

    /// Takes every view from one configuration document.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let raw: ::serde_json::Value = ::serde_json::from_slice(bytes)?;
        Ok(Self {
            control: Config::deserialize(&raw)?,
            kube: polylogy_kube::settings::Settings::deserialize(&raw)?,
            own: Own::deserialize(&raw)?,
            raw,
        })
    }

    /// The top-level section `name` of the raw file; absent or `null` yields
    /// `None`.
    pub fn section<T: DeserializeOwned>(
        &self,
        name: &str,
    ) -> Result<Option<T>> {
        match self.raw.get(name).filter(|value| !value.is_null()) {
            Some(section) => Ok(Some(T::deserialize(section)?)),
            None => Ok(None),
        }
    }

    /// The state directory.
    pub fn state(&self) -> &str {
        &self.control.state
    }

    /// One path under the state directory.
    pub fn state_path(&self, name: &str) -> String {
        self.control.state_path(name)
    }
}
