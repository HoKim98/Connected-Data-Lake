//! The Kubernetes fields of `/etc/polylogy/config.json`.
//!
//! Every polylogy crate reads the same file and takes its own fields:
//! `state` roots the object store at `<state>/kube`, and the `kube` object
//! carries the timings of the control plane. An absent file yields the
//! defaults.

use alloc::{format, string::String};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{error::ErrorKind, fs, path::PathBuf, result::Result};

pub use crate::consts::settings::CONFIG_PATH;

/// The fields this crate reads from the configuration file.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    /// The polylogy state directory; the store lives in `<state>/kube`.
    pub state: String,
    pub kube: Kube,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            state: String::from("/run/polylogy"),
            kube: Kube::default(),
        }
    }
}

/// The control-plane timings.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Kube {
    /// Seconds a node stays Ready after its last heartbeat.
    pub node_grace_secs: i64,
    /// Seconds pods stay on a node that lost its heartbeat before eviction.
    pub eviction_secs: i64,
    /// Journal records that start a compaction into the snapshot.
    pub compact_records: usize,
    /// Journal bytes that start a compaction into the snapshot.
    pub compact_bytes: u64,
    /// Journal records a compaction keeps for watchers behind the snapshot.
    pub keep_records: usize,
    /// Milliseconds between two journal polls of a watch.
    pub watch_poll_ms: u64,
    /// Seconds a watch runs when its request omits `timeoutSeconds`.
    pub watch_secs: i64,
    /// Seconds between two keep-alive frames of a watch.
    pub heartbeat_secs: i64,
    /// Milliseconds between two passes of the control-plane work.
    pub reconcile_ms: u64,
    /// The version `/version` reports. If omitted, take the service's
    /// `POLYLOGY_KUBE_VERSION` or the package version.
    pub version: String,
    /// The provisioner name of the local volume provisioner.
    pub local_provisioner: String,
    /// The directory local volumes live under on a node. If omitted, the
    /// service's `POLYLOGY_VOLUME_ROOT`, systemd state directory, or
    /// account data directory supplies it.
    pub local_root: String,
    /// The IPv4 range Service cluster IPs come from.
    pub service_cidr: String,
    /// The first and last port a NodePort Service takes.
    pub node_ports: (u16, u16),
}

impl Kube {
    /// The configured release, or the release of this build.
    pub fn version(&self) -> &str {
        if self.version.is_empty() {
            env!("CARGO_PKG_VERSION")
        } else {
            &self.version
        }
    }
}

impl Default for Kube {
    fn default() -> Self {
        Self {
            node_grace_secs: 40,
            eviction_secs: 300,
            compact_records: 4096,
            compact_bytes: 4 << 20,
            keep_records: 1024,
            watch_poll_ms: 200,
            watch_secs: 1800,
            heartbeat_secs: 10,
            reconcile_ms: 1000,
            version: String::new(),
            local_provisioner: String::from("polylogy.io/local"),
            local_root: String::new(),
            service_cidr: String::from("10.96.0.0/12"),
            node_ports: (30000, 32767),
        }
    }
}

impl Settings {
    /// Reads [`CONFIG_PATH`], or the defaults when the file is absent.
    pub async fn load() -> Result<Self> {
        Self::load_from(CONFIG_PATH).await
    }

    /// Reads one configuration file, or the defaults when it is absent.
    pub async fn load_from(path: &str) -> Result<Self> {
        let path = PathBuf::try_from(path)?;
        let mut settings: Self = match fs::read(&path).await {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                Self::default()
            }
            Err(error) => return Err(error),
        };
        settings.resolve_host_defaults().await;
        Ok(settings)
    }

    /// Resolves missing settings from the service's startup environment.
    pub async fn resolve_host_defaults(&mut self) {
        if !self.kube.version.is_empty() && !self.kube.local_root.is_empty() {
            return;
        }
        let environment = crate::io::read("/proc/self/environ")
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        let value = |name: &str| {
            environment.split(|byte| *byte == 0).find_map(|entry| {
                let (key, value) =
                    core::str::from_utf8(entry).ok()?.split_once('=')?;
                (key == name).then_some(value)
            })
        };
        if self.kube.version.is_empty() {
            self.kube.version = value("POLYLOGY_KUBE_VERSION")
                .map(str::trim)
                .filter(|version| !version.is_empty())
                .map_or_else(
                    || String::from(env!("CARGO_PKG_VERSION")),
                    String::from,
                );
        }
        if self.kube.local_root.is_empty() {
            let absolute =
                |name| value(name).filter(|path| path.starts_with('/'));
            self.kube.local_root =
                if let Some(root) = absolute("POLYLOGY_VOLUME_ROOT") {
                    String::from(root)
                } else if let Some(state) =
                    value("STATE_DIRECTORY").and_then(|paths| {
                        paths.split(':').find(|path| path.starts_with('/'))
                    })
                {
                    format!("{}/volumes", state.trim_end_matches('/'))
                } else if let Some(data) = absolute("XDG_DATA_HOME") {
                    format!("{}/polylogy/volumes", data.trim_end_matches('/'))
                } else if let Some(home) = absolute("HOME") {
                    format!(
                        "{}/.local/share/polylogy/volumes",
                        home.trim_end_matches('/')
                    )
                } else {
                    String::new()
                };
        }
    }

    /// The store directory.
    pub fn store_dir(&self) -> String {
        let mut dir = String::from(self.state.trim_end_matches('/'));
        dir.push_str("/kube");
        dir
    }

    /// One path under the state directory.
    pub fn state_path(&self, name: &str) -> String {
        let mut path = String::from(self.state.trim_end_matches('/'));
        path.push('/');
        path.push_str(name);
        path
    }
}
