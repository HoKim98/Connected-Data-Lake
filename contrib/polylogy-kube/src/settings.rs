//! The Kubernetes fields of the polylogy service configuration.
//!
//! The `state` field roots the object store at `<state>/kube`. The `kube`
//! object carries control-plane settings. An absent file yields the service
//! defaults.

use alloc::{format, string::String, vec::Vec};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{error::ErrorKind, fs, path::PathBuf, result::Result};

use crate::io;

const APPLICATION: &str = "polylogy";
const CONFIGURATION: &str = "config.json";

/// The fields this crate reads from the configuration file.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    /// The polylogy state directory; the store lives in `<state>/kube`.
    /// If omitted, resolve it from the service environment or the account's
    /// state directory.
    pub state: String,
    pub kube: Kube,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            state: String::new(),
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
    /// Reads the Kubernetes configuration from the service or account.
    pub async fn load() -> Result<Self> {
        let mounts = io::mount_table().await;
        let environment =
            Self::environment(mounts.as_deref().and_then(io::procfs_in)).await;
        let absolute = |name| Self::absolute(&environment, name);
        if let Some(path) = absolute("POLYLOGY_KUBE_CONFIG")
            .or_else(|| absolute("POLYLOGY_CONFIG"))
        {
            return Self::read_from(path, &environment).await;
        }
        let service =
            Self::directories(&environment, "CONFIGURATION_DIRECTORY").map(
                |dir| format!("{}/{CONFIGURATION}", dir.trim_end_matches('/')),
            );
        let account =
            absolute("XDG_CONFIG_HOME").map(String::from).or_else(|| {
                absolute("HOME").map(|home| {
                    format!("{}/.config", home.trim_end_matches('/'))
                })
            });
        let xdg = account
            .as_deref()
            .into_iter()
            .chain(Self::directories(&environment, "XDG_CONFIG_DIRS"))
            .map(|dir| {
                format!(
                    "{}/{APPLICATION}/{CONFIGURATION}",
                    dir.trim_end_matches('/')
                )
            });
        let mounted = mounts
            .as_deref()
            .into_iter()
            .flat_map(Self::mounted_configurations);
        for path in service.chain(xdg).chain(mounted) {
            if let Some(bytes) = Self::read_configuration(&path).await? {
                return Self::decode(Some(&bytes), &environment);
            }
        }
        Self::decode(None, &environment)
    }

    /// Reads one configuration file, or the defaults when it is absent.
    pub async fn load_from(path: &str) -> Result<Self> {
        Self::read_from(path, &Self::environment(io::procfs().await).await)
            .await
    }

    /// The service can expose the account configuration as a file bind mount.
    fn mounted_configurations(
        table: &[u8],
    ) -> impl Iterator<Item = String> + '_ {
        let suffix = format!("/{APPLICATION}/{CONFIGURATION}");
        table.split(|byte| *byte == b'\n').filter_map(move |line| {
            let (mount, _) =
                core::str::from_utf8(line).ok()?.split_once(" - ")?;
            let mut fields = mount.split_ascii_whitespace().skip(3);
            let source = fields.next()?;
            let target = fields.next()?;
            let options = fields.next()?;
            if source.rsplit('/').next()? != CONFIGURATION
                || !target.starts_with('/')
                || !target.ends_with(&suffix)
                || !options.split(',').any(|option| option == "ro")
            {
                return None;
            }
            Some(io::mount_path(target))
        })
    }

    async fn read_from(path: &str, environment: &[u8]) -> Result<Self> {
        let bytes = Self::read_configuration(path).await?;
        Self::decode(bytes.as_deref(), environment)
    }

    async fn read_configuration(path: &str) -> Result<Option<Vec<u8>>> {
        match fs::read(&PathBuf::try_from(path)?).await {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if *error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn decode(bytes: Option<&[u8]>, environment: &[u8]) -> Result<Self> {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct FileSettings {
            state: Option<String>,
            kube: Kube,
        }

        let file: FileSettings = match bytes {
            Some(bytes) => serde_json::from_slice(bytes)?,
            None => FileSettings::default(),
        };
        let mut settings = Self {
            state: file.state.unwrap_or_default(),
            kube: file.kube,
        };
        settings.apply_kube_environment(environment);
        Ok(settings)
    }

    async fn environment(procfs: Option<String>) -> Vec<u8> {
        let Some(procfs) = procfs else {
            return Vec::new();
        };
        let path = format!("{}/self/environ", procfs.trim_end_matches('/'));
        io::read(&path).await.ok().flatten().unwrap_or_default()
    }

    fn value<'a>(environment: &'a [u8], name: &str) -> Option<&'a str> {
        environment.split(|byte| *byte == 0).find_map(|entry| {
            let (key, value) =
                core::str::from_utf8(entry).ok()?.split_once('=')?;
            (key == name).then_some(value)
        })
    }

    fn absolute<'a>(environment: &'a [u8], name: &str) -> Option<&'a str> {
        Self::value(environment, name).filter(|path| path.starts_with('/'))
    }

    fn directory<'a>(environment: &'a [u8], name: &str) -> Option<&'a str> {
        Self::directories(environment, name).next()
    }

    fn directories<'a>(
        environment: &'a [u8],
        name: &str,
    ) -> impl Iterator<Item = &'a str> + use<'a> {
        Self::value(environment, name)
            .into_iter()
            .flat_map(|value| value.split(':'))
            .filter(|path| path.starts_with('/'))
    }

    fn service_state(environment: &[u8]) -> Option<&str> {
        Self::absolute(environment, "POLYLOGY_STATE_DIR")
            .or_else(|| Self::directory(environment, "STATE_DIRECTORY"))
    }

    pub(crate) fn needs_host_defaults(&self) -> bool {
        self.state.is_empty()
            || self.kube.version.is_empty()
            || self.kube.local_root.is_empty()
    }

    /// Resolves missing Kubernetes settings from the startup environment.
    pub async fn resolve_host_defaults(&mut self) {
        if self.needs_host_defaults() {
            self.apply_kube_environment(
                &Self::environment(io::procfs().await).await,
            );
        }
    }

    fn apply_kube_environment(&mut self, environment: &[u8]) {
        let absolute = |name| Self::absolute(environment, name);
        if self.state.is_empty() {
            self.state = if let Some(state) = Self::service_state(environment)
                .or_else(|| Self::directory(environment, "RUNTIME_DIRECTORY"))
            {
                String::from(state)
            } else if let Some(state) = absolute("XDG_STATE_HOME") {
                format!("{}/polylogy", state.trim_end_matches('/'))
            } else if let Some(home) = absolute("HOME") {
                format!("{}/.local/state/polylogy", home.trim_end_matches('/'))
            } else {
                String::new()
            };
        }
        if self.kube.version.is_empty() {
            self.kube.version =
                Self::value(environment, "POLYLOGY_KUBE_VERSION")
                    .map(str::trim)
                    .filter(|version| !version.is_empty())
                    .map_or_else(
                        || String::from(env!("CARGO_PKG_VERSION")),
                        String::from,
                    );
        }
        if self.kube.local_root.is_empty() {
            self.kube.local_root =
                if let Some(root) = absolute("POLYLOGY_VOLUME_ROOT") {
                    String::from(root)
                } else if let Some(state) = Self::service_state(environment) {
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
