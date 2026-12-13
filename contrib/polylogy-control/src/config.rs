//! The node configuration polylogy-control reads from the service or account.
//!
//! Missing state uses the service environment or the account state directory.

use alloc::{format, string::String, vec::Vec};

use serde::{Deserialize, Serialize};
use wasm_direct_core::error::ErrorKind;

use crate::{
    attr,
    fault::{Result, bail},
};

/// The control fields of the node configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Config {
    /// Directory of the lease ledger, classes, process output and VM files.
    pub state: String,
    /// The sysfs mount.
    pub sysfs: String,
    /// The devfs mount.
    pub devfs: String,
    /// The procfs mount.
    pub procfs: String,
    /// The cgroup v2 mount. An omitted value uses the kernel mount table.
    pub cgroup: String,
    /// The cgroup every polylogy launch nests under.
    pub cgroup_parent: String,
    /// Directories a tool name resolves in, first match first.
    /// An omitted value uses the host process's absolute PATH entries.
    pub tool_dirs: Option<Vec<String>>,
    /// Lease lifetime between renewals.
    pub lease_ttl_secs: u64,
    /// Interval of every readiness poll.
    pub poll_ms: u64,
    /// Deadline of a readiness wait.
    pub ready_secs: u64,
    /// Deadline of a tool run.
    pub tool_secs: u64,
    /// The holder name written into mkdir-protocol locks.
    pub owner: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            state: String::new(),
            sysfs: String::from("/sys"),
            devfs: String::from("/dev"),
            procfs: String::from("/proc"),
            cgroup: String::new(),
            cgroup_parent: String::from("polylogy"),
            tool_dirs: None,
            lease_ttl_secs: 600,
            poll_ms: 50,
            ready_secs: 60,
            tool_secs: 120,
            owner: String::from("polylogy"),
        }
    }
}

impl Config {
    /// Reads the service or account configuration, or uses defaults.
    pub async fn load() -> Result<Self> {
        match configuration_path().await? {
            Some(path) => Self::load_from(&path).await,
            None => {
                let mut config = Self::default();
                config.resolve_host_defaults().await?;
                Ok(config)
            }
        }
    }

    /// Reads one configuration file, or the defaults when it is absent.
    pub async fn load_from(path: &str) -> Result<Self> {
        let mut config: Self = match attr::read(path).await {
            Ok(bytes) => ::serde_json::from_slice(&bytes)?,
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                Self::default()
            }
            Err(error) => return Err(error),
        };
        config.resolve_host_defaults().await?;
        Ok(config)
    }

    /// Resolves an omitted state path using the configured procfs mount.
    pub async fn resolve_host_defaults(&mut self) -> Result<()> {
        if self.state.is_empty() {
            let path =
                format!("{}/self/environ", self.procfs.trim_end_matches('/'));
            let environment = attr::read(&path).await?;
            self.state = state_from_environment(&environment)?;
        }
        Ok(())
    }

    /// The directory of one PCI function.
    pub fn device(&self, function: &str) -> String {
        format!("{}/bus/pci/devices/{function}", self.sysfs)
    }

    /// The directory of one PCI driver.
    pub fn driver(&self, driver: &str) -> String {
        format!("{}/bus/pci/drivers/{driver}", self.sysfs)
    }

    /// The directory of one kernel module.
    pub fn module(&self, module: &str) -> String {
        format!("{}/module/{module}", self.sysfs)
    }

    /// One path under the state directory.
    pub fn state_path(&self, name: &str) -> String {
        format!("{}/{name}", self.state)
    }
}

/// Resolves the node configuration from the service and account environment.
pub async fn configuration_path() -> Result<Option<String>> {
    service_configuration_path("POLYLOGY_CONFIG", "polylogy", "config.json")
        .await
}

/// Resolves a configuration file from an explicit service setting, systemd's
/// configuration directory, or the account's XDG configuration directory.
pub async fn service_configuration_path(
    variable: &str,
    application: &str,
    file: &str,
) -> Result<Option<String>> {
    let environment = match attr::read("/proc/self/environ").await {
        Ok(environment) => environment,
        Err(error) if *error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let absolute = |name| {
        environment_value(&environment, name)
            .filter(|path| path.starts_with('/'))
    };
    let directory = environment_value(&environment, "CONFIGURATION_DIRECTORY")
        .and_then(|value| value.split(':').find(|path| path.starts_with('/')));
    Ok(absolute(variable)
        .map(String::from)
        .or_else(|| {
            directory.map(|dir| format!("{}/{file}", dir.trim_end_matches('/')))
        })
        .or_else(|| {
            absolute("XDG_CONFIG_HOME").map(|dir| {
                format!("{}/{application}/{file}", dir.trim_end_matches('/'))
            })
        })
        .or_else(|| {
            absolute("HOME").map(|dir| {
                format!(
                    "{}/.config/{application}/{file}",
                    dir.trim_end_matches('/')
                )
            })
        }))
}

fn environment_value<'a>(environment: &'a [u8], name: &str) -> Option<&'a str> {
    environment.split(|byte| *byte == 0).find_map(|entry| {
        let (key, value) = core::str::from_utf8(entry).ok()?.split_once('=')?;
        (key == name).then_some(value)
    })
}

/// Resolves the state directory from the host process's startup environment.
fn state_from_environment(environment: &[u8]) -> Result<String> {
    let value = |name| environment_value(environment, name);
    let absolute = |name| value(name).filter(|path| path.starts_with('/'));
    let directory =
        |name| value(name)?.split(':').find(|path| path.starts_with('/'));
    if let Some(path) = absolute("POLYLOGY_STATE_DIR")
        .or_else(|| directory("STATE_DIRECTORY"))
        .or_else(|| directory("RUNTIME_DIRECTORY"))
    {
        Ok(String::from(path))
    } else if let Some(path) = absolute("XDG_STATE_HOME") {
        Ok(format!("{}/polylogy", path.trim_end_matches('/')))
    } else if let Some(path) = absolute("HOME") {
        Ok(format!(
            "{}/.local/state/polylogy",
            path.trim_end_matches('/')
        ))
    } else {
        bail!(
            NotFound,
            "Polylogy state directory is missing from configuration and environment"
        )
    }
}
