//! The node configuration polylogy-control reads from
//! `/etc/polylogy/config.json`.
//!
//! Every field carries a default, so an absent file, or a file that holds
//! only the fields of the other polylogy crates, yields a working control
//! plane rooted at `/run/polylogy`.

use alloc::{format, string::String, vec, vec::Vec};

use serde::{Deserialize, Serialize};
use wasm_direct_core::error::ErrorKind;

use crate::attr;
use crate::fault::Result;

/// The configuration file every polylogy crate reads.
pub const CONFIG_PATH: &str = "/etc/polylogy/config.json";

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
    /// The cgroup v2 mount.
    pub cgroup: String,
    /// The cgroup every polylogy launch nests under.
    pub cgroup_parent: String,
    /// Directories a tool name resolves in, first match first.
    pub tool_dirs: Vec<String>,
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
            state: String::from("/run/polylogy"),
            sysfs: String::from("/sys"),
            devfs: String::from("/dev"),
            procfs: String::from("/proc"),
            cgroup: String::from("/sys/fs/cgroup"),
            cgroup_parent: String::from("polylogy"),
            tool_dirs: vec![
                String::from("/usr/local/sbin"),
                String::from("/usr/local/bin"),
                String::from("/usr/sbin"),
                String::from("/usr/bin"),
                String::from("/sbin"),
                String::from("/bin"),
            ],
            lease_ttl_secs: 600,
            poll_ms: 50,
            ready_secs: 60,
            tool_secs: 120,
            owner: String::from("polylogy"),
        }
    }
}

impl Config {
    /// Reads [`CONFIG_PATH`], or the defaults when the file is absent.
    pub async fn load() -> Result<Self> {
        Self::load_from(CONFIG_PATH).await
    }

    /// Reads one configuration file, or the defaults when it is absent.
    pub async fn load_from(path: &str) -> Result<Self> {
        match attr::read(path).await {
            Ok(bytes) => Ok(::serde_json::from_slice(&bytes)?),
            Err(error) if *error.kind() == ErrorKind::NotFound => {
                Ok(Self::default())
            }
            Err(error) => Err(error),
        }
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
