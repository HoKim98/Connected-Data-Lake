//! Availability, demands, placements and leases.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::model::{Candidate, Workload};

/// What the availability observation reports for one vertex.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Availability {
    /// Nobody holds it and it answers healthy.
    Free,
    /// Somebody holds it.
    Held { holders: Vec<Holder> },
    /// It answers broken (link down, config space reads all ones, the
    /// management device reports a fault).
    Faulted { reason: String },
    /// It works below its expected state (a link trained lower).
    Degraded { reason: String },
}

impl Availability {
    /// Whether a lease may take the vertex.
    #[inline]
    pub const fn is_free(&self) -> bool {
        matches!(self, Self::Free | Self::Degraded { .. })
    }
}

/// One holder of a vertex.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum Holder {
    /// A polylogy lease.
    Lease { id: String },
    /// A process holds the function's VFIO group open.
    VfioGroupOpen {
        pid: u32,
        #[serde(default)]
        comm: String,
    },
    /// A process holds a device node of the function open.
    DeviceOpen {
        pid: u32,
        #[serde(default)]
        comm: String,
        path: String,
    },
    /// A process holds a `flock`/`fcntl` lock (`/proc/locks`).
    FileLock { pid: u32, path: String },
    /// A class's external lock is taken.
    ExternalLock {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<String>,
    },
    /// A driver other than the class's host module or vfio-pci serves it.
    Driver { name: String },
    /// Processing elements of the function are busy.
    Engines { busy: u32 },
}

/// How a lease hands the devices over.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseMode {
    /// The class's own module serves the devices on the host.
    #[default]
    Host,
    /// vfio-pci holds the devices for a VM or a user-space driver.
    Vfio,
}

/// What a work asks for.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Demand {
    /// The accelerator class name.
    pub class: String,
    /// The fewest cards the work runs on.
    #[serde(default = "one")]
    pub request: u32,
    /// The most cards the work uses; absent means `request`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// The card counts the work runs on; empty means every count.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub counts: Vec<u32>,
    /// Bytes the work keeps on the cards (raises the fewest cards).
    #[serde(default)]
    pub footprint_bytes: u64,
    #[serde(default)]
    pub mode: LeaseMode,
    /// Only this machine (vertex id or machine-id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    /// The NUMA node host memory sits on; absent means each card's own node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_numa: Option<u32>,
    /// Vertex ids the placement leaves out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Whether peer traffic uses ATS-translated addresses (so ACS
    /// DirectTrans applies).
    #[serde(default)]
    pub translated: bool,
    #[serde(default)]
    pub workload: Workload,
    /// How many ranked candidates the answer lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidates: Option<u32>,
}

const fn one() -> u32 {
    1
}

/// One card of a placement, in ring order.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlacedDevice {
    pub id: String,
    pub bdf: String,
    /// Position in the ring; peer-group ordinals follow it.
    pub ordinal: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numa_node: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iommu_group: Option<u32>,
}

/// The answer to a demand.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Placement {
    pub class: String,
    pub machine: String,
    /// The granted card count.
    pub k: u32,
    pub k_min: u32,
    pub k_max: u32,
    /// Free cards of the class on the machine.
    pub free: u32,
    pub devices: Vec<PlacedDevice>,
    pub score: Candidate,
    /// The next best sets, best first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<Candidate>,
}

/// The binding a device had before a lease took it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PreviousBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_override: Option<String>,
}

/// One device a lease holds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LeasedDevice {
    pub id: String,
    pub bdf: String,
    pub ordinal: u32,
    #[serde(default)]
    pub previous: PreviousBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iommu_group: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numa_node: Option<u32>,
}

impl From<&PlacedDevice> for LeasedDevice {
    fn from(device: &PlacedDevice) -> Self {
        Self {
            id: device.id.clone(),
            bdf: device.bdf.clone(),
            ordinal: device.ordinal,
            previous: PreviousBinding::default(),
            iommu_group: device.iommu_group,
            numa_node: device.numa_node,
        }
    }
}

/// The VM a lease runs.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct VmHandle {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qmp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<String>,
}

/// Devices one holder owns until release or until the TTL runs out with the
/// holder gone.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Lease {
    /// Also the SMBIOS uuid of the lease's VM.
    pub id: String,
    pub class: String,
    pub machine: String,
    /// Who asked (a work, a pod, a script).
    pub holder: String,
    #[serde(default)]
    pub mode: LeaseMode,
    pub devices: Vec<LeasedDevice>,
    pub acquired_unix_ms: u64,
    pub renewed_unix_ms: u64,
    pub ttl_ms: u64,
    /// The holder process; TTL reclaim checks it before taking devices back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Whether the lease loaded the class's module.
    #[serde(default)]
    pub module_loaded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm: Option<VmHandle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<Placement>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

impl Lease {
    #[inline]
    pub const fn expires_unix_ms(&self) -> u64 {
        self.renewed_unix_ms.saturating_add(self.ttl_ms)
    }

    #[inline]
    pub const fn expired(&self, now_unix_ms: u64) -> bool {
        now_unix_ms >= self.expires_unix_ms()
    }

    /// The BDFs in ring order.
    pub fn bdfs(&self) -> Vec<&str> {
        let mut devices: Vec<&LeasedDevice> = self.devices.iter().collect();
        devices.sort_by_key(|device| device.ordinal);
        devices.into_iter().map(|device| device.bdf.as_str()).collect()
    }
}
