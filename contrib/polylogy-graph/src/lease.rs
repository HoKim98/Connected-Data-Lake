//! Availability, demands, placements and leases.
//!
//! The pieces follow Kubernetes dynamic resource allocation: a [`Demand`]
//! is the ResourceClaim, an [`crate::AcceleratorClass`] the DeviceClass, a
//! [`Placement`] and its [`Lease`] the allocation result.

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::ops::{Range, RangeFrom, RangeInclusive, RangeToInclusive};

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
    /// Whether the vertex is open to a lease.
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
    /// The kernel holds a block device of the function: `user` names the
    /// mount point of a file system on it, `swap` for a swap area, or the
    /// block device stacked on it.
    Kernel { device: String, user: String },
    /// Processing elements of the function are busy.
    Engines { busy: u32 },
    /// A Kubernetes pod requests the unit (an extended resource).
    Pod { namespace: String, name: String },
    /// An allocated Kubernetes ResourceClaim holds the device.
    ResourceClaim { namespace: String, name: String },
}

/// How a lease hands the devices over.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LeaseMode {
    /// The class's own module serves the devices on the host.
    #[default]
    Host,
    /// vfio-pci holds the devices for a VM or a user-space driver.
    Vfio,
}

/// The form a group of devices runs in.
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Form {
    /// Bare metal: the class's host module serves the devices to a process
    /// on the machine.
    #[default]
    Physical,
    /// A VM holds the devices through vfio-pci.
    Virtual,
    /// A container holds the devices: an OCI launch with the devices, or a
    /// polylogy-kube Pod.
    Container,
}

impl Form {
    /// Every form, cheapest set-up first.
    pub const ALL: [Self; 3] = [Self::Physical, Self::Virtual, Self::Container];

    /// How a lease of the form hands the devices over.
    #[inline]
    pub const fn mode(self) -> LeaseMode {
        match self {
            Self::Physical | Self::Container => LeaseMode::Host,
            Self::Virtual => LeaseMode::Vfio,
        }
    }

    /// The word calibration keys the form by (`launch_<key>`, `form_<key>`).
    #[inline]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Physical => "physical",
            Self::Virtual => "virtual",
            Self::Container => "container",
        }
    }
}

/// One BAR window of a leased device as its holder's kernel sees it: the
/// host physical address in P form, the guest physical address (the IOVA
/// under VFIO) in V form.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub bar: u32,
    pub bus_address: u64,
    pub bytes: u64,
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
    /// The forms the work runs in; empty takes every form. A lease records
    /// the first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forms: Vec<Form>,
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
    /// Only devices below a vertex this selector names (a machine, a
    /// cluster, a switch, a NUMA node; see [`crate::Vertex::answers`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<String>,
    /// Labels every device or its machine carries.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// Every device on one NUMA node.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub numa_local: bool,
    /// Every ring hop turns inside a PCIe switch.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub peer_direct: bool,
}

const fn one() -> u32 {
    1
}

/// A card count or a range of counts a demand takes.
pub trait Cards {
    /// The fewest cards and the most.
    fn bounds(self) -> (u32, Option<u32>);
}

impl Cards for u32 {
    #[inline]
    fn bounds(self) -> (u32, Option<u32>) {
        (self, Some(self))
    }
}

impl Cards for RangeInclusive<u32> {
    #[inline]
    fn bounds(self) -> (u32, Option<u32>) {
        let (start, end) = self.into_inner();
        (start, Some(end.max(start)))
    }
}

impl Cards for Range<u32> {
    #[inline]
    fn bounds(self) -> (u32, Option<u32>) {
        (self.start, Some(self.end.saturating_sub(1).max(self.start)))
    }
}

impl Cards for RangeFrom<u32> {
    #[inline]
    fn bounds(self) -> (u32, Option<u32>) {
        (self.start, Some(u32::MAX))
    }
}

impl Cards for RangeToInclusive<u32> {
    #[inline]
    fn bounds(self) -> (u32, Option<u32>) {
        (1, Some(self.end.max(1)))
    }
}

impl Demand {
    /// A demand for one card of an accelerator class.
    #[inline]
    #[must_use]
    pub fn class(name: impl Into<String>) -> Self {
        Self {
            class: name.into(),
            request: 1,
            ..Self::default()
        }
    }

    /// The card count: `3`, `3..=4`, `2..`, `..=4`. The grant takes the
    /// largest count the free cards allow.
    #[inline]
    #[must_use]
    pub fn count(mut self, cards: impl Cards) -> Self {
        let (request, limit) = cards.bounds();
        self.request = request.max(1);
        self.limit = limit.map(|limit| limit.max(self.request));
        self
    }

    /// Only these card counts inside the range.
    #[inline]
    #[must_use]
    pub fn counts(mut self, counts: impl IntoIterator<Item = u32>) -> Self {
        self.counts = counts.into_iter().collect();
        self
    }

    /// Every device on one NUMA node.
    #[inline]
    #[must_use]
    pub const fn numa_local(mut self) -> Self {
        self.numa_local = true;
        self
    }

    /// Every ring hop turns inside a PCIe switch.
    #[inline]
    #[must_use]
    pub const fn peer_direct(mut self) -> Self {
        self.peer_direct = true;
        self
    }

    /// Only devices below the vertex the selector names.
    #[inline]
    #[must_use]
    pub fn on(mut self, selector: impl Into<String>) -> Self {
        self.on = Some(selector.into());
        self
    }

    /// One label every device or its machine carries.
    #[inline]
    #[must_use]
    pub fn label(
        mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.labels.insert(key.into(), value.into());
        self
    }

    /// Only one machine (vertex id, machine id, hostname or node name).
    #[inline]
    #[must_use]
    pub fn machine(mut self, machine: impl Into<String>) -> Self {
        self.machine = Some(machine.into());
        self
    }

    /// Bytes the work keeps on the cards.
    #[inline]
    #[must_use]
    pub const fn footprint(mut self, bytes: u64) -> Self {
        self.footprint_bytes = bytes;
        self
    }

    /// How the lease hands the devices over.
    #[inline]
    #[must_use]
    pub const fn mode(mut self, mode: LeaseMode) -> Self {
        self.mode = mode;
        self
    }

    /// The forms the work runs in.
    #[inline]
    #[must_use]
    pub fn forms(mut self, forms: impl IntoIterator<Item = Form>) -> Self {
        self.forms = forms.into_iter().collect();
        self
    }

    /// The NUMA node host memory sits on.
    #[inline]
    #[must_use]
    pub const fn host_numa(mut self, node: u32) -> Self {
        self.host_numa = Some(node);
        self
    }

    /// One vertex the placement leaves out.
    #[inline]
    #[must_use]
    pub fn exclude(mut self, id: impl Into<String>) -> Self {
        self.exclude.push(id.into());
        self
    }

    /// Peer traffic uses ATS-translated addresses.
    #[inline]
    #[must_use]
    pub const fn translated(mut self) -> Self {
        self.translated = true;
        self
    }

    /// What one step of the work moves and computes.
    #[inline]
    #[must_use]
    pub fn workload(mut self, workload: Workload) -> Self {
        self.workload = workload;
        self
    }

    /// How many ranked alternatives the placement lists.
    #[inline]
    #[must_use]
    pub const fn candidates(mut self, count: u32) -> Self {
        self.candidates = Some(count);
        self
    }
}

/// Where a Kubernetes-backed device sits.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubeRef {
    /// The cluster vertex id.
    pub cluster: String,
    /// The node name.
    pub node: String,
    /// The ResourceSlice device name or the extended-resource unit.
    pub device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// One card of a placement, in ring order.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PlacedDevice {
    pub id: String,
    /// The machine vertex id the card sits in.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub machine: String,
    /// The PCI address, or the one a Kubernetes device's attributes name
    /// (empty when they leave it out).
    #[serde(default)]
    pub bdf: String,
    /// Position in the ring; peer-group ordinals follow it.
    pub ordinal: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numa_node: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iommu_group: Option<u32>,
    /// The cluster, node and device name of a Kubernetes-backed card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kube: Option<KubeRef>,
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
    /// The form the placed devices run in.
    #[serde(default)]
    pub form: Form,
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
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LeasedDevice {
    pub id: String,
    #[serde(default)]
    pub bdf: String,
    pub ordinal: u32,
    #[serde(default)]
    pub previous: PreviousBinding,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iommu_group: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numa_node: Option<u32>,
    /// The cluster, node and device name of a Kubernetes-backed card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kube: Option<KubeRef>,
    /// The device record the driver publishes (the class's
    /// `record_attributes`), as the grant read it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub record: BTreeMap<String, String>,
    /// The BAR windows of the device as the holder's kernel sees them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<Window>,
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
            kube: device.kube.clone(),
            record: BTreeMap::new(),
            windows: Vec::new(),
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
    /// The form the devices run in.
    #[serde(default)]
    pub form: Form,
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
        devices
            .into_iter()
            .map(|device| device.bdf.as_str())
            .collect()
    }
}
