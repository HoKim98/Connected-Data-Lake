//! Vertices: every object a probe observes or a cluster API reports, keyed
//! by an id from [`crate::id`], each inside or outside polylogy's control.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::lease::Availability;

/// Whether polylogy controls a vertex.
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
pub enum Realm {
    /// A machine or device polylogy controls or observes directly.
    #[default]
    Owned,
    /// A vertex outside polylogy's control: an internet hop, a remote
    /// router, a Kubernetes node or device reached only through an API, the
    /// internet itself. It renders with a dotted outline.
    Foreign,
}

impl Realm {
    #[inline]
    pub const fn is_owned(self) -> bool {
        matches!(self, Self::Owned)
    }

    /// The realm of one object two observations name: direct observation
    /// wins.
    #[inline]
    pub const fn nearer(self, other: Self) -> Self {
        if self.is_owned() || other.is_owned() {
            Self::Owned
        } else {
            Self::Foreign
        }
    }
}

/// One observed object.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Vertex {
    pub id: String,
    /// Inside or outside polylogy's control; a source that leaves it unset
    /// names a directly observed vertex.
    #[serde(default)]
    pub realm: Realm,
    /// Further identities (MAC, chassis id, address, SMBIOS uuid) that join
    /// this vertex with a vertex of the same kind from another fragment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// What the availability observation reports for this vertex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability: Option<Availability>,
    #[serde(flatten)]
    pub body: Body,
}

impl Vertex {
    /// One vertex in the realm its body names ([`Body::realm`]).
    #[inline]
    pub fn new(id: String, body: Body) -> Self {
        Self {
            id,
            realm: body.realm(),
            aliases: Vec::new(),
            availability: None,
            body,
        }
    }

    /// The same vertex outside polylogy's control.
    #[inline]
    #[must_use]
    pub fn foreign(mut self) -> Self {
        self.realm = Realm::Foreign;
        self
    }

    /// The same vertex inside polylogy's control.
    #[inline]
    #[must_use]
    pub fn owned(mut self) -> Self {
        self.realm = Realm::Owned;
        self
    }

    /// The same vertex with one availability.
    #[inline]
    #[must_use]
    pub fn available(mut self, availability: Availability) -> Self {
        self.availability = Some(availability);
        self
    }

    /// Adds one alias once.
    #[inline]
    pub fn alias(mut self, alias: String) -> Self {
        if !self.aliases.contains(&alias) {
            self.aliases.push(alias);
        }
        self
    }

    #[inline]
    pub fn kind(&self) -> Kind {
        self.body.kind()
    }

    /// The accelerator class a PCI function or a Kubernetes device matches.
    #[inline]
    pub fn accelerator(&self) -> Option<&str> {
        match &self.body {
            Body::PciFunction(function) => function.accelerator.as_deref(),
            Body::KubeDevice(device) => {
                device.accelerator.as_deref().or(device.resource.as_deref())
            }
            _ => None,
        }
    }

    /// Whether a selector names this vertex: its id, an alias, or the name
    /// its body carries (hostname, machine id, Kubernetes node or cluster
    /// name, switch name, router address or name, device name, BDF, VM name
    /// or uuid, internet region).
    pub fn answers(&self, selector: &str) -> bool {
        if self.id == selector
            || self.aliases.iter().any(|alias| alias == selector)
        {
            return true;
        }
        let same = |name: &str| !name.is_empty() && name == selector;
        let same_some =
            |name: Option<&String>| name.is_some_and(|name| same(name));
        match &self.body {
            Body::Machine(machine) => {
                same(&machine.machine_id)
                    || same(&machine.hostname)
                    || same_some(machine.node.as_ref())
                    || machine
                        .addresses
                        .iter()
                        .any(|address| same(&address.address))
            }
            Body::PciPort(port) => same(&port.pci.bdf),
            Body::PciFunction(function) => same(&function.pci.bdf),
            Body::NetInterface(net) => same(&net.name),
            Body::NetSwitch(switch) => {
                same(&switch.chassis_id) || same_some(switch.name.as_ref())
            }
            Body::Vm(vm) => same(&vm.uuid) || same_some(vm.name.as_ref()),
            Body::Cluster(cluster) => same(&cluster.name),
            Body::Router(router) => {
                same(&router.address) || same_some(router.name.as_ref())
            }
            Body::Internet(internet) => same(&internet.region),
            Body::KubeDevice(device) => same(&device.name),
            _ => false,
        }
    }

    /// The value one label or attribute key carries: a machine's labels, a
    /// Kubernetes device's attributes.
    pub fn label_value(&self, key: &str) -> Option<&str> {
        match &self.body {
            Body::Machine(machine) => {
                machine.labels.get(key).map(String::as_str)
            }
            Body::KubeDevice(device) => {
                device.attributes.get(key).map(String::as_str)
            }
            Body::Cluster(cluster) => {
                cluster.labels.get(key).map(String::as_str)
            }
            _ => None,
        }
    }

    /// The PCI identity of a port or a function.
    #[inline]
    pub fn pci(&self) -> Option<&PciInfo> {
        match &self.body {
            Body::PciPort(port) => Some(&port.pci),
            Body::PciFunction(function) => Some(&function.pci),
            _ => None,
        }
    }

    /// One line naming the vertex for a reader.
    pub fn label(&self) -> String {
        match &self.body {
            Body::Machine(machine) => match &machine.node {
                Some(node) => format!(
                    "node {} {} {}",
                    node,
                    machine.arch,
                    machine.cluster.as_deref().unwrap_or("-")
                ),
                None => {
                    format!("machine {} {}", machine.hostname, machine.arch)
                }
            },
            Body::Numa(numa) => format!(
                "numa {} cpus {} distances {:?}",
                numa.node, numa.cpus, numa.distances
            ),
            Body::Memory(memory) => {
                format!("memory {:?} {} bytes", memory.tier, memory.bytes)
            }
            Body::RootComplex(rc) => format!(
                "root complex {} numa {}",
                rc.domain,
                option_text(rc.numa_node)
            ),
            Body::PciPort(port) => format!(
                "{} {:?} {}{}",
                port.pci.bdf,
                port.role,
                pci_text(&port.pci),
                port.acs
                    .as_ref()
                    .map(|acs| format!(" ACS {}", acs.control.text()))
                    .unwrap_or_default(),
            ),
            Body::PciFunction(function) => {
                format!("{} {}", function.pci.bdf, pci_text(&function.pci))
            }
            Body::IommuGroup(group) => format!("iommu group {}", group.group),
            Body::Module(module) => format!(
                "module {} refcnt {}",
                module.name,
                option_text(module.refcnt)
            ),
            Body::ClassDevice(device) => {
                format!("{} {}", device.class, device.name)
            }
            Body::NetInterface(net) => format!(
                "{} {} {} Mb/s {}",
                net.name,
                net.mac.as_deref().unwrap_or("-"),
                option_text(net.speed_mbps),
                net.oper_state.as_deref().unwrap_or("-"),
            ),
            Body::IbPort(port) => format!(
                "{} port {} {} {} Gb/s",
                port.device,
                port.port,
                port.state.as_deref().unwrap_or("-"),
                option_text(port.rate_gbps),
            ),
            Body::NetSwitch(switch) => format!(
                "switch {} {}",
                switch.chassis_id,
                switch.name.as_deref().unwrap_or("-")
            ),
            Body::SwitchPort(port) => format!(
                "switch port {} {} {} Mb/s",
                port.port_id,
                port.name.as_deref().unwrap_or("-"),
                option_text(port.speed_mbps),
            ),
            Body::Vm(vm) => {
                format!("vm {} {}", vm.uuid, vm.name.as_deref().unwrap_or("-"))
            }
            Body::Cluster(cluster) => format!(
                "cluster {} {}{}",
                cluster.name,
                cluster.endpoints.join(" "),
                if cluster.writable { "" } else { " read-only" },
            ),
            Body::Router(router) => format!(
                "router {} {}",
                router.address,
                router.name.as_deref().unwrap_or("-")
            ),
            Body::Internet(internet) => format!(
                "internet {} {}",
                internet.region,
                internet.description.as_deref().unwrap_or("-")
            ),
            Body::KubeDevice(device) => format!(
                "{} {} on {}{}",
                device
                    .resource
                    .as_deref()
                    .or(device.driver.as_deref())
                    .unwrap_or("-"),
                device.name,
                device.node,
                device
                    .bdf
                    .as_deref()
                    .map(|bdf| format!(" {bdf}"))
                    .unwrap_or_default(),
            ),
        }
    }
}

fn option_text<T: core::fmt::Display>(value: Option<T>) -> String {
    value.map_or_else(|| String::from("-"), |value| format!("{value}"))
}

fn pci_text(pci: &PciInfo) -> String {
    format!(
        "{:04x}:{:04x} class {:06x} driver {}{}",
        pci.vendor,
        pci.device,
        pci.class,
        pci.driver.as_deref().unwrap_or("-"),
        pci.link
            .as_ref()
            .map(|link| format!(" {}", link.text()))
            .unwrap_or_default(),
    )
}

/// The kind of a vertex, its data left aside.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Machine,
    Numa,
    Memory,
    RootComplex,
    PciPort,
    PciFunction,
    IommuGroup,
    Module,
    ClassDevice,
    NetInterface,
    IbPort,
    NetSwitch,
    SwitchPort,
    Vm,
    Cluster,
    Router,
    Internet,
    KubeDevice,
}

impl Kind {
    /// The name the JSON form carries.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::Numa => "numa",
            Self::Memory => "memory",
            Self::RootComplex => "root_complex",
            Self::PciPort => "pci_port",
            Self::PciFunction => "pci_function",
            Self::IommuGroup => "iommu_group",
            Self::Module => "module",
            Self::ClassDevice => "class_device",
            Self::NetInterface => "net_interface",
            Self::IbPort => "ib_port",
            Self::NetSwitch => "net_switch",
            Self::SwitchPort => "switch_port",
            Self::Vm => "vm",
            Self::Cluster => "cluster",
            Self::Router => "router",
            Self::Internet => "internet",
            Self::KubeDevice => "kube_device",
        }
    }
}

/// The data of a vertex, tagged by its kind.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Body {
    Machine(Machine),
    Numa(Numa),
    Memory(Memory),
    RootComplex(RootComplex),
    PciPort(PciPort),
    PciFunction(PciFunction),
    IommuGroup(IommuGroup),
    Module(Module),
    ClassDevice(ClassDevice),
    NetInterface(NetInterface),
    IbPort(IbPort),
    NetSwitch(NetSwitch),
    SwitchPort(SwitchPort),
    Vm(Vm),
    Cluster(Cluster),
    Router(Router),
    Internet(Internet),
    KubeDevice(KubeDevice),
}

impl Body {
    #[inline]
    pub const fn kind(&self) -> Kind {
        match self {
            Self::Machine(_) => Kind::Machine,
            Self::Numa(_) => Kind::Numa,
            Self::Memory(_) => Kind::Memory,
            Self::RootComplex(_) => Kind::RootComplex,
            Self::PciPort(_) => Kind::PciPort,
            Self::PciFunction(_) => Kind::PciFunction,
            Self::IommuGroup(_) => Kind::IommuGroup,
            Self::Module(_) => Kind::Module,
            Self::ClassDevice(_) => Kind::ClassDevice,
            Self::NetInterface(_) => Kind::NetInterface,
            Self::IbPort(_) => Kind::IbPort,
            Self::NetSwitch(_) => Kind::NetSwitch,
            Self::SwitchPort(_) => Kind::SwitchPort,
            Self::Vm(_) => Kind::Vm,
            Self::Cluster(_) => Kind::Cluster,
            Self::Router(_) => Kind::Router,
            Self::Internet(_) => Kind::Internet,
            Self::KubeDevice(_) => Kind::KubeDevice,
        }
    }

    /// The realm a vertex of this body takes when a producer names none: a
    /// cluster, a router, an internet region, a Kubernetes device and a
    /// machine known only through a cluster API sit outside polylogy's
    /// control; every probe observation sits inside.
    #[inline]
    pub const fn realm(&self) -> Realm {
        match self {
            Self::Cluster(_)
            | Self::Router(_)
            | Self::Internet(_)
            | Self::KubeDevice(_) => Realm::Foreign,
            Self::Machine(machine) => match machine.origin {
                Origin::Probe => Realm::Owned,
                Origin::Kubernetes => Realm::Foreign,
            },
            _ => Realm::Owned,
        }
    }

    /// Folds a later observation of one object into this one: a machine
    /// keeps what only the earlier observation names (a probe and a cluster
    /// API see different sides of one host); every other body takes the
    /// later observation.
    pub fn absorb(&mut self, later: Self) {
        match (self, later) {
            (Self::Machine(known), Self::Machine(later)) => known.absorb(later),
            (known, later) => *known = later,
        }
    }
}

/// Where a machine vertex comes from.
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
pub enum Origin {
    /// A polylogy probe on the machine itself.
    #[default]
    Probe,
    /// A Kubernetes cluster API (`get nodes`).
    Kubernetes,
}

impl Origin {
    #[inline]
    pub const fn is_probe(&self) -> bool {
        matches!(self, Self::Probe)
    }
}

/// One address a Kubernetes node reports (`status.addresses`).
#[derive(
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
pub struct NodeAddress {
    /// `InternalIP`, `ExternalIP`, `Hostname`, `InternalDNS`, `ExternalDNS`.
    #[serde(rename = "type")]
    pub kind: String,
    pub address: String,
}

/// A host, keyed by `/etc/machine-id`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Machine {
    pub machine_id: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub kernel: String,
    #[serde(default)]
    pub cpus: u32,
    /// `/sys/class/dmi/id/product_uuid`; inside a polylogy VM it equals the
    /// lease id, which joins the guest graph to the host lease.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Origin::is_probe")]
    pub origin: Origin,
    /// The cluster vertex id of the Kubernetes cluster the machine is a node
    /// of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    /// The Kubernetes node name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// Node addresses (`status.addresses`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<NodeAddress>,
    /// Node labels; a probe machine carries the labels its config names.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// `status.capacity`, extended resources included, as quantities.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub capacity: BTreeMap<String, String>,
    /// `status.allocatable`, extended resources included, as quantities.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub allocatable: BTreeMap<String, String>,
    /// The DRA devices the node's ResourceSlices publish, as
    /// `<driver>/<pool>/<device>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dra_devices: Vec<String>,
    /// Whether the node reports Ready and takes pods.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<bool>,
}

impl Machine {
    /// The whole count one allocatable resource holds (`4`, `2k`, `1Ki`);
    /// a fractional or absent quantity answers `None`.
    pub fn allocatable_count(&self, resource: &str) -> Option<u64> {
        quantity_count(self.allocatable.get(resource)?)
    }

    /// Folds a later observation of the same host into this one.
    pub fn absorb(&mut self, later: Self) {
        let Self {
            machine_id,
            hostname,
            arch,
            kernel,
            cpus,
            product_uuid,
            origin,
            cluster,
            node,
            addresses,
            labels,
            capacity,
            allocatable,
            dra_devices,
            ready,
        } = later;
        let keep = |known: &mut String, later: String| {
            if !later.is_empty() {
                *known = later;
            }
        };
        keep(&mut self.machine_id, machine_id);
        keep(&mut self.hostname, hostname);
        keep(&mut self.arch, arch);
        keep(&mut self.kernel, kernel);
        if cpus > 0 {
            self.cpus = cpus;
        }
        if product_uuid.is_some() {
            self.product_uuid = product_uuid;
        }
        self.origin = self.origin.min(origin);
        if cluster.is_some() {
            self.cluster = cluster;
        }
        if node.is_some() {
            self.node = node;
        }
        for address in addresses {
            if !self.addresses.contains(&address) {
                self.addresses.push(address);
            }
        }
        self.labels.extend(labels);
        if !capacity.is_empty() {
            self.capacity = capacity;
        }
        if !allocatable.is_empty() {
            self.allocatable = allocatable;
        }
        for device in dra_devices {
            if !self.dra_devices.contains(&device) {
                self.dra_devices.push(device);
            }
        }
        if ready.is_some() {
            self.ready = ready;
        }
    }
}

/// The whole count a Kubernetes quantity names: plain digits, a decimal
/// suffix (`k`, `M`, `G`, `T`, `P`, `E`) or a binary one (`Ki` .. `Ei`); a
/// fraction (`500m`, `1.5`) answers `None`.
pub fn quantity_count(text: &str) -> Option<u64> {
    let text = text.trim();
    let digits = text
        .find(|char: char| !char.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, suffix) = text.split_at(digits);
    let number: u64 = number.parse().ok()?;
    let scale: u64 = match suffix {
        "" => 1,
        "k" => 1_000,
        "M" => 1_000_000,
        "G" => 1_000_000_000,
        "T" => 1_000_000_000_000,
        "P" => 1_000_000_000_000_000,
        "E" => 1_000_000_000_000_000_000,
        "Ki" => 1 << 10,
        "Mi" => 1 << 20,
        "Gi" => 1 << 30,
        "Ti" => 1 << 40,
        "Pi" => 1 << 50,
        "Ei" => 1 << 60,
        _ => return None,
    };
    number.checked_mul(scale)
}

/// A NUMA node with its CPU list, memory and SLIT row.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Numa {
    pub node: u32,
    #[serde(default)]
    pub cpus: String,
    #[serde(default)]
    pub memory_bytes: u64,
    /// The `distance` row, indexed by node position in
    /// `/sys/devices/system/node`.
    #[serde(default)]
    pub distances: Vec<u32>,
}

/// The tier a memory range belongs to.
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
pub enum MemoryTier {
    #[default]
    Dram,
    Cxl,
    Hbm,
    Pmem,
    Device,
    Other,
}

/// One memory tier of a NUMA node (a CPU-less node with CXL memory is its
/// own node with its own tier).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Memory {
    pub node: u32,
    #[serde(default)]
    pub tier: MemoryTier,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub cpuless: bool,
}

/// A PCI host bridge (`/sys/devices/pci<domain>:<bus>`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RootComplex {
    /// `<domain>:<bus>` as the directory names it.
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numa_node: Option<u32>,
}

/// The negotiated (current) and the maximum state of one PCIe link, read at
/// the device below the link.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LinkState {
    pub speed_gts: f64,
    pub width: u32,
    #[serde(default)]
    pub max_speed_gts: f64,
    #[serde(default)]
    pub max_width: u32,
}

impl LinkState {
    /// The PCIe generation a transfer rate names.
    pub fn generation(speed_gts: f64) -> u32 {
        let mut generation = 0;
        let mut rate = 1.25_f64;
        while rate < speed_gts * 1.01 && generation < 16 {
            generation += 1;
            rate *= 2.0;
        }
        generation
    }

    /// `Gen5 x16`, with the maximum after a slash when the link trains lower.
    pub fn text(&self) -> String {
        let current =
            format!("Gen{} x{}", Self::generation(self.speed_gts), self.width);
        if (self.max_speed_gts > 0.0 && self.max_speed_gts > self.speed_gts)
            || self.max_width > self.width
        {
            format!(
                "{current}/Gen{} x{}",
                Self::generation(self.max_speed_gts),
                self.max_width
            )
        } else {
            current
        }
    }

    /// Whether the link trains below its maximum.
    #[inline]
    pub fn degraded(&self) -> bool {
        (self.max_speed_gts > 0.0 && self.speed_gts < self.max_speed_gts)
            || (self.max_width > 0 && self.width < self.max_width)
    }
}

/// The identity and state every PCI function carries.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PciInfo {
    /// `<domain>:<bus>:<device>.<function>`.
    pub bdf: String,
    pub vendor: u16,
    pub device: u16,
    pub class: u32,
    #[serde(default)]
    pub subsystem_vendor: u16,
    #[serde(default)]
    pub subsystem_device: u16,
    #[serde(default)]
    pub revision: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numa_node: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iommu_group: Option<u32>,
    /// The link above this function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<LinkState>,
    /// Max payload size in bytes (Device Control).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mps: Option<u32>,
    /// Max read request size in bytes (Device Control).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mrrs: Option<u32>,
    /// Device serial number capability, as `xx-xx-..`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// Capability name to its config-space offset, from the walk of the
    /// standard and the extended capability lists.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub capabilities: BTreeMap<String, u16>,
    /// `reset_method`, in the kernel's order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reset_methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// The role a bridge function plays, from the PCIe capability's
/// device/port type.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PortRole {
    RootPort,
    SwitchUpstream,
    SwitchDownstream,
    PcieToPci,
    PciToPcie,
    /// A bridge that lacks a PCIe capability (a conventional PCI bus).
    #[default]
    Bridge,
}

impl PortRole {
    /// The role a PCIe device/port type field (Flags bits 7:4) names.
    pub const fn from_port_type(port_type: u8) -> Option<Self> {
        match port_type {
            0x4 => Some(Self::RootPort),
            0x5 => Some(Self::SwitchUpstream),
            0x6 => Some(Self::SwitchDownstream),
            0x7 => Some(Self::PcieToPci),
            0x8 => Some(Self::PciToPcie),
            _ => None,
        }
    }
}

/// The ACS capability and control bits, in the register's bit order.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize,
)]
pub struct AcsBits {
    #[serde(default)]
    pub src_valid: bool,
    #[serde(default)]
    pub translation_blocking: bool,
    #[serde(default)]
    pub request_redirect: bool,
    #[serde(default)]
    pub completion_redirect: bool,
    #[serde(default)]
    pub upstream_forwarding: bool,
    #[serde(default)]
    pub egress_control: bool,
    #[serde(default)]
    pub direct_translated: bool,
}

impl AcsBits {
    /// The bits of one ACS capability or control word.
    pub const fn from_word(word: u16) -> Self {
        Self {
            src_valid: word & 0x01 != 0,
            translation_blocking: word & 0x02 != 0,
            request_redirect: word & 0x04 != 0,
            completion_redirect: word & 0x08 != 0,
            upstream_forwarding: word & 0x10 != 0,
            egress_control: word & 0x20 != 0,
            direct_translated: word & 0x40 != 0,
        }
    }

    /// The control word these bits make.
    pub const fn word(&self) -> u16 {
        let bits = [
            self.src_valid,
            self.translation_blocking,
            self.request_redirect,
            self.completion_redirect,
            self.upstream_forwarding,
            self.egress_control,
            self.direct_translated,
        ];
        let mut word = 0;
        let mut index = 0;
        while index < bits.len() {
            if bits[index] {
                word |= 1 << index;
            }
            index += 1;
        }
        word
    }

    /// `ReqRedir+ CmpltRedir+ DirectTrans-`, the bits routing depends on.
    pub fn text(&self) -> String {
        let sign = |bit: bool| if bit { '+' } else { '-' };
        format!(
            "ReqRedir{} CmpltRedir{} DirectTrans{}",
            sign(self.request_redirect),
            sign(self.completion_redirect),
            sign(self.direct_translated),
        )
    }
}

/// The ACS state of one port: where the capability sits and what it holds.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AcsState {
    /// Config-space offset of the ACS extended capability.
    pub offset: u16,
    pub capability: AcsBits,
    pub control: AcsBits,
}

/// A bridge function: a root port, a switch port or a PCI bridge.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PciPort {
    pub pci: PciInfo,
    #[serde(default)]
    pub role: PortRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acs: Option<AcsState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_bus: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subordinate_bus: Option<u8>,
}

/// An endpoint function.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PciFunction {
    pub pci: PciInfo,
    /// The accelerator class the function matches, when one does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accelerator: Option<String>,
    /// Processing elements the function reports (one per occupancy line).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pes: Option<u32>,
    /// Busy processing elements, from the same occupancy report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pes_busy: Option<u32>,
}

/// An IOMMU group.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IommuGroup {
    pub group: u32,
    /// Member BDFs, in the order `devices/` lists them.
    #[serde(default)]
    pub members: Vec<String>,
}

/// A loaded kernel module.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Module {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refcnt: Option<u32>,
    /// `initstate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Parameter names under `parameters/`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holders: Vec<String>,
}

/// A class device (`/sys/class/<class>/<name>`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ClassDevice {
    pub class: String,
    pub name: String,
    /// `major:minor` from `dev`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dev: Option<String>,
}

/// A network interface.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NetInterface {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perm_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oper_state: Option<String>,
    /// `bond`, `bridge`, `vlan`, `ipoib` and the like; absent for a plain
    /// device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master: Option<String>,
    /// Addresses in CIDR form.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
}

/// An InfiniBand (or RoCE) port.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IbPort {
    pub device: String,
    pub port: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phys_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_gbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_layer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<String>,
}

/// A network switch (or any LLDP/SNMP-speaking chassis).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NetSwitch {
    pub chassis_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_id: Option<String>,
    /// Management addresses the chassis advertises or answers on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub management: Vec<String>,
}

/// One port of a switch.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SwitchPort {
    pub chassis_id: String,
    pub port_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_mbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oper_up: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vlans: Vec<u32>,
}

/// A virtual machine polylogy runs for a lease.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Vm {
    /// SMBIOS uuid, equal to the lease id.
    pub uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// QMP socket path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qmp: Option<String>,
}

/// A Kubernetes cluster polylogy reads through its API.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Cluster {
    /// The context name the polylogy config gives the cluster.
    pub name: String,
    /// API server URLs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    /// The API server's `gitVersion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Whether the cluster lets polylogy write objects; a read-only one takes
    /// get, list and watch alone, and polylogy's own ledger holds the claims
    /// on its devices.
    #[serde(default)]
    pub writable: bool,
    /// Labels the polylogy config gives the cluster.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// An L3 hop by its address, as a trace sees it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Router {
    pub address: String,
    /// The reverse name the address resolves to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The MAC the neighbour table holds for the address, when the hop sits
    /// on a local segment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

/// One region of the internet a path crosses: the hops between the last
/// router polylogy reaches and the next one it knows, unanswered hops
/// included.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Internet {
    pub region: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Hops inside the region that answered, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    /// Hops inside the region that stayed silent.
    #[serde(default)]
    pub silent: u32,
}

/// A device a Kubernetes node advertises: one device of a ResourceSlice, or
/// one unit of an extended resource. A demand takes it like a PCI function,
/// with its node as the machine.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct KubeDevice {
    /// The cluster vertex id.
    pub cluster: String,
    /// The node name.
    pub node: String,
    /// The ResourceSlice device name, or `<resource>/<index>` for one unit of
    /// an extended resource.
    pub name: String,
    /// The DRA driver publishing the device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    /// The ResourceSlice pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /// The extended resource the unit belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// The accelerator class the device matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accelerator: Option<String>,
    /// The PCI address the device attributes name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bdf: Option<String>,
    /// The NUMA node the device attributes name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numa_node: Option<u32>,
    /// The PCIe root the device attributes name
    /// (`resource.kubernetes.io/pcieRoot`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcie_root: Option<String>,
    /// Device attributes as text.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
    /// Device capacities as quantities.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub capacity: BTreeMap<String, String>,
}
