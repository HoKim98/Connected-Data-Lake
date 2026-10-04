//! Vertices: every object a probe observes, keyed by an id from [`crate::id`].

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use serde::{Deserialize, Serialize};

use crate::lease::Availability;

/// One observed object.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Vertex {
    pub id: String,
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
    #[inline]
    pub fn new(id: String, body: Body) -> Self {
        Self {
            id,
            aliases: Vec::new(),
            availability: None,
            body,
        }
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
            Body::Machine(machine) => {
                format!("machine {} {}", machine.hostname, machine.arch)
            }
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
            Body::Vm(vm) => format!(
                "vm {} {}",
                vm.uuid,
                vm.name.as_deref().unwrap_or("-")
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

/// The kind of a vertex, without its data.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[derive(Serialize, Deserialize)]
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
        }
    }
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
}

/// A NUMA node with its CPU list, memory and SLIT row.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Numa {
    pub node: u32,
    #[serde(default)]
    pub cpus: String,
    #[serde(default)]
    pub memory_bytes: u64,
    /// The `distance` row, indexed by node position in `/sys/devices/system/node`.
    #[serde(default)]
    pub distances: Vec<u32>,
}

/// The tier a memory range belongs to.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[derive(Serialize, Deserialize)]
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
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortRole {
    RootPort,
    SwitchUpstream,
    SwitchDownstream,
    PcieToPci,
    PciToPcie,
    /// A bridge without a PCIe capability (a conventional PCI bus).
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
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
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
