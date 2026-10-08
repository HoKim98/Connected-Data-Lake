//! Turns the observations of one machine into a polylogy graph fragment.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
};

use polylogy_graph::{
    Edge, EdgeBody, Graph, Vertex, id,
    vertex::{
        AcsBits, AcsState, Body, ClassDevice, IbPort, IommuGroup, LinkState,
        Machine, Memory, MemoryTier, Module, NetInterface, Numa, PciFunction,
        PciInfo, PciPort, PortRole, RootComplex,
    },
};

use crate::{
    config::{Capabilities, PortType},
    discover::Observation,
    pci::Function,
};

/// The name a capability id carries in [`PciInfo::capabilities`].
fn capability_name(id: u16, extended: bool) -> String {
    let known = if extended {
        match id {
            0x0001 => "aer",
            0x0002 => "vc",
            0x0003 => "dsn",
            0x0004 => "power_budget",
            0x000b => "vsec",
            0x000d => "acs",
            0x000e => "ari",
            0x000f => "ats",
            0x0010 => "sriov",
            0x0013 => "pri",
            0x0015 => "resizable_bar",
            0x0018 => "ltr",
            0x0019 => "secondary_pcie",
            0x001b => "pasid",
            0x001d => "dpc",
            0x001e => "l1ss",
            0x001f => "ptm",
            0x0023 => "dvsec",
            0x0025 => "data_link",
            0x0026 => "physical_16gt",
            0x0027 => "margining",
            0x002a => "physical_32gt",
            0x0031 => "physical_64gt",
            _ => "",
        }
    } else {
        match id {
            0x01 => "pm",
            0x05 => "msi",
            0x09 => "vendor",
            0x0d => "bridge_subsystem",
            0x10 => "pcie",
            0x11 => "msix",
            0x12 => "sata",
            0x13 => "af",
            0x14 => "ea",
            _ => "",
        }
    };
    match (known, extended) {
        ("", true) => format!("ext_{id:04x}"),
        ("", false) => format!("cap_{id:02x}"),
        (name, _) => name.to_string(),
    }
}

/// Parses `32.0 GT/s PCIe` into transfers per second.
fn gts(text: Option<&String>) -> f64 {
    text.and_then(|text| text.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0.0)
}

/// The link above a function; a function on a root bus that forwards for
/// nobody is integrated in the root complex and sits on no link.
fn link(function: &Function) -> Option<LinkState> {
    if function.parent.is_none() && role(function).is_none() {
        return None;
    }
    let width = function.current_link_width?;
    Some(LinkState {
        speed_gts: gts(function.current_link_speed.as_ref()),
        width,
        max_speed_gts: gts(function.max_link_speed.as_ref()),
        max_width: function.max_link_width.unwrap_or(0),
    })
}

fn serial(value: u64) -> String {
    let bytes = value.to_be_bytes();
    let mut out = String::with_capacity(23);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            out.push('-');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn low16(value: u32) -> u16 {
    u16::try_from(value & 0xffff).unwrap_or(0)
}

/// The PCI identity of one function.
pub fn pci_info(function: &Function) -> PciInfo {
    let caps: &Capabilities = &function.capabilities;
    let mut capabilities = BTreeMap::new();
    for capability in &caps.list {
        let base = capability_name(capability.id, capability.extended);
        let mut name = base.clone();
        let mut ordinal = 1;
        while capabilities.contains_key(&name) {
            ordinal += 1;
            name = format!("{base}.{ordinal}");
        }
        capabilities.insert(name, capability.offset);
    }
    for offset in &caps.cxl {
        if !capabilities.values().any(|known| known == offset) {
            capabilities.insert(format!("cxl@{offset:03x}"), *offset);
        }
    }
    PciInfo {
        bdf: function.bdf.clone(),
        vendor: low16(function.vendor),
        device: low16(function.device),
        class: function.class,
        subsystem_vendor: function.subsystem_vendor.map_or(0, low16),
        subsystem_device: function.subsystem_device.map_or(0, low16),
        revision: function
            .revision
            .and_then(|revision| u8::try_from(revision).ok())
            .unwrap_or(0),
        driver: function.driver.clone(),
        driver_override: function.driver_override.clone(),
        numa_node: function.numa_node.and_then(|node| u32::try_from(node).ok()),
        iommu_group: function.iommu_group,
        link: link(function),
        mps: caps.pcie.as_ref().map(|pcie| pcie.mps),
        mrrs: caps.pcie.as_ref().map(|pcie| pcie.mrrs),
        serial: caps.serial.map(serial),
        capabilities,
        reset_methods: function.reset_methods.clone(),
        enabled: function.enabled,
    }
}

fn role(function: &Function) -> Option<PortRole> {
    match function
        .capabilities
        .pcie
        .as_ref()
        .map(|pcie| pcie.port_type)
    {
        Some(PortType::RootPort) => Some(PortRole::RootPort),
        Some(PortType::SwitchUpstream) => Some(PortRole::SwitchUpstream),
        Some(PortType::SwitchDownstream) => Some(PortRole::SwitchDownstream),
        Some(PortType::PcieToPciBridge) => Some(PortRole::PcieToPci),
        Some(PortType::PciToPcieBridge) => Some(PortRole::PciToPcie),
        _ if function.is_bridge() => Some(PortRole::Bridge),
        _ => None,
    }
}

/// Answers whether a function forwards for functions below it.
pub fn is_port(function: &Function) -> bool {
    role(function).is_some()
}

/// The PCI vertex of one function: a port for a bridge, else a function.
pub fn pci_vertex(machine: &str, function: &Function) -> Vertex {
    let pci = pci_info(function);
    let body = match role(function) {
        Some(role) => Body::PciPort(PciPort {
            pci,
            role,
            acs: function.capabilities.acs.as_ref().map(|acs| AcsState {
                offset: acs.offset,
                capability: AcsBits::from_word(acs.capability),
                control: AcsBits::from_word(acs.control),
            }),
            secondary_bus: function.secondary_bus,
            subordinate_bus: function.subordinate_bus,
        }),
        None => Body::PciFunction(PciFunction {
            pci,
            accelerator: None,
            pes: None,
            pes_busy: None,
        }),
    };
    Vertex::new(id::pci(machine, &function.bdf), body)
}

fn rate_gbps(text: Option<&String>) -> Option<f64> {
    text?.split_whitespace().next()?.parse().ok()
}

fn lid(text: Option<&String>) -> Option<u32> {
    u32::from_str_radix(text?.trim_start_matches("0x"), 16).ok()
}

fn edge(graph: &mut Graph, from: &str, to: &str, body: EdgeBody) {
    graph
        .edges
        .push(Edge::new(from.to_string(), to.to_string(), body));
}

/// The address an interface owns: the permanent one of a bond member, else
/// the current one; six octets and nonzero.
fn own_mac(interface: &crate::net::Interface) -> Option<&String> {
    let mac = interface
        .perm_address
        .as_ref()
        .or(interface.address.as_ref())?;
    let digits = mac.split(':').collect::<alloc::vec::Vec<_>>();
    (digits.len() == 6 && digits.iter().any(|digit| *digit != "00"))
        .then_some(mac)
}

/// The vertex of one network interface of this machine, aliased by its
/// addresses and by the MAC it owns when no other interface of the machine
/// owns the same one.
pub fn interface_vertex(
    machine: &str,
    interface: &crate::net::Interface,
    network: &crate::net::Network,
) -> Vertex {
    let mut net = Vertex::new(
        id::net_interface(machine, &interface.name),
        Body::NetInterface(NetInterface {
            name: interface.name.clone(),
            if_index: Some(interface.ifindex),
            mac: interface.address.clone(),
            perm_mac: interface.perm_address.clone(),
            mtu: interface.mtu,
            speed_mbps: interface.speed_mbps.map(u64::from),
            oper_state: interface.operstate.clone(),
            link_kind: interface.link_kind.clone(),
            master: interface.master.clone(),
            addresses: interface
                .ipv4
                .iter()
                .map(|(address, prefix)| format!("{address}/{prefix}"))
                .collect(),
        }),
    );
    for (address, _) in &interface.ipv4 {
        if !address.is_loopback() {
            net = net.alias(id::address_alias(&address.to_string()));
        }
    }
    if let Some(mac) = own_mac(interface) {
        let shared = network
            .interfaces
            .iter()
            .filter(|other| own_mac(other) == Some(mac))
            .count()
            > 1;
        if !shared {
            net = net.alias(id::mac_alias(mac));
        }
    }
    net
}

/// Builds the fragment of one observation.
pub fn build(observation: &Observation) -> Graph {
    let mut graph = Graph::default();
    let system = &observation.system;
    let machine_key = system.identity.machine_id.as_str();
    let machine = id::machine(machine_key);
    let mut machine_vertex = Vertex::new(
        machine.clone(),
        Body::Machine(Machine {
            machine_id: machine_key.to_string(),
            hostname: system.identity.hostname.clone(),
            arch: observation.arch.clone().unwrap_or_default(),
            kernel: system.identity.kernel.clone().unwrap_or_default(),
            cpus: u32::try_from(system.online_cpus.len()).unwrap_or(u32::MAX),
            product_uuid: system.identity.product_uuid.clone(),
            ..Machine::default()
        }),
    );
    if let Some(uuid) = &system.identity.product_uuid {
        machine_vertex =
            machine_vertex.alias(format!("uuid:{}", uuid.to_ascii_lowercase()));
    }
    graph.vertices.push(machine_vertex);

    // NUMA nodes, their memory tiers and their distances.
    let cxl_present = !system.cxl.is_empty();
    for node in &system.nodes {
        let numa = id::numa(machine_key, node.index);
        graph.vertices.push(Vertex::new(
            numa.clone(),
            Body::Numa(Numa {
                node: node.index,
                cpus: crate::system::cpulist(&node.cpus),
                memory_bytes: node.memory_bytes,
                distances: node.distances.clone(),
            }),
        ));
        edge(&mut graph, &machine, &numa, EdgeBody::Contains);
        if node.memory_bytes > 0 {
            let cpuless = node.cpus.is_empty();
            let tier = match (cpuless, cxl_present) {
                (false, _) => MemoryTier::Dram,
                (true, true) => MemoryTier::Cxl,
                (true, false) => MemoryTier::Other,
            };
            let name = match tier {
                MemoryTier::Dram => "dram",
                MemoryTier::Cxl => "cxl",
                _ => "other",
            };
            let memory = id::memory(machine_key, node.index, name);
            graph.vertices.push(Vertex::new(
                memory.clone(),
                Body::Memory(Memory {
                    node: node.index,
                    tier,
                    bytes: node.memory_bytes,
                    cpuless,
                }),
            ));
            edge(&mut graph, &numa, &memory, EdgeBody::Contains);
        }
        for (position, distance) in node.distances.iter().enumerate() {
            let Some(other) = system.nodes.get(position) else {
                continue;
            };
            if other.index != node.index {
                let to = id::numa(machine_key, other.index);
                edge(
                    &mut graph,
                    &numa,
                    &to,
                    EdgeBody::NumaDistance {
                        distance: *distance,
                    },
                );
            }
        }
    }
    let numa_of = |node: Option<i32>| {
        node.and_then(|node| u32::try_from(node).ok())
            .filter(|node| {
                system.nodes.iter().any(|known| known.index == *node)
            })
    };

    // Root complexes and the PCI tree.
    let pci = &observation.pci;
    for root in &pci.roots {
        let domain = root.name.trim_start_matches("pci");
        let rc = id::root_complex(machine_key, domain);
        let numa_node = numa_of(root.numa_node);
        graph.vertices.push(Vertex::new(
            rc.clone(),
            Body::RootComplex(RootComplex {
                domain: domain.to_string(),
                numa_node,
            }),
        ));
        match numa_node {
            Some(node) => edge(
                &mut graph,
                &id::numa(machine_key, node),
                &rc,
                EdgeBody::Contains,
            ),
            None => edge(&mut graph, &machine, &rc, EdgeBody::Contains),
        }
    }
    let by_bdf: BTreeMap<&str, &Function> = pci
        .functions
        .iter()
        .map(|function| (function.bdf.as_str(), function))
        .collect();
    for function in &pci.functions {
        let vertex = pci_vertex(machine_key, function);
        let this = vertex.id.clone();
        graph.vertices.push(vertex);
        match function
            .parent
            .as_deref()
            .and_then(|parent| by_bdf.get(parent))
        {
            Some(parent) => {
                let from = id::pci(machine_key, &parent.bdf);
                let inside_switch = role(parent)
                    == Some(PortRole::SwitchUpstream)
                    && role(function) == Some(PortRole::SwitchDownstream);
                let body = if inside_switch {
                    EdgeBody::Contains
                } else {
                    EdgeBody::PciLink {
                        link: link(function),
                    }
                };
                edge(&mut graph, &from, &this, body);
            }
            None => {
                let domain = function.root.trim_start_matches("pci");
                let rc = id::root_complex(machine_key, domain);
                edge(&mut graph, &rc, &this, EdgeBody::Contains);
            }
        }
        for device in &function.class_devices {
            let class =
                id::class_device(machine_key, &device.class, &device.name);
            graph.vertices.push(Vertex::new(
                class.clone(),
                Body::ClassDevice(ClassDevice {
                    class: device.class.clone(),
                    name: device.name.clone(),
                    dev: device
                        .dev
                        .map(|(major, minor)| format!("{major}:{minor}")),
                }),
            ));
            edge(&mut graph, &this, &class, EdgeBody::Exposes);
        }
    }

    // IOMMU groups.
    for (number, group) in &pci.iommu_groups {
        let vertex = id::iommu_group(machine_key, *number);
        graph.vertices.push(Vertex::new(
            vertex.clone(),
            Body::IommuGroup(IommuGroup {
                group: *number,
                members: group.members.clone(),
            }),
        ));
        for member in &group.members {
            if by_bdf.contains_key(member.as_str()) {
                edge(
                    &mut graph,
                    &vertex,
                    &id::pci(machine_key, member),
                    EdgeBody::Contains,
                );
            }
        }
    }

    // Modules and the functions their drivers hold.
    for module in &observation.modules {
        let vertex = id::module(machine_key, &module.name);
        graph.vertices.push(Vertex::new(
            vertex.clone(),
            Body::Module(Module {
                name: module.name.clone(),
                refcnt: u32::try_from(module.refcount).ok(),
                state: Some(module.state.to_ascii_lowercase()),
                parameters: observation
                    .module_parameters
                    .get(&module.name)
                    .cloned()
                    .unwrap_or_default(),
                holders: module.users.clone(),
            }),
        ));
        edge(&mut graph, &machine, &vertex, EdgeBody::Contains);
    }
    for function in &pci.functions {
        let Some(driver) = &function.driver else {
            continue;
        };
        let Some(module) = observation.driver_modules.get(driver) else {
            continue;
        };
        edge(
            &mut graph,
            &id::module(machine_key, module),
            &id::pci(machine_key, &function.bdf),
            EdgeBody::Holds {
                how: Some(format!("driver {driver}")),
            },
        );
    }

    // Network interfaces and their stacking.
    let network = &observation.network;
    let names: BTreeSet<&str> = network
        .interfaces
        .iter()
        .map(|it| it.name.as_str())
        .collect();
    for interface in &network.interfaces {
        let vertex = id::net_interface(machine_key, &interface.name);
        let net = interface_vertex(machine_key, interface, network);
        graph.vertices.push(net);
        match interface
            .pci
            .as_deref()
            .filter(|bdf| by_bdf.contains_key(bdf))
        {
            Some(bdf) => edge(
                &mut graph,
                &id::pci(machine_key, bdf),
                &vertex,
                EdgeBody::Exposes,
            ),
            None => edge(&mut graph, &machine, &vertex, EdgeBody::Contains),
        }
        for lower in interface
            .lower
            .iter()
            .filter(|lower| names.contains(lower.as_str()))
        {
            edge(
                &mut graph,
                &vertex,
                &id::net_interface(machine_key, lower),
                EdgeBody::Lower,
            );
        }
    }

    // InfiniBand ports.
    for device in &network.infiniband {
        for port in &device.ports {
            let vertex = id::ib_port(machine_key, &device.name, port.port);
            let mut ib = Vertex::new(
                vertex.clone(),
                Body::IbPort(IbPort {
                    device: device.name.clone(),
                    port: port.port,
                    state: port.state.clone(),
                    phys_state: port.phys_state.clone(),
                    rate_gbps: rate_gbps(port.rate.as_ref()),
                    link_layer: port.link_layer.clone(),
                    lid: lid(port.lid.as_ref()),
                    gid: port.gid.clone(),
                }),
            );
            if let Some(guid) = &device.node_guid {
                ib = ib.alias(format!("guid:{guid}/{}", port.port));
            }
            graph.vertices.push(ib);
            match device.pci.as_deref().filter(|bdf| by_bdf.contains_key(bdf)) {
                Some(bdf) => edge(
                    &mut graph,
                    &id::pci(machine_key, bdf),
                    &vertex,
                    EdgeBody::Exposes,
                ),
                None => edge(&mut graph, &machine, &vertex, EdgeBody::Contains),
            }
            for netdev in device
                .netdevs
                .iter()
                .filter(|it| names.contains(it.as_str()))
            {
                let upper = id::net_interface(machine_key, netdev);
                let is_ipoib = network
                    .interfaces
                    .iter()
                    .any(|it| it.name == *netdev && it.kind == Some(32));
                if is_ipoib {
                    edge(&mut graph, &upper, &vertex, EdgeBody::Lower);
                }
            }
        }
    }

    graph.normalize();
    graph
}
