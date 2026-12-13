//! Network interfaces, their stacking, InfiniBand ports, routes and
//! neighbours of this machine.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};
use core::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::{
    consts::net::{ATF_COM, INFINIBAND, NET},
    sysfs,
};

/// One network interface.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    pub ifindex: u32,
    pub iflink: Option<u32>,
    /// Link-layer address, lower-case colon form.
    pub address: Option<String>,
    /// Permanent address of a bond member.
    pub perm_address: Option<String>,
    /// `DEVTYPE=` of `uevent` (`bond`, `bridge`, `vlan`, ...), or `ipoib`
    /// for an InfiniBand-typed interface.
    pub link_kind: Option<String>,
    /// The interface this one is enslaved to.
    pub master: Option<String>,
    /// `ARPHRD_*` type: 1 Ethernet, 32 InfiniBand, 772 loopback.
    pub kind: Option<u32>,
    pub mtu: Option<u32>,
    pub operstate: Option<String>,
    /// Link speed in Mbit/s, when the link reports one.
    pub speed_mbps: Option<u32>,
    pub duplex: Option<String>,
    /// `PCI_SLOT_NAME=` of the device behind the interface.
    pub pci: Option<String>,
    pub phys_port_name: Option<String>,
    pub phys_switch_id: Option<String>,
    /// Interfaces this one sits on (`lower_*`), and those on it (`upper_*`).
    pub lower: Vec<String>,
    pub upper: Vec<String>,
    /// Bonding mode and members, for a bond.
    pub bond_mode: Option<String>,
    pub bond_members: Vec<String>,
    /// IPv4 addresses with their prefix lengths.
    pub ipv4: Vec<(Ipv4Addr, u8)>,
}

/// One InfiniBand port.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbPort {
    pub device: String,
    pub port: u32,
    pub state: Option<String>,
    pub phys_state: Option<String>,
    pub rate: Option<String>,
    pub lid: Option<String>,
    pub sm_lid: Option<String>,
    pub link_layer: Option<String>,
    pub gid: Option<String>,
}

/// One InfiniBand (RDMA) device.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbDevice {
    pub name: String,
    pub node_guid: Option<String>,
    pub sys_image_guid: Option<String>,
    pub node_type: Option<String>,
    pub fw_ver: Option<String>,
    pub pci: Option<String>,
    /// Network interfaces of the same PCI function.
    pub netdevs: Vec<String>,
    pub ports: Vec<IbPort>,
}

/// One IPv4 route.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub interface: String,
    pub destination: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
}

/// One IPv4 neighbour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Neighbour {
    pub interface: String,
    pub address: Ipv4Addr,
    pub mac: String,
}

/// The network part of one machine.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub interfaces: Vec<Interface>,
    pub infiniband: Vec<IbDevice>,
    pub routes: Vec<Route>,
    pub neighbours: Vec<Neighbour>,
}

/// Reads a `/proc/net` address word: little-endian hexadecimal.
fn proc_ipv4(hex: &str) -> Option<Ipv4Addr> {
    let value = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(value.to_le_bytes()))
}

/// The prefix length of a contiguous mask.
pub fn prefix_len(mask: Ipv4Addr) -> u8 {
    u8::try_from(u32::from(mask).leading_ones()).unwrap_or(32)
}

/// Answers whether an address lies in a prefix.
pub fn contains(network: Ipv4Addr, prefix: u8, address: Ipv4Addr) -> bool {
    let mask = match prefix {
        0 => 0,
        bits => u32::MAX << (32 - u32::from(bits.min(32))),
    };
    u32::from(network) & mask == u32::from(address) & mask
}

async fn routes(procfs: &str) -> Vec<Route> {
    let text = sysfs::proc_text(&sysfs::join(procfs, "net/route"))
        .await
        .unwrap_or_default();
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let interface = (*fields.first()?).to_string();
            let destination = proc_ipv4(fields.get(1)?)?;
            let gateway = proc_ipv4(fields.get(2)?)?;
            let mask = proc_ipv4(fields.get(7)?)?;
            Some(Route {
                interface,
                destination,
                prefix: prefix_len(mask),
                gateway: (!gateway.is_unspecified()).then_some(gateway),
            })
        })
        .collect()
}

async fn neighbours(procfs: &str) -> Vec<Neighbour> {
    let text = sysfs::proc_text(&sysfs::join(procfs, "net/arp"))
        .await
        .unwrap_or_default();
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let address = fields.first()?.parse().ok()?;
            let flags = u32::from_str_radix(
                fields.get(2)?.trim_start_matches("0x"),
                16,
            )
            .ok()?;
            let mac = (*fields.get(3)?).to_string();
            let interface = (*fields.get(5)?).to_string();
            (flags & ATF_COM != 0).then_some(Neighbour {
                interface,
                address,
                mac,
            })
        })
        .collect()
}

/// The local IPv4 addresses from `/proc/net/fib_trie`.
async fn local_addresses(procfs: &str) -> Vec<Ipv4Addr> {
    let text = sysfs::proc_text(&sysfs::join(procfs, "net/fib_trie"))
        .await
        .unwrap_or_default();
    let mut out = Vec::new();
    let mut last = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("|-- ") {
            last = rest.parse::<Ipv4Addr>().ok();
        } else if trimmed.starts_with("/32 host LOCAL")
            && let Some(address) = last
            && !out.contains(&address)
        {
            out.push(address);
        }
    }
    out
}

async fn interface(
    directory: &str,
    name: &str,
    routes: &[Route],
    locals: &[Ipv4Addr],
) -> Interface {
    let dir = sysfs::join(directory, name);
    let attr = |leaf: &str| sysfs::join(&dir, leaf);
    let entries = sysfs::names(&dir).await;
    let pci = sysfs::text(&attr("device/uevent"))
        .await
        .and_then(|text| sysfs::pairs(&text).get("PCI_SLOT_NAME").cloned());
    let ipv4 = locals
        .iter()
        .filter_map(|address| {
            routes
                .iter()
                .filter(|route| {
                    route.interface == name
                        && route.gateway.is_none()
                        && contains(route.destination, route.prefix, *address)
                })
                .map(|route| route.prefix)
                .max()
                .map(|prefix| (*address, prefix))
        })
        .collect();
    let kind = sysfs::number(&attr("type")).await;
    let devtype = sysfs::text(&attr("uevent"))
        .await
        .and_then(|text| sysfs::pairs(&text).get("DEVTYPE").cloned());
    Interface {
        name: name.to_string(),
        ifindex: sysfs::number(&attr("ifindex")).await.unwrap_or(0),
        iflink: sysfs::number(&attr("iflink")).await,
        address: sysfs::text(&attr("address"))
            .await
            .filter(|it| !it.is_empty()),
        perm_address: sysfs::text(&attr("bonding_slave/perm_hwaddr")).await,
        link_kind: devtype
            .or_else(|| (kind == Some(32)).then(|| String::from("ipoib"))),
        master: match entries.iter().any(|entry| entry == "master") {
            true => sysfs::text(&attr("master/uevent"))
                .await
                .and_then(|text| sysfs::pairs(&text).get("INTERFACE").cloned()),
            false => None,
        },
        kind,
        mtu: sysfs::number(&attr("mtu")).await,
        operstate: sysfs::text(&attr("operstate")).await,
        speed_mbps: sysfs::number::<i64>(&attr("speed"))
            .await
            .and_then(|speed| u32::try_from(speed).ok()),
        duplex: sysfs::text(&attr("duplex")).await,
        pci,
        phys_port_name: sysfs::text(&attr("phys_port_name")).await,
        phys_switch_id: sysfs::text(&attr("phys_switch_id")).await,
        lower: entries
            .iter()
            .filter_map(|entry| {
                entry.strip_prefix("lower_").map(ToString::to_string)
            })
            .collect(),
        upper: entries
            .iter()
            .filter_map(|entry| {
                entry.strip_prefix("upper_").map(ToString::to_string)
            })
            .collect(),
        bond_mode: sysfs::text(&attr("bonding/mode")).await,
        bond_members: sysfs::text(&attr("bonding/slaves"))
            .await
            .map(|text| {
                text.split_whitespace().map(ToString::to_string).collect()
            })
            .unwrap_or_default(),
        ipv4,
    }
}

async fn infiniband(directory: &str, name: &str) -> IbDevice {
    let dir = sysfs::join(directory, name);
    let attr = |leaf: &str| sysfs::join(&dir, leaf);
    let mut ports = Vec::new();
    for port in sysfs::names(&attr("ports")).await {
        let Ok(number) = port.parse() else { continue };
        let pdir = sysfs::join(&attr("ports"), &port);
        let pattr = |leaf: &str| sysfs::join(&pdir, leaf);
        ports.push(IbPort {
            device: name.to_string(),
            port: number,
            state: sysfs::text(&pattr("state")).await,
            phys_state: sysfs::text(&pattr("phys_state")).await,
            rate: sysfs::text(&pattr("rate")).await,
            lid: sysfs::text(&pattr("lid")).await,
            sm_lid: sysfs::text(&pattr("sm_lid")).await,
            link_layer: sysfs::text(&pattr("link_layer")).await,
            gid: sysfs::text(&pattr("gids/0")).await,
        });
    }
    IbDevice {
        name: name.to_string(),
        node_guid: sysfs::text(&attr("node_guid")).await,
        sys_image_guid: sysfs::text(&attr("sys_image_guid")).await,
        node_type: sysfs::text(&attr("node_type")).await,
        fw_ver: sysfs::text(&attr("fw_ver")).await,
        pci: sysfs::text(&attr("device/uevent"))
            .await
            .and_then(|text| sysfs::pairs(&text).get("PCI_SLOT_NAME").cloned()),
        netdevs: sysfs::names(&attr("device/net")).await,
        ports,
    }
}

/// Reads the network part of this machine.
pub async fn discover() -> Network {
    let procfs = sysfs::proc_root().await;
    discover_in(&procfs, &sysfs::sys_root(&procfs).await).await
}

pub(crate) async fn discover_in(procfs: &str, sys: &str) -> Network {
    let net_dir = sysfs::join(sys, NET);
    let ib_dir = sysfs::join(sys, INFINIBAND);
    let routes = routes(procfs).await;
    let locals = local_addresses(procfs).await;
    let mut interfaces = Vec::new();
    for entry in sysfs::list(&net_dir).await.unwrap_or_default() {
        // Each interface is a link to its device directory; plain files such
        // as `bonding_masters` sit beside them.
        if entry.kind != sysfs::EntryKind::File {
            interfaces
                .push(interface(&net_dir, &entry.name, &routes, &locals).await);
        }
    }
    let mut infiniband_devices = Vec::new();
    for name in sysfs::names(&ib_dir).await {
        infiniband_devices.push(infiniband(&ib_dir, &name).await);
    }
    Network {
        interfaces,
        infiniband: infiniband_devices,
        routes,
        neighbours: neighbours(procfs).await,
    }
}

/// Indexes interfaces by name.
pub fn by_name(network: &Network) -> BTreeMap<&str, &Interface> {
    network
        .interfaces
        .iter()
        .map(|interface| (interface.name.as_str(), interface))
        .collect()
}
