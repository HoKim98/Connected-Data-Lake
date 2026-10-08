//! The MIB walks one agent answers: SNMPv2-MIB system, IF-MIB, LLDP-MIB,
//! BRIDGE-MIB, Q-BRIDGE-MIB, ENTITY-MIB and IP-MIB, decoded into rows.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use wasm_direct_core::result::Result;

use super::{
    ber::{Oid, Value},
    client::Session,
};
use crate::consts::snmp::mib::{
    BRIDGE_ADDRESS, BRIDGE_FDB, BRIDGE_PORT, ENTITY, IF_ENTRY, IFX_ENTRY,
    INET_CIDR_ROUTE, IP_ADDR, IP_NET_TO_MEDIA, IP_NET_TO_PHYSICAL,
    LLDP_LOC_PORT, LLDP_LOCAL, LLDP_REM, LLDP_REM_MAN_ADDR, QBRIDGE_FDB,
    QBRIDGE_PVID, QBRIDGE_VLAN_NAME, SYSTEM,
};

/// SNMPv2-MIB `system`.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct System {
    pub descr: Option<String>,
    pub object_id: Option<String>,
    pub uptime_ticks: Option<u64>,
    pub contact: Option<String>,
    pub name: Option<String>,
    pub location: Option<String>,
    pub services: Option<u64>,
}

/// One IF-MIB row joined with its ifX row.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Interface {
    pub index: u32,
    pub descr: Option<String>,
    pub name: Option<String>,
    pub alias: Option<String>,
    pub kind: Option<i64>,
    pub mtu: Option<i64>,
    /// `ifHighSpeed` in Mbit/s, else `ifSpeed` in bit/s scaled down.
    pub speed_mbps: Option<u64>,
    pub mac: Option<String>,
    pub admin_up: Option<bool>,
    pub oper_up: Option<bool>,
}

/// One LLDP local port.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct LldpLocalPort {
    pub number: u32,
    pub id_subtype: Option<i64>,
    pub id: Option<String>,
    pub descr: Option<String>,
}

/// The LLDP identity the agent advertises.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct LldpLocal {
    pub chassis_subtype: Option<i64>,
    pub chassis_id: Option<String>,
    pub system_name: Option<String>,
    pub ports: Vec<LldpLocalPort>,
}

/// One LLDP neighbour seen on a local port.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct LldpRemote {
    pub local_port: u32,
    pub index: u32,
    pub chassis_subtype: Option<i64>,
    pub chassis_id: Option<String>,
    pub port_subtype: Option<i64>,
    pub port_id: Option<String>,
    pub port_descr: Option<String>,
    pub system_name: Option<String>,
    pub system_descr: Option<String>,
    pub capabilities_enabled: Option<String>,
    pub management: Vec<Ipv4Addr>,
}

/// One forwarding database entry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FdbEntry {
    /// The filtering database (VLAN) of a Q-BRIDGE entry.
    pub fdb: Option<u32>,
    pub mac: String,
    pub bridge_port: u32,
    /// ifIndex behind the bridge port.
    pub if_index: Option<u32>,
    /// `dot1dTpFdbStatus`: 3 learned, 4 self, 5 mgmt.
    pub status: Option<i64>,
}

/// One ENTITY-MIB physical entity.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Entity {
    pub index: u32,
    pub descr: Option<String>,
    pub contained_in: Option<u64>,
    pub class: Option<i64>,
    pub name: Option<String>,
    pub hardware_rev: Option<String>,
    pub firmware_rev: Option<String>,
    pub software_rev: Option<String>,
    pub serial: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
}

/// One IPv4 address the agent holds.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Address {
    pub address: Ipv4Addr,
    pub if_index: Option<u32>,
    pub prefix: Option<u8>,
}

/// One IPv4 neighbour the agent resolved.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Neighbour {
    pub if_index: u32,
    pub address: Ipv4Addr,
    pub mac: String,
}

/// One IPv4 route with a next hop.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Route {
    pub destination: Ipv4Addr,
    pub prefix: u8,
    pub next_hop: Ipv4Addr,
    pub if_index: Option<u32>,
}

/// Timing of one walk.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct WalkTime {
    pub mib: String,
    pub rows: u64,
    pub micros: u64,
}

/// Everything one agent answers.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Agent {
    pub address: Ipv4Addr,
    pub community: String,
    pub system: System,
    pub interfaces: Vec<Interface>,
    pub lldp: LldpLocal,
    pub neighbours_lldp: Vec<LldpRemote>,
    pub bridge_address: Option<String>,
    pub fdb: Vec<FdbEntry>,
    pub vlans: BTreeMap<u32, String>,
    pub pvids: BTreeMap<u32, u32>,
    pub entities: Vec<Entity>,
    pub addresses: Vec<Address>,
    pub neighbours_ip: Vec<Neighbour>,
    pub routes: Vec<Route>,
    pub walks: Vec<WalkTime>,
}

impl Default for Agent {
    fn default() -> Self {
        Self {
            address: Ipv4Addr::UNSPECIFIED,
            community: String::new(),
            system: System::default(),
            interfaces: Vec::new(),
            lldp: LldpLocal::default(),
            neighbours_lldp: Vec::new(),
            bridge_address: None,
            fdb: Vec::new(),
            vlans: BTreeMap::new(),
            pvids: BTreeMap::new(),
            entities: Vec::new(),
            addresses: Vec::new(),
            neighbours_ip: Vec::new(),
            routes: Vec::new(),
            walks: Vec::new(),
        }
    }
}

/// Formats octets as a colon-separated MAC address.
pub fn mac(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            out.push(':');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Text for an identifier that may be printable or binary: printable octets
/// stay text and everything else becomes colon hex.
pub fn id_text(value: &Value) -> Option<String> {
    let bytes = value.as_bytes()?;
    if !bytes.is_empty()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
    {
        Some(String::from_utf8_lossy(bytes).to_string())
    } else {
        Some(mac(bytes))
    }
}

fn arc(value: u32) -> Option<u8> {
    u8::try_from(value).ok()
}

fn ipv4(arcs: &[u32]) -> Option<Ipv4Addr> {
    let [a, b, c, d] = arcs else { return None };
    Some(Ipv4Addr::new(arc(*a)?, arc(*b)?, arc(*c)?, arc(*d)?))
}

fn mac_arcs(arcs: &[u32]) -> Option<String> {
    let bytes: Option<Vec<u8>> = arcs.iter().map(|it| arc(*it)).collect();
    let bytes = bytes?;
    (bytes.len() == 6).then(|| mac(&bytes))
}

fn ipv4_value(value: &Value) -> Option<Ipv4Addr> {
    let bytes = value.as_bytes()?;
    let octets: [u8; 4] = bytes.try_into().ok()?;
    Some(Ipv4Addr::from(octets))
}

/// A table walk grouped by its index: column → value per row.
type Rows = BTreeMap<Vec<u32>, BTreeMap<u32, Value>>;

fn rows(bindings: Vec<(Oid, Value)>, entry: &Oid) -> Rows {
    let mut out: Rows = BTreeMap::new();
    for (name, value) in bindings {
        let Some([column, index @ ..]) = name.suffix(entry) else {
            continue;
        };
        out.entry(index.to_vec())
            .or_default()
            .insert(*column, value);
    }
    out
}

fn text(row: &BTreeMap<u32, Value>, column: u32) -> Option<String> {
    row.get(&column)
        .and_then(Value::as_text)
        .filter(|it| !it.is_empty())
}

fn int(row: &BTreeMap<u32, Value>, column: u32) -> Option<i64> {
    row.get(&column).and_then(Value::as_i64)
}

fn uint(row: &BTreeMap<u32, Value>, column: u32) -> Option<u64> {
    row.get(&column).and_then(Value::as_u64)
}

fn index_u32(index: &[u32]) -> Option<u32> {
    match index {
        [value] => Some(*value),
        _ => None,
    }
}

/// The microseconds of the monotonic-enough wall clock.
async fn now_micros() -> u64 {
    match wasm_direct_core::builtins::clock::wall_clock_now().await {
        Ok(now) => u64::try_from(now.as_microsecond()).unwrap_or(0),
        Err(_) => 0,
    }
}

impl Agent {
    async fn timed(
        &mut self,
        session: &mut Session,
        mib: &str,
        root: &[u32],
    ) -> Vec<(Oid, Value)> {
        let started = now_micros().await;
        let bindings = session.walk(&Oid::of(root)).await.unwrap_or_default();
        let micros = now_micros().await.saturating_sub(started);
        self.walks.push(WalkTime {
            mib: mib.to_string(),
            rows: sysfs_len(bindings.len()),
            micros,
        });
        bindings
    }

    /// Walks every MIB of one agent.
    pub async fn walk(
        session: &mut Session,
        address: Ipv4Addr,
    ) -> Result<Self> {
        let mut agent = Self {
            address,
            community: session.community.clone(),
            ..Self::default()
        };

        // SNMPv2-MIB system
        let system = agent.timed(session, "SNMPv2-MIB::system", SYSTEM).await;
        let system = rows(system, &Oid::of(SYSTEM));
        let scalars =
            system.get([0u32].as_slice()).cloned().unwrap_or_default();
        let scalar = |column: u32| scalars.get(&column).cloned();
        agent.system = System {
            descr: scalar(1).as_ref().and_then(Value::as_text),
            object_id: scalar(2).and_then(|value| match value {
                Value::Oid(oid) => Some(oid.to_string()),
                _ => None,
            }),
            uptime_ticks: scalar(3).as_ref().and_then(Value::as_u64),
            contact: scalar(4).as_ref().and_then(Value::as_text),
            name: scalar(5).as_ref().and_then(Value::as_text),
            location: scalar(6).as_ref().and_then(Value::as_text),
            services: scalar(7).as_ref().and_then(Value::as_u64),
        };

        // IF-MIB
        let if_rows = rows(
            agent.timed(session, "IF-MIB::ifTable", IF_ENTRY).await,
            &Oid::of(IF_ENTRY),
        );
        let ifx_rows = rows(
            agent.timed(session, "IF-MIB::ifXTable", IFX_ENTRY).await,
            &Oid::of(IFX_ENTRY),
        );
        for (index, row) in &if_rows {
            let Some(number) = index_u32(index) else {
                continue;
            };
            let ext = ifx_rows.get(index);
            // A Gauge32 at its ceiling names no speed.
            let high = ext
                .and_then(|ext| uint(ext, 15))
                .filter(|speed| *speed > 0 && *speed < u64::from(u32::MAX - 1));
            agent.interfaces.push(Interface {
                index: number,
                descr: text(row, 2),
                name: ext.and_then(|ext| text(ext, 1)),
                alias: ext.and_then(|ext| text(ext, 18)),
                kind: int(row, 3),
                mtu: int(row, 4),
                speed_mbps: high
                    .or_else(|| uint(row, 5).map(|bits| bits / 1_000_000)),
                mac: row
                    .get(&6)
                    .and_then(Value::as_bytes)
                    .filter(|bytes| !bytes.is_empty())
                    .map(mac),
                admin_up: int(row, 7).map(|status| status == 1),
                oper_up: int(row, 8).map(|status| status == 1),
            });
        }

        // LLDP-MIB
        let local = agent
            .timed(session, "LLDP-MIB::lldpLocalSystemData", LLDP_LOCAL)
            .await;
        let local_root = Oid::of(LLDP_LOCAL);
        for (name, value) in &local {
            match name.suffix(&local_root) {
                Some([1, 0]) => agent.lldp.chassis_subtype = value.as_i64(),
                Some([2, 0]) => agent.lldp.chassis_id = id_text(value),
                Some([3, 0]) => agent.lldp.system_name = value.as_text(),
                _ => {}
            }
        }
        for (index, row) in rows(local, &Oid::of(LLDP_LOC_PORT)) {
            let Some(number) = index_u32(&index) else {
                continue;
            };
            agent.lldp.ports.push(LldpLocalPort {
                number,
                id_subtype: int(&row, 2),
                id: row.get(&3).and_then(id_text),
                descr: text(&row, 4),
            });
        }
        let remote = rows(
            agent
                .timed(session, "LLDP-MIB::lldpRemTable", LLDP_REM)
                .await,
            &Oid::of(LLDP_REM),
        );
        let man = agent
            .timed(session, "LLDP-MIB::lldpRemManAddrTable", LLDP_REM_MAN_ADDR)
            .await;
        let man_root = Oid::of(LLDP_REM_MAN_ADDR);
        let mut management: BTreeMap<(u32, u32), Vec<Ipv4Addr>> =
            BTreeMap::new();
        for (name, _) in &man {
            // column . timemark . local port . index . subtype . length .
            // address
            if let Some([_, _, port, index, 1, 4, a, b, c, d]) =
                name.suffix(&man_root)
                && let Some(address) = ipv4(&[*a, *b, *c, *d])
            {
                let list = management.entry((*port, *index)).or_default();
                if !list.contains(&address) {
                    list.push(address);
                }
            }
        }
        for (index, row) in remote {
            let [_, port, number] = index.as_slice() else {
                continue;
            };
            agent.neighbours_lldp.push(LldpRemote {
                local_port: *port,
                index: *number,
                chassis_subtype: int(&row, 4),
                chassis_id: row.get(&5).and_then(id_text),
                port_subtype: int(&row, 6),
                port_id: row.get(&7).and_then(id_text),
                port_descr: text(&row, 8),
                system_name: text(&row, 9),
                system_descr: text(&row, 10),
                capabilities_enabled: row
                    .get(&12)
                    .and_then(Value::as_bytes)
                    .map(mac),
                management: management
                    .remove(&(*port, *number))
                    .unwrap_or_default(),
            });
        }

        // BRIDGE-MIB and Q-BRIDGE-MIB
        let bridge = agent
            .timed(
                session,
                "BRIDGE-MIB::dot1dBaseBridgeAddress",
                BRIDGE_ADDRESS,
            )
            .await;
        agent.bridge_address = bridge
            .first()
            .and_then(|(_, value)| value.as_bytes())
            .filter(|bytes| bytes.len() == 6)
            .map(mac);
        let ports = rows(
            agent
                .timed(session, "BRIDGE-MIB::dot1dBasePortTable", BRIDGE_PORT)
                .await,
            &Oid::of(BRIDGE_PORT),
        );
        let port_if: BTreeMap<u32, u32> = ports
            .iter()
            .filter_map(|(index, row)| {
                Some((index_u32(index)?, u32::try_from(uint(row, 2)?).ok()?))
            })
            .collect();
        let qfdb = rows(
            agent
                .timed(session, "Q-BRIDGE-MIB::dot1qTpFdbTable", QBRIDGE_FDB)
                .await,
            &Oid::of(QBRIDGE_FDB),
        );
        for (index, row) in &qfdb {
            let [fdb, mac_index @ ..] = index.as_slice() else {
                continue;
            };
            let (Some(mac), Some(port)) = (mac_arcs(mac_index), uint(row, 2))
            else {
                continue;
            };
            let Ok(port) = u32::try_from(port) else {
                continue;
            };
            agent.fdb.push(FdbEntry {
                fdb: Some(*fdb),
                mac,
                bridge_port: port,
                if_index: port_if.get(&port).copied(),
                status: int(row, 3),
            });
        }
        if qfdb.is_empty() {
            let fdb = rows(
                agent
                    .timed(session, "BRIDGE-MIB::dot1dTpFdbTable", BRIDGE_FDB)
                    .await,
                &Oid::of(BRIDGE_FDB),
            );
            for (index, row) in &fdb {
                let (Some(mac), Some(port)) = (mac_arcs(index), uint(row, 2))
                else {
                    continue;
                };
                let Ok(port) = u32::try_from(port) else {
                    continue;
                };
                agent.fdb.push(FdbEntry {
                    fdb: None,
                    mac,
                    bridge_port: port,
                    if_index: port_if.get(&port).copied(),
                    status: int(row, 3),
                });
            }
        }
        let vlan_root = Oid::of(QBRIDGE_VLAN_NAME);
        for (name, value) in agent
            .timed(
                session,
                "Q-BRIDGE-MIB::dot1qVlanStaticName",
                QBRIDGE_VLAN_NAME,
            )
            .await
        {
            if let Some([vlan]) = name.suffix(&vlan_root)
                && let Some(label) = value.as_text()
            {
                agent.vlans.insert(*vlan, label);
            }
        }
        let pvid_root = Oid::of(QBRIDGE_PVID);
        for (name, value) in agent
            .timed(session, "Q-BRIDGE-MIB::dot1qPvid", QBRIDGE_PVID)
            .await
        {
            if let Some([port]) = name.suffix(&pvid_root)
                && let Some(vlan) =
                    value.as_u64().and_then(|it| u32::try_from(it).ok())
            {
                agent.pvids.insert(*port, vlan);
            }
        }

        // ENTITY-MIB
        for (index, row) in rows(
            agent
                .timed(session, "ENTITY-MIB::entPhysicalTable", ENTITY)
                .await,
            &Oid::of(ENTITY),
        ) {
            let Some(number) = index_u32(&index) else {
                continue;
            };
            agent.entities.push(Entity {
                index: number,
                descr: text(&row, 2),
                contained_in: uint(&row, 4),
                class: int(&row, 5),
                name: text(&row, 7),
                hardware_rev: text(&row, 8),
                firmware_rev: text(&row, 9),
                software_rev: text(&row, 10),
                serial: text(&row, 11),
                manufacturer: text(&row, 12),
                model: text(&row, 13),
            });
        }

        // IP-MIB
        for (index, row) in rows(
            agent.timed(session, "IP-MIB::ipAddrTable", IP_ADDR).await,
            &Oid::of(IP_ADDR),
        ) {
            let Some(address) = ipv4(&index) else {
                continue;
            };
            agent.addresses.push(Address {
                address,
                if_index: uint(&row, 2).and_then(|it| u32::try_from(it).ok()),
                prefix: row
                    .get(&3)
                    .and_then(ipv4_value)
                    .map(crate::net::prefix_len),
            });
        }
        let media = rows(
            agent
                .timed(session, "IP-MIB::ipNetToMediaTable", IP_NET_TO_MEDIA)
                .await,
            &Oid::of(IP_NET_TO_MEDIA),
        );
        for (index, row) in &media {
            let [if_index, rest @ ..] = index.as_slice() else {
                continue;
            };
            let (Some(address), Some(mac)) =
                (ipv4(rest), row.get(&2).and_then(Value::as_bytes))
            else {
                continue;
            };
            if mac.len() == 6 {
                agent.neighbours_ip.push(Neighbour {
                    if_index: *if_index,
                    address,
                    mac: self::mac(mac),
                });
            }
        }
        if media.is_empty() {
            let physical = rows(
                agent
                    .timed(
                        session,
                        "IP-MIB::ipNetToPhysicalTable",
                        IP_NET_TO_PHYSICAL,
                    )
                    .await,
                &Oid::of(IP_NET_TO_PHYSICAL),
            );
            for (index, row) in &physical {
                // ifIndex . addressType(1) . length(4) . address
                let [if_index, 1, 4, rest @ ..] = index.as_slice() else {
                    continue;
                };
                let (Some(address), Some(mac)) =
                    (ipv4(rest), row.get(&4).and_then(Value::as_bytes))
                else {
                    continue;
                };
                if mac.len() == 6 {
                    agent.neighbours_ip.push(Neighbour {
                        if_index: *if_index,
                        address,
                        mac: self::mac(mac),
                    });
                }
            }
        }
        let routes = rows(
            agent
                .timed(
                    session,
                    "IP-FORWARD-MIB::inetCidrRouteTable",
                    INET_CIDR_ROUTE,
                )
                .await,
            &Oid::of(INET_CIDR_ROUTE),
        );
        for (index, _row) in &routes {
            // destType(1) . 4 . dest . prefix . policy(oid: len . arcs) .
            // nextHopType(1) . 4 . nextHop
            let [1, 4, a, b, c, d, prefix, rest @ ..] = index.as_slice() else {
                continue;
            };
            let Some(destination) = ipv4(&[*a, *b, *c, *d]) else {
                continue;
            };
            let Some((&policy_len, rest)) = rest.split_first() else {
                continue;
            };
            let Some(rest) =
                rest.get(usize::try_from(policy_len).unwrap_or(usize::MAX)..)
            else {
                continue;
            };
            let [1, 4, e, f, g, h] = rest else { continue };
            let Some(next_hop) = ipv4(&[*e, *f, *g, *h]) else {
                continue;
            };
            if next_hop.is_unspecified() {
                continue;
            }
            let route = Route {
                destination,
                prefix: u8::try_from(*prefix).unwrap_or(32),
                next_hop,
                if_index: _row
                    .get(&7)
                    .and_then(Value::as_u64)
                    .and_then(|it| u32::try_from(it).ok()),
            };
            if !agent.routes.contains(&route) {
                agent.routes.push(route);
            }
        }
        Ok(agent)
    }

    /// The identity that joins answers from several addresses of one device.
    pub fn key(&self) -> String {
        if let Some(chassis) = &self.lldp.chassis_id {
            return format!("lldp:{chassis}");
        }
        if let Some(bridge) = &self.bridge_address {
            return format!("bridge:{bridge}");
        }
        match (&self.system.name, &self.system.object_id) {
            (Some(name), Some(object)) => format!("sys:{name}:{object}"),
            _ => format!("ip:{}", self.address),
        }
    }

    /// Every IPv4 address the walk shows this device can be reached at.
    pub fn reachable(&self) -> Vec<Ipv4Addr> {
        let mut out = Vec::new();
        for address in self
            .addresses
            .iter()
            .map(|it| it.address)
            .chain(self.neighbours_ip.iter().map(|it| it.address))
            .chain(
                self.neighbours_lldp
                    .iter()
                    .flat_map(|it| it.management.iter().copied()),
            )
            .chain(self.routes.iter().map(|it| it.next_hop))
        {
            if !out.contains(&address) {
                out.push(address);
            }
        }
        out
    }
}

fn sysfs_len(len: usize) -> u64 {
    crate::sysfs::len_u64(len)
}
