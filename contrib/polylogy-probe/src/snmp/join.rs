//! Joins a crawl into a graph fragment.
//!
//! An agent answering on one of this machine's addresses is this machine:
//! its LLDP neighbours become cables from this machine's interfaces. An
//! agent with a bridge address or a forwarding table is a switch: it becomes
//! a `NetSwitch` with one `SwitchPort` per interface, its LLDP neighbours
//! become cables and its learned MACs become `Learned` edges. A `Learned`
//! edge is solid on an edge port, one whose table holds that single station
//! and whose LLDP neighbour is a host or absent; a port holding several
//! stations or cabled to another switch (an uplink, a shared segment) places
//! the MAC somewhere behind it, and its edges are dotted. Any other
//! agent is a remote host whose LLDP neighbours become cables from its
//! interfaces. Interfaces seen only from the far end of a cable or a
//! forwarding table carry the MAC and `chassis/port` aliases that join them
//! with the fragment their own machine reports.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::net::Ipv4Addr;

use polylogy_graph::{
    Edge, EdgeBody, Graph, Line, Vertex, id,
    vertex::{Body, NetInterface, NetSwitch, SwitchPort},
};

use crate::{
    consts::snmp::join::{
        CAPABILITY_BRIDGE, CAPABILITY_ROUTER, PORT_MAC, PORT_NAME,
    },
    fragment,
    net::Network,
};

use super::{
    crawl::Crawl,
    mib::{Agent, Interface, LldpRemote},
};

fn edge(graph: &mut Graph, from: &str, to: &str, body: EdgeBody) {
    graph.connect(Edge::new(from.to_string(), to.to_string(), body));
}

/// Adds a vertex observed from afar unless a fuller one is known.
fn stub(graph: &mut Graph, vertex: Vertex) {
    match graph
        .vertices
        .iter_mut()
        .find(|known| known.id == vertex.id)
    {
        Some(known) => {
            for alias in vertex.aliases {
                if !known.aliases.contains(&alias) {
                    known.aliases.push(alias);
                }
            }
        }
        None => graph.vertices.push(vertex),
    }
}

/// The LLDP port id an agent advertises for one interface.
fn port_id(agent: &Agent, interface: &Interface) -> Option<String> {
    agent.lldp.ports.iter().find_map(|port| {
        let id = port.id.as_ref()?;
        let matches = match port.id_subtype {
            Some(PORT_MAC) => interface.mac.as_deref() == Some(id.as_str()),
            Some(PORT_NAME) => {
                interface.name.as_deref() == Some(id.as_str())
                    || interface.descr.as_deref() == Some(id.as_str())
            }
            _ => port.number == interface.index,
        };
        matches.then(|| id.clone())
    })
}

/// The interface behind one LLDP local port number.
fn local_interface(agent: &Agent, number: u32) -> Option<&Interface> {
    let port = agent.lldp.ports.iter().find(|port| port.number == number);
    if let Some(port) = port
        && let Some(id) = &port.id
    {
        let found =
            agent
                .interfaces
                .iter()
                .find(|interface| match port.id_subtype {
                    Some(PORT_MAC) => {
                        interface.mac.as_deref() == Some(id.as_str())
                    }
                    Some(PORT_NAME) => {
                        interface.name.as_deref() == Some(id.as_str())
                            || interface.descr.as_deref() == Some(id.as_str())
                    }
                    _ => false,
                });
        if found.is_some() {
            return found;
        }
    }
    agent
        .interfaces
        .iter()
        .find(|interface| interface.index == number)
}

fn is_switch(agent: &Agent) -> bool {
    agent.bridge_address.is_some() || !agent.fdb.is_empty()
}

fn chassis(agent: &Agent, key: &str) -> String {
    agent
        .lldp
        .chassis_id
        .clone()
        .or_else(|| agent.bridge_address.clone())
        .unwrap_or_else(|| key.to_string())
}

fn remote_is_switch(
    remote: &LldpRemote,
    switches: &BTreeMap<String, ()>,
) -> bool {
    if let Some(chassis) = &remote.chassis_id
        && switches.contains_key(chassis)
    {
        return true;
    }
    let enabled = remote
        .capabilities_enabled
        .as_deref()
        .and_then(|text| u8::from_str_radix(text.split(':').next()?, 16).ok())
        .unwrap_or(0);
    enabled & CAPABILITY_BRIDGE != 0 && enabled & CAPABILITY_ROUTER == 0
}

/// The interface vertex seen from the far end of a cable.
fn far_interface(remote: &LldpRemote) -> Option<Vertex> {
    let chassis = remote.chassis_id.as_ref()?;
    let port = remote.port_id.as_ref()?;
    let mut vertex = Vertex::new(
        format!("if:lldp:{chassis}/{port}"),
        Body::NetInterface(NetInterface {
            name: remote.port_descr.clone().unwrap_or_else(|| port.clone()),
            ..NetInterface::default()
        }),
    )
    .alias(id::chassis_alias(&format!("{chassis}/{port}")));
    if remote.port_subtype == Some(PORT_MAC) {
        vertex = vertex.alias(id::mac_alias(port));
    }
    Some(vertex)
}

/// The switch port seen from the far end of a cable.
fn far_port(graph: &mut Graph, remote: &LldpRemote) -> Option<String> {
    let chassis = remote.chassis_id.as_ref()?;
    let port = remote.port_id.as_ref()?;
    stub(
        graph,
        Vertex::new(
            id::switch(chassis),
            Body::NetSwitch(NetSwitch {
                chassis_id: chassis.clone(),
                name: remote.system_name.clone(),
                description: remote.system_descr.clone(),
                object_id: None,
                management: remote
                    .management
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            }),
        )
        .alias(id::chassis_alias(chassis)),
    );
    let vertex = id::switch_port(chassis, port);
    stub(
        graph,
        Vertex::new(
            vertex.clone(),
            Body::SwitchPort(SwitchPort {
                chassis_id: chassis.clone(),
                port_id: port.clone(),
                name: remote.port_descr.clone(),
                ..SwitchPort::default()
            }),
        )
        .alias(id::chassis_alias(&format!("{chassis}/{port}"))),
    );
    edge(graph, &id::switch(chassis), &vertex, EdgeBody::Contains);
    Some(vertex)
}

/// Builds the network fragment of one crawl run on this machine.
pub fn build(crawl: &Crawl, machine: &str, local: &Network) -> Graph {
    let mut graph = Graph::default();
    let local_addresses: Vec<Ipv4Addr> = local
        .interfaces
        .iter()
        .flat_map(|interface| {
            interface.ipv4.iter().map(|(address, _)| *address)
        })
        .collect();
    let mut switches = BTreeMap::new();
    for agent in crawl.agents.iter().filter(|agent| is_switch(agent)) {
        switches.insert(chassis(agent, &agent.key()), ());
    }

    for agent in &crawl.agents {
        let key = agent.key();
        let aliases = crawl.aliases.get(&key).cloned().unwrap_or_default();
        let is_local = aliases
            .iter()
            .chain(agent.addresses.iter().map(|address| &address.address))
            .any(|address| local_addresses.contains(address));
        let own_chassis = chassis(agent, &key);

        if is_switch(agent) && !is_local {
            // The switch, its ports, its cables and its forwarding table.
            let switch = id::switch(&own_chassis);
            let mut management: Vec<String> =
                aliases.iter().map(ToString::to_string).collect();
            for address in &agent.addresses {
                let text = address.address.to_string();
                if !address.address.is_loopback() && !management.contains(&text)
                {
                    management.push(text);
                }
            }
            let mut vertex = Vertex::new(
                switch.clone(),
                Body::NetSwitch(NetSwitch {
                    chassis_id: own_chassis.clone(),
                    name: agent.system.name.clone(),
                    description: agent.system.descr.clone(),
                    object_id: agent.system.object_id.clone(),
                    management,
                }),
            )
            .alias(id::chassis_alias(&own_chassis));
            if let Some(bridge) = &agent.bridge_address {
                vertex = vertex.alias(id::mac_alias(bridge));
            }
            graph.upsert(vertex);
            let mut port_of: BTreeMap<u32, String> = BTreeMap::new();
            for interface in &agent.interfaces {
                let Some(port) = port_id(agent, interface)
                    .or_else(|| interface.name.clone())
                    .or_else(|| interface.descr.clone())
                else {
                    continue;
                };
                let vertex = id::switch_port(&own_chassis, &port);
                port_of.insert(interface.index, vertex.clone());
                let pvid =
                    agent.pvids.iter().find_map(|(bridge_port, vlan)| {
                        agent
                            .fdb
                            .iter()
                            .any(|entry| {
                                entry.bridge_port == *bridge_port
                                    && entry.if_index == Some(interface.index)
                            })
                            .then_some(*vlan)
                    });
                graph.upsert(
                    Vertex::new(
                        vertex.clone(),
                        Body::SwitchPort(SwitchPort {
                            chassis_id: own_chassis.clone(),
                            port_id: port.clone(),
                            if_index: Some(interface.index),
                            name: interface
                                .name
                                .clone()
                                .or_else(|| interface.descr.clone()),
                            speed_mbps: interface.speed_mbps,
                            oper_up: interface.oper_up,
                            vlans: pvid.into_iter().collect(),
                        }),
                    )
                    .alias(id::chassis_alias(&format!("{own_chassis}/{port}"))),
                );
                edge(&mut graph, &switch, &vertex, EdgeBody::Contains);
            }
            // Ports cabled to another switch.
            let mut uplinks: BTreeSet<u32> = BTreeSet::new();
            for remote in &agent.neighbours_lldp {
                let Some(interface) = local_interface(agent, remote.local_port)
                else {
                    continue;
                };
                let Some(from) = port_of.get(&interface.index).cloned() else {
                    continue;
                };
                let speed_mbps = interface.speed_mbps;
                if remote_is_switch(remote, &switches) {
                    uplinks.insert(interface.index);
                    if let Some(to) = far_port(&mut graph, remote) {
                        edge(
                            &mut graph,
                            &from,
                            &to,
                            EdgeBody::NetLink { speed_mbps },
                        );
                    }
                } else if let Some(far) = far_interface(remote) {
                    let to = far.id.clone();
                    stub(&mut graph, far);
                    edge(
                        &mut graph,
                        &from,
                        &to,
                        EdgeBody::NetLink { speed_mbps },
                    );
                }
            }
            let learned = || {
                agent.fdb.iter().filter(|entry| {
                    entry.status.is_none_or(|status| status == 3)
                })
            };
            // The distinct stations each port's forwarding table holds.
            let mut stations: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
            for entry in learned() {
                if let Some(index) = entry.if_index {
                    stations
                        .entry(index)
                        .or_default()
                        .insert(id::normalize_mac(&entry.mac));
                }
            }
            for entry in learned() {
                let Some(index) = entry.if_index else {
                    continue;
                };
                let Some(from) = port_of.get(&index).cloned() else {
                    continue;
                };
                let line = if !uplinks.contains(&index)
                    && stations.get(&index).is_some_and(|macs| macs.len() == 1)
                {
                    Line::Solid
                } else {
                    Line::Dotted
                };
                let to = format!("if:mac:{}", id::normalize_mac(&entry.mac));
                stub(
                    &mut graph,
                    Vertex::new(
                        to.clone(),
                        Body::NetInterface(NetInterface {
                            name: entry.mac.clone(),
                            mac: Some(entry.mac.clone()),
                            ..NetInterface::default()
                        }),
                    )
                    .alias(id::mac_alias(&entry.mac)),
                );
                graph.connect(Edge::with_line(
                    from,
                    to,
                    line,
                    EdgeBody::Learned { vlan: entry.fdb },
                ));
            }
            continue;
        }

        // A host: this machine, or a remote one known only through SNMP.
        let interface_id = |interface: &Interface| -> String {
            match (is_local, &interface.name) {
                (true, Some(name))
                    if local.interfaces.iter().any(|it| it.name == *name) =>
                {
                    id::net_interface(machine, name)
                }
                _ => format!(
                    "if:snmp:{key}/{}",
                    interface
                        .name
                        .clone()
                        .or_else(|| interface.descr.clone())
                        .unwrap_or_else(|| interface.index.to_string())
                ),
            }
        };
        for interface in &agent.interfaces {
            let vertex = interface_id(interface);
            let port = port_id(agent, interface);
            let known = if is_local {
                local
                    .interfaces
                    .iter()
                    .find(|it| Some(&it.name) == interface.name.as_ref())
            } else {
                None
            };
            let mut built = match known {
                Some(local_interface) => {
                    fragment::interface_vertex(machine, local_interface, local)
                }
                None => {
                    let mut far = Vertex::new(
                        vertex.clone(),
                        Body::NetInterface(NetInterface {
                            name: interface
                                .name
                                .clone()
                                .or_else(|| interface.descr.clone())
                                .unwrap_or_default(),
                            if_index: Some(interface.index),
                            mac: interface.mac.clone(),
                            mtu: interface
                                .mtu
                                .and_then(|mtu| u32::try_from(mtu).ok()),
                            speed_mbps: interface.speed_mbps,
                            oper_state: interface.oper_up.map(|up| {
                                String::from(if up { "up" } else { "down" })
                            }),
                            ..NetInterface::default()
                        }),
                    );
                    if let Some(mac) = &interface.mac {
                        far = far.alias(id::mac_alias(mac));
                    }
                    far
                }
            };
            let Some(port) = port else {
                if is_local {
                    continue;
                }
                stub(&mut graph, built);
                continue;
            };
            built = built
                .alias(id::chassis_alias(&format!("{own_chassis}/{port}")));
            graph.upsert(built);
        }
        for remote in &agent.neighbours_lldp {
            let Some(interface) = local_interface(agent, remote.local_port)
            else {
                continue;
            };
            let from = interface_id(interface);
            let speed_mbps = interface.speed_mbps;
            if let Some(to) = far_port(&mut graph, remote) {
                edge(&mut graph, &from, &to, EdgeBody::NetLink { speed_mbps });
            }
        }
    }
    graph.normalize();
    graph
}
