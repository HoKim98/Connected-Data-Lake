//! Breadth-first discovery of every SNMP agent in scope.
//!
//! The first frontier holds the configured seeds, this machine's addresses,
//! its gateways and its resolved neighbours. Each address answers an identity
//! GET (sysObjectID, sysName, LLDP chassis id, bridge address) under the
//! first community that works; addresses sharing an identity form one device,
//! and each device gets one full walk. The addresses, neighbours, LLDP
//! management addresses and next hops that walk reports form the next
//! frontier.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{futures::future::join_all, result::Result};

use crate::{
    consts::snmp::crawl::{
        BRIDGE_ADDRESS, LLDP_LOC_CHASSIS_ID, SYS_NAME, SYS_OBJECT_ID,
    },
    net::{self, Network},
};

use super::{
    ber::{Oid, Value},
    client::{Options, Session, Stats},
    mib::{self, Agent},
};

/// One IPv4 prefix in CIDR text.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl Scope {
    /// Parses `a.b.c.d/n`, or a bare address as `/32`.
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = text.split_once('/').unwrap_or((text, "32"));
        Some(Self {
            network: address.trim().parse().ok()?,
            prefix: prefix.trim().parse().ok().filter(|it| *it <= 32)?,
        })
    }

    pub fn contains(&self, address: Ipv4Addr) -> bool {
        net::contains(self.network, self.prefix, address)
    }
}

/// What the crawl reads from the polylogy configuration's `snmp` object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Addresses the first frontier starts from.
    pub seeds: Vec<Ipv4Addr>,
    /// Communities tried in order.
    pub communities: Vec<String>,
    /// CIDR prefixes the crawl stays in; empty means the prefixes of this
    /// machine's interfaces.
    pub scopes: Vec<String>,
    /// UDP port of the agents.
    pub port: u16,
    /// Timing of the identity GET.
    pub probe: Options,
    /// Timing and size of the walks.
    pub walk: Options,
    /// Agents probed or walked at the same time.
    pub concurrency: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            seeds: Vec::new(),
            communities: alloc::vec![String::from("public")],
            scopes: Vec::new(),
            port: 161,
            probe: Options {
                timeout_ms: 300,
                retries: 1,
                max_repetitions: 1,
            },
            walk: Options::default(),
            concurrency: 64,
        }
    }
}

/// One address that answered nothing under any community.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Silent {
    pub address: Ipv4Addr,
    pub reason: String,
}

/// Everything one crawl finds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Crawl {
    pub scopes: Vec<Scope>,
    pub agents: Vec<Agent>,
    /// Addresses of each device, by device key.
    pub aliases: BTreeMap<String, Vec<Ipv4Addr>>,
    pub silent: Vec<Silent>,
    pub stats: Stats,
    pub rounds: u32,
}

/// The device key an identity GET answers, matching [`Agent::key`].
fn key(address: Ipv4Addr, bindings: &[(Oid, Value)]) -> String {
    let find = |arcs: &[u32]| {
        bindings
            .iter()
            .find(|(name, value)| name.0 == arcs && !value.is_exception())
            .map(|(_, value)| value)
    };
    if let Some(chassis) = find(LLDP_LOC_CHASSIS_ID).and_then(mib::id_text) {
        return format!("lldp:{chassis}");
    }
    if let Some(bridge) = find(BRIDGE_ADDRESS)
        .and_then(Value::as_bytes)
        .filter(|bytes| bytes.len() == 6)
    {
        return format!("bridge:{}", mib::mac(bridge));
    }
    let name = find(SYS_NAME).and_then(Value::as_text);
    let object = find(SYS_OBJECT_ID).and_then(|value| match value {
        Value::Oid(oid) => Some(oid.to_string()),
        _ => None,
    });
    match (name, object) {
        (Some(name), Some(object)) => format!("sys:{name}:{object}"),
        _ => format!("ip:{address}"),
    }
}

struct Contact {
    address: Ipv4Addr,
    community: String,
    key: String,
    stats: Stats,
}

/// Tries every community on one address with the identity GET.
async fn contact(
    config: &Config,
    address: Ipv4Addr,
) -> core::result::Result<Contact, (Silent, Stats)> {
    let agent = SocketAddr::V4(SocketAddrV4::new(address, config.port));
    let identity = [
        Oid::of(SYS_OBJECT_ID),
        Oid::of(SYS_NAME),
        Oid::of(LLDP_LOC_CHASSIS_ID),
        Oid::of(BRIDGE_ADDRESS),
    ];
    let mut stats = Stats::default();
    let mut reason = String::from("no community configured");
    for community in &config.communities {
        let mut session =
            match Session::open(agent, community, config.probe.clone()).await {
                Ok(session) => session,
                Err(error) => {
                    reason = format!("socket: {error}");
                    continue;
                }
            };
        let answer = session.get(&identity).await;
        add(&mut stats, &session.stats);
        if let Err(error) = session.close().await {
            ::wasm_direct_core::tracing::warn!(
                "failed to close an SNMP session: {error}"
            );
        }
        match answer {
            Ok(bindings) => {
                return Ok(Contact {
                    address,
                    community: community.clone(),
                    key: key(address, &bindings),
                    stats,
                });
            }
            Err(error) => reason = format!("{error}"),
        }
    }
    Err((Silent { address, reason }, stats))
}

async fn walk(config: &Config, contact: &Contact) -> (Result<Agent>, Stats) {
    let agent = SocketAddr::V4(SocketAddrV4::new(contact.address, config.port));
    match Session::open(agent, &contact.community, config.walk.clone()).await {
        Ok(mut session) => {
            let walked = Agent::walk(&mut session, contact.address).await;
            let stats = session.stats;
            if let Err(error) = session.close().await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to close an SNMP session: {error}"
                );
            }
            (walked, stats)
        }
        Err(error) => (Err(error), Stats::default()),
    }
}

fn add(total: &mut Stats, part: &Stats) {
    total.requests += part.requests;
    total.retransmits += part.retransmits;
    total.bytes_out += part.bytes_out;
    total.bytes_in += part.bytes_in;
}

/// The prefixes the crawl stays in.
pub fn scopes(config: &Config, local: &Network) -> Vec<Scope> {
    let mut out: Vec<Scope> = config
        .scopes
        .iter()
        .filter_map(|it| Scope::parse(it))
        .collect();
    if out.is_empty() {
        for interface in &local.interfaces {
            for (address, prefix) in &interface.ipv4 {
                let scope = Scope {
                    network: *address,
                    prefix: *prefix,
                };
                if !out.contains(&scope) {
                    out.push(scope);
                }
            }
        }
    }
    out
}

/// Runs the crawl.
pub async fn crawl(config: &Config, local: &Network) -> Crawl {
    let scopes = scopes(config, local);
    let in_scope = |address: &Ipv4Addr| {
        !address.is_unspecified()
            && !address.is_broadcast()
            && !address.is_multicast()
            && (address.is_loopback()
                || scopes.iter().any(|scope| scope.contains(*address)))
    };
    let mut frontier: Vec<Ipv4Addr> = Vec::new();
    let push = |frontier: &mut Vec<Ipv4Addr>, address: Ipv4Addr| {
        if !frontier.contains(&address) {
            frontier.push(address);
        }
    };
    for address in &config.seeds {
        push(&mut frontier, *address);
    }
    for interface in &local.interfaces {
        for (address, _) in &interface.ipv4 {
            push(&mut frontier, *address);
        }
    }
    for route in &local.routes {
        if let Some(gateway) = route.gateway {
            push(&mut frontier, gateway);
        }
    }
    for neighbour in &local.neighbours {
        push(&mut frontier, neighbour.address);
    }

    let mut crawl = Crawl {
        scopes: scopes.clone(),
        ..Crawl::default()
    };
    let mut visited = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let width = config.concurrency.max(1);
    while !frontier.is_empty() {
        crawl.rounds += 1;
        let round: Vec<Ipv4Addr> = frontier
            .drain(..)
            .filter(|address| {
                (config.seeds.contains(address) || in_scope(address))
                    && visited.insert(*address)
            })
            .collect();
        let mut contacts = Vec::new();
        for chunk in round.chunks(width) {
            for answer in
                join_all(chunk.iter().map(|address| contact(config, *address)))
                    .await
            {
                match answer {
                    Ok(found) => {
                        add(&mut crawl.stats, &found.stats);
                        contacts.push(found);
                    }
                    Err((silent, stats)) => {
                        add(&mut crawl.stats, &stats);
                        crawl.silent.push(silent);
                    }
                }
            }
        }
        let mut fresh = Vec::new();
        for found in contacts {
            let list = crawl.aliases.entry(found.key.clone()).or_default();
            if !list.contains(&found.address) {
                list.push(found.address);
            }
            if keys.insert(found.key.clone()) {
                fresh.push(found);
            }
        }
        for chunk in fresh.chunks(width) {
            for (walked, stats) in
                join_all(chunk.iter().map(|found| walk(config, found))).await
            {
                add(&mut crawl.stats, &stats);
                let Ok(agent) = walked else { continue };
                for address in agent.reachable() {
                    if !visited.contains(&address) {
                        push(&mut frontier, address);
                    }
                }
                crawl.agents.push(agent);
            }
        }
    }
    crawl
}
