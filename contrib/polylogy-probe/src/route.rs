//! Network paths from this machine to every cluster endpoint and node.
//!
//! For each target address `ip -j route get` names the egress interface and
//! the gateway, `traceroute -n` (or `tracepath -n`) names the L3 hops, and
//! `ip -j neigh` names the MACs of the gateway and of on-link targets. The
//! fragment runs from the switch port across the cable of the egress
//! interface (the egress interface itself while that cable stays unseen) to
//! the gateway router, through the further hops as `Router` vertices joined
//! by `route` edges, through an `Internet` region for every run of public
//! or silent hops, to the target: a Kubernetes node or the vertex answering
//! a cluster API address. Every `route` edge is dotted; a MAC the neighbour
//! table holds for a router or a node becomes the interface that router or node
//! exposes (solid for a router, which the address itself names; dotted for
//! a node, whose address comes from the cluster API), so a switch
//! forwarding table that holds the same MAC on a port the graph knows joins
//! the path to the physical walk, and
//! [`polylogy_graph::Graph::confirm_routes`] draws the hop solid.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::{net::Ipv4Addr, time::Duration};

use polylogy_graph::{
    Edge, EdgeBody, EdgeKind, Graph, Line, Vertex, id,
    vertex::{Body, Internet, NetInterface, Router},
};
use serde::{Deserialize, Serialize};

use crate::{
    consts::net::NET,
    kube::{Reading, url_host},
    net::{self, Network},
    tool::{Exit, Job, Tools},
};

/// The `paths` object of the polylogy config.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Config {
    /// The TTL bound of a trace past the gateway.
    pub max_hops: u32,
    /// The TTL bound of a trace to an on-link target.
    pub on_link_hops: u32,
    /// Traces running at once.
    pub concurrency: usize,
    /// The deadline of one trace.
    pub secs: u64,
    /// Whether every node address is a target besides the API endpoints.
    pub nodes: bool,
    /// Further target addresses or host names.
    pub targets: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_hops: 16,
            on_link_hops: 2,
            concurrency: 32,
            secs: 40,
            nodes: true,
            targets: Vec::new(),
        }
    }
}

/// One hop a trace reports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceHop {
    pub ttl: u32,
    /// The address that answered; `None` for a silent hop.
    pub address: Option<Ipv4Addr>,
    pub rtt_us: Option<u64>,
}

/// One target with its route and trace.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Trace {
    pub address: Option<Ipv4Addr>,
    /// The vertex the path ends at.
    pub vertex: String,
    pub device: Option<String>,
    pub source: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub hops: Vec<TraceHop>,
    pub reached: bool,
    /// Why the route or the trace answered nothing.
    pub error: Option<String>,
}

/// One target before its route and trace.
#[derive(Clone, Debug)]
struct Target {
    address: Ipv4Addr,
    vertex: String,
    /// A router vertex standing for an API address outside every node, with
    /// the host name it answers.
    endpoint_name: Option<String>,
    /// The clusters whose API answers on this address, with their URLs.
    endpoints: Vec<(String, String)>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RouteGet {
    dev: Option<String>,
    gateway: Option<String>,
    prefsrc: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Neigh {
    dst: String,
    lladdr: Option<String>,
}

/// Parses `traceroute -n` or `tracepath -n` output: the first answer of
/// each TTL, `!H`-style answers from this machine counted silent.
pub fn parse_trace(
    text: &str,
    target: Ipv4Addr,
    locals: &[Ipv4Addr],
) -> (Vec<TraceHop>, bool) {
    let mut hops: BTreeMap<u32, TraceHop> = BTreeMap::new();
    let mut reached = false;
    for line in text.lines() {
        let line = line.trim();
        let Some((head, rest)) =
            line.split_once(|char: char| char == ':' || char.is_whitespace())
        else {
            continue;
        };
        let Ok(ttl) = head.trim_end_matches(':').parse::<u32>() else {
            continue;
        };
        let words: Vec<&str> = rest.split_whitespace().collect();
        let address =
            words.first().and_then(|word| word.parse::<Ipv4Addr>().ok());
        let rtt_us = words.iter().enumerate().find_map(|(index, word)| {
            match word.strip_suffix("ms") {
                Some(number) if !number.is_empty() => micros(number),
                _ if words.get(index + 1) == Some(&"ms") => micros(word),
                _ => None,
            }
        });
        let address = address.filter(|address| !locals.contains(address));
        if address == Some(target) {
            reached = true;
        }
        let entry = hops.entry(ttl).or_insert(TraceHop {
            ttl,
            address: None,
            rtt_us: None,
        });
        if entry.address.is_none() && address.is_some() {
            entry.address = address;
            entry.rtt_us = rtt_us;
        }
    }
    (hops.into_values().collect(), reached)
}

/// Microseconds of a millisecond reading such as `0.139`.
fn micros(text: &str) -> Option<u64> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let whole: u64 = whole.parse().ok()?;
    let mut digits: String = fraction.chars().take(3).collect();
    while digits.len() < 3 {
        digits.push('0');
    }
    whole.checked_mul(1000)?.checked_add(digits.parse().ok()?)
}

/// Whether an address sits in a private, shared or link-local range.
fn private(address: Ipv4Addr) -> bool {
    let [first, second, ..] = address.octets();
    address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || (first == 100 && (64..128).contains(&second))
}

/// The route for one address from the routing table, longest prefix first.
fn table_route(
    network: &Network,
    address: Ipv4Addr,
) -> Option<(String, Option<Ipv4Addr>)> {
    network
        .routes
        .iter()
        .filter(|route| net::contains(route.destination, route.prefix, address))
        .max_by_key(|route| route.prefix)
        .map(|route| (route.interface.clone(), route.gateway))
}

fn targets(
    readings: &[Reading],
    config: &Config,
    extra: &[(Ipv4Addr, String)],
) -> Vec<Target> {
    let mut by_address: BTreeMap<Ipv4Addr, Target> = BTreeMap::new();
    for reading in readings {
        for (vertex, addresses) in &reading.nodes {
            for address in addresses {
                let entry =
                    by_address.entry(*address).or_insert_with(|| Target {
                        address: *address,
                        vertex: vertex.clone(),
                        endpoint_name: None,
                        endpoints: Vec::new(),
                    });
                entry.vertex.clone_from(vertex);
            }
        }
    }
    if !config.nodes {
        by_address.clear();
    }
    let node_vertex = |address: Ipv4Addr| -> Option<String> {
        readings
            .iter()
            .flat_map(|reading| reading.nodes.iter())
            .find(|(_, addresses)| addresses.contains(&address))
            .map(|(vertex, _)| vertex.clone())
    };
    for reading in readings {
        let Some(server) = &reading.server else {
            continue;
        };
        for address in &reading.endpoint_addresses {
            let vertex = node_vertex(*address);
            let entry = by_address.entry(*address).or_insert_with(|| Target {
                address: *address,
                vertex: vertex
                    .clone()
                    .unwrap_or_else(|| id::router(&address.to_string())),
                endpoint_name: None,
                endpoints: Vec::new(),
            });
            if vertex.is_none() {
                entry.endpoint_name = Some(url_host(server).to_string());
            }
            entry
                .endpoints
                .push((reading.cluster.clone(), server.clone()));
        }
    }
    for (address, name) in extra {
        by_address.entry(*address).or_insert_with(|| Target {
            address: *address,
            vertex: id::router(&address.to_string()),
            endpoint_name: Some(name.clone()),
            endpoints: Vec::new(),
        });
    }
    by_address.into_values().collect()
}

fn mac_of(
    neighbours: &BTreeMap<Ipv4Addr, String>,
    address: Ipv4Addr,
) -> Option<String> {
    neighbours
        .get(&address)
        .map(|mac| id::normalize_mac(mac))
        .filter(|mac| mac.len() == 17 && mac != "00:00:00:00:00:00")
}

/// The interface vertex a MAC stands for, as a forwarding table names it,
/// exposed by `owner` with `line`.
fn mac_interface(
    graph: &mut Graph,
    owner: &str,
    mac: &str,
    address: Ipv4Addr,
    line: Line,
) {
    let vertex = format!("if:mac:{mac}");
    graph.upsert(
        Vertex::new(
            vertex.clone(),
            Body::NetInterface(NetInterface {
                name: mac.to_string(),
                mac: Some(mac.to_string()),
                addresses: alloc::vec![address.to_string()],
                ..NetInterface::default()
            }),
        )
        .alias(id::mac_alias(mac))
        .alias(id::address_alias(&address.to_string())),
    );
    graph.connect(Edge::with_line(
        owner.to_string(),
        vertex,
        line,
        EdgeBody::Exposes,
    ));
}

fn router(
    graph: &mut Graph,
    address: Ipv4Addr,
    name: Option<String>,
    neighbours: &BTreeMap<Ipv4Addr, String>,
) -> String {
    let vertex = id::router(&address.to_string());
    let mac = mac_of(neighbours, address);
    graph.upsert(
        Vertex::new(
            vertex.clone(),
            Body::Router(Router {
                address: address.to_string(),
                name,
                mac: mac.clone(),
            }),
        )
        .alias(id::address_alias(&address.to_string())),
    );
    if let Some(mac) = mac {
        mac_interface(graph, &vertex, &mac, address, Line::Solid);
    }
    vertex
}

fn route_edge(
    graph: &mut Graph,
    from: &str,
    to: &str,
    hop: u32,
    rtt_us: Option<u64>,
) {
    graph.connect(Edge::new(
        from.to_string(),
        to.to_string(),
        EdgeBody::Route { hop, rtt_us },
    ));
}

/// One run of public or silent hops.
#[derive(Default)]
struct Region {
    first: u32,
    addresses: Vec<String>,
    silent: u32,
    rtt_us: Option<u64>,
}

fn flush(
    graph: &mut Graph,
    region: &mut Option<Region>,
    from: &mut (String, String),
    next: &str,
) {
    let Some(run) = region.take() else { return };
    let name = format!("{}~{next}", from.1);
    let vertex = id::internet(&name);
    let last = run.first
        + u32::try_from(run.addresses.len()).unwrap_or(0)
        + run.silent;
    graph.upsert(Vertex::new(
        vertex.clone(),
        Body::Internet(Internet {
            region: name,
            description: Some(format!(
                "hops {}..{}",
                run.first,
                last.saturating_sub(1).max(run.first)
            )),
            addresses: run.addresses,
            silent: run.silent,
        }),
    ));
    route_edge(graph, &from.0, &vertex, run.first, run.rtt_us);
    from.0 = vertex;
}

/// Lays one trace into the fragment.
fn lay(
    graph: &mut Graph,
    start: String,
    target: &Target,
    trace: &Trace,
    neighbours: &BTreeMap<Ipv4Addr, String>,
) {
    let source = trace
        .source
        .map_or_else(|| String::from("local"), |source| source.to_string());
    // (vertex, address text) of the last station.
    let mut at = (start, source);
    let target_text = target.address.to_string();
    if let Some(name) = &target.endpoint_name {
        router(graph, target.address, Some(name.clone()), neighbours);
    } else if let Some(mac) = mac_of(neighbours, target.address) {
        mac_interface(
            graph,
            &target.vertex,
            &mac,
            target.address,
            Line::Dotted,
        );
    }
    for (cluster, url) in &target.endpoints {
        graph.connect(Edge::new(
            cluster.clone(),
            target.vertex.clone(),
            EdgeBody::Endpoint {
                url: Some(url.clone()),
            },
        ));
    }
    let mut hops = trace.hops.iter().peekable();
    if let Some(gateway) = trace.gateway {
        let vertex = router(graph, gateway, None, neighbours);
        let first = hops.next_if(|hop| hop.ttl <= 1);
        if let Some(answer) = first.and_then(|hop| hop.address)
            && answer != gateway
            && let Some(known) =
                graph.vertices.iter_mut().find(|known| known.id == vertex)
        {
            let alias = id::address_alias(&answer.to_string());
            if !known.aliases.contains(&alias) {
                known.aliases.push(alias);
            }
        }
        route_edge(graph, &at.0, &vertex, 1, first.and_then(|hop| hop.rtt_us));
        at = (vertex, gateway.to_string());
    } else if trace.hops.iter().all(|hop| hop.address.is_none()) {
        route_edge(graph, &at.0, &target.vertex, 1, None);
        return;
    }
    let mut region: Option<Region> = None;
    let mut final_ttl: u32 = u32::from(trace.gateway.is_some());
    for hop in hops {
        final_ttl = hop.ttl;
        match hop.address {
            Some(address) if address == target.address => {
                flush(graph, &mut region, &mut at, &target_text);
                route_edge(graph, &at.0, &target.vertex, hop.ttl, hop.rtt_us);
                return;
            }
            Some(address) if private(address) => {
                let text = address.to_string();
                flush(graph, &mut region, &mut at, &text);
                let vertex = router(graph, address, None, neighbours);
                if vertex != at.0 {
                    route_edge(graph, &at.0, &vertex, hop.ttl, hop.rtt_us);
                }
                at = (vertex, text);
            }
            answered => {
                let run = region.get_or_insert_with(|| Region {
                    first: hop.ttl,
                    ..Region::default()
                });
                match answered {
                    Some(address) => {
                        run.addresses.push(address.to_string());
                        if run.rtt_us.is_none() {
                            run.rtt_us = hop.rtt_us;
                        }
                    }
                    None => run.silent += 1,
                }
            }
        }
    }
    if trace.gateway.is_some() && region.is_none() && !trace.reached {
        region = Some(Region {
            first: final_ttl + 1,
            silent: 1,
            ..Region::default()
        });
    }
    flush(graph, &mut region, &mut at, &target_text);
    route_edge(graph, &at.0, &target.vertex, final_ttl + 1, None);
}

/// The vertex a path leaves this machine by: the switch port at the far end
/// of the cable the egress interface (the active member of an
/// active-backup bond) runs on, when the graph holds that cable; the egress
/// interface otherwise; the machine for a target without a route.
async fn egress(
    known: &Graph,
    machine: &str,
    device: Option<&str>,
    net_dir: &str,
) -> String {
    let Some(device) = device else {
        return id::machine(machine);
    };
    let dir = crate::sysfs::join(net_dir, device);
    let active =
        crate::sysfs::text(&crate::sysfs::join(&dir, "bonding/active_slave"))
            .await
            .filter(|name| !name.is_empty());
    let physical =
        id::net_interface(machine, active.as_deref().unwrap_or(device));
    known
        .edges
        .iter()
        .filter(|edge| {
            edge.body.kind() == EdgeKind::NetLink && edge.line.is_solid()
        })
        .find_map(|edge| {
            let far = if edge.from == physical {
                &edge.to
            } else if edge.to == physical {
                &edge.from
            } else {
                return None;
            };
            known
                .vertices
                .iter()
                .any(|vertex| {
                    vertex.id == *far
                        && matches!(vertex.body, Body::SwitchPort(_))
                })
                .then(|| far.clone())
        })
        .unwrap_or(physical)
}

/// Ties the egress interfaces of this machine to the switch ports whose
/// forwarding tables hold their MAC: a `learned` edge from each such port
/// to the interface itself, so a path leaves this machine over the
/// observed port.
pub fn tie(
    graph: &mut Graph,
    machine: &str,
    network: &Network,
    devices: &[String],
) {
    let mut ties = Vec::new();
    for device in devices {
        let Some(interface) = network
            .interfaces
            .iter()
            .find(|interface| interface.name == *device)
        else {
            continue;
        };
        let Some(mac) = interface.address.as_deref().map(id::normalize_mac)
        else {
            continue;
        };
        let own = id::net_interface(machine, device);
        let stubs: Vec<&str> = graph
            .vertices
            .iter()
            .filter(|vertex| {
                vertex.id != own
                    && matches!(&vertex.body, Body::NetInterface(net)
                        if net.mac.as_deref().map(id::normalize_mac).as_deref() == Some(mac.as_str()))
            })
            .map(|vertex| vertex.id.as_str())
            .collect();
        for edge in &graph.edges {
            if edge.body.kind() == EdgeKind::Learned
                && stubs.contains(&edge.to.as_str())
            {
                ties.push(Edge::with_line(
                    edge.from.clone(),
                    own.clone(),
                    edge.line,
                    edge.body.clone(),
                ));
            }
        }
    }
    for edge in ties {
        graph.connect(edge);
    }
}

fn parse_routes(exits: &[Exit]) -> Vec<Option<RouteGet>> {
    exits
        .iter()
        .map(|exit| {
            ::serde_json::from_str::<Vec<RouteGet>>(&exit.stdout)
                .ok()
                .and_then(|mut routes| {
                    (!routes.is_empty()).then(|| routes.swap_remove(0))
                })
        })
        .collect()
}

async fn neighbours(
    tools: &Tools,
    network: &Network,
) -> BTreeMap<Ipv4Addr, String> {
    let exit = tools
        .run(
            Job::new("ip", &["-j", "neigh", "show"]),
            Duration::from_secs(10),
        )
        .await;
    let mut out: BTreeMap<Ipv4Addr, String> = network
        .neighbours
        .iter()
        .map(|neighbour| (neighbour.address, neighbour.mac.clone()))
        .collect();
    if let Ok(list) = ::serde_json::from_str::<Vec<Neigh>>(&exit.stdout) {
        for neigh in list {
            if let (Ok(address), Some(mac)) =
                (neigh.dst.parse::<Ipv4Addr>(), neigh.lladdr)
            {
                out.insert(address, mac);
            }
        }
    }
    out
}

/// Traces every target and answers the path fragment, the traces and the
/// egress interfaces the paths leave by; `known` (the graph so far) names
/// the cables the paths leave over.
pub async fn trace(
    config: &Config,
    tools: &Tools,
    machine: &str,
    network: &Network,
    readings: &[Reading],
    known: &Graph,
) -> (Graph, Vec<Trace>, Vec<String>) {
    let mut extra = Vec::new();
    for name in &config.targets {
        for address in crate::kube::resolve(name).await {
            extra.push((address, name.clone()));
        }
    }
    let targets = targets(readings, config, &extra);
    let locals: Vec<Ipv4Addr> = network
        .interfaces
        .iter()
        .flat_map(|interface| {
            interface.ipv4.iter().map(|(address, _)| *address)
        })
        .collect();
    let lookups: Vec<Job> = targets
        .iter()
        .map(|target| {
            let address = target.address.to_string();
            Job::new("ip", &["-j", "route", "get", address.as_str()])
        })
        .collect();
    let routes = parse_routes(
        &tools
            .run_all(lookups, config.concurrency, Duration::from_secs(10))
            .await,
    );
    let mut traces: Vec<Trace> = Vec::new();
    let mut jobs = Vec::new();
    for (target, route) in targets.iter().zip(routes) {
        let (device, gateway, source) = match route {
            Some(route) => (
                route.dev,
                route.gateway.and_then(|gateway| gateway.parse().ok()),
                route.prefsrc.and_then(|source| source.parse().ok()),
            ),
            None => match table_route(network, target.address) {
                Some((device, gateway)) => (Some(device), gateway, None),
                None => (None, None, None),
            },
        };
        let hops = if gateway.is_some() {
            config.max_hops
        } else {
            config.on_link_hops
        };
        let address = target.address.to_string();
        let bound = hops.max(1).to_string();
        jobs.push(Job::new(
            "traceroute",
            &[
                "-n",
                "-q",
                "1",
                "-w",
                "1",
                "-m",
                bound.as_str(),
                address.as_str(),
            ],
        ));
        traces.push(Trace {
            address: Some(target.address),
            vertex: target.vertex.clone(),
            device,
            source,
            gateway,
            ..Trace::default()
        });
    }
    let deadline = Duration::from_secs(config.secs.max(1));
    let mut exits = tools
        .run_all(jobs.clone(), config.concurrency, deadline)
        .await;
    if exits.iter().all(|exit| exit.code == -3) && !exits.is_empty() {
        let fallback: Vec<Job> = jobs
            .iter()
            .map(|job| {
                let mut args: Vec<&str> = alloc::vec!["-n"];
                args.extend(job.args.iter().skip(5).map(String::as_str));
                Job::new("tracepath", &args)
            })
            .collect();
        exits = tools.run_all(fallback, config.concurrency, deadline).await;
    }
    for ((trace, exit), target) in traces.iter_mut().zip(&exits).zip(&targets) {
        let (hops, reached) =
            parse_trace(&exit.stdout, target.address, &locals);
        trace.hops = hops;
        trace.reached = reached;
        if exit.code == -3 || (trace.hops.is_empty() && !exit.ok()) {
            trace.error = Some(exit.reason());
        }
    }
    let neighbours = neighbours(tools, network).await;
    let mut graph = Graph::default();
    let mut devices: Vec<String> = Vec::new();
    let mut starts: BTreeMap<Option<String>, String> = BTreeMap::new();
    let procfs = crate::sysfs::proc_root().await;
    let net_dir =
        crate::sysfs::join(&crate::sysfs::sys_root(&procfs).await, NET);
    for trace in &traces {
        if !starts.contains_key(&trace.device) {
            let start =
                egress(known, machine, trace.device.as_deref(), &net_dir).await;
            starts.insert(trace.device.clone(), start);
        }
        if let Some(device) = &trace.device
            && !devices.contains(device)
        {
            devices.push(device.clone());
        }
    }
    for (trace, target) in traces.iter().zip(&targets) {
        let start = starts
            .get(&trace.device)
            .cloned()
            .unwrap_or_else(|| id::machine(machine));
        lay(&mut graph, start, target, trace, &neighbours);
    }
    (graph, traces, devices)
}
