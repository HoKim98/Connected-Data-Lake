//! The directed-edge efficiency model, the card-count range, the
//! ring-ordered group ranking and the offload efficiency.
//!
//! Every PCIe link carries traffic in both directions at once, so the model
//! keeps one load per tree edge and direction. A route between two vertices
//! climbs the domain tree to the vertex where the traffic turns and comes
//! back down; ACS request redirect on the ingress downstream port moves the
//! turn from the switch to the root complex. A ring collective sends the
//! same bytes from each card to its successor, so a ring order loads each
//! directed edge once per hop routed over it, and the step time is the
//! largest load over its bandwidth, capped by what calibration measured for
//! the turn class, plus the per-phase latency.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    vec,
    vec::Vec,
};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{error::bail, result::Result};

pub use crate::consts::model::NETWORK;
use crate::{
    class::AcceleratorClass,
    consts::model::{ORDER_EXHAUSTIVE, SUBSET_BUDGET, TLP_OVERHEAD_BYTES},
    edge::EdgeBody,
    graph::{Graph, View, redirects},
    lease::{Demand, KubeRef, PlacedDevice, Placement},
    path::Path,
    vertex::{Body, Kind, LinkState, PortRole, Vertex},
};

/// What one step of a work moves and computes.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Workload {
    /// Bytes each step reduces across the group (ring all-reduce).
    #[serde(default)]
    pub allreduce_bytes: u64,
    /// Bytes each step gathers across the group (ring all-gather).
    #[serde(default)]
    pub allgather_bytes: u64,
    /// Bytes each card reads from host memory per step.
    #[serde(default)]
    pub host_to_device_bytes: u64,
    /// Bytes each card writes to host memory per step.
    #[serde(default)]
    pub device_to_host_bytes: u64,
    /// Compute seconds per step on one card; k cards take a k-th each.
    #[serde(default)]
    pub compute_seconds: f64,
}

/// What a path class measured.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PathClass {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gbps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_us: Option<f64>,
    #[serde(default)]
    pub samples: u32,
}

/// Measured corrections to the link model (`<state>/calibration.json`).
///
/// Besides the turn classes, `classes` keys the plan's measurements:
/// `network`, `cxl` and `storage` (GB/s and latency of those tiers),
/// `launch_<form>` (the latency of setting up one group in a form) and
/// `form_<form>` (the latency each call adds in a form).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Calibration {
    /// Bytes of framing per TLP; absent means the PCIe 4-DW header framing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tlp_overhead_bytes: Option<u32>,
    /// Per turn class (`switch`, `root_complex`, `numa`, `machine`,
    /// `host_numa`, `host_machine`): measured GB/s and latency.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub classes: BTreeMap<String, PathClass>,
    /// Per directed edge (`<from>><to>`): measured GB/s.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub edges: BTreeMap<String, f64>,
    /// GB/s between a root complex and its NUMA node when no fabric edge
    /// names it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fabric_gbps: Option<f64>,
    /// GB/s between NUMA nodes (the socket interconnect).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_gbps: Option<f64>,
    /// Latency per tree hop when no class names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hop_latency_us: Option<f64>,
}

impl Calibration {
    /// Folds one measurement of a path class into the running mean.
    pub fn observe(
        &mut self,
        class: &str,
        bytes: u64,
        seconds: f64,
        latency_us: Option<f64>,
    ) {
        if seconds <= 0.0 {
            return;
        }
        let entry = self.classes.entry(String::from(class)).or_default();
        let gbps = to_f64(bytes) / seconds / 1e9;
        let samples = f64::from(entry.samples);
        entry.gbps =
            Some(entry.gbps.map_or(gbps, |mean| {
                (mean * samples + gbps) / (samples + 1.0)
            }));
        if let Some(latency) = latency_us {
            entry.latency_us = Some(entry.latency_us.map_or(latency, |mean| {
                (mean * samples + latency) / (samples + 1.0)
            }));
        }
        entry.samples = entry.samples.saturating_add(1);
    }

    #[inline]
    fn overhead(&self) -> u32 {
        self.tlp_overhead_bytes.unwrap_or(TLP_OVERHEAD_BYTES)
    }
}

/// A `u64` count as `f64`, exact up to 2^53.
pub fn to_f64(value: u64) -> f64 {
    let high = u32::try_from(value >> 32).unwrap_or(u32::MAX);
    let low = u32::try_from(value & 0xffff_ffff).unwrap_or(u32::MAX);
    f64::from(high) * 4_294_967_296.0 + f64::from(low)
}

/// The integer part of a non-negative `f64`, saturating at both ends.
pub fn from_f64(value: f64) -> u64 {
    if value.is_nan() || value < 1.0 {
        return 0;
    }
    if value >= 18_446_744_073_709_551_615.0 {
        return u64::MAX;
    }
    let bits = value.to_bits();
    let exponent = i64::try_from((bits >> 52) & 0x7ff).unwrap_or(0) - 1075;
    let mantissa = (bits & ((1_u64 << 52) - 1)) | (1_u64 << 52);
    let shift = u32::try_from(exponent.unsigned_abs()).unwrap_or(u32::MAX);
    if exponent >= 0 {
        mantissa.checked_shl(shift).unwrap_or(u64::MAX)
    } else {
        mantissa.checked_shr(shift).unwrap_or(0)
    }
}

fn count_f64(value: usize) -> f64 {
    to_f64(u64::try_from(value).unwrap_or(u64::MAX))
}

/// GB/s one PCIe link moves in one direction: lanes × transfer rate ×
/// encoding (8b/10b to 5 GT/s, 128b/130b to 32 GT/s, FLIT 242/256 above),
/// times payload over payload plus framing.
pub fn link_gbps(
    link: &LinkState,
    mps: Option<u32>,
    overhead: u32,
) -> Option<f64> {
    if link.speed_gts <= 0.0 || link.width == 0 {
        return None;
    }
    let encoding = if link.speed_gts <= 5.0 * 1.01 {
        8.0 / 10.0
    } else if link.speed_gts <= 32.0 * 1.01 {
        128.0 / 130.0
    } else {
        242.0 / 256.0
    };
    let payload = mps.map_or(1.0, |mps| {
        let mps = f64::from(mps);
        mps / (mps + f64::from(overhead))
    });
    Some(link.speed_gts * f64::from(link.width) / 8.0 * encoding * payload)
}

/// One traversal of the tree edge above `child`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Hop<'g> {
    pub child: &'g str,
    pub up: bool,
}

/// The way traffic takes from one vertex to another.
#[derive(Clone, Debug, Serialize)]
pub struct Route<'g> {
    pub from: &'g str,
    pub to: &'g str,
    /// Where the traffic turns back down.
    pub turn: &'g str,
    /// The turn class calibration keys by.
    pub class: String,
    pub hops: Vec<Hop<'g>>,
}

/// What one route moves: its rate, its latency and where it narrows.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Link {
    /// GB/s; `None` leaves the route unbounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gbps: Option<f64>,
    pub latency_seconds: f64,
    pub class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bottleneck: Option<String>,
}

impl Link {
    /// Seconds one transfer of `bytes` takes.
    pub fn seconds(&self, bytes: f64) -> f64 {
        if bytes <= 0.0 {
            return 0.0;
        }
        let wire = self
            .gbps
            .filter(|gbps| *gbps > 0.0)
            .map_or(0.0, |gbps| bytes / (gbps * 1e9));
        wire + self.latency_seconds
    }
}

impl<'g> View<'g> {
    /// The ACS-aware route from `a` to `b`. Between two machines the route
    /// takes class `network`: up the tree to the first machine, across the
    /// network, down from the second machine.
    pub fn route(
        &self,
        a: &str,
        b: &str,
        translated: bool,
    ) -> Option<Route<'g>> {
        let up_a = self.ancestors(a);
        let up_b = self.ancestors(b);
        let machines = (self.machine_of(a), self.machine_of(b));
        if let (Some(machine_a), Some(machine_b)) = machines
            && machine_a.id != machine_b.id
        {
            let at_a =
                up_a.iter().position(|vertex| *vertex == machine_a.id)?;
            let at_b =
                up_b.iter().position(|vertex| *vertex == machine_b.id)?;
            let mut hops = Vec::with_capacity(at_a + at_b);
            hops.extend(
                up_a[..at_a].iter().map(|&child| Hop { child, up: true }),
            );
            hops.extend(
                up_b[..at_b]
                    .iter()
                    .rev()
                    .map(|&child| Hop { child, up: false }),
            );
            return Some(Route {
                from: up_a.first().copied()?,
                to: up_b.first().copied()?,
                turn: self
                    .lca(&machine_a.id, &machine_b.id)
                    .unwrap_or(up_a[at_a]),
                class: String::from(NETWORK),
                hops,
            });
        }
        let above_b: BTreeSet<&str> = up_b.iter().copied().collect();
        let lca_at = up_a.iter().position(|vertex| above_b.contains(vertex))?;
        let lca = up_a[lca_at];
        let rc = || {
            up_a[lca_at..]
                .iter()
                .copied()
                .find(|id| {
                    self.vertex(id).is_some_and(|vertex| {
                        vertex.kind() == Kind::RootComplex
                    })
                })
                .unwrap_or(lca)
        };
        let turn = match self.vertex(lca).map(|vertex| &vertex.body) {
            Some(Body::PciPort(port)) => match port.role {
                PortRole::SwitchUpstream => {
                    let ingress = lca_at
                        .checked_sub(1)
                        .and_then(|at| self.vertex(up_a[at]));
                    if ingress.is_some_and(|port| redirects(port, translated)) {
                        rc()
                    } else {
                        lca
                    }
                }
                PortRole::Bridge | PortRole::PcieToPci => lca,
                PortRole::RootPort
                | PortRole::SwitchDownstream
                | PortRole::PciToPcie => rc(),
            },
            Some(Body::PciFunction(_)) => rc(),
            _ => lca,
        };
        let turn_a = up_a.iter().position(|vertex| *vertex == turn)?;
        let turn_b = up_b.iter().position(|vertex| *vertex == turn)?;
        let mut hops = Vec::with_capacity(turn_a + turn_b);
        hops.extend(
            up_a[..turn_a].iter().map(|&child| Hop { child, up: true }),
        );
        hops.extend(
            up_b[..turn_b]
                .iter()
                .rev()
                .map(|&child| Hop { child, up: false }),
        );
        let class = match self.vertex(turn).map(|vertex| vertex.kind()) {
            _ if a == b => Turn::Local,
            Some(Kind::PciPort) => Turn::Switch,
            Some(Kind::RootComplex) => Turn::RootComplex,
            Some(Kind::Numa) => Turn::Numa,
            Some(Kind::Machine) => Turn::Machine,
            _ => Turn::Other,
        };
        Some(Route {
            from: up_a.first().copied()?,
            to: up_b.first().copied()?,
            turn,
            class: String::from(class.name()),
            hops,
        })
    }

    /// The rate and latency of one route: the slowest hop, capped by what
    /// calibration measured for the route's class; a network route also
    /// takes the slowest interface along the network path between its
    /// machines, and the round trips that path measured.
    pub fn link(&self, route: &Route<'g>, calibration: &Calibration) -> Link {
        let mut gbps: Option<f64> = None;
        let mut bottleneck = None;
        for &hop in &route.hops {
            if let Some(rate) = self.hop_gbps(hop, calibration)
                && gbps.is_none_or(|known| rate < known)
            {
                gbps = Some(rate);
                bottleneck = Some(self.hop_name(hop));
            }
        }
        let class = calibration.classes.get(&route.class);
        let mut latency_us = class.and_then(|class| class.latency_us);
        if route.class == NETWORK
            && let (Some(a), Some(b)) =
                (self.machine_of(route.from), self.machine_of(route.to))
            && let Some(path) = self.path(&a.id, &b.id)
        {
            let (nic, rtt) = self.network_path(&path);
            if let Some(nic) = nic
                && gbps.is_none_or(|known| nic < known)
            {
                gbps = Some(nic);
                bottleneck = Some(format!("{}>{}", a.id, b.id));
            }
            if latency_us.is_none() && rtt > 0.0 {
                latency_us = Some(rtt);
            }
        }
        if let Some(cap) = class
            .and_then(|class| class.gbps)
            .filter(|gbps| *gbps > 0.0)
            && gbps.is_none_or(|known| cap < known)
        {
            gbps = Some(cap);
            bottleneck = Some(route.class.clone());
        }
        let latency_us = latency_us.unwrap_or_else(|| {
            calibration.hop_latency_us.unwrap_or(0.0)
                * count_f64(route.hops.len())
        });
        Link {
            gbps,
            latency_seconds: latency_us * 1e-6,
            class: route.class.clone(),
            bottleneck,
        }
    }

    /// The slowest interface (GB/s) along a network path and the sum of the
    /// round trips its hops measured (microseconds).
    fn network_path(&self, path: &Path) -> (Option<f64>, f64) {
        let mut gbps: Option<f64> = None;
        let mut rtt = 0.0_f64;
        for hop in &path.hops {
            if let Some(us) = hop.rtt_us {
                rtt += to_f64(us);
            }
            for id in [hop.from.as_str(), hop.to.as_str()] {
                let speed =
                    self.vertex(id).and_then(|vertex| match &vertex.body {
                        Body::NetInterface(interface) => interface.speed_mbps,
                        Body::SwitchPort(port) => port.speed_mbps,
                        _ => None,
                    });
                if let Some(mbps) = speed.filter(|mbps| *mbps > 0) {
                    let rate = to_f64(mbps) / 8000.0;
                    if gbps.is_none_or(|known| rate < known) {
                        gbps = Some(rate);
                    }
                }
            }
        }
        (gbps, rtt)
    }

    /// The links host memory reaches a device over: down (host to device)
    /// and up (device to host), each capped by the `host_<class>`
    /// calibration.
    pub fn host_links(
        &self,
        device: &str,
        host_numa: Option<u32>,
        calibration: &Calibration,
    ) -> Option<(Link, Link)> {
        let host = self.host_vertex(device, host_numa)?;
        let down = self.route(host, device, false)?;
        let up = self.route(device, host, false)?;
        let host_class = |mut route: Route<'g>| {
            route.class = format!("host_{}", route.class);
            route
        };
        Some((
            self.link(&host_class(down), calibration),
            self.link(&host_class(up), calibration),
        ))
    }

    /// `<from>><to>` of one hop, the key calibration names an edge by.
    pub fn hop_name(&self, hop: Hop<'g>) -> String {
        let parent = self.parent(hop.child).unwrap_or("");
        if hop.up {
            format!("{}>{parent}", hop.child)
        } else {
            format!("{parent}>{}", hop.child)
        }
    }

    /// GB/s one hop moves, or `None` where nothing bounds it.
    pub fn hop_gbps(
        &self,
        hop: Hop<'g>,
        calibration: &Calibration,
    ) -> Option<f64> {
        if let Some(&gbps) = calibration.edges.get(&self.hop_name(hop)) {
            return Some(gbps);
        }
        let edge = self.parent_edge(hop.child)?;
        let child = self.vertex(hop.child)?;
        let parent = self.vertex(&edge.from)?;
        match (&edge.body, parent.kind()) {
            (EdgeBody::PciLink { link }, _) => {
                let link =
                    link.as_ref().or_else(|| child.pci()?.link.as_ref())?;
                let mps = match (
                    child.pci().and_then(|pci| pci.mps),
                    parent.pci().and_then(|pci| pci.mps),
                ) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                link_gbps(link, mps, calibration.overhead())
            }
            (EdgeBody::Contains, Kind::Numa)
                if child.kind() == Kind::RootComplex =>
            {
                self.fabric_gbps(&parent.id, &child.id)
                    .or(calibration.fabric_gbps)
            }
            (EdgeBody::Contains, Kind::Machine)
                if child.kind() == Kind::Numa =>
            {
                self.fabric_gbps(&parent.id, &child.id)
                    .or(calibration.socket_gbps)
            }
            _ => None,
        }
    }

    fn fabric_gbps(&self, a: &str, b: &str) -> Option<f64> {
        self.outgoing(a)
            .chain(self.outgoing(b))
            .filter(|edge| {
                (edge.from == a && edge.to == b)
                    || (edge.from == b && edge.to == a)
            })
            .find_map(|edge| match edge.body {
                EdgeBody::Fabric { gbps } => gbps,
                _ => None,
            })
    }

    /// The host-memory vertex traffic of a device starts from: the NUMA node
    /// named, or the device's own node, or its root complex.
    pub fn host_vertex(
        &self,
        device: &str,
        host_numa: Option<u32>,
    ) -> Option<&'g str> {
        if let Some(node) = host_numa {
            let machine = self.machine_of(device)?;
            let numa = self
                .child_vertices(&machine.id)
                .find(|vertex| matches!(&vertex.body, Body::Numa(numa) if numa.node == node));
            if let Some(numa) = numa {
                return Some(numa.id.as_str());
            }
        }
        self.numa_of(device)
            .or_else(|| self.enclosing(device, Kind::RootComplex))
            .map(|vertex| vertex.id.as_str())
    }

    fn child_vertices<'v>(
        &'v self,
        id: &str,
    ) -> impl Iterator<Item = &'g crate::vertex::Vertex> + 'v {
        self.children(id)
            .to_vec()
            .into_iter()
            .filter_map(|child| self.vertex(child))
    }

    /// Pre-order positions of every vertex in the domain tree.
    pub fn dfs_order(&self) -> BTreeMap<&'g str, usize> {
        let mut order = BTreeMap::new();
        let mut stack: Vec<&'g str> = self.roots().into_iter().rev().collect();
        while let Some(id) = stack.pop() {
            if order.contains_key(id) {
                continue;
            }
            order.insert(id, order.len());
            let mut children: Vec<&'g str> = self.children(id).to_vec();
            children.sort();
            stack.extend(children.into_iter().rev());
        }
        order
    }
}

/// The score of one ring-ordered card set.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    /// Card vertex ids in ring order.
    pub devices: Vec<String>,
    /// Modelled seconds per step.
    pub seconds: f64,
    pub comm_seconds: f64,
    pub compute_seconds: f64,
    /// Compute part of the step (1 when nothing moves).
    pub efficiency: f64,
    /// The directed edge with the largest load over bandwidth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bottleneck: Option<String>,
    /// Ring hops per turn class.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub turns: BTreeMap<String, u32>,
    /// Tree hops the ring takes.
    pub hops: u32,
    pub root_complexes: u32,
    pub numa_nodes: u32,
}

/// The card-count range of one demand against the free cards.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize,
)]
pub struct KRange {
    /// The request, raised to the cards the footprint needs.
    pub k_min: u32,
    /// The limit, lowered to the free cards.
    pub k_max: u32,
    /// The granted count: the largest permitted count in the range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k: Option<u32>,
}

/// The elastic grant: `k = min(limit, free)`, granted when `k ≥ request`.
pub fn k_range(demand: &Demand, class: &AcceleratorClass, free: u32) -> KRange {
    let k_min = demand
        .request
        .max(class.cards_for(demand.footprint_bytes))
        .max(1);
    let limit = demand.limit.unwrap_or(k_min).max(demand.request);
    let k_max = limit.min(free);
    let k = (k_min..=k_max)
        .rev()
        .find(|k| demand.counts.is_empty() || demand.counts.contains(k));
    KRange { k_min, k_max, k }
}

struct Precomputed<'g> {
    devices: Vec<&'g str>,
    ring: Vec<Vec<Option<Route<'g>>>>,
    host: Vec<Option<Route<'g>>>,
    root_complex: Vec<Option<&'g str>>,
    numa: Vec<Option<&'g str>>,
    dfs: Vec<usize>,
}

/// Ranks ring-ordered sets of `k` cards out of `devices`, best first.
pub fn rank<'g>(
    view: &View<'g>,
    devices: &[&'g str],
    k: usize,
    demand: &Demand,
    calibration: &Calibration,
) -> Vec<Candidate> {
    if k == 0 || k > devices.len() {
        return Vec::new();
    }
    let dfs = view.dfs_order();
    let mut devices: Vec<&'g str> = devices.to_vec();
    devices.sort_by_key(|id| (dfs.get(id).copied().unwrap_or(usize::MAX), *id));
    let pre = Precomputed {
        ring: devices
            .iter()
            .map(|a| {
                devices
                    .iter()
                    .map(|b| view.route(a, b, demand.translated))
                    .collect()
            })
            .collect(),
        host: devices
            .iter()
            .map(|device| {
                let host = view.host_vertex(device, demand.host_numa)?;
                view.route(host, device, demand.translated)
            })
            .collect(),
        root_complex: devices
            .iter()
            .map(|device| {
                view.enclosing(device, Kind::RootComplex)
                    .map(|vertex| vertex.id.as_str())
            })
            .collect(),
        numa: devices
            .iter()
            .map(|device| view.numa_of(device).map(|vertex| vertex.id.as_str()))
            .collect(),
        dfs: devices
            .iter()
            .map(|id| dfs.get(id).copied().unwrap_or(usize::MAX))
            .collect(),
        devices,
    };
    let n = pre.devices.len();

    let mut scored: Vec<Candidate> = Vec::new();
    if binomial(n, k) <= SUBSET_BUDGET {
        let mut subset: Vec<usize> = (0..k).collect();
        loop {
            scored.push(best_order(view, &pre, &subset, demand, calibration));
            if !next_subset(&mut subset, n) {
                break;
            }
        }
    } else {
        let mut seen = BTreeSet::new();
        for seed in 0..n {
            let mut subset = vec![seed];
            while subset.len() < k {
                let next = (0..n)
                    .filter(|index| !subset.contains(index))
                    .map(|index| {
                        let mut grown = subset.clone();
                        grown.push(index);
                        grown.sort_by_key(|&at| pre.dfs[at]);
                        let score =
                            evaluate(view, &pre, &grown, demand, calibration);
                        (index, score)
                    })
                    .min_by(|a, b| compare(&a.1, &b.1));
                match next {
                    Some((index, _)) => subset.push(index),
                    None => break,
                }
            }
            subset.sort_unstable();
            if seen.insert(subset.clone()) {
                scored.push(best_order(
                    view,
                    &pre,
                    &subset,
                    demand,
                    calibration,
                ));
            }
        }
    }
    scored.sort_by(compare);
    scored
}

fn compare(a: &Candidate, b: &Candidate) -> core::cmp::Ordering {
    a.seconds
        .total_cmp(&b.seconds)
        .then(a.root_complexes.cmp(&b.root_complexes))
        .then(a.numa_nodes.cmp(&b.numa_nodes))
        .then(a.hops.cmp(&b.hops))
        .then_with(|| a.devices.cmp(&b.devices))
}

fn binomial(n: usize, k: usize) -> u64 {
    let k = k.min(n.saturating_sub(k));
    let mut value: u64 = 1;
    for step in 0..k {
        let numerator = u64::try_from(n - step).unwrap_or(u64::MAX);
        let denominator = u64::try_from(step + 1).unwrap_or(u64::MAX);
        value = value.saturating_mul(numerator) / denominator;
        if value > SUBSET_BUDGET {
            return value;
        }
    }
    value
}

fn next_subset(subset: &mut [usize], n: usize) -> bool {
    let k = subset.len();
    let mut at = k;
    while at > 0 {
        at -= 1;
        if subset[at] < n - k + at {
            subset[at] += 1;
            for next in at + 1..k {
                subset[next] = subset[next - 1] + 1;
            }
            return true;
        }
    }
    false
}

/// The best ring order of one subset (given in depth-first order).
fn best_order<'g>(
    view: &View<'g>,
    pre: &Precomputed<'g>,
    subset: &[usize],
    demand: &Demand,
    calibration: &Calibration,
) -> Candidate {
    let mut order: Vec<usize> = subset.to_vec();
    order.sort_by_key(|&at| pre.dfs[at]);
    let mut best = evaluate(view, pre, &order, demand, calibration);
    if order.len() > 3 && order.len() <= ORDER_EXHAUSTIVE {
        let mut rest: Vec<usize> = order[1..].to_vec();
        permute(&mut rest, 0, &mut |rest| {
            // A ring and its reverse load the same edges in mirror; keep one.
            if rest.first() > rest.last() {
                return;
            }
            let mut ring = Vec::with_capacity(order.len());
            ring.push(order[0]);
            ring.extend_from_slice(rest);
            let score = evaluate(view, pre, &ring, demand, calibration);
            if compare(&score, &best).is_lt() {
                best = score;
            }
        });
    }
    best
}

fn permute(items: &mut [usize], at: usize, visit: &mut dyn FnMut(&[usize])) {
    if at + 1 >= items.len() {
        visit(items);
        return;
    }
    for swap in at..items.len() {
        items.swap(at, swap);
        permute(items, at + 1, visit);
        items.swap(at, swap);
    }
}

/// The modelled step of one ring order.
fn evaluate<'g>(
    view: &View<'g>,
    pre: &Precomputed<'g>,
    order: &[usize],
    demand: &Demand,
    calibration: &Calibration,
) -> Candidate {
    let workload = &demand.workload;
    let k = order.len();
    let k_f = count_f64(k);
    let mut loads: Vec<(Hop<'g>, f64)> = Vec::new();
    let mut add = |hop: Hop<'g>, bytes: f64| {
        if bytes <= 0.0 {
            return;
        }
        match loads.iter_mut().find(|(known, _)| *known == hop) {
            Some((_, load)) => *load += bytes,
            None => loads.push((hop, bytes)),
        }
    };

    let mut turns: BTreeMap<String, u32> = BTreeMap::new();
    let mut hops = 0_u32;
    let mut cap_seconds = 0.0_f64;
    let mut latency_us = 0.0_f64;
    let ring_bytes = if k > 1 {
        (2.0 * to_f64(workload.allreduce_bytes)
            + to_f64(workload.allgather_bytes))
            * (k_f - 1.0)
            / k_f
    } else {
        0.0
    };
    let phases = if k > 1 {
        let mut phases = 0.0;
        if workload.allreduce_bytes > 0 {
            phases += 2.0 * (k_f - 1.0);
        }
        if workload.allgather_bytes > 0 {
            phases += k_f - 1.0;
        }
        phases
    } else {
        0.0
    };
    let route_latency = |route: &Route<'_>| {
        calibration
            .classes
            .get(&route.class)
            .and_then(|class| class.latency_us)
            .unwrap_or_else(|| {
                calibration.hop_latency_us.unwrap_or(0.0)
                    * count_f64(route.hops.len())
            })
    };
    let class_cap = |route: &Route<'_>, bytes: f64| {
        calibration
            .classes
            .get(&route.class)
            .and_then(|class| class.gbps)
            .filter(|gbps| *gbps > 0.0)
            .map_or(0.0, |gbps| bytes / (gbps * 1e9))
    };

    if k > 1 {
        for (index, &from) in order.iter().enumerate() {
            let to = order[(index + 1) % k];
            let Some(route) = &pre.ring[from][to] else {
                continue;
            };
            *turns.entry(route.class.clone()).or_default() += 1;
            hops = hops.saturating_add(
                u32::try_from(route.hops.len()).unwrap_or(u32::MAX),
            );
            for &hop in &route.hops {
                add(hop, ring_bytes);
            }
            cap_seconds = cap_seconds.max(class_cap(route, ring_bytes));
            latency_us = latency_us.max(route_latency(route));
        }
    }
    for &device in order {
        let Some(route) = &pre.host[device] else {
            continue;
        };
        let host_class = format!("host_{}", route.class);
        let h2d = to_f64(workload.host_to_device_bytes);
        let d2h = to_f64(workload.device_to_host_bytes);
        for &hop in &route.hops {
            add(hop, h2d);
            add(
                Hop {
                    child: hop.child,
                    up: !hop.up,
                },
                d2h,
            );
        }
        if let Some(gbps) = calibration
            .classes
            .get(&host_class)
            .and_then(|class| class.gbps)
            .filter(|gbps| *gbps > 0.0)
        {
            cap_seconds = cap_seconds.max((h2d + d2h) / (gbps * 1e9));
        }
    }

    let mut edge_seconds = 0.0_f64;
    let mut bottleneck = None;
    for (hop, load) in &loads {
        let Some(gbps) =
            view.hop_gbps(*hop, calibration).filter(|gbps| *gbps > 0.0)
        else {
            continue;
        };
        let seconds = load / (gbps * 1e9);
        if seconds > edge_seconds {
            edge_seconds = seconds;
            bottleneck = Some(view.hop_name(*hop));
        }
    }
    let comm_seconds =
        edge_seconds.max(cap_seconds) + phases * latency_us * 1e-6;
    let compute_seconds = workload.compute_seconds / k_f;
    let seconds = compute_seconds + comm_seconds;
    let efficiency = if seconds > 0.0 {
        compute_seconds / seconds
    } else {
        1.0
    };
    let distinct = |of: &[Option<&str>]| {
        let set: BTreeSet<&str> =
            order.iter().filter_map(|&at| of[at]).collect();
        u32::try_from(set.len()).unwrap_or(u32::MAX)
    };
    Candidate {
        devices: order
            .iter()
            .map(|&at| String::from(pre.devices[at]))
            .collect(),
        seconds,
        comm_seconds,
        compute_seconds,
        efficiency,
        bottleneck,
        turns,
        hops,
        root_complexes: distinct(&pre.root_complex),
        numa_nodes: distinct(&pre.numa),
    }
}

/// One ring-ordered card set as rates: what one collective of a call costs.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Ring {
    pub k: u32,
    /// Seconds per byte each card sends to its successor: the busiest
    /// directed edge, capped by what calibration measured for the turns.
    pub seconds_per_byte: f64,
    /// Latency of one phase: the slowest hop's route latency.
    pub phase_seconds: f64,
}

impl Ring {
    /// Seconds the collectives of one call take on the ring.
    pub fn seconds(&self, workload: &Workload) -> f64 {
        if self.k < 2 {
            return 0.0;
        }
        let k = f64::from(self.k);
        let bytes = (2.0 * to_f64(workload.allreduce_bytes)
            + to_f64(workload.allgather_bytes))
            * (k - 1.0)
            / k;
        let mut phases = 0.0;
        if workload.allreduce_bytes > 0 {
            phases += 2.0 * (k - 1.0);
        }
        if workload.allgather_bytes > 0 {
            phases += k - 1.0;
        }
        bytes * self.seconds_per_byte + phases * self.phase_seconds
    }
}

/// The rates of one ring order (`devices` in ring order).
pub fn ring(
    view: &View<'_>,
    devices: &[&str],
    calibration: &Calibration,
    translated: bool,
) -> Ring {
    let k = devices.len();
    let mut loads: Vec<(Hop<'_>, f64)> = Vec::new();
    let mut cap = 0.0_f64;
    let mut latency_us = 0.0_f64;
    if k > 1 {
        for (index, from) in devices.iter().enumerate() {
            let to = devices[(index + 1) % k];
            let Some(route) = view.route(from, to, translated) else {
                continue;
            };
            for &hop in &route.hops {
                match loads.iter_mut().find(|(known, _)| *known == hop) {
                    Some((_, load)) => *load += 1.0,
                    None => loads.push((hop, 1.0)),
                }
            }
            let class = calibration.classes.get(&route.class);
            if let Some(gbps) = class
                .and_then(|class| class.gbps)
                .filter(|gbps| *gbps > 0.0)
            {
                cap = cap.max(1.0 / (gbps * 1e9));
            }
            let latency =
                class.and_then(|class| class.latency_us).unwrap_or_else(|| {
                    calibration.hop_latency_us.unwrap_or(0.0)
                        * count_f64(route.hops.len())
                });
            latency_us = latency_us.max(latency);
        }
    }
    let edge = loads
        .iter()
        .filter_map(|(hop, load)| {
            let gbps = view
                .hop_gbps(*hop, calibration)
                .filter(|gbps| *gbps > 0.0)?;
            Some(load / (gbps * 1e9))
        })
        .fold(0.0_f64, f64::max);
    Ring {
        k: u32::try_from(k).unwrap_or(u32::MAX),
        seconds_per_byte: edge.max(cap),
        phase_seconds: latency_us * 1e-6,
    }
}

/// The NUMA identity a device's locality names: its NUMA vertex, or the
/// node a Kubernetes device's attributes give on its node.
fn numa_key(view: &View<'_>, vertex: &Vertex) -> Option<String> {
    if let Body::KubeDevice(device) = &vertex.body {
        return device
            .numa_node
            .map(|node| format!("{}/{}/{node}", device.cluster, device.node));
    }
    view.numa_of(&vertex.id).map(|numa| numa.id.clone())
}

/// Whether a device passes the demand's selectors: the machine, the vertex
/// above it, the labels.
fn selected(view: &View<'_>, vertex: &Vertex, demand: &Demand) -> bool {
    if demand.exclude.contains(&vertex.id) {
        return false;
    }
    if let Some(wanted) = &demand.machine {
        let named = view
            .machine_of(&vertex.id)
            .is_some_and(|machine| machine.answers(wanted));
        if !named {
            return false;
        }
    }
    if let Some(selector) = &demand.on
        && !view.below(&vertex.id, selector)
    {
        return false;
    }
    demand.labels.iter().all(|(key, value)| {
        view.label_value(&vertex.id, key) == Some(value.as_str())
    })
}

/// Whether a ranked ring keeps every hop inside one PCIe switch.
fn direct(candidate: &Candidate) -> bool {
    candidate.devices.len() < 2
        || candidate
            .turns
            .keys()
            .all(|turn| turn == Turn::Switch.name())
}

/// One card of a placement with what the graph names about it.
pub(crate) fn placed_device(
    view: &View<'_>,
    machine: &str,
    id: &str,
    ordinal: usize,
) -> PlacedDevice {
    let vertex = view.vertex(id);
    let pci = vertex.and_then(Vertex::pci);
    let kube = vertex.and_then(|vertex| match &vertex.body {
        Body::KubeDevice(device) => Some(device),
        _ => None,
    });
    PlacedDevice {
        id: String::from(id),
        machine: String::from(machine),
        bdf: pci
            .map(|pci| pci.bdf.clone())
            .or_else(|| kube.and_then(|device| device.bdf.clone()))
            .unwrap_or_default(),
        ordinal: u32::try_from(ordinal).unwrap_or(u32::MAX),
        numa_node: pci
            .and_then(|pci| pci.numa_node)
            .or_else(|| kube.and_then(|device| device.numa_node)),
        iommu_group: pci.and_then(|pci| pci.iommu_group),
        kube: kube.map(|device| KubeRef {
            cluster: device.cluster.clone(),
            node: device.node.clone(),
            device: device.name.clone(),
            driver: device.driver.clone(),
            pool: device.pool.clone(),
            resource: device.resource.clone(),
        }),
    }
}

/// The placement of one demand: the machine and the ring-ordered cards.
///
/// Free cards of the class that pass the demand's selectors (machine,
/// `on`, labels, exclusions) group by machine, and by NUMA node for a
/// NUMA-local demand. Each group grants `k = min(limit, free)` within the
/// demand's permitted counts, a peer-direct demand stepping down to the
/// largest count with a ring that turns inside one switch at every hop;
/// the larger grant wins, and among equal grants the faster modelled step.
pub fn place(
    graph: &Graph,
    class: &AcceleratorClass,
    demand: &Demand,
    calibration: &Calibration,
) -> Result<Placement> {
    let view = View::new(graph);
    let mut groups: BTreeMap<(&str, String), Vec<&str>> = BTreeMap::new();
    let mut unlocated = 0_u32;
    for (vertex, free) in view.accelerators(class) {
        if !free || !selected(&view, vertex, demand) {
            continue;
        }
        let machine = view
            .machine_of(&vertex.id)
            .map_or("", |machine| machine.id.as_str());
        let numa = if demand.numa_local {
            let Some(numa) = numa_key(&view, vertex) else {
                unlocated += 1;
                continue;
            };
            numa
        } else {
            String::new()
        };
        groups.entry((machine, numa)).or_default().push(&vertex.id);
    }

    let mut best: Option<Placement> = None;
    let mut skipped = Vec::new();
    if unlocated > 0 {
        skipped
            .push(format!("{unlocated} free cards with an unnamed NUMA node"));
    }
    for ((machine, numa), devices) in groups {
        let free = u32::try_from(devices.len()).unwrap_or(u32::MAX);
        let range = k_range(demand, class, free);
        let group = if numa.is_empty() {
            String::from(machine)
        } else {
            format!("{machine} {numa}")
        };
        let Some(k) = range.k else {
            skipped.push(format!(
                "{group}: {free} free, k in {}..={}",
                range.k_min, range.k_max
            ));
            continue;
        };
        let granted = (range.k_min..=k).rev().find_map(|k| {
            if !(demand.counts.is_empty() || demand.counts.contains(&k)) {
                return None;
            }
            let mut ranked = rank(
                &view,
                &devices,
                usize::try_from(k).unwrap_or(usize::MAX),
                demand,
                calibration,
            );
            if demand.peer_direct {
                ranked.retain(direct);
            }
            (!ranked.is_empty()).then_some((k, ranked))
        });
        let Some((k, mut ranked)) = granted else {
            skipped.push(format!(
                "{group}: {free} free, every ring of {}..={k} cards leaves its switch at some hop",
                range.k_min
            ));
            continue;
        };
        let score = ranked.remove(0);
        let keep = demand
            .candidates
            .map_or(0, |count| usize::try_from(count).unwrap_or(usize::MAX));
        ranked.truncate(keep);
        let placed = score
            .devices
            .iter()
            .enumerate()
            .map(|(ordinal, id)| placed_device(&view, machine, id, ordinal))
            .collect();
        let placement = Placement {
            class: class.name.clone(),
            machine: String::from(machine),
            k,
            k_min: range.k_min,
            k_max: range.k_max,
            free,
            devices: placed,
            score,
            alternatives: ranked,
            form: demand.forms.first().copied().unwrap_or_default(),
        };
        let better = best.as_ref().is_none_or(|known| {
            placement.k > known.k
                || (placement.k == known.k
                    && placement.score.seconds < known.score.seconds)
        });
        if better {
            best = Some(placement);
        }
    }
    match best {
        Some(placement) => Ok(placement),
        None if skipped.is_empty() => bail!(
            ResourceBusy,
            "no free card of class {} for request {}",
            class.name,
            demand.request
        ),
        None => bail!(
            ResourceBusy,
            "class {} request {}: {}",
            class.name,
            demand.request,
            skipped.join("; ")
        ),
    }
}

/// One offload candidate: what the host and the device take for a call.
///
/// `bytes_in` is the upload this call starts: bytes the device lacks. Its
/// transfer and `refill_seconds` (the host time the device copy adds when
/// the host later rewrites those pages, such as write faults on protected
/// pages) form one charge that the `reuse` calls reading the uploaded bytes
/// share. `reuse` at or below 1 charges the whole upload to this call: the
/// exact cost of one-shot data.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Offload {
    pub host_seconds: f64,
    pub device_seconds: f64,
    #[serde(default)]
    pub bytes_in: u64,
    #[serde(default)]
    pub bytes_out: u64,
    #[serde(default)]
    pub launch_seconds: f64,
    #[serde(default)]
    pub reuse: f64,
    #[serde(default)]
    pub refill_seconds: f64,
}

/// The offload efficiency `E = host / (device + transfer + launch)`; a call
/// is admitted to the device when `E > 1`. The transfer is
/// `(upload + refill) / reuse + download + latency`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OffloadEstimate {
    pub device: String,
    pub host: String,
    pub transfer_seconds: f64,
    pub offload_seconds: f64,
    pub efficiency: f64,
    pub admit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bottleneck: Option<String>,
}

/// The offload efficiency of one device for one call.
pub fn offload_efficiency(
    view: &View<'_>,
    calibration: &Calibration,
    device: &str,
    host_numa: Option<u32>,
    offload: &Offload,
) -> Option<OffloadEstimate> {
    let host = view.host_vertex(device, host_numa)?;
    let route = view.route(host, device, false)?;
    let mut down: Option<(f64, String)> = None;
    let mut up: Option<(f64, String)> = None;
    for &hop in &route.hops {
        let back = Hop {
            child: hop.child,
            up: !hop.up,
        };
        for (hop, slot) in [(hop, &mut down), (back, &mut up)] {
            if let Some(gbps) = view.hop_gbps(hop, calibration)
                && slot.as_ref().is_none_or(|(known, _)| gbps < *known)
            {
                *slot = Some((gbps, view.hop_name(hop)));
            }
        }
    }
    let class = calibration.classes.get(&format!("host_{}", route.class));
    let cap = class.and_then(|class| class.gbps);
    let rate = |slot: &Option<(f64, String)>| {
        let model = slot.as_ref().map(|(gbps, _)| *gbps);
        match (model, cap) {
            (Some(model), Some(cap)) => Some(model.min(cap)),
            (model, cap) => model.or(cap),
        }
    };
    let seconds = |bytes: u64, gbps: Option<f64>| {
        gbps.filter(|gbps| *gbps > 0.0)
            .map_or(0.0, |gbps| to_f64(bytes) / (gbps * 1e9))
    };
    let latency =
        class.and_then(|class| class.latency_us).unwrap_or(0.0) * 1e-6;
    let shared = (seconds(offload.bytes_in, rate(&down))
        + offload.refill_seconds.max(0.0))
        / offload.reuse.max(1.0);
    let transfer_seconds =
        shared + seconds(offload.bytes_out, rate(&up)) + latency;
    let offload_seconds =
        offload.device_seconds + transfer_seconds + offload.launch_seconds;
    let efficiency = if offload_seconds > 0.0 {
        offload.host_seconds / offload_seconds
    } else {
        0.0
    };
    let bottleneck = match (&down, &up) {
        (Some((a, name_a)), Some((b, name_b))) => Some(if a <= b {
            name_a.clone()
        } else {
            name_b.clone()
        }),
        (Some((_, name)), None) | (None, Some((_, name))) => Some(name.clone()),
        (None, None) => None,
    };
    Some(OffloadEstimate {
        device: String::from(device),
        host: String::from(host),
        transfer_seconds,
        offload_seconds,
        efficiency,
        admit: efficiency > 1.0,
        bottleneck,
    })
}

/// Whether two vertices meet inside one switch (ACS lets the turn stay
/// there).
pub fn direct_peers(
    view: &View<'_>,
    a: &str,
    b: &str,
    translated: bool,
) -> bool {
    view.route(a, b, translated)
        .is_some_and(|route| route.class == Turn::Switch.name())
}

/// The class of the vertex where a route turns, the key its calibration
/// measures by.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Turn {
    Local,
    Switch,
    RootComplex,
    Numa,
    Machine,
    Other,
}

impl Turn {
    /// The text of the class.
    const fn name(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Switch => "switch",
            Self::RootComplex => "root_complex",
            Self::Numa => "numa",
            Self::Machine => "machine",
            Self::Other => "other",
        }
    }
}
