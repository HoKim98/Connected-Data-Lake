//! One polylogy node: the libraries composed over one configuration.
//!
//! - observation: [`Node::discover`], [`Node::status`] and [`Node::network`]
//!   through polylogy-probe;
//! - the cluster graph: this node's fragments merged with the graph of every
//!   peer gateway, each machine remembered with the peer that serves it;
//! - placement through polylogy-graph with the calibration on file;
//! - every hardware change through polylogy-control: leases, actions, VMs and
//!   launches, forwarded to the peer whose machine a placement names.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};

use polylogy_control::{
    Action, Ledger, Outcome, Report, Request, VmSpec, attr,
    cgroup::{self, Group},
    launch::{self, Launch, Started},
    ledger,
};
use polylogy_graph::{
    AcceleratorClass, Body, Calibration, Demand, Graph, KRange, Lease,
    Placement, Summary, View, k_range, place,
};
use polylogy_probe::{
    discover, fragment, net,
    snmp::{crawl, join},
    status::{self, Status},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_core::error::ErrorKind;

use crate::{Fault, Result, peers::Peer, settings::Settings};

/// Which graph a call reads.
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// This machine alone.
    Local,
    /// This machine and every peer.
    #[default]
    Cluster,
}

/// What the graph of one call holds.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct GraphQuery {
    pub scope: Scope,
    /// Adds the SNMP crawl fragment.
    pub network: bool,
    /// Reads VFIO groups by opening their devices.
    pub open_probe: bool,
}

/// This machine's observation with its availability.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Local {
    pub status: Status,
    pub graph: Graph,
}

/// One peer of a cluster read and what it answered.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerState {
    pub peer: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub machines: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

/// The merged graph and where each machine is served.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Cluster {
    pub graph: Graph,
    pub summary: Summary,
    /// Machine vertex id to the peer gateway serving it; this machine maps
    /// to an empty name.
    pub machines: BTreeMap<String, String>,
    pub peers: Vec<PeerState>,
}

/// A placement request.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PlaceRequest {
    pub demand: Demand,
    pub scope: Scope,
    /// Replaces the calibration on file.
    pub calibration: Option<Calibration>,
    /// Reads VFIO groups by opening their devices; absent opens them.
    pub open_probe: Option<bool>,
    /// Places over this graph in place of the observed one.
    pub graph: Option<Graph>,
}

/// The answer to a placement request.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlaceAnswer {
    pub range: KRange,
    pub free: Vec<String>,
    pub held: Vec<String>,
    pub placement: Placement,
    /// The peer serving the placed machine; empty for this machine.
    pub peer: String,
}

/// A lease request: the control request plus where to place it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LeaseRequest {
    #[serde(flatten)]
    pub request: Request,
    pub scope: Scope,
    pub calibration: Option<Calibration>,
}

/// One calibration sample of a path class.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Sample {
    pub class: String,
    pub bytes: u64,
    pub seconds: f64,
    pub latency_us: Option<f64>,
}

/// A calibration request: samples, measured edges and the global terms, and
/// tools whose standard output carries one sample per line.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CalibrateRequest {
    /// Starts from an empty calibration.
    pub reset: bool,
    pub samples: Vec<Sample>,
    pub edges: BTreeMap<String, f64>,
    pub tlp_overhead_bytes: Option<u32>,
    pub fabric_gbps: Option<f64>,
    pub socket_gbps: Option<f64>,
    pub hop_latency_us: Option<f64>,
    pub measure: Vec<Measure>,
}

/// One measuring tool.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Measure {
    pub tool: String,
    pub args: Vec<String>,
}

/// A VM request: start with a spec, or stop.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct VmRequest {
    pub lease: String,
    pub spec: Option<VmSpec>,
    pub stop: bool,
}

/// A launch request, on this machine or on the machine a peer serves.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkRequest {
    #[serde(flatten)]
    pub launch: Launch,
    /// The machine (vertex id or machine-id) the launch runs on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

/// One launch on file with whether its cgroup still holds processes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Work {
    pub started: Started,
    pub procs: Vec<u32>,
}

/// One node: its configuration and the libraries over it.
pub struct Node {
    pub settings: Settings,
    /// Classes a request names, each in place of the class on file with its
    /// name.
    pub extra_classes: Vec<AcceleratorClass>,
}

fn not_found(what: String) -> Fault {
    Fault::new(ErrorKind::NotFound, what)
}

/// Whether a machine name (vertex id or machine-id) names this vertex.
fn names_machine(name: &str, vertex_id: &str) -> bool {
    name == vertex_id || polylogy_graph::id::machine(name) == vertex_id
}

impl Node {
    pub async fn load() -> Result<Self> {
        Ok(Self {
            settings: Settings::load().await?,
            extra_classes: Vec::new(),
        })
    }

    /// The node over one configuration file.
    pub async fn load_from(path: &str) -> Result<Self> {
        Ok(Self {
            settings: Settings::load_from(path).await?,
            extra_classes: Vec::new(),
        })
    }

    /// Adds the classes a request names.
    pub fn with_classes(mut self, classes: &[AcceleratorClass]) -> Self {
        for class in classes {
            if !self
                .extra_classes
                .iter()
                .any(|known| known.name == class.name)
            {
                self.extra_classes.push(class.clone());
            }
        }
        self
    }

    pub const fn ledger(&self) -> Ledger<'_> {
        Ledger::new(&self.settings.control)
    }

    /// The vertex id of this machine.
    pub async fn machine(&self) -> Result<String> {
        Ok(polylogy_graph::id::machine(&ledger::machine_id().await?))
    }

    /// The accelerator classes on file and those a request names; a class a
    /// request names replaces the one on file with its name, as the ledger
    /// installs it at the grant.
    pub async fn classes(&self) -> Vec<AcceleratorClass> {
        let mut classes = status::classes(self.settings.state()).await;
        classes.retain(|known| {
            self.extra_classes
                .iter()
                .all(|class| class.name != known.name)
        });
        classes.extend(self.extra_classes.iter().cloned());
        classes
    }

    /// One class by name.
    pub async fn class(&self, name: &str) -> Result<AcceleratorClass> {
        self.classes()
            .await
            .into_iter()
            .find(|class| class.name == name)
            .ok_or_else(|| {
                not_found(format!(
                    "class {name} under {}",
                    self.settings.state_path("classes")
                ))
            })
    }

    /// The topology fragment of this machine.
    pub async fn discover(&self) -> Result<Graph> {
        let observation = discover::observe().await?;
        let mut graph = fragment::build(&observation);
        graph.classify(&self.classes().await);
        Ok(graph)
    }

    /// The availability of every function and the fragment carrying it;
    /// `open_probe` reads a VFIO group open when its device answers `EBUSY`,
    /// and the walk otherwise stays on `/proc` and `/sys`.
    pub async fn status(&self, open_probe: bool) -> Result<Local> {
        let classes = self.classes().await;
        let leases = status::leases(self.settings.state()).await;
        let observation = discover::observe().await?;
        let mut graph = fragment::build(&observation);
        graph.classify(&classes);
        let status = status::status(
            &observation,
            &classes,
            &leases,
            open_probe,
            &mut graph,
        )
        .await;
        Ok(Local { status, graph })
    }

    /// The SNMP crawl from this machine and its fragment.
    pub async fn network(&self) -> Result<(crawl::Crawl, Graph)> {
        let config: crawl::Config = match self.settings.raw.get("snmp") {
            Some(snmp) => ::serde_json::from_value(snmp.clone())?,
            None => crawl::Config::default(),
        };
        let machine = ledger::machine_id().await?;
        let local = net::discover().await;
        let found = crawl::crawl(&config, &local).await;
        let graph = join::build(&found, &machine, &local);
        Ok((found, graph))
    }

    /// This machine's graph: the status fragment, with the crawl fragment
    /// when asked.
    pub async fn local_graph(
        &self,
        network: bool,
        open_probe: bool,
    ) -> Result<Graph> {
        let mut graph = self.status(open_probe).await?.graph;
        if network {
            graph.merge(self.network().await?.1);
        }
        graph.join_vms();
        graph.normalize();
        Ok(graph)
    }

    /// This machine's graph joined with everything the configuration's
    /// reach names (`kubernetes` contexts, `paths` traces, and the SNMP crawl
    /// when asked), with the availability of every function.
    pub async fn reach_graph(
        &self,
        network: bool,
        open_probe: bool,
    ) -> Result<(Graph, discover::Report)> {
        let raw = &self.settings.raw;
        let section = |name: &str| -> Option<Value> {
            raw.get(name).filter(|value| !value.is_null()).cloned()
        };
        let control = &self.settings.control;
        let reach = discover::Reach {
            tools: polylogy_probe::tool::Tools {
                dirs: control.tool_dirs.clone(),
                scratch: self.settings.state_path("proc"),
                poll_ms: control.poll_ms,
            },
            kubernetes: section("kubernetes")
                .map(::serde_json::from_value)
                .transpose()?,
            paths: section("paths")
                .map(::serde_json::from_value)
                .transpose()?,
            network: if network {
                Some(match section("snmp") {
                    Some(snmp) => ::serde_json::from_value(snmp)?,
                    None => crawl::Config::default(),
                })
            } else {
                None
            },
        };
        let classes = self.classes().await;
        let leases = status::leases(self.settings.state()).await;
        let observation = discover::observe().await?;
        let (mut graph, report) = discover::reach(&observation, &reach).await;
        graph.classify(&classes);
        status::status(&observation, &classes, &leases, open_probe, &mut graph)
            .await;
        graph.join_vms();
        graph.normalize();
        Ok((graph, report))
    }

    /// The graph a query names, with the peer serving each machine.
    pub async fn cluster(&self, query: &GraphQuery) -> Result<Cluster> {
        let graph = self.local_graph(query.network, query.open_probe).await?;
        self.join_peers(graph, query).await
    }

    /// One local graph joined with the graph of every peer when the query's
    /// scope is `cluster`, with the peer serving each machine.
    pub async fn join_peers(
        &self,
        mut graph: Graph,
        query: &GraphQuery,
    ) -> Result<Cluster> {
        let mut machines = BTreeMap::new();
        for vertex in &graph.vertices {
            if matches!(vertex.body, Body::Machine(_)) {
                machines.insert(vertex.id.clone(), String::new());
            }
        }
        let mut peers = Vec::new();
        if query.scope == Scope::Cluster {
            let path = format!(
                "/polylogy/v1/graph?scope=local&network={}&openProbe={}",
                u8::from(query.network),
                u8::from(query.open_probe)
            );
            for peer in Peer::all(&self.settings.own.peers)? {
                match peer.get::<Graph>(&path).await {
                    Ok(fragment) => {
                        let served: Vec<String> = fragment
                            .vertices
                            .iter()
                            .filter(|vertex| {
                                matches!(vertex.body, Body::Machine(_))
                            })
                            .map(|vertex| vertex.id.clone())
                            .collect();
                        for machine in &served {
                            machines
                                .entry(machine.clone())
                                .or_insert_with(|| peer.name.clone());
                        }
                        graph.merge(fragment);
                        peers.push(PeerState {
                            peer: peer.name,
                            machines: served,
                            error: None,
                        });
                    }
                    Err(fault) => peers.push(PeerState {
                        peer: peer.name,
                        machines: Vec::new(),
                        error: Some(crate::io::error(&fault)),
                    }),
                }
            }
            graph.resolve_routers();
            graph.join_vms();
            graph.normalize();
        }
        let summary = graph.summary();
        Ok(Cluster {
            graph,
            summary,
            machines,
            peers,
        })
    }

    /// The availability of this machine and of every peer.
    pub async fn devices(
        &self,
        scope: Scope,
        open_probe: bool,
    ) -> Result<Vec<Value>> {
        let local = self.status(open_probe).await?;
        let mut out =
            alloc::vec![json!({ "peer": "", "status": local.status })];
        if scope == Scope::Cluster {
            for peer in Peer::all(&self.settings.own.peers)? {
                let path = format!(
                    "/polylogy/v1/devices?scope=local&openProbe={}",
                    u8::from(open_probe)
                );
                let answer = match peer.get::<Value>(&path).await {
                    Ok(Value::Array(mut list)) if !list.is_empty() => {
                        json!({ "peer": peer.name, "status": list.swap_remove(0).get("status").cloned() })
                    }
                    Ok(other) => json!({ "peer": peer.name, "status": other }),
                    Err(fault) => {
                        json!({ "peer": peer.name, "error": crate::io::error(&fault) })
                    }
                };
                out.push(answer);
            }
        }
        Ok(out)
    }

    /// The calibration on file.
    pub async fn calibration(&self) -> Result<Calibration> {
        match attr::read(&self.settings.state_path("calibration.json")).await {
            Ok(bytes) => Ok(::serde_json::from_slice(&bytes)?),
            Err(fault) if *fault.kind() == ErrorKind::NotFound => {
                Ok(Calibration::default())
            }
            Err(fault) => Err(fault),
        }
    }

    /// Places a demand over the graph its scope names.
    pub async fn place(&self, request: &PlaceRequest) -> Result<PlaceAnswer> {
        let class = self.class(&request.demand.class).await?;
        let cluster = match &request.graph {
            Some(graph) => Cluster {
                graph: graph.clone(),
                summary: graph.summary(),
                machines: BTreeMap::new(),
                peers: Vec::new(),
            },
            None => {
                self.cluster(&GraphQuery {
                    scope: request.scope,
                    open_probe: request.open_probe.unwrap_or(true),
                    ..GraphQuery::default()
                })
                .await?
            }
        };
        let calibration = match &request.calibration {
            Some(calibration) => calibration.clone(),
            None => self.calibration().await?,
        };
        let mut graph = cluster.graph;
        graph.classify(core::slice::from_ref(&class));
        graph.derive_acs(request.demand.translated);
        graph.normalize();
        let (free, held): (Vec<String>, Vec<String>) = {
            let view = View::new(&graph);
            let mut free = Vec::new();
            let mut held = Vec::new();
            for (vertex, open) in view.accelerators(&class) {
                if open && !request.demand.exclude.contains(&vertex.id) {
                    free.push(vertex.id.clone());
                } else {
                    held.push(vertex.id.clone());
                }
            }
            (free, held)
        };
        let range = k_range(
            &request.demand,
            &class,
            u32::try_from(free.len()).unwrap_or(u32::MAX),
        );
        let placement = place(&graph, &class, &request.demand, &calibration).map_err(|error| {
            Fault::new(
                *error.kind(),
                format!(
                    "{}: {} free, {} held, k {}..={} for request {} limit {}: {error}",
                    class.name,
                    free.len(),
                    held.len(),
                    range.k_min,
                    range.k_max,
                    request.demand.request,
                    request.demand.limit.unwrap_or(request.demand.request),
                ),
            )
        })?;
        let peer = cluster
            .machines
            .iter()
            .find(|(machine, _)| names_machine(&placement.machine, machine))
            .map(|(_, peer)| peer.clone())
            .unwrap_or_default();
        Ok(PlaceAnswer {
            range,
            free,
            held,
            placement,
            peer,
        })
    }

    /// Grants a lease on the machine the placement names.
    pub async fn lease(&self, request: &LeaseRequest) -> Result<Value> {
        let mut request = request.clone();
        if request.request.placement.is_none() {
            let answer = self
                .place(&PlaceRequest {
                    demand: request.request.demand.clone(),
                    scope: request.scope,
                    calibration: request.calibration.clone(),
                    open_probe: Some(true),
                    graph: None,
                })
                .await?;
            if !answer.peer.is_empty() {
                let peer = Peer::parse(&answer.peer)?;
                request.scope = Scope::Local;
                request.request.placement = Some(answer.placement);
                return peer.post("/polylogy/v1/leases", &request).await;
            }
            request.request.placement = Some(answer.placement);
        }
        let report: Report = self.ledger().acquire(&request.request).await?;
        Ok(::serde_json::to_value(report)?)
    }

    /// Every lease on file.
    pub async fn leases(&self) -> Result<Vec<Lease>> {
        self.ledger().leases().await
    }

    pub async fn renew(
        &self,
        lease: &str,
        ttl_ms: Option<u64>,
    ) -> Result<Lease> {
        self.ledger().renew(lease, ttl_ms).await
    }

    pub async fn release(&self, lease: &str) -> Result<Report> {
        self.ledger().release(lease).await
    }

    /// Applies actions in order and stops at the first failure.
    pub async fn act(&self, actions: &[Action]) -> Result<Vec<Value>> {
        let mut outcomes = Vec::new();
        for action in actions {
            match action.apply(&self.settings.control).await {
                Ok(outcome) => {
                    outcomes.push(::serde_json::to_value::<&Outcome>(&outcome)?)
                }
                Err(fault) => {
                    outcomes.push(json!({ "action": action, "error": crate::io::error(&fault) }));
                    break;
                }
            }
        }
        Ok(outcomes)
    }

    /// Starts or stops the VM of a lease.
    pub async fn vm(&self, request: &VmRequest) -> Result<Value> {
        if request.stop {
            return Ok(::serde_json::to_value(
                self.ledger().stop_vm(&request.lease).await?,
            )?);
        }
        let spec = request.spec.clone().unwrap_or_default();
        let (lease, running) =
            self.ledger().start_vm(&request.lease, &spec).await?;
        Ok(json!({ "lease": lease, "vm": running }))
    }

    /// Folds samples, measured edges and tool output into the calibration on
    /// file.
    pub async fn calibrate(&self, request: &CalibrateRequest) -> Result<Value> {
        let mut calibration = if request.reset {
            Calibration::default()
        } else {
            self.calibration().await?
        };
        let mut samples = request.samples.clone();
        let mut runs = Vec::new();
        for measure in &request.measure {
            let args: Vec<&str> =
                measure.args.iter().map(String::as_str).collect();
            let exit = polylogy_control::process::run(
                &self.settings.control,
                &measure.tool,
                &args,
            )
            .await?
            .success()?;
            let mut taken = 0usize;
            for line in exit
                .stdout
                .lines()
                .map(str::trim)
                .filter(|line| line.starts_with('{'))
            {
                if let Ok(sample) = ::serde_json::from_str::<Sample>(line) {
                    samples.push(sample);
                    taken += 1;
                }
            }
            runs.push(json!({ "tool": exit.program, "args": exit.args, "millis": exit.millis, "samples": taken }));
        }
        for sample in &samples {
            calibration.observe(
                &sample.class,
                sample.bytes,
                sample.seconds,
                sample.latency_us,
            );
        }
        calibration.edges.extend(
            request
                .edges
                .iter()
                .map(|(edge, gbps)| (edge.clone(), *gbps)),
        );
        if request.tlp_overhead_bytes.is_some() {
            calibration.tlp_overhead_bytes = request.tlp_overhead_bytes;
        }
        if request.fabric_gbps.is_some() {
            calibration.fabric_gbps = request.fabric_gbps;
        }
        if request.socket_gbps.is_some() {
            calibration.socket_gbps = request.socket_gbps;
        }
        if request.hop_latency_us.is_some() {
            calibration.hop_latency_us = request.hop_latency_us;
        }
        attr::mkdir(self.settings.state()).await?;
        let bytes = ::serde_json::to_vec_pretty(&calibration)?;
        attr::replace(&self.settings.state_path("calibration.json"), &bytes)
            .await?;
        Ok(
            json!({ "calibration": calibration, "samples": samples.len(), "runs": runs }),
        )
    }

    fn work_path(&self, name: &str) -> String {
        format!("{}/{name}.json", self.settings.state_path("works"))
    }

    /// Starts a launch here, or on the peer serving the named machine.
    pub async fn launch(&self, request: &WorkRequest) -> Result<Value> {
        if let Some(machine) = &request.machine {
            let here = self.machine().await?;
            if !names_machine(machine, &here) {
                let cluster = self.cluster(&GraphQuery::default()).await?;
                let Some(peer) = cluster
                    .machines
                    .iter()
                    .find(|(id, peer)| {
                        names_machine(machine, id) && !peer.is_empty()
                    })
                    .map(|(_, peer)| peer.clone())
                else {
                    return Err(not_found(format!(
                        "machine {machine} in the cluster graph"
                    )));
                };
                let mut forwarded = request.clone();
                forwarded.machine = None;
                let answer: Value = Peer::parse(&peer)?
                    .post("/polylogy/v1/works", &forwarded)
                    .await?;
                return Ok(json!({ "peer": peer, "work": answer }));
            }
        }
        let started =
            launch::start(&self.settings.control, &request.launch).await?;
        attr::mkdir(&self.settings.state_path("works")).await?;
        let bytes = ::serde_json::to_vec_pretty(&started)?;
        attr::replace(&self.work_path(&started.name), &bytes).await?;
        Ok(json!({ "peer": "", "work": started }))
    }

    /// Every launch on file and the processes its cgroup holds.
    pub async fn works(&self) -> Result<Vec<Work>> {
        let dir = self.settings.state_path("works");
        let names = match attr::names(&dir).await {
            Ok(names) => names,
            Err(fault) if *fault.kind() == ErrorKind::NotFound => {
                return Ok(Vec::new());
            }
            Err(fault) => return Err(fault),
        };
        let mut works = Vec::new();
        for name in names.iter().filter(|name| name.ends_with(".json")) {
            let bytes = attr::read(&format!("{dir}/{name}")).await?;
            let started: Started = ::serde_json::from_slice(&bytes)?;
            let procs = cgroup::procs(&self.settings.control, &started.group)
                .await
                .unwrap_or_default();
            works.push(Work { started, procs });
        }
        Ok(works)
    }

    /// Stops one launch and removes its record.
    pub async fn stop(&self, name: &str) -> Result<Value> {
        let path = self.work_path(name);
        let group = match attr::read(&path).await {
            Ok(bytes) => ::serde_json::from_slice::<Started>(&bytes)?.group,
            Err(fault) if *fault.kind() == ErrorKind::NotFound => {
                Group::named(&self.settings.control, name)
            }
            Err(fault) => return Err(fault),
        };
        launch::stop(&self.settings.control, &group).await?;
        match attr::unlink(&path).await {
            Err(fault) if *fault.kind() != ErrorKind::NotFound => {
                return Err(fault);
            }
            _ => {}
        }
        Ok(json!({ "name": name, "group": group }))
    }

    /// Who this node is, for a reader of the node API.
    pub async fn identity(&self) -> Result<Value> {
        let identity = polylogy_probe::system::machine().await;
        Ok(json!({
            "machine": self.machine().await?,
            "hostname": identity.hostname,
            "state": self.settings.state(),
            "peers": self.settings.own.peers,
            "classes": self.classes().await.iter().map(|class| class.name.to_string()).collect::<Vec<_>>(),
        }))
    }
}
