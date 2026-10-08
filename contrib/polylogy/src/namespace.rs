//! The global topology namespace: one graph of this machine, of every peer
//! gateway and of the Kubernetes clusters the configuration names, which
//! answers device claims, network paths and drawings.
//!
//! The pieces follow Kubernetes dynamic resource allocation. A [`Demand`]
//! is the ResourceClaim, an [`AcceleratorClass`] the DeviceClass, the
//! [`Lease`] the allocation result, and a [`Claim`] the owned handle:
//! dropping it returns the allocation, and [`Claim::release`] returns it
//! with the report of every hardware change.
//!
//! ```ignore
//! use polylogy::{Claim, Demand, Format, Line, Namespace};
//!
//! let ns = Namespace::open().await?;
//! let claim: Claim = ns
//!     .claim(Demand::class("furiosa.ai/rngd").count(3..=4).numa_local())
//!     .await?;
//! for device in claim.devices() {
//!     // ring order: vertex id, machine, BDF or Kubernetes node, ordinal
//! }
//! claim.release().await?;
//! let path = ns.path("vertex a", "vertex b")?;
//! let dotted = path.hops.iter().filter(|hop| hop.line == Line::Dotted).count();
//! let dot = ns.render(Format::Dot);
//! ```
//!
//! The owner of the placed machine grants the claim: this machine's lease
//! ledger, the peer gateway serving the machine, or for a Kubernetes-backed
//! device this machine's ledger as a recorded lease (a read-only cluster) or
//! a holder Pod through the cluster's kubeconfig context (a context this
//! machine's `kubernetes.contexts` marks writable, such as the polylogy-kube
//! API). The write right comes from that configuration alone, whatever a
//! merged cluster vertex says.
//!
//! A [`Claim`] dropped without [`Claim::release`] returns its devices
//! before `drop` ends:
//!
//! - a host build with the `runtime` feature (a runtime binary such as the NPU
//!   runtime) releases on a thread of its own over a runtime with the default
//!   eDMA;
//! - a module the runtime loads (the polyasm32 guest and the `std` host module)
//!   runs [`RELEASE_TOOL`] `--return` with the [`Return`] of the claim and
//!   waits for its exit: it checks the tool's status for the span a local
//!   release takes and then sleeps in the host's `process::wait`. Process
//!   spawn, status and wait complete inline on every eDMA; the claim resolves
//!   the tool over the configured `toolDirs` when it is granted;
//! - a holder that ends before either leaves a lease the ledger reclaims once
//!   the holder process is gone and the TTL has passed.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::time::Duration;

use polylogy_control::{
    Config, Ledger, Outcome, Report, Request, attr, process,
};
use polylogy_graph::{
    AcceleratorClass, Availability, Body, Calibration, Costs, Demand, Format,
    Graph, Holder, Lease, Path, Placement, Plan, PlanDemand, Vertex, View,
    k_range, place,
};
use polylogy_probe::kube::{self, ContextEntry};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_core::error::ErrorKind;

pub use crate::consts::namespace::{HOLDER_POD_LABEL, RELEASE_TOOL};
#[cfg(not(feature = "runtime"))]
use crate::consts::namespace::{STATUS_WINDOW_MS, WAIT_SLICE_MS};
use crate::{
    Fault, Result,
    api::PREFIX,
    consts::namespace::NOT_FOUND,
    deploy::{Deployment, Endpoint, Held},
    node::{GraphQuery, LeaseRequest, Node, PeerState, Scope},
    peers::Peer,
    settings::{CONFIG_PATH, NamespaceOptions},
};

/// One global namespace over the graph of this machine, the peer gateways
/// and the Kubernetes clusters of one configuration.
pub struct Namespace {
    node: Node,
    graph: Graph,
    /// Machine vertex id to the peer gateway serving it; this machine maps
    /// to an empty name.
    machines: BTreeMap<String, String>,
    peers: Vec<PeerState>,
    here: String,
    classes: Vec<AcceleratorClass>,
    /// Names of the classes a peer gateway keeps on file and this machine
    /// lacks; a claim forwarded to that peer takes the peer's own class.
    peer_classes: BTreeSet<String>,
    calibration: Calibration,
}

/// One device of a claim, in ring order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    /// The vertex id.
    pub id: String,
    /// The machine vertex id the device sits in.
    pub machine: String,
    /// Position in the ring; peer-group ordinals follow it.
    pub ordinal: u32,
    /// The PCI address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bdf: Option<String>,
    /// The cluster vertex id of a Kubernetes-backed device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
    /// The Kubernetes node of a Kubernetes-backed device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// The ResourceSlice device name or the extended-resource unit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numa_node: Option<u32>,
}

/// Who returns a claim's devices.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Owner {
    /// This machine's lease ledger: a lease it granted or a recorded lease of
    /// a read-only cluster.
    Ledger(Config),
    /// The peer gateway (`address:port`) serving the machine.
    Peer(String),
    /// A holder Pod on a writable cluster and the ledger record of it.
    Holder { config: Config, pod: HolderPod },
}

/// One release of a dropped claim, the JSON argument of
/// `polylogy-claim --return`: the lease, who returns it, and the file the
/// run's standard error lands in.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Return {
    lease: String,
    owner: Owner,
    /// The standard error file of the run; a release that succeeds removes
    /// it, a failed one keeps the failure there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    log: Option<String>,
}

impl Return {
    /// Reads the JSON argument of `polylogy-claim --return`.
    pub fn parse(text: &str) -> Result<Self> {
        Ok(::serde_json::from_str(text)?)
    }

    /// The lease this release returns.
    pub fn lease(&self) -> &str {
        &self.lease
    }

    /// Returns the devices through their owner and removes the log file.
    pub async fn run(self) -> Result<Report> {
        let report = self.owner.release(&self.lease).await?;
        if let Some(log) = &self.log {
            let _ = attr::unlink(log).await;
        }
        Ok(report)
    }
}

/// [`RELEASE_TOOL`] resolved over the tool directories when the claim is
/// granted, with the directory its runs write standard error into.
#[derive(Clone, Debug)]
#[cfg_attr(
    feature = "runtime",
    expect(
        dead_code,
        reason = "a runtime build releases on a thread of its own"
    )
)]
struct Releaser {
    program: String,
    /// `<state>/proc`.
    dir: String,
    /// The wait deadline: the configured tool deadline.
    wait_ms: u32,
}

/// A holder Pod through one kubeconfig context.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HolderPod {
    kubeconfig: Option<String>,
    kubectl: String,
    context: String,
    namespace: String,
    name: String,
}

/// Devices one holder owns; dropping the claim returns them.
#[derive(Debug)]
#[must_use = "dropping a claim returns its devices"]
pub struct Claim {
    lease: Lease,
    devices: Vec<Device>,
    outcomes: Vec<Outcome>,
    owner: Option<Owner>,
    /// The release tool of a module the runtime loads; `None` in a runtime
    /// build and where the tool directories lack [`RELEASE_TOOL`].
    #[cfg_attr(
        feature = "runtime",
        expect(
            dead_code,
            reason = "a runtime build releases on a thread of its own"
        )
    )]
    releaser: Option<Releaser>,
}

fn fault(kind: ErrorKind, message: String) -> Fault {
    Fault::new(kind, message)
}

/// The machine vertex id a lease names (a ledger writes the bare machine
/// key).
fn machine_vertex(machine: &str) -> String {
    if machine.contains(':') {
        String::from(machine)
    } else {
        polylogy_graph::id::machine(machine)
    }
}

/// The process id of this process.
async fn own_pid(config: &Config) -> Option<u32> {
    attr::link(&format!("{}/self", config.procfs))
        .await
        .ok()
        .and_then(|target| target.trim().parse().ok())
}

cfg_select! {
    feature = "runtime" => {
        /// A runtime build releases on a thread of its own and takes no
        /// release tool.
        async fn releaser(_: &Config, _: &str) -> Option<Releaser> {
            None
        }
    }
    _ => {
        /// [`RELEASE_TOOL`] over the tool directories of `config`.
        async fn releaser(config: &Config, lease: &str) -> Option<Releaser> {
            let program = match process::resolve(config, RELEASE_TOOL).await {
                Ok(program) => program,
                Err(failure) => {
                    ::wasm_direct_core::tracing::warn!(
                        "polylogy lease {lease}: {}; Claim::release returns it, and after a drop the ledger reclaims it once its holder is gone and its TTL passes",
                        failure.message()
                    );
                    return None;
                }
            };
            let dir = config.state_path("proc");
            attr::mkdir(&dir).await.ok()?;
            Some(Releaser {
                program,
                dir,
                wait_ms: u32::try_from(config.tool_secs.saturating_mul(1000))
                    .unwrap_or(u32::MAX),
            })
        }
    }
}

/// Marks every device a lease of the ledger records as held.
fn hold_leased(graph: &mut Graph, leases: &[Lease]) {
    let held: BTreeMap<&str, &str> = leases
        .iter()
        .flat_map(|lease| {
            lease
                .devices
                .iter()
                .map(move |device| (device.id.as_str(), lease.id.as_str()))
        })
        .collect();
    for vertex in &mut graph.vertices {
        if let Some(lease) = held.get(vertex.id.as_str()) {
            vertex.availability = Some(Availability::Held {
                holders: vec![Holder::Lease {
                    id: String::from(*lease),
                }],
            });
        }
    }
}

impl Namespace {
    /// The namespace of [`CONFIG_PATH`].
    pub async fn open() -> Result<Self> {
        Self::open_from(CONFIG_PATH).await
    }

    /// The namespace of one configuration file.
    pub async fn open_from(config: &str) -> Result<Self> {
        Self::over(Node::load_from(config).await?).await
    }

    /// The namespace over one node: this machine's graph with its
    /// availability, the graph of every peer gateway when the scope is
    /// `cluster`, and the fragment files the configuration names.
    pub async fn over(node: Node) -> Result<Self> {
        let options = node.settings.own.namespace.clone();
        let query = GraphQuery {
            scope: options.scope,
            network: options.network,
            open_probe: options.open_probe,
        };
        let (local, _) =
            node.reach_graph(query.network, query.open_probe).await?;
        let cluster = node.join_peers(local, &query).await?;
        let mut graph = cluster.graph;
        for fragment in fragments(&options).await? {
            graph.merge(fragment);
        }
        let mut classes = node.classes().await;
        let mut peer_classes = BTreeSet::new();
        for state in cluster.peers.iter().filter(|state| state.error.is_none())
        {
            let Ok(peer) = Peer::parse(&state.peer) else {
                continue;
            };
            let Ok(offered) = peer
                .get::<Vec<AcceleratorClass>>(&format!("{PREFIX}/classes"))
                .await
            else {
                continue;
            };
            for class in offered {
                if !classes.iter().any(|known| known.name == class.name) {
                    peer_classes.insert(class.name.clone());
                    classes.push(class);
                }
            }
        }
        graph.classify(&classes);
        graph.resolve_routers();
        graph.join_vms();
        graph.confirm_routes();
        graph.normalize();
        hold_leased(&mut graph, &node.ledger().leases().await?);
        let here = node.machine().await?;
        let calibration = node.calibration().await?;
        Ok(Self {
            node,
            graph,
            machines: cluster.machines,
            peers: cluster.peers,
            here,
            classes,
            peer_classes,
            calibration,
        })
    }

    /// The namespace of [`CONFIG_PATH`] with the classes a caller adds (a
    /// runtime's class writer), each in place of the class on file with its
    /// name.
    pub async fn with_classes(classes: &[AcceleratorClass]) -> Result<Self> {
        Self::over(Node::load().await?.with_classes(classes)).await
    }

    /// The namespace of this machine alone, with the classes a caller adds.
    pub async fn local(classes: &[AcceleratorClass]) -> Result<Self> {
        let mut node = Node::load().await?.with_classes(classes);
        node.settings.own.namespace.scope = Scope::Local;
        Self::over(node).await
    }

    /// The node the namespace reads through.
    pub const fn node(&self) -> &Node {
        &self.node
    }

    /// The merged graph.
    pub const fn graph(&self) -> &Graph {
        &self.graph
    }

    /// A view over the merged graph.
    pub fn view(&self) -> View<'_> {
        View::new(&self.graph)
    }

    /// The machine vertex id of this machine.
    pub fn here(&self) -> &str {
        &self.here
    }

    /// Machine vertex id to the peer gateway serving it.
    pub const fn machines(&self) -> &BTreeMap<String, String> {
        &self.machines
    }

    /// What every peer gateway answered.
    pub fn peers(&self) -> &[PeerState] {
        &self.peers
    }

    /// The accelerator classes the namespace knows.
    pub fn classes(&self) -> &[AcceleratorClass] {
        &self.classes
    }

    /// The vertices a selector names.
    pub fn select(&self, selector: &str) -> Vec<&Vertex> {
        self.view().select(selector)
    }

    /// The class of one name: a class on file, added or kept by a peer
    /// gateway, else the class of a Kubernetes extended resource, DRA driver
    /// or DeviceClass of that name.
    pub fn class(&self, name: &str) -> Result<AcceleratorClass> {
        if let Some(class) =
            self.classes.iter().find(|class| class.name == name)
        {
            return Ok(class.clone());
        }
        let advertised =
            self.graph.vertices.iter().any(|vertex| match &vertex.body {
                Body::KubeDevice(device) => {
                    device.resource.as_deref() == Some(name)
                        || device.driver.as_deref() == Some(name)
                        || device.accelerator.as_deref() == Some(name)
                }
                _ => false,
            });
        if !advertised {
            return Err(fault(
                ErrorKind::NotFound,
                format!(
                    "class {name}: on file under {}, added, or advertised by a Kubernetes node",
                    self.node.settings.state_path("classes")
                ),
            ));
        }
        Ok(AcceleratorClass {
            name: String::from(name),
            kube_resources: vec![String::from(name)],
            dra_drivers: vec![String::from(name)],
            device_classes: vec![String::from(name)],
            ..AcceleratorClass::default()
        })
    }

    /// The way between the vertices two selectors name, each hop with its
    /// line.
    pub fn path(&self, from: &str, to: &str) -> Result<Path> {
        let view = self.view();
        let resolve = |selector: &str| {
            view.select(selector)
                .first()
                .map(|vertex| vertex.id.clone())
                .ok_or_else(|| {
                    fault(ErrorKind::NotFound, format!("vertex {selector}"))
                })
        };
        let (a, b) = (resolve(from)?, resolve(to)?);
        view.path(&a, &b).ok_or_else(|| {
            fault(ErrorKind::NotFound, format!("path from {a} to {b}"))
        })
    }

    /// The merged graph in one format.
    pub fn render(&self, format: Format) -> String {
        self.graph.render(format)
    }

    /// The placement of one demand over the merged graph with the ledger's
    /// leases held.
    pub async fn place(
        &self,
        demand: &Demand,
    ) -> Result<(AcceleratorClass, Graph, Placement)> {
        let class = self.class(&demand.class)?;
        let mut graph = self.graph.clone();
        graph.classify(core::slice::from_ref(&class));
        graph.derive_acs(demand.translated);
        hold_leased(&mut graph, &self.node.ledger().leases().await?);
        graph.normalize();
        let placement = place(&graph, &class, demand, &self.calibration).map_err(|error| {
            let view = View::new(&graph);
            let cards = view.accelerators(&class);
            let free = cards.iter().filter(|(_, free)| *free).count();
            let range = k_range(demand, &class, u32::try_from(free).unwrap_or(u32::MAX));
            fault(
                *error.kind(),
                format!(
                    "{}: {free} free of {}, k {}..={} for request {} limit {}: {error}",
                    class.name,
                    cards.len(),
                    range.k_min,
                    range.k_max,
                    demand.request,
                    demand.limit.unwrap_or(demand.request),
                ),
            )
        })?;
        Ok((class, graph, placement))
    }

    /// The graph a grant of one class reads: the merged graph with the
    /// class classified, ACS derived and the ledger's leases held.
    async fn granting(
        &self,
        classes: &[AcceleratorClass],
        translated: bool,
    ) -> Result<Graph> {
        let mut graph = self.graph.clone();
        graph.classify(classes);
        graph.derive_acs(translated);
        hold_leased(&mut graph, &self.node.ledger().leases().await?);
        graph.normalize();
        Ok(graph)
    }

    /// The plan of one work over every class with a runtime target: the
    /// groups, their forms and the task of every segment. The host lane
    /// runs on this machine and the physical form on every machine with a
    /// gateway; the demand's own `host` and `gateways` take precedence.
    pub async fn plan(
        &self,
        demand: &PlanDemand,
        costs: &dyn Costs,
    ) -> Result<Plan> {
        let classes: Vec<AcceleratorClass> = self
            .classes
            .iter()
            .filter(|class| class.target.is_some())
            .cloned()
            .collect();
        let graph = self.granting(&classes, demand.translated).await?;
        let mut demand = demand.clone();
        if demand.gateways.is_empty() {
            demand.gateways = self.machines.keys().cloned().collect();
        }
        if demand.host.is_none() {
            demand.host = Some(self.here.clone());
        }
        Ok(polylogy_graph::plan::plan(
            &View::new(&graph),
            &self.calibration,
            &classes,
            &demand,
            costs,
        ))
    }

    /// Holds every group of a plan from the owner of its machine, in the
    /// group's form and ring order. A failed grant returns the groups held
    /// before it.
    pub async fn deploy(
        &self,
        plan: &Plan,
        holder: String,
        pid: Option<u32>,
    ) -> Result<Deployment> {
        let mut held = Vec::with_capacity(plan.groups.len());
        let mut graphs: BTreeMap<&str, Graph> = BTreeMap::new();
        for group in &plan.groups {
            let class = self.class(&group.shape.class)?;
            if !graphs.contains_key(group.shape.class.as_str()) {
                let graph =
                    self.granting(core::slice::from_ref(&class), false).await?;
                graphs.insert(&group.shape.class, graph);
            }
            let graph = &graphs[group.shape.class.as_str()];
            let demand = Demand {
                class: class.name.clone(),
                request: group.shape.k,
                limit: Some(group.shape.k),
                mode: group.form.mode(),
                forms: vec![group.form],
                machine: Some(group.machine.clone()),
                ..Demand::default()
            };
            let free = u32::try_from(
                View::new(graph)
                    .accelerators(&class)
                    .iter()
                    .filter(|(_, free)| *free)
                    .count(),
            )
            .unwrap_or(u32::MAX);
            let placement = Placement {
                class: class.name.clone(),
                machine: group.machine.clone(),
                k: group.shape.k,
                k_min: group.shape.k,
                k_max: group.shape.k,
                free,
                devices: group.devices.clone(),
                score: group.score.clone(),
                alternatives: Vec::new(),
                form: group.form,
            };
            let claim = self
                .grant(class, graph, &demand, placement, holder.clone(), pid)
                .await?;
            let endpoint = if group.machine == self.here
                && group.form == polylogy_graph::Form::Physical
            {
                Endpoint::InProcess
            } else {
                Endpoint::Executor {
                    machine: group.machine.clone(),
                    gateway: self
                        .machines
                        .get(&group.machine)
                        .filter(|peer| !peer.is_empty())
                        .cloned(),
                    lease: claim.lease().id.clone(),
                }
            };
            held.push(Held {
                group: group.clone(),
                claim,
                endpoint,
            });
        }
        let graph = self.granting(&self.classes, false).await?;
        Ok(Deployment::new(
            plan.clone(),
            held,
            graph,
            self.calibration.clone(),
        ))
    }

    /// Places one demand and takes the placed devices from the owner of
    /// their machine.
    pub async fn claim(&self, demand: Demand) -> Result<Claim> {
        let pid = own_pid(&self.node.settings.control).await;
        let holder = self
            .node
            .settings
            .own
            .namespace
            .holder
            .clone()
            .unwrap_or_else(|| match pid {
                Some(pid) => format!("polylogy {pid}"),
                None => String::from("polylogy"),
            });
        self.claim_for(demand, holder, pid).await
    }

    /// Places one demand for a named holder: `pid` names the holder process
    /// the ledger's reclaim looks for, and a claim without one holds for
    /// its TTL between renewals.
    pub async fn claim_for(
        &self,
        demand: Demand,
        holder: String,
        pid: Option<u32>,
    ) -> Result<Claim> {
        let (class, graph, placement) = self.place(&demand).await?;
        self.grant(class, &graph, &demand, placement, holder, pid)
            .await
    }

    /// Takes the devices of one placement from the owner of its machine.
    async fn grant(
        &self,
        class: AcceleratorClass,
        graph: &Graph,
        demand: &Demand,
        placement: Placement,
        holder: String,
        pid: Option<u32>,
    ) -> Result<Claim> {
        let config = &self.node.settings.control;
        let options = &self.node.settings.own.namespace;
        let pinned = pinned(graph, &class, demand, &placement);
        let kube = !placement.devices.is_empty()
            && placement.devices.iter().all(|device| device.kube.is_some());
        let mut request = Request {
            demand: pinned,
            holder,
            pid,
            ttl_ms: options.ttl_ms,
            placement: Some(placement.clone()),
            labels: BTreeMap::new(),
            class: Some(class.clone()),
        };
        if kube {
            return self.claim_kube(graph, request, &placement).await;
        }
        let Some(peer) = self.machines.get(&placement.machine) else {
            return Err(fault(
                ErrorKind::Unsupported,
                format!(
                    "machine {} has no gateway in the namespace",
                    placement.machine
                ),
            ));
        };
        if peer.is_empty() {
            let report = self.node.ledger().acquire(&request).await?;
            return Ok(Claim::new(
                report,
                Owner::Ledger(config.clone()),
                config,
            )
            .await);
        }
        // The holder process runs on this machine; the peer's ledger keeps
        // the lease for its TTL between renewals. A class the peer keeps on
        // file stays the peer's own; a class this machine adds travels with
        // the request.
        request.pid = None;
        if self.peer_classes.contains(&class.name) {
            request.class = None;
        }
        let forwarded = LeaseRequest {
            request,
            scope: Scope::Local,
            calibration: None,
        };
        let report: Report = Peer::parse(peer)?
            .post(&format!("{PREFIX}/leases"), &forwarded)
            .await?;
        Ok(Claim::new(report, Owner::Peer(peer.clone()), config).await)
    }

    /// A claim on Kubernetes-backed devices: a recorded lease in this
    /// machine's ledger, with a holder Pod first on a writable cluster.
    async fn claim_kube(
        &self,
        graph: &Graph,
        mut request: Request,
        placement: &Placement,
    ) -> Result<Claim> {
        let config = &self.node.settings.control;
        let devices: Vec<_> = placement
            .devices
            .iter()
            .map(polylogy_graph::LeasedDevice::from)
            .collect();
        let cluster_id = placement
            .devices
            .iter()
            .find_map(|device| device.kube.as_ref())
            .map(|kube| kube.cluster.clone())
            .unwrap_or_default();
        let context =
            View::new(graph).vertex(&cluster_id).and_then(
                |vertex| match &vertex.body {
                    Body::Cluster(cluster) => Some(cluster.name.clone()),
                    _ => None,
                },
            );
        // The write right comes from this machine's `kubernetes.contexts`
        // alone; every other cluster takes the claim as a recorded lease.
        let section = self.kube_section()?;
        let writable = context.and_then(|name| {
            section
                .contexts
                .iter()
                .map(ContextEntry::context)
                .find(|entry| entry.name == name && entry.writable)
        });
        let Some(entry) = writable else {
            let report = self
                .node
                .ledger()
                .hold(&request, &placement.machine, devices)
                .await?;
            return Ok(Claim::new(
                report,
                Owner::Ledger(config.clone()),
                config,
            )
            .await);
        };
        let pod = self.holder_pod(&section, &entry.name, placement).await?;
        request.labels.insert(
            String::from(HOLDER_POD_LABEL),
            format!("{}/{}", pod.namespace, pod.name),
        );
        match self
            .node
            .ledger()
            .hold(&request, &placement.machine, devices)
            .await
        {
            Ok(report) => Ok(Claim::new(
                report,
                Owner::Holder {
                    config: config.clone(),
                    pod,
                },
                config,
            )
            .await),
            Err(failure) => {
                let _ = pod.delete(config).await;
                Err(failure)
            }
        }
    }

    /// The `kubernetes` section of this machine's configuration: the
    /// kubeconfig, the kubectl tool and the contexts with their write right.
    fn kube_section(&self) -> Result<kube::Config> {
        match self
            .node
            .settings
            .raw
            .get("kubernetes")
            .filter(|value| !value.is_null())
        {
            Some(section) => Ok(::serde_json::from_value(section.clone())?),
            None => Ok(kube::Config::default()),
        }
    }

    /// Creates the holder Pod of a placement on a writable cluster: bound to
    /// the placed node, asking for the placed units of its extended resource.
    async fn holder_pod(
        &self,
        section: &kube::Config,
        context: &str,
        placement: &Placement,
    ) -> Result<HolderPod> {
        let config = &self.node.settings.control;
        let options = &self.node.settings.own.namespace;
        let mut units: BTreeMap<(&str, &str), u32> = BTreeMap::new();
        for kube in placement
            .devices
            .iter()
            .filter_map(|device| device.kube.as_ref())
        {
            let Some(resource) = kube.resource.as_deref() else {
                return Err(fault(
                    ErrorKind::Unsupported,
                    format!(
                        "device {} of a DRA driver on writable cluster {context}: a holder Pod takes extended resources",
                        kube.device
                    ),
                ));
            };
            *units.entry((kube.node.as_str(), resource)).or_default() += 1;
        }
        let nodes: BTreeSet<&str> =
            units.keys().map(|(node, _)| *node).collect();
        let Some(node) = nodes.first().copied().filter(|_| nodes.len() == 1)
        else {
            return Err(fault(
                ErrorKind::InvalidInput,
                format!(
                    "placement on {} spans {} nodes",
                    placement.machine,
                    nodes.len()
                ),
            ));
        };
        let limits: serde_json::Map<String, Value> = units
            .iter()
            .map(|((_, resource), count)| {
                (String::from(*resource), json!(count.to_string()))
            })
            .collect();
        let name = format!("polylogy-claim-{}", process::uuid().await?);
        let pod = HolderPod {
            kubeconfig: section.kubeconfig.clone(),
            kubectl: section.kubectl.clone(),
            context: String::from(context),
            namespace: options.kube_namespace.clone(),
            name,
        };
        let manifest = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": pod.name,
                "namespace": pod.namespace,
                "labels": { "polylogy.io/claim": "holder" },
            },
            "spec": {
                "nodeName": node,
                "restartPolicy": "Never",
                "containers": [{
                    "name": "holder",
                    "image": options.holder_image,
                    "resources": { "requests": limits, "limits": limits },
                }],
            },
        });
        pod.create(config, &manifest).await?;
        Ok(pod)
    }
}

/// The graph fragment files the namespace options name.
async fn fragments(options: &NamespaceOptions) -> Result<Vec<Graph>> {
    let mut graphs = Vec::with_capacity(options.fragments.len());
    for file in &options.fragments {
        let bytes = attr::read(file).await?;
        graphs.push(::serde_json::from_slice(&bytes)?);
    }
    Ok(graphs)
}

/// The demand a ledger grants a placement by: exactly the placed count on
/// the placed machine, every other card of the class there left out.
fn pinned(
    graph: &Graph,
    class: &AcceleratorClass,
    demand: &Demand,
    placement: &Placement,
) -> Demand {
    let view = View::new(graph);
    let placed: BTreeSet<&str> = placement
        .devices
        .iter()
        .map(|device| device.id.as_str())
        .collect();
    let mut pinned = demand.clone();
    pinned.request = placement.k;
    pinned.limit = Some(placement.k);
    pinned.counts = Vec::new();
    pinned.footprint_bytes = 0;
    pinned.machine = Some(placement.machine.clone());
    for (vertex, _) in view.accelerators(class) {
        let there = view
            .machine_of(&vertex.id)
            .is_some_and(|machine| machine.id == placement.machine);
        if there
            && !placed.contains(vertex.id.as_str())
            && !pinned.exclude.contains(&vertex.id)
        {
            pinned.exclude.push(vertex.id.clone());
        }
    }
    pinned
}

impl HolderPod {
    /// The API access of the holder's context: its kubeconfig view, printed
    /// by kubectl.
    async fn access(&self, config: &Config) -> Result<kube::Access> {
        let args = kube::view_args(self.kubeconfig.as_deref(), &self.context);
        let view = process::run(config, &self.kubectl, &args)
            .await?
            .success()?
            .stdout;
        kube::Access::from_view(&view)
            .map_err(|reason| fault(ErrorKind::InvalidData, reason))
    }

    /// The pods collection of the holder's namespace.
    fn pods(&self) -> String {
        format!("/api/v1/namespaces/{}/pods", self.namespace)
    }

    /// Creates the holder Pod of `manifest` through the API.
    async fn create(&self, config: &Config, manifest: &Value) -> Result<()> {
        let body = ::serde_json::to_vec(manifest)?;
        self.access(config)
            .await?
            .call("POST", &self.pods(), &body, api_span(config))
            .await
            .map_err(|reason| fault(ErrorKind::Other, reason))?;
        Ok(())
    }

    /// Deletes the holder Pod through the API; a Pod already gone counts as
    /// deleted.
    async fn delete(&self, config: &Config) -> Result<()> {
        let path = format!("{}/{}", self.pods(), self.name);
        let reply = self
            .access(config)
            .await?
            .send("DELETE", &path, &[], api_span(config))
            .await
            .map_err(|reason| fault(ErrorKind::Other, reason))?;
        if reply.status == NOT_FOUND {
            return Ok(());
        }
        reply
            .answer()
            .map_err(|reason| fault(ErrorKind::Other, reason))?;
        Ok(())
    }
}

/// The deadline of one API call: the configured tool deadline.
fn api_span(config: &Config) -> Duration {
    Duration::from_secs(config.tool_secs.max(1))
}

impl Owner {
    async fn release(self, lease: &str) -> Result<Report> {
        match self {
            Self::Ledger(config) => Ledger::new(&config).release(lease).await,
            Self::Peer(peer) => {
                Peer::parse(&peer)?
                    .post(
                        &format!("{PREFIX}/leases/{lease}/release"),
                        &json!({}),
                    )
                    .await
            }
            Self::Holder { config, pod } => {
                pod.delete(&config).await?;
                Ledger::new(&config).release(lease).await
            }
        }
    }

    async fn renew(&self, lease: &str, ttl_ms: Option<u64>) -> Result<Lease> {
        match self {
            Self::Ledger(config) | Self::Holder { config, .. } => {
                Ledger::new(config).renew(lease, ttl_ms).await
            }
            Self::Peer(peer) => {
                Peer::parse(peer)?
                    .post(
                        &format!("{PREFIX}/leases/{lease}/renew"),
                        &json!({ "ttlMs": ttl_ms }),
                    )
                    .await
            }
        }
    }
}

impl Claim {
    async fn new(report: Report, owner: Owner, config: &Config) -> Self {
        let releaser = releaser(config, &report.lease.id).await;
        let Report { lease, outcomes } = report;
        let machine = machine_vertex(&lease.machine);
        let mut devices: Vec<Device> = lease
            .devices
            .iter()
            .map(|device| Device {
                id: device.id.clone(),
                machine: machine.clone(),
                ordinal: device.ordinal,
                bdf: (!device.bdf.is_empty()).then(|| device.bdf.clone()),
                cluster: device.kube.as_ref().map(|kube| kube.cluster.clone()),
                node: device.kube.as_ref().map(|kube| kube.node.clone()),
                unit: device.kube.as_ref().map(|kube| kube.device.clone()),
                numa_node: device.numa_node,
            })
            .collect();
        devices.sort_by_key(|device| device.ordinal);
        Self {
            lease,
            devices,
            outcomes,
            owner: Some(owner),
            releaser,
        }
    }

    /// The devices in ring order.
    pub fn devices(&self) -> &[Device] {
        &self.devices
    }

    /// The lease behind the claim.
    pub const fn lease(&self) -> &Lease {
        &self.lease
    }

    /// The hardware changes the grant made.
    pub fn outcomes(&self) -> &[Outcome] {
        &self.outcomes
    }

    /// The placement the claim took.
    pub const fn placement(&self) -> Option<&Placement> {
        self.lease.placement.as_ref()
    }

    /// Extends the lease by its TTL from now; a claim a peer gateway serves
    /// renews within its TTL.
    pub async fn renew(&mut self, ttl_ms: Option<u64>) -> Result<&Lease> {
        let Some(owner) = &self.owner else {
            return Err(fault(
                ErrorKind::NotFound,
                format!("lease {} released", self.lease.id),
            ));
        };
        self.lease = owner.renew(&self.lease.id, ttl_ms).await?;
        Ok(&self.lease)
    }

    /// Returns the devices and answers the report of the release.
    pub async fn release(mut self) -> Result<Report> {
        match self.owner.take() {
            Some(owner) => owner.release(&self.lease.id).await,
            None => Err(fault(
                ErrorKind::NotFound,
                format!("lease {} released", self.lease.id),
            )),
        }
    }

    /// Hands the lease over without returning the devices; its holder
    /// releases it through the ledger or the gateway that granted it.
    pub fn into_lease(mut self) -> Lease {
        self.owner = None;
        self.lease.clone()
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.take() {
            let lease = self.lease.id.clone();
            cfg_select! {
                feature = "runtime" => release_now(owner, lease),
                _ => {
                    if let Some(releaser) = self.releaser.take() {
                        releaser.run(Return {
                            lease,
                            owner,
                            log: None,
                        });
                    }
                }
            }
        }
    }
}

#[cfg(not(feature = "runtime"))]
impl Releaser {
    /// Runs `<tool> --return <order>` to its exit inside `drop`: process
    /// spawn, status and wait complete inline on every eDMA. `drop` checks
    /// the tool's status for [`STATUS_WINDOW_MS`], so a local release
    /// returns as soon as the tool exits, and then sleeps in the host's wait
    /// until the tool exits or the deadline passes, so a long release (VFIO
    /// mode) costs the waiting thread close to zero CPU. A failed release
    /// keeps its words in `<state>/proc/release-<lease>.err`; a release past
    /// the deadline runs on, and the ledger's reclaim stays the backstop.
    fn run(self, mut order: Return) {
        use wasm_direct_core::{builtins::process as host, future::block_on};

        let log = format!("{}/release-{}.err", self.dir, order.lease);
        order.log = Some(log.clone());
        let Ok(text) = ::serde_json::to_string(&order) else {
            return;
        };
        let Ok(handle) = block_on(host::spawn(
            &self.program,
            &["--return", &text],
            "/",
            "",
            &log,
        )) else {
            return;
        };
        let window = block_on(process::now_ms())
            .map(|start| start..start.saturating_add(STATUS_WINDOW_MS.into()));
        loop {
            match block_on(host::status(handle)) {
                // -1: the tool runs on.
                Ok(-1) => {}
                Ok(_) => {
                    let _ = block_on(host::release(handle));
                    return;
                }
                Err(_) => return,
            }
            let within = match (&window, block_on(process::now_ms())) {
                (Ok(window), Ok(now)) => window.contains(&now),
                _ => false,
            };
            if !within {
                break;
            }
        }
        let mut left = self.wait_ms.saturating_sub(STATUS_WINDOW_MS);
        while left > 0 {
            let slice = left.min(WAIT_SLICE_MS);
            match block_on(host::wait(handle, slice)) {
                Ok(_) => {
                    let _ = block_on(host::release(handle));
                    return;
                }
                Err(error) if *error.kind() == ErrorKind::TimedOut => {
                    left -= slice
                }
                Err(_) => return,
            }
        }
    }
}

/// Runs a release to its end inside `drop`: a thread of its own over a
/// runtime with the default eDMA, joined before `drop` ends.
#[cfg(feature = "runtime")]
fn release_now(owner: Owner, lease: String) {
    let id = lease.clone();
    let ran = std::thread::Builder::new()
        .name(String::from("polylogy-release"))
        .spawn(move || {
            wasm_direct_core::try_block_on(async {
                release_reported(owner, lease).await;
                Ok(())
            })
        })
        .map(std::thread::JoinHandle::join);
    match ran {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => {
            ::wasm_direct_core::tracing::warn!(
                "polylogy lease {id} release on drop: runtime {error}"
            );
        }
        Ok(Err(_)) => {
            ::wasm_direct_core::tracing::warn!(
                "polylogy lease {id} release on drop panicked"
            );
        }
        Err(error) => {
            ::wasm_direct_core::tracing::warn!(
                "polylogy lease {id} release on drop: thread {error}"
            );
        }
    }
}

/// Releases a lease and reports a failure as a warning event; the ledger
/// reclaims a lease it keeps once its holder is gone and its TTL passes.
#[cfg(feature = "runtime")]
async fn release_reported(owner: Owner, lease: String) {
    if let Err(failure) = owner.release(&lease).await {
        ::wasm_direct_core::tracing::warn!(
            "polylogy lease {lease} release on drop: {}; the ledger reclaims it once its holder is gone and its TTL passes",
            failure.message()
        );
    }
}
