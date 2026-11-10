//! Kubernetes clusters read through their API, strictly read-only.
//!
//! For every context the polylogy config names, `kubectl` (spawned through
//! the core `process` operations) prints the flattened kubeconfig view
//! (`config view --minify --flatten`): the API server URL, its certificate
//! authority and the client certificate, key or token. The https client of
//! `wasm-direct-tls` then asks that server for `/version`, the nodes, the
//! pods with the extended resources they request and, where the API serves
//! `resource.k8s.io`, the ResourceSlices and ResourceClaims of its preferred
//! version. Every call is a get or a list. The cluster becomes a `Cluster`
//! vertex (outside polylogy's control) aliased by its API URL and the
//! address its host resolves to; every node becomes a `Machine` of origin
//! `kubernetes` with its labels, addresses, capacity, allocatable resources
//! and ResourceSlice devices, joined to the cluster by a `member` edge;
//! every unit of an extended resource and every ResourceSlice device becomes
//! a `KubeDevice` inside its node. A unit a running or pending pod requests
//! is `Held` by that pod, a device an allocated ResourceClaim names is `Held`
//! by that claim, and every other device is `Free`. A context that answers
//! with an error becomes a `Cluster` vertex whose availability carries the
//! error.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{
    cell::Cell, future::Future, net::Ipv4Addr, pin::Pin, time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use polylogy_graph::{
    Availability, Edge, EdgeBody, Graph, Holder, Vertex, id,
    vertex::{
        Body, Cluster, KubeDevice, Machine, NodeAddress, Origin, quantity_count,
    },
};
use serde::{Deserialize, Serialize};
use wasm_direct_core::{builtins, futures::future};
use wasm_direct_tls::{Credentials, Halt, Request, Response};

use crate::{
    consts::kube::{NODES, PODS, RESOURCE_GROUP, VERSION},
    tool::{Exit, Job, Tools, now_ms},
};

/// One context the config names, by name alone or with its settings.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum ContextEntry {
    Name(String),
    Full(Context),
}

impl ContextEntry {
    pub fn context(&self) -> Context {
        match self {
            Self::Name(name) => Context {
                name: name.clone(),
                ..Context::default()
            },
            Self::Full(context) => context.clone(),
        }
    }
}

/// One cluster context.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Context {
    /// The kubeconfig context name; it names the cluster vertex.
    pub name: String,
    /// Labels the cluster vertex carries.
    pub labels: BTreeMap<String, String>,
    /// Whether polylogy writes objects there; `false` keeps every call a get,
    /// a list or a watch.
    pub writable: bool,
}

/// The `kubernetes` object of the polylogy config.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Config {
    /// The kubeconfig kubectl reads; absent leaves kubectl's own default
    /// (`$KUBECONFIG`, then `~/.kube/config`).
    pub kubeconfig: Option<String>,
    pub contexts: Vec<ContextEntry>,
    /// The tool name or path of the kubectl that prints each context's
    /// kubeconfig view.
    pub kubectl: String,
    /// An extended resource with at most this many allocatable units becomes
    /// one device vertex per unit; a larger one becomes one pooled vertex.
    pub unit_limit: u64,
    /// The deadline of one kubectl run and of one API call.
    pub secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            kubeconfig: None,
            contexts: Vec::new(),
            kubectl: String::from("kubectl"),
            unit_limit: 64,
            secs: 60,
        }
    }
}

/// What one context answers, for the path walk and the report.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Reading {
    pub context: String,
    /// The cluster vertex id.
    pub cluster: String,
    pub server: Option<String>,
    /// The addresses the API server host resolves to.
    pub endpoint_addresses: Vec<Ipv4Addr>,
    /// Node vertex ids with their IPv4 addresses.
    pub nodes: Vec<(String, Vec<Ipv4Addr>)>,
    /// The error the context answers with, when it answers with one.
    pub error: Option<String>,
    /// Calls that answered with an error while the cluster answers (a
    /// resource the API leaves unserved).
    pub notes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct List<T> {
    #[serde(default = "Vec::new")]
    items: Vec<T>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Meta {
    namespace: String,
    name: String,
    labels: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct NodeSpec {
    unschedulable: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Condition {
    #[serde(rename = "type")]
    kind: String,
    status: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct NodeInfo {
    #[serde(rename = "machineID")]
    machine_id: String,
    #[serde(rename = "systemUUID")]
    system_uuid: String,
    architecture: String,
    #[serde(rename = "kernelVersion")]
    kernel_version: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct NodeStatus {
    addresses: Vec<NodeAddress>,
    capacity: BTreeMap<String, String>,
    allocatable: BTreeMap<String, String>,
    conditions: Vec<Condition>,
    node_info: NodeInfo,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Node {
    metadata: Meta,
    spec: NodeSpec,
    status: NodeStatus,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Pool {
    name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Basic {
    attributes: BTreeMap<String, ::serde_json::Value>,
    capacity: BTreeMap<String, ::serde_json::Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Device {
    name: String,
    attributes: BTreeMap<String, ::serde_json::Value>,
    capacity: BTreeMap<String, ::serde_json::Value>,
    basic: Option<Basic>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct SliceSpec {
    driver: String,
    pool: Pool,
    node_name: Option<String>,
    devices: Vec<Device>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Slice {
    spec: SliceSpec,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AllocatedDevice {
    driver: String,
    pool: String,
    device: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AllocatedDevices {
    results: Vec<AllocatedDevice>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Allocation {
    devices: AllocatedDevices,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ClaimStatus {
    allocation: Option<Allocation>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ResourceClaim {
    metadata: Meta,
    status: ClaimStatus,
}

/// The extended resources one pod requests on its node.
#[derive(Debug, Default)]
struct PodUse {
    namespace: String,
    name: String,
    node: String,
    /// Units per resource: the larger of the containers' sum and the largest
    /// init container request.
    units: BTreeMap<String, u64>,
}

/// What the cluster reports in use: pods by node, allocated claims by
/// `driver/pool/device`.
#[derive(Debug, Default)]
struct Usage {
    /// `None` when the pod list answers with an error.
    pods: Option<Vec<PodUse>>,
    claims: BTreeMap<String, Vec<Holder>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Resources {
    requests: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Container {
    resources: Resources,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct PodSpec {
    node_name: String,
    containers: Vec<Container>,
    init_containers: Vec<Container>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PodStatus {
    phase: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Pod {
    metadata: Meta,
    spec: PodSpec,
    status: PodStatus,
}

/// The extended-resource units the containers request, folded per
/// resource.
fn requests(
    containers: &[Container],
    fold: fn(u64, u64) -> u64,
) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for (resource, quantity) in containers
        .iter()
        .flat_map(|container| &container.resources.requests)
    {
        if let (true, Some(count)) =
            (resource.contains('/'), quantity_count(quantity))
        {
            let entry = out.entry(resource.clone()).or_insert(0);
            *entry = fold(*entry, count);
        }
    }
    out
}

/// The pods that hold extended resources: bound to a node and neither
/// succeeded nor failed.
fn pod_uses(pods: Vec<Pod>) -> Vec<PodUse> {
    pods.into_iter()
        .filter_map(|pod| {
            let Pod {
                metadata,
                spec,
                status,
            } = pod;
            if spec.node_name.is_empty()
                || matches!(status.phase.as_str(), "Succeeded" | "Failed")
            {
                return None;
            }
            let mut units =
                requests(&spec.containers, |sum, count| sum + count);
            for (resource, count) in requests(&spec.init_containers, u64::max) {
                let entry = units.entry(resource).or_insert(0);
                *entry = (*entry).max(count);
            }
            units.retain(|_, count| *count > 0);
            (!units.is_empty()).then_some(PodUse {
                namespace: metadata.namespace,
                name: metadata.name,
                node: spec.node_name,
                units,
            })
        })
        .collect()
}

/// The holders of every device an allocated ResourceClaim names, by
/// `driver/pool/device`.
fn claim_holders(claims: Vec<ResourceClaim>) -> BTreeMap<String, Vec<Holder>> {
    let mut out: BTreeMap<String, Vec<Holder>> = BTreeMap::new();
    for claim in claims {
        let Some(allocation) = claim.status.allocation else {
            continue;
        };
        for result in allocation.devices.results {
            out.entry(format!(
                "{}/{}/{}",
                result.driver, result.pool, result.device
            ))
            .or_default()
            .push(Holder::ResourceClaim {
                namespace: claim.metadata.namespace.clone(),
                name: claim.metadata.name.clone(),
            });
        }
    }
    out
}

/// `Held` by the holders, `Free` without any.
fn availability(holders: Vec<Holder>) -> Availability {
    if holders.is_empty() {
        Availability::Free
    } else {
        Availability::Held { holders }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Version {
    #[serde(rename = "gitVersion")]
    git_version: Option<String>,
}

/// The text of one attribute or capacity value (`{"string": ..}`,
/// `{"int": ..}`, `{"bool": ..}`, `{"version": ..}`, `{"value": ..}`).
fn value_text(value: &::serde_json::Value) -> String {
    match value {
        ::serde_json::Value::Object(map) => {
            map.values().next().map(value_text).unwrap_or_default()
        }
        ::serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// The host of a URL: `https://host:port/path` → `host`.
pub fn url_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split('/').next().unwrap_or(rest);
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if let Some(bracketed) = authority.strip_prefix('[') {
        return bracketed.split(']').next().unwrap_or(bracketed);
    }
    authority.split(':').next().unwrap_or(authority)
}

/// The arguments of the kubectl run that prints the flattened kubeconfig
/// view of `context`.
pub fn view_args<'a>(
    kubeconfig: Option<&'a str>,
    context: &'a str,
) -> Vec<&'a str> {
    let mut args = Vec::new();
    if let Some(path) = kubeconfig {
        args.extend(["--kubeconfig", path]);
    }
    args.extend([
        "--context",
        context,
        "config",
        "view",
        "--minify",
        "--flatten",
        "-o",
        "json",
    ]);
    args
}

/// The resolution of a host name to its IPv4 address over the resolver of
/// `/etc/resolv.conf`; an address literal answers itself.
pub async fn resolve(host: &str) -> Vec<Ipv4Addr> {
    if let Ok(address) = host.parse() {
        return vec![address];
    }
    ::wasm_direct_tls::resolve(host).await.into_iter().collect()
}

/// The deadline one API call gives way to.
struct Deadline {
    /// The wall clock millisecond the call ends at.
    at: u64,
    /// Set once a wait for the deadline reaches it.
    passed: Cell<bool>,
}

impl Deadline {
    /// The deadline `span` from now.
    async fn after(span: Duration) -> Self {
        let span = u64::try_from(span.as_millis()).unwrap_or(u64::MAX);
        Self {
            at: now_ms().await.saturating_add(span),
            passed: Cell::new(false),
        }
    }
}

impl Halt for Deadline {
    fn halted(&self) -> bool {
        self.passed.get()
    }

    fn halting(&self) -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async move {
            let rest = self.at.saturating_sub(now_ms().await);
            if rest > 0
                && let Err(error) =
                    builtins::time::sleep(Duration::from_millis(rest)).await
            {
                ::wasm_direct_core::tracing::warn!("failed to sleep: {error}");
            }
            self.passed.set(true);
        })
    }
}

/// The cluster entry of a kubeconfig view.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct ViewCluster {
    server: String,
    certificate_authority_data: String,
    proxy_url: Option<String>,
    tls_server_name: Option<String>,
}

/// The user entry of a kubeconfig view.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct ViewUser {
    client_certificate_data: String,
    client_key_data: String,
    token: String,
    exec: Option<::serde_json::Value>,
    auth_provider: Option<::serde_json::Value>,
    username: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ViewClusterEntry {
    cluster: ViewCluster,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ViewUserEntry {
    user: ViewUser,
}

/// A flattened, minified kubeconfig view: one cluster and one user.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct View {
    clusters: Vec<ViewClusterEntry>,
    users: Vec<ViewUserEntry>,
}

/// The API status object of an answer outside 2xx.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Status {
    reason: String,
    message: String,
}

/// What one API call answers: the body of a 2xx status, or the reason of
/// every other end.
pub type Answer = core::result::Result<String, String>;

/// The API access one kubeconfig context grants: the server, its
/// certificate authority and the client certificate and key or the bearer
/// token.
#[derive(Clone, Debug, Default)]
pub struct Access {
    /// The API server URL.
    pub server: String,
    ca: Vec<u8>,
    cert: Vec<u8>,
    key: Vec<u8>,
    /// The `Authorization` value of a bearer token.
    bearer: Option<String>,
}

/// The PEM text of a base64 `*-data` field.
fn pem(field: &str, data: &str) -> core::result::Result<Vec<u8>, String> {
    STANDARD
        .decode(data.trim())
        .map_err(|error| format!("{field}: {error}"))
}

impl Access {
    /// Reads the access out of the JSON of a flattened, minified kubeconfig
    /// view.
    pub fn from_view(view: &str) -> core::result::Result<Self, String> {
        let view: View = ::serde_json::from_str(view)
            .map_err(|error| format!("kubeconfig view: {error}"))?;
        let cluster = view
            .clusters
            .into_iter()
            .next()
            .map(|entry| entry.cluster)
            .unwrap_or_default();
        let user = view
            .users
            .into_iter()
            .next()
            .map(|entry| entry.user)
            .unwrap_or_default();
        let unserved = [
            ("proxy-url", cluster.proxy_url.is_some()),
            ("tls-server-name", cluster.tls_server_name.is_some()),
            ("exec", user.exec.is_some()),
            ("auth-provider", user.auth_provider.is_some()),
            ("username", user.username.is_some()),
        ]
        .into_iter()
        .filter_map(|(field, set)| set.then_some(field))
        .collect::<Vec<_>>();
        if !unserved.is_empty() {
            return Err(format!(
                "kubeconfig view names {}: the API client takes the server, \
                 its certificate authority and a client certificate, key or \
                 token",
                unserved.join(", "),
            ));
        }
        if cluster.server.is_empty() {
            return Err(String::from("kubeconfig view: the server is empty"));
        }
        Ok(Self {
            server: cluster.server,
            ca: pem(
                "certificate-authority-data",
                &cluster.certificate_authority_data,
            )?,
            cert: pem(
                "client-certificate-data",
                &user.client_certificate_data,
            )?,
            key: pem("client-key-data", &user.client_key_data)?,
            bearer: (!user.token.is_empty())
                .then(|| format!("Bearer {}", user.token)),
        })
    }

    /// Sends one API request within `span` and answers its status and
    /// body, or the reason of a call that ends before an answer.
    pub async fn send(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        span: Duration,
    ) -> core::result::Result<Reply, String> {
        let url = format!("{}{path}", self.server.trim_end_matches('/'));
        let mut headers = vec![("Accept", "application/json")];
        if !body.is_empty() {
            headers.push(("Content-Type", "application/json"));
        }
        if let Some(bearer) = &self.bearer {
            headers.push(("Authorization", bearer.as_str()));
        }
        let credentials = Credentials {
            ca_pem: &self.ca,
            client_cert_pem: &self.cert,
            client_key_pem: &self.key,
        };
        let request = Request {
            method,
            url: &url,
            headers: &headers,
            body,
        };
        let deadline = Deadline::after(span).await;
        match request
            .halting_with_credentials(&credentials, &deadline)
            .await
        {
            Ok(Some(response)) => Ok(Reply::from(response)),
            Ok(None) => Err(format!(
                "Unable to connect to the server: {url} answers past the \
                 deadline of {} s",
                span.as_secs(),
            )),
            Err(error) => {
                Err(format!("Unable to connect to the server: {error}"))
            }
        }
    }

    /// Sends one API request within `span` and answers the body of a 2xx
    /// status, or the reason of every other end in kubectl's wording.
    pub async fn call(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        span: Duration,
    ) -> Answer {
        self.send(method, path, body, span)
            .await
            .and_then(Reply::answer)
    }

    /// Sends one get within `span`.
    pub async fn get(&self, path: &str, span: Duration) -> Answer {
        self.call("GET", path, &[], span).await
    }
}

/// One API answer: its status and body.
#[derive(Clone, Debug, Default)]
pub struct Reply {
    pub status: u16,
    pub body: String,
}

impl From<Response> for Reply {
    fn from(response: Response) -> Self {
        Self {
            status: response.status,
            body: String::from_utf8_lossy(&response.body).into_owned(),
        }
    }
}

impl Reply {
    /// The body of a 2xx status, or `Error from server (<reason>):
    /// <message>`.
    pub fn answer(self) -> Answer {
        if (200..300).contains(&self.status) {
            return Ok(self.body);
        }
        match ::serde_json::from_str::<Status>(&self.body) {
            Ok(status) if !status.message.is_empty() => Err(format!(
                "Error from server ({}): {}",
                status.reason, status.message,
            )),
            _ => Err(format!(
                "Error from server: status {} {}",
                self.status,
                self.body.trim(),
            )),
        }
    }
}

/// What the API of one context answers.
struct Answers {
    version: Answer,
    nodes: Answer,
    slices: Answer,
    pods: Answer,
    claims: Answer,
}

impl Answers {
    /// Every call answering `reason`.
    fn every(reason: &str) -> Self {
        let reason = || Err(reason.to_string());
        Self {
            version: reason(),
            nodes: reason(),
            slices: reason(),
            pods: reason(),
            claims: reason(),
        }
    }
}

/// The preferred version of the `resource.k8s.io` group document.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Group {
    preferred_version: GroupVersion,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GroupVersion {
    version: String,
}

/// Asks the API of one context's view for everything a read takes: the
/// version, the nodes and the pods, then the ResourceSlices and the
/// ResourceClaims of the preferred `resource.k8s.io` version.
async fn ask(view: &Exit, span: Duration) -> Answers {
    let access = if view.ok() {
        Access::from_view(&view.stdout)
    } else {
        Err(view.reason())
    };
    let access = match access {
        Ok(access) => access,
        Err(reason) => return Answers::every(&reason),
    };
    let (version, nodes, pods, group) = future::join4(
        access.get(VERSION, span),
        access.get(NODES, span),
        access.get(PODS, span),
        access.get(RESOURCE_GROUP, span),
    )
    .await;
    let group = group.and_then(|body| {
        ::serde_json::from_str::<Group>(&body)
            .map(|group| group.preferred_version.version)
            .map_err(|error| format!("{RESOURCE_GROUP}: {error}"))
    });
    let (slices, claims) = match group {
        Ok(version) => {
            let slices = format!("{RESOURCE_GROUP}/{version}/resourceslices");
            let claims = format!("{RESOURCE_GROUP}/{version}/resourceclaims");
            future::join(access.get(&slices, span), access.get(&claims, span))
                .await
        }
        Err(reason) => (Err(reason.clone()), Err(reason)),
    };
    Answers {
        version,
        nodes,
        slices,
        pods,
        claims,
    }
}

fn device_attributes(
    device: &Device,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let (attributes, capacity) = match &device.basic {
        Some(basic) if device.attributes.is_empty() => {
            (&basic.attributes, &basic.capacity)
        }
        _ => (&device.attributes, &device.capacity),
    };
    (
        attributes
            .iter()
            .map(|(key, value)| (key.clone(), value_text(value)))
            .collect(),
        capacity
            .iter()
            .map(|(key, value)| (key.clone(), value_text(value)))
            .collect(),
    )
}

fn attribute<'a>(
    attributes: &'a BTreeMap<String, String>,
    suffixes: &[&str],
) -> Option<&'a String> {
    attributes.iter().find_map(|(key, value)| {
        let leaf = key.rsplit('/').next().unwrap_or(key);
        suffixes
            .iter()
            .any(|suffix| leaf.eq_ignore_ascii_case(suffix))
            .then_some(value)
    })
}

fn roles(labels: &BTreeMap<String, String>) -> Vec<String> {
    labels
        .keys()
        .filter_map(|key| key.strip_prefix("node-role.kubernetes.io/"))
        .filter(|role| !role.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn edge_dotted(graph: &mut Graph, from: &str, to: &str, body: EdgeBody) {
    graph.connect(Edge::new(from.to_string(), to.to_string(), body).dotted());
}

/// Reads every context and answers the fragment with one reading each.
pub async fn read(config: &Config, tools: &Tools) -> (Graph, Vec<Reading>) {
    let span = Duration::from_secs(config.secs.max(1));
    let contexts: Vec<Context> =
        config.contexts.iter().map(ContextEntry::context).collect();
    let jobs = contexts
        .iter()
        .map(|context| {
            Job::new(
                &config.kubectl,
                &view_args(config.kubeconfig.as_deref(), &context.name),
            )
        })
        .collect();
    let views = tools.run_all(jobs, 16, span).await;
    let answers =
        future::join_all(views.iter().map(|view| ask(view, span))).await;
    let mut graph = Graph::default();
    let mut readings = Vec::new();
    for ((context, view), answers) in contexts.iter().zip(&views).zip(answers) {
        let Answers {
            version,
            nodes,
            slices,
            pods,
            claims,
        } = answers;
        let cluster_id = id::cluster(&context.name);
        let mut reading = Reading {
            context: context.name.clone(),
            cluster: cluster_id.clone(),
            ..Reading::default()
        };
        reading.server =
            ::serde_json::from_str::<::serde_json::Value>(&view.stdout)
                .ok()
                .and_then(|value| {
                    value
                        .pointer("/clusters/0/cluster/server")
                        .and_then(::serde_json::Value::as_str)
                        .map(ToString::to_string)
                });
        if let Some(server) = &reading.server {
            reading.endpoint_addresses = resolve(url_host(server)).await;
        }
        let mut cluster = Vertex::new(
            cluster_id.clone(),
            Body::Cluster(Cluster {
                name: context.name.clone(),
                endpoints: reading.server.iter().cloned().collect(),
                version: version
                    .as_deref()
                    .ok()
                    .and_then(|body| {
                        ::serde_json::from_str::<Version>(body).ok()
                    })
                    .and_then(|version| version.git_version),
                writable: context.writable,
                labels: context.labels.clone(),
            }),
        );
        if let Some(server) = &reading.server {
            cluster = cluster.alias(id::endpoint_alias(server));
        }
        for address in &reading.endpoint_addresses {
            cluster = cluster.alias(id::address_alias(&address.to_string()));
        }
        let parsed = nodes.and_then(|body| {
            ::serde_json::from_str::<List<Node>>(&body)
                .map_err(|error| format!("nodes: {error}"))
        });
        let list = match parsed {
            Ok(list) => list,
            Err(error) => {
                cluster = cluster.available(Availability::Faulted {
                    reason: error.clone(),
                });
                graph.upsert(cluster);
                reading.error = Some(error);
                readings.push(reading);
                continue;
            }
        };
        graph.upsert(cluster);
        let slices: Vec<Slice> = match slices.and_then(|body| {
            ::serde_json::from_str::<List<Slice>>(&body)
                .map_err(|error| error.to_string())
        }) {
            Ok(list) => list.items,
            Err(reason) => {
                reading.notes.push(format!("resourceslices: {reason}"));
                Vec::new()
            }
        };
        if let Err(reason) = &version {
            reading.notes.push(format!("version: {reason}"));
        }
        let mut usage = Usage::default();
        match pods.and_then(|body| {
            ::serde_json::from_str::<List<Pod>>(&body)
                .map_err(|error| error.to_string())
        }) {
            Ok(list) => usage.pods = Some(pod_uses(list.items)),
            Err(reason) => reading.notes.push(format!("pods: {reason}")),
        }
        match claims.and_then(|body| {
            ::serde_json::from_str::<List<ResourceClaim>>(&body)
                .map_err(|error| error.to_string())
        }) {
            Ok(list) => usage.claims = claim_holders(list.items),
            Err(reason) => {
                reading.notes.push(format!("resourceclaims: {reason}"))
            }
        }
        ingest(
            config,
            context,
            &cluster_id,
            list.items,
            slices,
            &usage,
            &mut graph,
            &mut reading,
        );
        readings.push(reading);
    }
    (graph, readings)
}

/// Turns one cluster's nodes and slices into vertices and edges, each
/// device with the availability the cluster's usage gives it.
#[expect(clippy::too_many_arguments, reason = "one cluster's whole reading")]
fn ingest(
    config: &Config,
    context: &Context,
    cluster_id: &str,
    nodes: Vec<Node>,
    slices: Vec<Slice>,
    usage: &Usage,
    graph: &mut Graph,
    reading: &mut Reading,
) {
    let ctx = context.name.as_str();
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for node in &nodes {
        let key = node.status.node_info.machine_id.as_str();
        if !key.is_empty() {
            *seen.entry(key).or_default() += 1;
        }
    }
    let mut node_ids: BTreeMap<String, String> = BTreeMap::new();
    for node in &nodes {
        let key = node.status.node_info.machine_id.as_str();
        let vertex_id = if !key.is_empty() && seen.get(key) == Some(&1) {
            id::machine(key)
        } else {
            id::kube_node(ctx, &node.metadata.name)
        };
        node_ids.insert(node.metadata.name.clone(), vertex_id);
    }
    let mut dra: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for slice in &slices {
        let node = slice.spec.node_name.clone().unwrap_or_default();
        for device in &slice.spec.devices {
            dra.entry(node.clone()).or_default().push(format!(
                "{}/{}/{}",
                slice.spec.driver, slice.spec.pool.name, device.name
            ));
        }
    }
    for node in nodes {
        let Node {
            metadata,
            spec,
            status,
        } = node;
        let vertex_id = node_ids[&metadata.name].clone();
        let ready = status
            .conditions
            .iter()
            .find(|condition| condition.kind == "Ready")
            .map(|condition| condition.status == "True" && !spec.unschedulable);
        let hostname = status
            .addresses
            .iter()
            .find(|address| address.kind == "Hostname")
            .map(|address| address.address.clone())
            .or_else(|| metadata.labels.get("kubernetes.io/hostname").cloned())
            .unwrap_or_else(|| metadata.name.clone());
        let addresses: Vec<Ipv4Addr> = status
            .addresses
            .iter()
            .filter(|address| address.kind.ends_with("IP"))
            .filter_map(|address| address.address.parse().ok())
            .collect();
        reading.nodes.push((vertex_id.clone(), addresses));
        let uuid = status.node_info.system_uuid.to_ascii_lowercase();
        let roles = roles(&metadata.labels);
        let extended: Vec<(String, u64)> = status
            .allocatable
            .iter()
            .filter(|(resource, _)| resource.contains('/'))
            .filter_map(|(resource, quantity)| {
                Some((resource.clone(), quantity_count(quantity)?))
            })
            .filter(|(_, count)| *count > 0)
            .collect();
        let mut vertex = Vertex::new(
            vertex_id.clone(),
            Body::Machine(Machine {
                machine_id: status.node_info.machine_id.clone(),
                hostname,
                arch: status.node_info.architecture.clone(),
                kernel: status.node_info.kernel_version.clone(),
                cpus: status
                    .capacity
                    .get("cpu")
                    .and_then(|cpu| quantity_count(cpu))
                    .and_then(|cpus| u32::try_from(cpus).ok())
                    .unwrap_or(0),
                product_uuid: (!uuid.is_empty()).then(|| uuid.clone()),
                origin: Origin::Kubernetes,
                cluster: Some(cluster_id.to_string()),
                node: Some(metadata.name.clone()),
                addresses: status.addresses,
                labels: metadata.labels,
                capacity: status.capacity,
                allocatable: status.allocatable,
                dra_devices: dra
                    .get(&metadata.name)
                    .cloned()
                    .unwrap_or_default(),
                ready,
            }),
        )
        .alias(id::kube_node(ctx, &metadata.name));
        if !uuid.is_empty() {
            vertex = vertex.alias(format!("uuid:{uuid}"));
        }
        graph.vertices.push(vertex);
        edge_dotted(graph, cluster_id, &vertex_id, EdgeBody::Member { roles });
        for (resource, count) in extended {
            let units: Vec<(String, BTreeMap<String, String>)> =
                if count <= config.unit_limit {
                    (0..count)
                        .map(|index| {
                            (format!("{resource}/{index}"), BTreeMap::new())
                        })
                        .collect()
                } else {
                    vec![(
                        resource.clone(),
                        BTreeMap::from([(
                            String::from("units"),
                            count.to_string(),
                        )]),
                    )]
                };
            // The pods requesting the resource on this node, one holder per
            // requested unit, in list order.
            let mut holders = usage
                .pods
                .iter()
                .flatten()
                .filter(|pod| pod.node == metadata.name)
                .flat_map(|pod| {
                    let units = pod.units.get(&resource).copied().unwrap_or(0);
                    (0..units).map(|_| Holder::Pod {
                        namespace: pod.namespace.clone(),
                        name: pod.name.clone(),
                    })
                });
            let pooled = units.len() == 1 && count > config.unit_limit;
            for (name, mut capacity) in units {
                let device = id::kube_device(ctx, &metadata.name, &name);
                let held: Vec<Holder> = if pooled {
                    let mut all: Vec<Holder> = holders.by_ref().collect();
                    capacity
                        .insert(String::from("used"), all.len().to_string());
                    if u64::try_from(all.len()).unwrap_or(u64::MAX) < count {
                        all.clear();
                    }
                    all.dedup();
                    all
                } else {
                    holders.next().into_iter().collect()
                };
                let mut vertex = Vertex::new(
                    device.clone(),
                    Body::KubeDevice(KubeDevice {
                        cluster: cluster_id.to_string(),
                        node: metadata.name.clone(),
                        name,
                        resource: Some(resource.clone()),
                        capacity,
                        ..KubeDevice::default()
                    }),
                );
                if usage.pods.is_some() {
                    vertex = vertex.available(availability(held));
                }
                graph.vertices.push(vertex);
                edge_dotted(graph, &vertex_id, &device, EdgeBody::Contains);
            }
        }
    }
    let mut placed: BTreeSet<String> = BTreeSet::new();
    for slice in slices {
        let SliceSpec {
            driver,
            pool,
            node_name,
            devices,
        } = slice.spec;
        let node = node_name.unwrap_or_default();
        let holder = node_ids
            .get(&node)
            .cloned()
            .unwrap_or_else(|| cluster_id.to_string());
        let node_key = if node.is_empty() { "*" } else { node.as_str() };
        for device in devices {
            let (attributes, capacity) = device_attributes(&device);
            let device_id = id::kube_device(
                ctx,
                node_key,
                &format!("{driver}/{}/{}", pool.name, device.name),
            );
            if !placed.insert(device_id.clone()) {
                continue;
            }
            let held = usage
                .claims
                .get(&format!("{driver}/{}/{}", pool.name, device.name))
                .cloned()
                .unwrap_or_default();
            graph.vertices.push(
                Vertex::new(
                    device_id.clone(),
                    Body::KubeDevice(KubeDevice {
                        cluster: cluster_id.to_string(),
                        node: node.clone(),
                        name: device.name.clone(),
                        driver: Some(driver.clone()),
                        pool: Some(pool.name.clone()),
                        resource: None,
                        accelerator: None,
                        bdf: attribute(
                            &attributes,
                            &["pciBusID", "pci_bus_id", "bdf", "pciAddress"],
                        )
                        .cloned(),
                        numa_node: attribute(
                            &attributes,
                            &["numa", "numaNode", "numa_node"],
                        )
                        .and_then(|value| value.parse().ok()),
                        pcie_root: attribute(&attributes, &["pcieRoot"])
                            .cloned(),
                        attributes,
                        capacity,
                    }),
                )
                .available(availability(held)),
            );
            edge_dotted(graph, &holder, &device_id, EdgeBody::Contains);
        }
    }
}
