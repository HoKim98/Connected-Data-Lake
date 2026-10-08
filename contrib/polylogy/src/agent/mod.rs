//! The node agent: the kubelet role of polylogy.
//!
//! Every pass reads the objects of this node ([`sync::View`]), acts on them
//! through polylogy-control, and reports back ([`sync::Sync`]):
//!
//! - registration and heartbeat: the Node with its capacity and its allocatable
//!   accelerator cards (the free cards the availability observation reports),
//!   its `kube-node-lease` Lease, its Topology (the status graph and the
//!   calibration the scheduler places by) and the accelerator classes on file;
//!   a rescan refreshes the observation every few heartbeats;
//! - pods bound to the node: volumes (claims, `emptyDir`, `hostPath`, ConfigMap
//!   and Secret files), one polylogy lease per DeviceLease with the granted
//!   cards in ring order, the init containers in order and the containers in
//!   their own cgroups (`polylogy-work` through `wasm-direct run` in the host
//!   directory of the container's `workingDir`, the OCI default through `podman
//!   run`, `polylogy-vfio` as the VM of a VFIO lease), restarts by the restart
//!   policy, readiness and liveness probes, and the pod phase;
//! - deletion: the containers stop, the leases return their cards, and the pod
//!   leaves the store.
//!
//! Container output lands in `<state>/proc/<id>.{out,err}`, the files the
//! `pods/log` route of polylogy-kube reads for the container id
//! `polylogy://<id>`.

pub mod sync;

use alloc::{
    borrow::ToOwned,
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{net::SocketAddr, time::Duration};

use base64::Engine as _;
use polylogy_control::{
    Request, VmSpec, attr,
    cgroup::Group,
    launch::{self, Launch, Runtime},
    ledger::{self, VM_GROUP_LABEL},
    process, vm,
};
use polylogy_graph::{
    Body, Candidate, Demand, Lease, LeaseMode, PlacedDevice, Placement,
};
use polylogy_kube::{clock::Instant, json, quantity};
use serde_json::{Map, Value, json};
use wasm_direct_core::{builtins, error::ErrorKind, print};
use wasm_direct_http::HttpClient;

pub use self::sync::{
    Applied, ObjectRef, StatusWrite, Sync, View, apply, view,
};
use crate::{
    Fault, Result,
    node::{Local, Node, VmRequest},
    peers::Peer,
};

/// The runtime class whose containers are wasm-direct works.
pub const WORK_RUNTIME: &str = "polylogy-work";
/// The runtime class whose pods run as the VM of a VFIO lease.
pub const VFIO_RUNTIME: &str = "polylogy-vfio";
/// The pod annotation holding the VM spec of a `polylogy-vfio` pod.
pub const VM_ANNOTATION: &str = "polylogy.io/vm";
/// The container id scheme of a launch.
const LAUNCH_SCHEME: &str = "polylogy://";
/// The container id scheme of a lease VM.
const VM_SCHEME: &str = "polylogy-vm://";

/// Where the store lives.
enum Api {
    /// `<state>/kube` of this machine.
    Local,
    /// The control-plane gateway.
    Remote(Peer),
}

/// One container's exit as the pod status spells it.
struct Exit {
    code: i64,
    reason: &'static str,
}

/// The node agent.
pub struct Agent {
    node: Node,
    name: String,
    machine_id: String,
    host_ip: String,
    api: Api,
    /// Process handles of the containers this agent started, by launch id.
    handles: BTreeMap<String, u64>,
    local: Option<Local>,
    beats: u64,
}

fn fault(kind: ErrorKind, message: String) -> Fault {
    Fault::new(kind, message)
}

/// The launch name of one container: `<namespace>.<pod>.<container>`.
fn launch_name(pod: &Value, container: &str) -> String {
    sync::object_name(&format!(
        "{}.{}.{container}",
        json::namespace(pod),
        json::name(pod)
    ))
}

/// The launch id inside a container id.
fn launch_id(status: &Value) -> Option<&str> {
    json::str_at(status, &["containerID"])?.strip_prefix(LAUNCH_SCHEME)
}

/// The host directory a container path names through the container's
/// volume mounts: the mount with the longest matching `mountPath`, its
/// `subPath`, then the rest of the path.
fn host_dir(
    container: &Value,
    volumes: &BTreeMap<String, String>,
    path: &str,
) -> Option<String> {
    json::list(container, &["volumeMounts"])
        .iter()
        .filter_map(|mount| {
            let mount_path =
                json::text(mount, &["mountPath"]).trim_end_matches('/');
            let rest = path.strip_prefix(mount_path)?;
            if !(rest.is_empty() || rest.starts_with('/')) {
                return None;
            }
            let host = volumes.get(json::text(mount, &["name"]))?;
            let host = match json::str_at(mount, &["subPath"]) {
                Some(sub) if !sub.is_empty() => format!("{host}/{sub}"),
                _ => host.clone(),
            };
            Some((mount_path.len(), format!("{host}{rest}")))
        })
        .max_by_key(|(length, _)| *length)
        .map(|(_, dir)| dir)
}

fn restart_policy(pod: &Value) -> &str {
    match json::text(pod, &["spec", "restartPolicy"]) {
        "" => "Always",
        policy => policy,
    }
}

fn terminated(status: &Value) -> Option<i64> {
    json::int_at(status, &["state", "terminated", "exitCode"])
}

fn waiting_status(status: &Value) -> bool {
    json::at(status, &["state", "waiting"]).is_some()
}

fn running(status: &Value) -> bool {
    json::at(status, &["state", "running"]).is_some()
}

/// Decodes the values of a Secret's `data`.
fn secret_data(secret: &Value) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    if let Some(data) = json::at(secret, &["data"]).and_then(Value::as_object) {
        for (key, value) in data {
            let decoded = value
                .as_str()
                .and_then(|text| {
                    base64::engine::general_purpose::STANDARD.decode(text).ok()
                })
                .unwrap_or_default();
            out.insert(key.clone(), decoded);
        }
    }
    out
}

/// The values of a ConfigMap's `data`.
fn map_data(map: &Value) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    if let Some(data) = json::at(map, &["data"]).and_then(Value::as_object) {
        for (key, value) in data {
            out.insert(
                key.clone(),
                value.as_str().unwrap_or_default().as_bytes().to_vec(),
            );
        }
    }
    out
}

fn find<'v>(
    objects: &'v [Value],
    namespace: &str,
    name: &str,
) -> Option<&'v Value> {
    objects.iter().find(|object| {
        json::name(object) == name && json::namespace(object) == namespace
    })
}

/// The Kubernetes architecture name of a machine architecture.
fn kube_arch(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

impl Agent {
    /// The agent of this machine.
    pub async fn new(node: Node) -> Result<Self> {
        let identity = polylogy_probe::system::machine().await;
        let name = node
            .settings
            .own
            .agent
            .node_name
            .clone()
            .unwrap_or_else(|| sync::object_name(&identity.hostname));
        let api = match &node.settings.own.agent.api {
            Some(api) => Api::Remote(Peer::parse(api)?),
            None => Api::Local,
        };
        let network = polylogy_probe::net::discover().await;
        let gateway = network
            .routes
            .iter()
            .find(|route| route.prefix == 0)
            .map(|route| route.interface.clone());
        let host_ip = network
            .interfaces
            .iter()
            .filter(|interface| {
                gateway.as_deref().is_none_or(|name| interface.name == name)
            })
            .filter(|interface| interface.kind != Some(772))
            .find_map(|interface| {
                interface
                    .ipv4
                    .first()
                    .map(|(address, _)| address.to_string())
            })
            .unwrap_or_default();
        Ok(Self {
            machine_id: ledger::machine_id().await?,
            node,
            name,
            host_ip,
            api,
            handles: BTreeMap::new(),
            local: None,
            beats: 0,
        })
    }

    /// The node name.
    pub fn name(&self) -> &str {
        &self.name
    }

    async fn view(&self) -> Result<View> {
        match &self.api {
            Api::Local => view(&self.node.settings, &self.name).await,
            Api::Remote(peer) => {
                peer.get(&format!("/polylogy/v1/agent/view?node={}", self.name))
                    .await
            }
        }
    }

    async fn sync(&self, report: &Sync) -> Result<Applied> {
        match &self.api {
            Api::Local => apply(&self.node.settings, report).await,
            Api::Remote(peer) => {
                peer.post("/polylogy/v1/agent/sync", report).await
            }
        }
    }

    /// Runs passes every poll interval and heartbeats every heartbeat
    /// interval; ends after the configured heartbeat count when one is set.
    pub async fn run(mut self) -> Result<()> {
        let settings = self.node.settings.own.agent.clone();
        let beat_ms =
            i64::try_from(settings.heartbeat_secs.max(1).saturating_mul(1000))
                .unwrap_or(i64::MAX);
        let mut next_beat = 0i64;
        loop {
            let now = process::now_ms().await?;
            let heartbeat = now >= next_beat;
            let started = now;
            match self.pass(heartbeat).await {
                Ok(line) if heartbeat => {
                    let mut line = line;
                    if let Some(object) = line.as_object_mut() {
                        object.insert(
                            "passMs".into(),
                            json!(
                                process::now_ms()
                                    .await?
                                    .saturating_sub(started)
                            ),
                        );
                    }
                    print::println!("{line}");
                }
                Ok(_) => {}
                Err(failure) => print::println!(
                    "{}",
                    json!({ "node": self.name, "error": crate::io::error(&failure) })
                ),
            }
            if heartbeat {
                self.beats = self.beats.saturating_add(1);
                next_beat = now.saturating_add(beat_ms);
                if settings.beats > 0 && self.beats >= settings.beats {
                    return Ok(());
                }
            }
            builtins::time::sleep(Duration::from_millis(
                settings.poll_ms.max(10),
            ))
            .await?;
        }
    }

    /// One pass: read, act, report.
    pub async fn pass(&mut self, heartbeat: bool) -> Result<Value> {
        let view = self.view().await?;
        let mut report = Sync {
            node_name: self.name.clone(),
            ..Sync::default()
        };
        if heartbeat {
            let every = self.node.settings.own.agent.rescan_every.max(1);
            if self.local.is_none() || self.beats.is_multiple_of(every) {
                self.local = Some(
                    self.node
                        .status(self.node.settings.own.agent.open_probe)
                        .await?,
                );
            }
            report.heartbeat = true;
            report.lease_secs = self.node.settings.kube.kube.node_grace_secs;
            report.classes = self.node.classes().await;
            let now = Instant::now().await?;
            if let Some(local) = &self.local {
                report.node =
                    Some(self.node_object(view.node.as_ref(), local, now));
                report.topology = Some(self.topology_object(local, now).await?);
            }
            self.renew(&view).await;
        }
        let mut running = 0usize;
        for pod in &view.pods {
            match self.pod(pod, &view, heartbeat, &mut report).await {
                Ok(phase) => running += usize::from(phase == "Running"),
                Err(failure) => {
                    let status = json::at(pod, &["status"])
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    let mut wrapper = json!({ "status": status });
                    let now = Instant::now().await?.time();
                    json::set_condition(
                        &mut wrapper,
                        "Ready",
                        "False",
                        "AgentError",
                        failure.message(),
                        &now,
                    );
                    report.pods.push(StatusWrite {
                        namespace: json::namespace(pod).to_owned(),
                        name: json::name(pod).to_owned(),
                        uid: json::uid(pod).to_owned(),
                        status: unwrap_status(wrapper),
                    });
                }
            }
        }
        let applied = self.sync(&report).await?;
        let allocatable = report
            .node
            .as_ref()
            .and_then(|node| json::at(node, &["status", "allocatable"]))
            .cloned()
            .unwrap_or(Value::Null);
        Ok(json!({
            "node": self.name,
            "beat": self.beats,
            "seq": applied.seq_after,
            "writes": applied.writes.len(),
            "pods": view.pods.len(),
            "running": running,
            "deleted": report.deleted.len(),
            "allocatable": allocatable,
        }))
    }

    /// The Node object: labels, capacity, allocatable, conditions, node
    /// info and addresses.
    fn node_object(
        &self,
        current: Option<&Value>,
        local: &Local,
        now: Instant,
    ) -> Value {
        let mut cpus = 0u32;
        let mut memory = 0u64;
        let mut arch = String::new();
        let mut kernel = String::new();
        let mut uuid = String::new();
        for vertex in &local.graph.vertices {
            match &vertex.body {
                Body::Machine(machine)
                    if machine.machine_id == self.machine_id =>
                {
                    cpus = machine.cpus;
                    arch = machine.arch.clone();
                    kernel = machine.kernel.clone();
                    uuid = machine.product_uuid.clone().unwrap_or_default();
                }
                Body::Numa(numa) => {
                    memory = memory.saturating_add(numa.memory_bytes)
                }
                _ => {}
            }
        }
        let mut capacity = Map::new();
        capacity.insert("cpu".into(), json!(cpus.to_string()));
        capacity.insert("memory".into(), json!(format!("{}Ki", memory / 1024)));
        capacity.insert("pods".into(), json!("110"));
        let mut allocatable = capacity.clone();
        for (class, count) in &local.status.classes {
            let total =
                count.free + count.held + count.faulted + count.degraded;
            capacity.insert(class.clone(), json!(total.to_string()));
            allocatable.insert(
                class.clone(),
                json!((count.free + count.degraded).to_string()),
            );
        }
        let stamp = now.time();
        let mut node = current.cloned().unwrap_or_else(|| {
            json!({ "apiVersion": "v1", "kind": "Node", "metadata": { "name": self.name } })
        });
        let labels = json!({
            "kubernetes.io/hostname": self.name,
            "kubernetes.io/os": "linux",
            "kubernetes.io/arch": kube_arch(&arch),
            "polylogy.io/machine": self.machine_id,
        });
        json::set(&mut node, &["metadata", "labels"], labels);
        json::set(&mut node, &["status", "capacity"], Value::Object(capacity));
        json::set(
            &mut node,
            &["status", "allocatable"],
            Value::Object(allocatable),
        );
        for (kind, status, reason) in [
            ("MemoryPressure", "False", "AgentHasSufficientMemory"),
            ("DiskPressure", "False", "AgentHasNoDiskPressure"),
            ("PIDPressure", "False", "AgentHasSufficientPID"),
            ("Ready", "True", "AgentReady"),
        ] {
            json::set_condition(
                &mut node,
                kind,
                status,
                reason,
                "polylogy agent",
                &stamp,
            );
            if let Some(Value::Array(items)) =
                json::at_mut(&mut node, &["status", "conditions"])
                && let Some(item) = items
                    .iter_mut()
                    .find(|item| json::text(item, &["type"]) == kind)
            {
                json::set(item, &["lastHeartbeatTime"], json!(stamp));
            }
        }
        let version = format!("v{}", self.node.settings.kube.kube.version);
        json::set(
            &mut node,
            &["status", "nodeInfo"],
            json!({
                "machineID": self.machine_id,
                "systemUUID": uuid,
                "bootID": "",
                "kernelVersion": kernel,
                "osImage": "Linux",
                "containerRuntimeVersion": "polylogy://1",
                "kubeletVersion": version,
                "kubeProxyVersion": version,
                "operatingSystem": "linux",
                "architecture": kube_arch(&arch),
            }),
        );
        let mut addresses =
            vec![json!({ "type": "Hostname", "address": self.name })];
        if !self.host_ip.is_empty() {
            addresses.insert(
                0,
                json!({ "type": "InternalIP", "address": self.host_ip }),
            );
        }
        json::set(&mut node, &["status", "addresses"], Value::Array(addresses));
        node
    }

    /// The Topology object: the status graph, the calibration and the class
    /// counts.
    async fn topology_object(
        &self,
        local: &Local,
        now: Instant,
    ) -> Result<Value> {
        let calibration = self.node.calibration().await?;
        Ok(json!({
            "apiVersion": "polylogy.io/v1",
            "kind": "Topology",
            "metadata": {
                "name": self.name,
                "labels": { "polylogy.io/machine": self.machine_id },
            },
            "spec": { "nodeName": self.name, "machine": polylogy_graph::id::machine(&self.machine_id) },
            "status": {
                "observedAt": now.time(),
                "summary": local.graph.summary(),
                "classes": local.status.classes,
                "calibration": calibration,
                "graph": local.graph,
            },
        }))
    }

    /// Renews the lease of every bound DeviceLease whose pod still runs.
    async fn renew(&self, view: &View) {
        for device_lease in &view.device_leases {
            if json::text(device_lease, &["status", "phase"]) != "Bound" {
                continue;
            }
            if let Some(id) = json::str_at(device_lease, &["status", "lease"]) {
                let _ = self.node.renew(id, None).await;
            }
        }
    }

    /// Acts on one pod; answers its phase.
    async fn pod(
        &mut self,
        pod: &Value,
        view: &View,
        heartbeat: bool,
        report: &mut Sync,
    ) -> Result<String> {
        let uid = json::uid(pod).to_owned();
        let leases: Vec<&Value> = view
            .device_leases
            .iter()
            .filter(|lease| json::text(lease, &["spec", "pod", "uid"]) == uid)
            .collect();
        let reference = ObjectRef {
            namespace: json::namespace(pod).to_owned(),
            name: json::name(pod).to_owned(),
            uid: uid.clone(),
        };
        if json::deleting(pod) {
            self.stop_containers(pod).await;
            self.release(&leases, report).await;
            report.deleted.push(reference);
            return Ok(String::from("Terminating"));
        }
        let phase = json::text(pod, &["status", "phase"]).to_owned();
        if matches!(phase.as_str(), "Succeeded" | "Failed") {
            self.release(&leases, report).await;
            return Ok(phase);
        }
        let now = Instant::now().await?;
        let stamp = now.time();
        let mut status = json::at(pod, &["status"])
            .cloned()
            .unwrap_or_else(|| json!({}));
        let mut wrapper = json!({ "status": status.take() });
        if json::str_at(&wrapper, &["status", "startTime"]).is_none() {
            json::set(&mut wrapper, &["status", "startTime"], json!(stamp));
        }
        json::set(&mut wrapper, &["status", "hostIP"], json!(self.host_ip));
        json::set(
            &mut wrapper,
            &["status", "hostIPs"],
            json!([{ "ip": self.host_ip }]),
        );
        json::set(&mut wrapper, &["status", "podIP"], json!(self.host_ip));
        json::set(
            &mut wrapper,
            &["status", "podIPs"],
            json!([{ "ip": self.host_ip }]),
        );

        let prepared = async {
            let volumes = self.volumes(pod, view).await?;
            let granted = self.bind(pod, &leases, report).await?;
            Ok::<_, Fault>((volumes, granted))
        }
        .await;
        let (volumes, granted) = match prepared {
            Ok(prepared) => prepared,
            Err(failure) => {
                json::set(&mut wrapper, &["status", "phase"], json!("Pending"));
                json::set_condition(
                    &mut wrapper,
                    "Initialized",
                    "False",
                    "PolylogyPending",
                    failure.message(),
                    &stamp,
                );
                json::set_condition(
                    &mut wrapper,
                    "Ready",
                    "False",
                    "PolylogyPending",
                    failure.message(),
                    &stamp,
                );
                report.pods.push(StatusWrite {
                    namespace: reference.namespace,
                    name: reference.name,
                    uid,
                    status: unwrap_status(wrapper),
                });
                return Ok(String::from("Pending"));
            }
        };

        let phase =
            if json::text(pod, &["spec", "runtimeClassName"]) == VFIO_RUNTIME {
                self.vfio(pod, &granted, &mut wrapper, &stamp).await?
            } else {
                let initialized = self
                    .containers(
                        pod,
                        view,
                        &volumes,
                        &granted,
                        true,
                        heartbeat,
                        &mut wrapper,
                        &stamp,
                    )
                    .await?;
                if initialized {
                    json::set_condition(
                        &mut wrapper,
                        "Initialized",
                        "True",
                        "",
                        "",
                        &stamp,
                    );
                    self.containers(
                        pod,
                        view,
                        &volumes,
                        &granted,
                        false,
                        heartbeat,
                        &mut wrapper,
                        &stamp,
                    )
                    .await?;
                }
                phase_of(pod, &wrapper, initialized)
            };
        json::set(&mut wrapper, &["status", "phase"], json!(phase));
        let ready = phase == "Running"
            && json::list(&wrapper, &["status", "containerStatuses"])
                .iter()
                .all(|status| json::bool_at(status, &["ready"]) == Some(true));
        let ready_text = if ready { "True" } else { "False" };
        json::set_condition(
            &mut wrapper,
            "ContainersReady",
            ready_text,
            "",
            "",
            &stamp,
        );
        json::set_condition(&mut wrapper, "Ready", ready_text, "", "", &stamp);
        if matches!(phase.as_str(), "Succeeded" | "Failed") {
            self.stop_containers(pod).await;
            self.release(&leases, report).await;
        }
        report.pods.push(StatusWrite {
            namespace: reference.namespace,
            name: reference.name,
            uid,
            status: unwrap_status(wrapper),
        });
        Ok(phase)
    }

    /// The host paths of a pod's volumes, created where the volume kind
    /// asks for it.
    async fn volumes(
        &self,
        pod: &Value,
        view: &View,
    ) -> Result<BTreeMap<String, String>> {
        let namespace = json::namespace(pod);
        let pod_dir = format!(
            "{}/{}",
            self.node.settings.state_path("pods"),
            json::uid(pod)
        );
        let mut out = BTreeMap::new();
        for volume in json::list(pod, &["spec", "volumes"]) {
            let name = json::text(volume, &["name"]).to_owned();
            let own = format!("{pod_dir}/volumes/{name}");
            let path = if let Some(claim_name) =
                json::str_at(volume, &["persistentVolumeClaim", "claimName"])
            {
                let Some(claim) = find(&view.claims, namespace, claim_name)
                else {
                    return Err(fault(
                        ErrorKind::NotFound,
                        format!("claim {namespace}/{claim_name}"),
                    ));
                };
                let bound = json::text(claim, &["spec", "volumeName"]);
                let Some(bound) = view
                    .volumes
                    .iter()
                    .find(|pv| json::name(pv) == bound && !bound.is_empty())
                else {
                    return Err(fault(
                        ErrorKind::NotFound,
                        format!(
                            "claim {namespace}/{claim_name} waits for a volume"
                        ),
                    ));
                };
                let path = json::str_at(bound, &["spec", "local", "path"])
                    .or_else(|| {
                        json::str_at(bound, &["spec", "hostPath", "path"])
                    })
                    .ok_or_else(|| {
                        fault(
                            ErrorKind::Unsupported,
                            format!(
                                "volume {} names a local or hostPath path",
                                json::name(bound)
                            ),
                        )
                    })?
                    .to_owned();
                attr::mkdir(&path).await?;
                path
            } else if let Some(path) =
                json::str_at(volume, &["hostPath", "path"])
            {
                if matches!(
                    json::text(volume, &["hostPath", "type"]),
                    "DirectoryOrCreate"
                ) {
                    attr::mkdir(path).await?;
                }
                path.to_owned()
            } else if let Some(map_name) =
                json::str_at(volume, &["configMap", "name"])
            {
                let data = find(&view.config_maps, namespace, map_name)
                    .map(map_data)
                    .unwrap_or_default();
                self.write_files(&own, volume, "configMap", &data).await?;
                own
            } else if let Some(secret_name) =
                json::str_at(volume, &["secret", "secretName"])
            {
                let data = find(&view.secrets, namespace, secret_name)
                    .map(secret_data)
                    .unwrap_or_default();
                self.write_files(&own, volume, "secret", &data).await?;
                own
            } else {
                attr::mkdir(&own).await?;
                own
            };
            out.insert(name, path);
        }
        Ok(out)
    }

    /// Writes ConfigMap or Secret keys as files, through `items` when the
    /// volume lists them.
    async fn write_files(
        &self,
        dir: &str,
        volume: &Value,
        kind: &str,
        data: &BTreeMap<String, Vec<u8>>,
    ) -> Result<()> {
        attr::mkdir(dir).await?;
        let items = json::list(volume, &[kind, "items"]);
        let pairs: Vec<(String, String)> = if items.is_empty() {
            data.keys().map(|key| (key.clone(), key.clone())).collect()
        } else {
            items
                .iter()
                .map(|item| {
                    (
                        json::text(item, &["key"]).to_owned(),
                        json::text(item, &["path"]).to_owned(),
                    )
                })
                .collect()
        };
        for (key, path) in pairs {
            if let Some(bytes) = data.get(&key) {
                let file = format!("{dir}/{path}");
                if let Some((parent, _)) = file.rsplit_once('/') {
                    attr::mkdir(parent).await?;
                }
                attr::replace(&file, bytes).await?;
            }
        }
        Ok(())
    }

    /// Takes one polylogy lease per DeviceLease of the pod, with the
    /// granted cards first in ring order; answers the leases.
    async fn bind(
        &self,
        pod: &Value,
        leases: &[&Value],
        report: &mut Sync,
    ) -> Result<Vec<Lease>> {
        let mut granted = Vec::new();
        for device_lease in leases {
            if json::text(device_lease, &["status", "phase"]) == "Bound"
                && let Some(id) =
                    json::str_at(device_lease, &["status", "lease"])
            {
                match self.node.ledger().lease(id).await {
                    Ok(lease) => {
                        granted.push(lease);
                        continue;
                    }
                    Err(failure) if *failure.kind() != ErrorKind::NotFound => {
                        return Err(failure);
                    }
                    Err(_) => {}
                }
            }
            let class =
                json::text(device_lease, &["spec", "resource"]).to_owned();
            let k = json::int_at(device_lease, &["spec", "count"])
                .and_then(|count| u32::try_from(count).ok())
                .unwrap_or(1);
            let mode = if json::text(device_lease, &["spec", "mode"]) == "vfio"
            {
                LeaseMode::Vfio
            } else {
                LeaseMode::Host
            };
            let devices: Vec<PlacedDevice> =
                json::list(device_lease, &["spec", "devices"])
                    .iter()
                    .filter_map(|device| {
                        ::serde_json::from_value(device.clone()).ok()
                    })
                    .collect();
            let free = json::int_at(device_lease, &["spec", "free"])
                .and_then(|free| u32::try_from(free).ok())
                .unwrap_or(k);
            let pod_text =
                format!("{}/{}", json::namespace(pod), json::name(pod));
            let mut labels = BTreeMap::new();
            labels.insert(String::from("polylogy.io/pod"), pod_text.clone());
            labels.insert(
                String::from("polylogy.io/devicelease"),
                format!(
                    "{}/{}",
                    json::namespace(device_lease),
                    json::name(device_lease)
                ),
            );
            let request = Request {
                demand: Demand {
                    class: class.clone(),
                    request: k,
                    limit: Some(k),
                    mode,
                    ..Demand::default()
                },
                holder: format!("pod {pod_text}"),
                pid: None,
                ttl_ms: None,
                placement: Some(Placement {
                    class: class.clone(),
                    machine: polylogy_graph::id::machine(&self.machine_id),
                    k,
                    k_min: k,
                    k_max: k,
                    free,
                    devices,
                    score: Candidate::default(),
                    alternatives: Vec::new(),
                    form: polylogy_graph::Form::default(),
                }),
                labels,
                class: None,
            };
            let now = Instant::now().await?.time();
            let lease = match self.node.ledger().acquire(&request).await {
                Ok(acquired) => acquired.lease,
                Err(failure) => {
                    report.device_leases.push(StatusWrite {
                        namespace: json::namespace(device_lease).to_owned(),
                        name: json::name(device_lease).to_owned(),
                        uid: json::uid(device_lease).to_owned(),
                        status: json!({ "phase": "Pending", "message": failure.message(), "observedAt": now }),
                    });
                    return Err(failure);
                }
            };
            report.device_leases.push(StatusWrite {
                namespace: json::namespace(device_lease).to_owned(),
                name: json::name(device_lease).to_owned(),
                uid: json::uid(device_lease).to_owned(),
                status: json!({
                    "phase": "Bound",
                    "lease": lease.id,
                    "machine": lease.machine,
                    "devices": lease.bdfs(),
                    "boundAt": now,
                }),
            });
            granted.push(lease);
        }
        Ok(granted)
    }

    /// Returns the cards of every bound DeviceLease of a pod.
    async fn release(&self, leases: &[&Value], report: &mut Sync) {
        for device_lease in leases {
            if json::text(device_lease, &["status", "phase"]) != "Bound" {
                continue;
            }
            let Some(id) = json::str_at(device_lease, &["status", "lease"])
            else {
                continue;
            };
            let outcome = match self.node.release(id).await {
                Ok(_) => None,
                Err(failure) if *failure.kind() == ErrorKind::NotFound => None,
                Err(failure) => Some(failure),
            };
            let now =
                Instant::now().await.map(Instant::time).unwrap_or_default();
            let status = match outcome {
                None => {
                    json!({ "phase": "Released", "lease": id, "releasedAt": now })
                }
                Some(failure) => {
                    json!({ "phase": "Bound", "lease": id, "message": failure.message() })
                }
            };
            report.device_leases.push(StatusWrite {
                namespace: json::namespace(device_lease).to_owned(),
                name: json::name(device_lease).to_owned(),
                uid: json::uid(device_lease).to_owned(),
                status,
            });
        }
    }

    /// Stops the cgroup of every container of a pod.
    async fn stop_containers(&mut self, pod: &Value) {
        let containers = json::list(pod, &["spec", "initContainers"])
            .iter()
            .chain(json::list(pod, &["spec", "containers"]));
        for container in containers {
            let name = launch_name(pod, json::text(container, &["name"]));
            let group = Group::named(&self.node.settings.control, &name);
            let _ = launch::stop(&self.node.settings.control, &group).await;
        }
        let statuses = json::list(pod, &["status", "containerStatuses"])
            .iter()
            .chain(json::list(pod, &["status", "initContainerStatuses"]));
        for status in statuses {
            if let Some(id) = launch_id(status) {
                self.handles.remove(id);
            }
        }
    }

    /// The environment of one container.
    fn environment(
        &self,
        pod: &Value,
        container: &Value,
        view: &View,
        granted: &[Lease],
    ) -> BTreeMap<String, String> {
        let namespace = json::namespace(pod);
        let mut env = BTreeMap::new();
        for from in json::list(container, &["envFrom"]) {
            let prefix = json::text(from, &["prefix"]);
            let data = if let Some(name) =
                json::str_at(from, &["secretRef", "name"])
            {
                find(&view.secrets, namespace, name).map(secret_data)
            } else if let Some(name) =
                json::str_at(from, &["configMapRef", "name"])
            {
                find(&view.config_maps, namespace, name).map(map_data)
            } else {
                None
            };
            for (key, value) in data.unwrap_or_default() {
                env.insert(
                    format!("{prefix}{key}"),
                    String::from_utf8_lossy(&value).into_owned(),
                );
            }
        }
        for item in json::list(container, &["env"]) {
            let key = json::text(item, &["name"]).to_owned();
            let value = if let Some(value) = json::str_at(item, &["value"]) {
                Some(value.to_owned())
            } else if let Some(path) =
                json::str_at(item, &["valueFrom", "fieldRef", "fieldPath"])
            {
                Some(self.field(pod, path))
            } else if let Some(name) =
                json::str_at(item, &["valueFrom", "secretKeyRef", "name"])
            {
                let wanted =
                    json::text(item, &["valueFrom", "secretKeyRef", "key"]);
                find(&view.secrets, namespace, name)
                    .and_then(|secret| secret_data(secret).remove(wanted))
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            } else if let Some(name) =
                json::str_at(item, &["valueFrom", "configMapKeyRef", "name"])
            {
                let wanted =
                    json::text(item, &["valueFrom", "configMapKeyRef", "key"]);
                find(&view.config_maps, namespace, name)
                    .and_then(|map| json::str_at(map, &["data", wanted]))
                    .map(ToOwned::to_owned)
            } else {
                None
            };
            env.insert(key, value.unwrap_or_default());
        }
        let mut devices = Vec::new();
        let mut ids = Vec::new();
        for lease in granted {
            devices.extend(lease.bdfs().into_iter().map(String::from));
            ids.push(lease.id.clone());
        }
        env.insert(String::from("POLYLOGY_NODE"), self.name.clone());
        env.insert(
            String::from("POLYLOGY_POD"),
            format!("{namespace}/{}", json::name(pod)),
        );
        env.insert(String::from("POLYLOGY_LEASES"), ids.join(","));
        env.insert(String::from("POLYLOGY_DEVICES"), devices.join(","));
        env
    }

    /// The value of one downward API field.
    fn field(&self, pod: &Value, path: &str) -> String {
        let quoted = |rest: &str| {
            rest.trim_start_matches("['")
                .trim_end_matches("']")
                .to_owned()
        };
        match path {
            "metadata.name" => json::name(pod).to_owned(),
            "metadata.namespace" => json::namespace(pod).to_owned(),
            "metadata.uid" => json::uid(pod).to_owned(),
            "spec.nodeName" => self.name.clone(),
            "spec.serviceAccountName" => {
                json::text(pod, &["spec", "serviceAccountName"]).to_owned()
            }
            "status.hostIP" | "status.podIP" => self.host_ip.clone(),
            other => {
                if let Some(rest) = other.strip_prefix("metadata.labels") {
                    json::label(pod, &quoted(rest))
                        .unwrap_or_default()
                        .to_owned()
                } else if let Some(rest) =
                    other.strip_prefix("metadata.annotations")
                {
                    json::annotation(pod, &quoted(rest))
                        .unwrap_or_default()
                        .to_owned()
                } else {
                    String::new()
                }
            }
        }
    }

    /// The launch of one container.
    async fn launch_of(
        &self,
        pod: &Value,
        container: &Value,
        view: &View,
        volumes: &BTreeMap<String, String>,
        granted: &[Lease],
    ) -> Result<Launch> {
        let config = &self.node.settings.control;
        let name = launch_name(pod, json::text(container, &["name"]));
        let strings = |path: &[&str]| -> Vec<String> {
            json::list(container, path)
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        };
        let command = strings(&["command"]);
        let args = strings(&["args"]);
        let mut env = self.environment(pod, container, view, granted);
        let image = json::text(container, &["image"]).to_owned();
        let tool_path = config.tool_dirs.join(":");
        let mut cwd = None;
        let runtime = if json::text(pod, &["spec", "runtimeClassName"])
            == WORK_RUNTIME
        {
            let module = if image.starts_with('/') {
                image.clone()
            } else {
                let dir = self
                    .node
                    .settings
                    .own
                    .agent
                    .modules_dir
                    .clone()
                    .unwrap_or_else(|| {
                        self.node.settings.state_path("modules")
                    });
                format!("{dir}/{image}")
            };
            let (work, rest) = command
                .split_first()
                .ok_or_else(|| fault(ErrorKind::InvalidInput, format!("container {name} names its work as command[0] namespace/name")))?;
            let (namespace, work) = work.split_once('/').ok_or_else(|| {
                fault(
                    ErrorKind::InvalidInput,
                    format!("work {work} of {name} reads namespace/name"),
                )
            })?;
            let mut work_args = rest.to_vec();
            work_args.extend(args);
            env.insert(String::from("PATH"), tool_path);
            cwd = json::str_at(container, &["workingDir"])
                .and_then(|dir| host_dir(container, volumes, dir));
            if let Some(dir) = &cwd {
                attr::mkdir(dir).await?;
            }
            Runtime::Work {
                module,
                namespace: namespace.to_owned(),
                name: work.to_owned(),
                args: work_args,
            }
        } else {
            let mut argv = vec![
                String::from("run"),
                String::from("--rm"),
                String::from("--replace"),
                format!("--name={name}"),
                String::from("--network=host"),
                String::from("--cgroups=split"),
            ];
            for (key, value) in &env {
                argv.push(format!("--env={key}={value}"));
            }
            for mount in json::list(container, &["volumeMounts"]) {
                let Some(host) = volumes.get(json::text(mount, &["name"]))
                else {
                    continue;
                };
                let host = match json::str_at(mount, &["subPath"]) {
                    Some(sub) if !sub.is_empty() => format!("{host}/{sub}"),
                    _ => host.clone(),
                };
                let read_only =
                    if json::bool_at(mount, &["readOnly"]) == Some(true) {
                        ":ro"
                    } else {
                        ""
                    };
                argv.push(format!(
                    "--volume={host}:{}{read_only}",
                    json::text(mount, &["mountPath"])
                ));
            }
            if let Some(dir) = json::str_at(container, &["workingDir"]) {
                argv.push(format!("--workdir={dir}"));
            }
            if !command.is_empty() {
                argv.push(format!(
                    "--entrypoint={}",
                    ::serde_json::to_string(&command)?
                ));
            }
            argv.push(image);
            argv.extend(args);
            env = BTreeMap::new();
            env.insert(String::from("PATH"), tool_path);
            Runtime::Native {
                program: String::from("podman"),
                args: argv,
            }
        };
        let mut group = Group::named(config, &name);
        if let Some(memory) =
            json::at(container, &["resources", "limits", "memory"])
                .and_then(Value::as_str)
                .and_then(quantity::units)
        {
            group.memory_max = u64::try_from(memory).ok();
        }
        let nodes: Vec<u32> = granted
            .iter()
            .flat_map(|lease| {
                lease.devices.iter().filter_map(|device| device.numa_node)
            })
            .collect();
        if let Some(first) = nodes.first().copied()
            && nodes.iter().all(|node| *node == first)
        {
            group.cpus = Some(vm::node_cpus(config, first).await?);
            group.mems = Some(first.to_string());
        }
        Ok(Launch {
            name,
            runtime,
            env,
            group,
            cwd,
        })
    }

    /// Starts one container and answers its running status.
    #[expect(
        clippy::too_many_arguments,
        reason = "one start reads the pod, the container, the view, the volumes, the leases, the restart count and the clock"
    )]
    async fn start(
        &mut self,
        pod: &Value,
        container: &Value,
        view: &View,
        volumes: &BTreeMap<String, String>,
        granted: &[Lease],
        restarts: i64,
        stamp: &str,
    ) -> Result<Value> {
        let spec = self
            .launch_of(pod, container, view, volumes, granted)
            .await?;
        let _ = launch::stop(&self.node.settings.control, &spec.group).await;
        let started = launch::start(&self.node.settings.control, &spec).await?;
        self.handles
            .insert(started.spawned.id.clone(), started.spawned.handle);
        Ok(json!({
            "name": json::text(container, &["name"]),
            "image": json::text(container, &["image"]),
            "imageID": json::text(container, &["image"]),
            "containerID": format!("{LAUNCH_SCHEME}{}", started.spawned.id),
            "started": true,
            "ready": json::at(container, &["readinessProbe"]).is_none(),
            "restartCount": restarts,
            "state": { "running": { "startedAt": stamp } },
        }))
    }

    /// The exit of a started container, or `None` while it runs.
    async fn exit(
        &mut self,
        pod: &Value,
        container: &str,
        status: &Value,
    ) -> Result<Option<Exit>> {
        let Some(id) = launch_id(status) else {
            return Ok(None);
        };
        if let Some(handle) = self.handles.get(id).copied() {
            let code = builtins::process::status(handle).await?;
            if code == -1 {
                return Ok(None);
            }
            builtins::process::release(handle).await?;
            self.handles.remove(id);
            let reason = if code == 0 { "Completed" } else { "Error" };
            return Ok(Some(Exit {
                code: i64::from(code),
                reason,
            }));
        }
        let group = Group::named(
            &self.node.settings.control,
            &launch_name(pod, container),
        );
        let procs = polylogy_control::cgroup::procs(
            &self.node.settings.control,
            &group,
        )
        .await
        .unwrap_or_default();
        Ok(procs.is_empty().then_some(Exit {
            code: -1,
            reason: "Unknown",
        }))
    }

    /// Runs one probe of a running container.
    async fn probe(
        &self,
        pod: &Value,
        container: &Value,
        probe: &Value,
    ) -> bool {
        let config = &self.node.settings.control;
        if let Some(command) =
            json::at(probe, &["exec", "command"]).and_then(Value::as_array)
        {
            let command: Vec<&str> =
                command.iter().filter_map(Value::as_str).collect();
            let name = launch_name(pod, json::text(container, &["name"]));
            let (tool, args): (&str, Vec<&str>) =
                if json::text(pod, &["spec", "runtimeClassName"])
                    == WORK_RUNTIME
                {
                    match command.split_first() {
                        Some((tool, rest)) => (tool, rest.to_vec()),
                        None => return false,
                    }
                } else {
                    let mut args = vec!["exec", name.as_str()];
                    args.extend(command.iter().copied());
                    return process::run(config, "podman", &args)
                        .await
                        .is_ok_and(|exit| exit.code == 0);
                };
            return process::run(config, tool, &args)
                .await
                .is_ok_and(|exit| exit.code == 0);
        }
        let port = json::int_at(probe, &["tcpSocket", "port"])
            .or_else(|| json::int_at(probe, &["httpGet", "port"]));
        let Some(port) = port.and_then(|port| u16::try_from(port).ok()) else {
            return true;
        };
        let host = if self.host_ip.is_empty() {
            "127.0.0.1"
        } else {
            self.host_ip.as_str()
        };
        let Ok(addr) = format!("{host}:{port}").parse::<SocketAddr>() else {
            return false;
        };
        if let Some(path) = json::str_at(probe, &["httpGet", "path"]) {
            let Ok(mut client) = HttpClient::connect(addr).await else {
                return false;
            };
            let answer = async {
                let request = client.get(path).send().await?;
                let response = request.response().await?;
                let status = response.status();
                let _ = response.body().await;
                Ok::<_, Fault>(status)
            }
            .await;
            let _ = client.close().await;
            return answer.is_ok_and(|status| (200..400).contains(&status));
        }
        match builtins::socket::connect_tcp(addr).await {
            Ok(fd) => {
                let _ = fd.close().await;
                true
            }
            Err(_) => false,
        }
    }

    /// Starts, watches and restarts the init containers (in order) or the
    /// containers of a pod; answers whether every one finished (init) or
    /// started (main).
    #[expect(
        clippy::too_many_arguments,
        reason = "one pass over one container list reads the pod, the view, the volumes, the leases and the clock"
    )]
    async fn containers(
        &mut self,
        pod: &Value,
        view: &View,
        volumes: &BTreeMap<String, String>,
        granted: &[Lease],
        init: bool,
        heartbeat: bool,
        wrapper: &mut Value,
        stamp: &str,
    ) -> Result<bool> {
        let (spec_key, status_key) = if init {
            ("initContainers", "initContainerStatuses")
        } else {
            ("containers", "containerStatuses")
        };
        let specs: Vec<Value> = json::list(pod, &["spec", spec_key]).to_vec();
        let previous: Vec<Value> =
            json::list(wrapper, &["status", status_key]).to_vec();
        let policy = restart_policy(pod).to_owned();
        let mut statuses = Vec::with_capacity(specs.len());
        let mut done = true;
        for container in &specs {
            let name = json::text(container, &["name"]).to_owned();
            // A status this agent wrote before the container started (an
            // init container waiting on the one ahead of it) carries no
            // container id; the container starts when its turn comes.
            let status = previous
                .iter()
                .find(|status| json::text(status, &["name"]) == name)
                .filter(|status| {
                    launch_id(status).is_some() || !waiting_status(status)
                })
                .cloned();
            if init && !done {
                statuses.push(
                    status.unwrap_or_else(|| {
                        waiting(container, "PodInitializing")
                    }),
                );
                continue;
            }
            let next = match status {
                None => {
                    self.start(pod, container, view, volumes, granted, 0, stamp)
                        .await?
                }
                Some(status) if running(&status) => match self
                    .exit(pod, &name, &status)
                    .await?
                {
                    None => {
                        let mut status = status;
                        if heartbeat {
                            if let Some(probe) =
                                json::at(container, &["livenessProbe"])
                                && !self.probe(pod, container, probe).await
                            {
                                let group = Group::named(
                                    &self.node.settings.control,
                                    &launch_name(pod, &name),
                                );
                                let _ = launch::stop(
                                    &self.node.settings.control,
                                    &group,
                                )
                                .await;
                            }
                            if let Some(probe) =
                                json::at(container, &["readinessProbe"])
                            {
                                let ready =
                                    self.probe(pod, container, probe).await;
                                json::set(
                                    &mut status,
                                    &["ready"],
                                    json!(ready),
                                );
                            }
                        }
                        status
                    }
                    Some(exit) => {
                        let restarts = json::int_at(&status, &["restartCount"])
                            .unwrap_or(0);
                        let again = match policy.as_str() {
                            "Never" => false,
                            "OnFailure" => exit.code != 0,
                            _ => !init || exit.code != 0,
                        };
                        if again {
                            self.start(
                                pod,
                                container,
                                view,
                                volumes,
                                granted,
                                restarts.saturating_add(1),
                                stamp,
                            )
                            .await?
                        } else {
                            let mut status = status;
                            let id = json::text(&status, &["containerID"])
                                .to_owned();
                            json::set(
                                &mut status,
                                &["state"],
                                json!({ "terminated": {
                                    "exitCode": exit.code,
                                    "reason": exit.reason,
                                    "finishedAt": stamp,
                                    "containerID": id,
                                }}),
                            );
                            json::set(&mut status, &["ready"], json!(false));
                            json::set(&mut status, &["started"], json!(false));
                            status
                        }
                    }
                },
                Some(status) => status,
            };
            if init {
                done &= terminated(&next) == Some(0);
            } else {
                done &= running(&next) || terminated(&next).is_some();
            }
            statuses.push(next);
        }
        json::set(wrapper, &["status", status_key], Value::Array(statuses));
        Ok(done)
    }

    /// Runs a `polylogy-vfio` pod as the VM of its first VFIO lease; answers
    /// the phase.
    async fn vfio(
        &mut self,
        pod: &Value,
        granted: &[Lease],
        wrapper: &mut Value,
        stamp: &str,
    ) -> Result<String> {
        let Some(lease) =
            granted.iter().find(|lease| lease.mode == LeaseMode::Vfio)
        else {
            return Err(fault(
                ErrorKind::InvalidInput,
                String::from("a polylogy-vfio pod holds a VFIO DeviceLease"),
            ));
        };
        let config = &self.node.settings.control;
        let running_vm = vm::running(config, &lease.id).await;
        let started =
            lease.vm.is_some() || lease.labels.contains_key(VM_GROUP_LABEL);
        if !running_vm && !started {
            let spec: VmSpec = match json::annotation(pod, VM_ANNOTATION) {
                Some(text) => ::serde_json::from_str(text)?,
                None => VmSpec::default(),
            };
            self.node
                .vm(&VmRequest {
                    lease: lease.id.clone(),
                    spec: Some(spec),
                    stop: false,
                })
                .await?;
        }
        let alive = running_vm || vm::running(config, &lease.id).await;
        let statuses: Vec<Value> = json::list(pod, &["spec", "containers"])
            .iter()
            .map(|container| {
                let state = if alive {
                    json!({ "running": { "startedAt": stamp } })
                } else {
                    json!({ "terminated": { "exitCode": 0, "reason": "Completed", "finishedAt": stamp } })
                };
                json!({
                    "name": json::text(container, &["name"]),
                    "image": json::text(container, &["image"]),
                    "imageID": json::text(container, &["image"]),
                    "containerID": format!("{VM_SCHEME}{}", lease.id),
                    "started": alive,
                    "ready": alive,
                    "restartCount": 0,
                    "state": state,
                })
            })
            .collect();
        json::set(
            wrapper,
            &["status", "containerStatuses"],
            Value::Array(statuses),
        );
        json::set_condition(wrapper, "Initialized", "True", "", "", stamp);
        Ok(String::from(if alive { "Running" } else { "Succeeded" }))
    }
}

/// A waiting container status.
fn waiting(container: &Value, reason: &str) -> Value {
    json!({
        "name": json::text(container, &["name"]),
        "image": json::text(container, &["image"]),
        "imageID": "",
        "started": false,
        "ready": false,
        "restartCount": 0,
        "state": { "waiting": { "reason": reason } },
    })
}

/// The pod phase from its container statuses.
fn phase_of(pod: &Value, wrapper: &Value, initialized: bool) -> String {
    let statuses = json::list(wrapper, &["status", "containerStatuses"]);
    let init = json::list(wrapper, &["status", "initContainerStatuses"]);
    if init
        .iter()
        .any(|status| terminated(status).is_some_and(|code| code != 0))
        && restart_policy(pod) == "Never"
    {
        return String::from("Failed");
    }
    if !initialized || statuses.is_empty() {
        return String::from("Pending");
    }
    if statuses.iter().any(running) {
        return String::from("Running");
    }
    if statuses.iter().all(|status| terminated(status).is_some()) {
        let failed = statuses
            .iter()
            .any(|status| terminated(status).is_some_and(|code| code != 0));
        return String::from(if failed { "Failed" } else { "Succeeded" });
    }
    String::from("Pending")
}

/// The status inside a `{"status": …}` wrapper, the shape the condition
/// helpers of polylogy-kube take.
fn unwrap_status(wrapper: Value) -> Value {
    match wrapper {
        Value::Object(mut map) if map.contains_key("status") => {
            map.remove("status").unwrap_or(Value::Null)
        }
        other => other,
    }
}
