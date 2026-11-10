//! The scheduler and the DeviceLease allocator.
//!
//! A pending pod goes to the node that passes every filter and scores
//! highest:
//!
//! - filters: Ready with a live heartbeat, schedulable, taints tolerated,
//!   `nodeSelector` and required node affinity, claims present with bound
//!   volumes reachable from the node, requests within allocatable;
//! - accelerators: an extended resource an AcceleratorClass names is an elastic
//!   grant. The pod's request is the fewest cards, its limit the most; the
//!   node's Topology graph places `k = min(limit, free)` cards with
//!   `polylogy_graph::place`, which ranks ring-ordered card sets by the
//!   modelled step time. A node with an empty graph grants by its allocatable
//!   count;
//! - score: the larger grant first, then the faster modelled step, then the
//!   node with the most room.
//!
//! The binding writes `spec.nodeName`, one DeviceLease per granted class
//! (owned by the pod, its devices in ring order), the grants annotation of
//! the pod and the selected node of its waiting claims.

use alloc::{
    borrow::ToOwned, collections::BTreeMap, format, string::String, vec::Vec,
};

use polylogy_graph::{
    AcceleratorClass, Calibration, Demand, Graph, LeaseMode, PlacedDevice,
    View, Workload,
};
use serde_json::{Map, Value, json};

pub use crate::consts::control::scheduler::{
    COUNTS, FOOTPRINT, GRANTS, TRANSLATED, VFIO_RUNTIME, WORKLOAD,
};
use crate::{
    api::Ctx,
    json, quantity,
    select::Selector,
    status::ApiResult,
    store::{self, Store},
};

use super::volumes::SELECTED_NODE;

/// One accelerator class object.
struct Class {
    object: String,
    spec: AcceleratorClass,
}

/// One granted class on one node.
#[derive(Clone, Debug)]
struct Grant {
    resource: String,
    class_object: String,
    request: u32,
    limit: u32,
    k: u32,
    free: u32,
    devices: Vec<PlacedDevice>,
    seconds: f64,
    efficiency: f64,
    bottleneck: Option<String>,
}

/// A node that takes the pod.
#[derive(Clone, Debug)]
struct Choice {
    node: String,
    grants: Vec<Grant>,
    room: f64,
}

impl Choice {
    fn cards(&self) -> u32 {
        self.grants.iter().map(|grant| grant.k).sum()
    }

    fn seconds(&self) -> f64 {
        self.grants.iter().map(|grant| grant.seconds).sum()
    }

    fn better(&self, other: &Self) -> bool {
        if self.cards() != other.cards() {
            return self.cards() > other.cards();
        }
        if self.seconds() != other.seconds() {
            return self.seconds() < other.seconds();
        }
        self.room > other.room
    }
}

/// The resource requests of a pod: per resource, (request, limit) in
/// thousandths.
fn requests(pod: &Value) -> BTreeMap<String, (i64, i64)> {
    let mut totals: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    for container in json::list(pod, &["spec", "containers"]) {
        let requests = json::at(container, &["resources", "requests"])
            .and_then(Value::as_object);
        let limits = json::at(container, &["resources", "limits"])
            .and_then(Value::as_object);
        let mut seen: Vec<String> = Vec::new();
        for (name, _) in requests
            .into_iter()
            .flatten()
            .chain(limits.into_iter().flatten())
        {
            if seen.contains(name) {
                continue;
            }
            seen.push(name.clone());
            let request = requests
                .and_then(|r| r.get(name))
                .and_then(quantity::milli_of);
            let limit = limits
                .and_then(|l| l.get(name))
                .and_then(quantity::milli_of);
            let request = request.or(limit).unwrap_or(0);
            let limit = limit.unwrap_or(request).max(request);
            let entry = totals.entry(name.clone()).or_insert((0, 0));
            entry.0 += request;
            entry.1 += limit;
        }
    }
    // an init container runs alone: the pod needs the larger of its request
    // and the sum of the regular containers
    for container in json::list(pod, &["spec", "initContainers"]) {
        if let Some(requests) = json::at(container, &["resources", "requests"])
            .and_then(Value::as_object)
        {
            for (name, value) in requests {
                let request = quantity::milli_of(value).unwrap_or(0);
                let entry = totals.entry(name.clone()).or_insert((0, 0));
                entry.0 = entry.0.max(request);
                entry.1 = entry.1.max(request);
            }
        }
    }
    totals
}

/// What the pods bound to each node request.
fn usage(store: &Store) -> BTreeMap<String, BTreeMap<String, i64>> {
    let mut used: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    for (_, pod) in store.range("pods", None) {
        let node = json::text(pod, &["spec", "nodeName"]);
        if node.is_empty() || super::pod_terminal(pod) {
            continue;
        }
        let entry = used.entry(node.to_owned()).or_default();
        for (name, (request, _)) in requests(pod) {
            *entry.entry(name).or_insert(0) += request;
        }
        *entry.entry(String::from("pods")).or_insert(0) += 1000;
    }
    used
}

/// Whether a pod tolerates one taint.
fn tolerates(pod: &Value, taint: &Value) -> bool {
    let key = json::text(taint, &["key"]);
    let value = json::text(taint, &["value"]);
    let effect = json::text(taint, &["effect"]);
    json::list(pod, &["spec", "tolerations"])
        .iter()
        .any(|toleration| {
            let toleration_effect = json::text(toleration, &["effect"]);
            if !toleration_effect.is_empty() && toleration_effect != effect {
                return false;
            }
            let toleration_key = json::text(toleration, &["key"]);
            match json::str_at(toleration, &["operator"]).unwrap_or("Equal") {
                "Exists" => toleration_key.is_empty() || toleration_key == key,
                _ => {
                    toleration_key == key
                        && json::text(toleration, &["value"]) == value
                }
            }
        })
}

/// The labels of a node, with `kubernetes.io/hostname` filled in.
fn node_labels(node: &Value) -> Value {
    let mut labeled = node.clone();
    let name = json::name(node).to_owned();
    json::object_mut(&mut labeled, &["metadata", "labels"])
        .entry(String::from("kubernetes.io/hostname"))
        .or_insert(json!(name));
    labeled
}

/// Whether a node selector (`nodeSelectorTerms`) admits a node.
fn terms_admit(terms: &[Value], node: &Value) -> bool {
    terms.iter().any(|term| {
        let (labels, fields) = Selector::from_node_term(term);
        let field_view = json!({ "metadata": { "name": json::name(node) } });
        labels.matches_labels(node) && fields.matches_fields(&field_view)
    })
}

/// The demand of one class resource of a pod.
fn demand(
    pod: &Value,
    class: &AcceleratorClass,
    request: u32,
    limit: u32,
    exclude: Vec<String>,
) -> Demand {
    let counts: Vec<u32> = json::annotation(pod, COUNTS)
        .map(|text| {
            text.split(',')
                .filter_map(|count| count.trim().parse().ok())
                .collect()
        })
        .unwrap_or_default();
    let footprint_bytes = json::annotation(pod, FOOTPRINT)
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0);
    let workload: Workload = json::annotation(pod, WORKLOAD)
        .and_then(|text| serde_json::from_str(text).ok())
        .unwrap_or_default();
    let mode = if json::text(pod, &["spec", "runtimeClassName"]) == VFIO_RUNTIME
    {
        LeaseMode::Vfio
    } else {
        LeaseMode::Host
    };
    Demand {
        class: class.name.clone(),
        request,
        limit: Some(limit),
        counts,
        footprint_bytes,
        mode,
        exclude,
        translated: json::annotation(pod, TRANSLATED) == Some("true"),
        workload,
        ..Demand::default()
    }
}

/// The devices the DeviceLeases on a node hold, per resource.
fn leased(store: &Store, node: &str) -> (Vec<String>, BTreeMap<String, u32>) {
    let mut devices = Vec::new();
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    for (_, lease) in store.range("deviceleases.polylogy.io", None) {
        if json::text(lease, &["spec", "nodeName"]) != node
            || json::text(lease, &["status", "phase"])
                == json::Phase::Released.name()
        {
            continue;
        }
        for device in json::list(lease, &["spec", "devices"]) {
            devices.push(json::text(device, &["id"]).to_owned());
        }
        let count = json::int_at(lease, &["spec", "count"])
            .and_then(|count| u32::try_from(count).ok())
            .unwrap_or(0);
        *counts
            .entry(json::text(lease, &["spec", "resource"]).to_owned())
            .or_insert(0) += count;
    }
    (devices, counts)
}

/// The grant of one class on one node, or why the node holds it back.
fn grant(
    store: &Store,
    pod: &Value,
    node: &Value,
    class: &Class,
    resource: &str,
    request: u32,
    limit: u32,
) -> Result<Grant, String> {
    let name = json::name(node);
    let (excluded, counts) = leased(store, name);
    let topology = store.find("topologies.polylogy.io", "", name);
    let graph: Option<Graph> = topology
        .and_then(|topology| {
            json::at(topology, &["status", "graph"])
                .or_else(|| json::at(topology, &["spec", "graph"]))
        })
        .and_then(|graph| serde_json::from_value(graph.clone()).ok());
    let calibration: Calibration = topology
        .and_then(|topology| json::at(topology, &["status", "calibration"]))
        .and_then(|calibration| {
            serde_json::from_value(calibration.clone()).ok()
        })
        .unwrap_or_default();
    if let Some(graph) = graph
        .filter(|graph| !View::new(graph).accelerators(&class.spec).is_empty())
    {
        let wanted = demand(pod, &class.spec, request, limit, excluded.clone());
        let view = View::new(&graph);
        let free = u32::try_from(
            view.accelerators(&class.spec)
                .iter()
                .filter(|(vertex, free)| {
                    *free && !excluded.contains(&vertex.id)
                })
                .count(),
        )
        .unwrap_or(u32::MAX);
        return match polylogy_graph::place(
            &graph,
            &class.spec,
            &wanted,
            &calibration,
        ) {
            Ok(placement) => Ok(Grant {
                resource: resource.to_owned(),
                class_object: class.object.clone(),
                request,
                limit,
                k: placement.k,
                free,
                devices: placement.devices,
                seconds: placement.score.seconds,
                efficiency: placement.score.efficiency,
                bottleneck: placement.score.bottleneck,
            }),
            Err(_) => {
                let range = polylogy_graph::k_range(&wanted, &class.spec, free);
                Err(format!(
                    "node(s) had {free} free {resource} for a grant in {}..={}",
                    range.k_min,
                    limit.max(range.k_min)
                ))
            }
        };
    }
    let allocatable = json::at(node, &["status", "allocatable", resource])
        .and_then(quantity::milli_of)
        .map(|milli| milli / 1000)
        .and_then(|units| u32::try_from(units).ok())
        .unwrap_or(0);
    let free =
        allocatable.saturating_sub(counts.get(resource).copied().unwrap_or(0));
    let wanted = demand(pod, &class.spec, request, limit, Vec::new());
    let range = polylogy_graph::k_range(&wanted, &class.spec, free);
    match range.k {
        Some(k) => Ok(Grant {
            resource: resource.to_owned(),
            class_object: class.object.clone(),
            request,
            limit,
            k,
            free,
            devices: Vec::new(),
            seconds: 0.0,
            efficiency: 1.0,
            bottleneck: None,
        }),
        None => Err(format!(
            "node(s) had {free} free {resource} for a grant in {}..={}",
            range.k_min,
            range.k_max.max(range.k_min)
        )),
    }
}

/// Whether a node takes a pod; answers the choice or the reason it passes.
fn evaluate(
    store: &Store,
    ctx: Ctx<'_>,
    pod: &Value,
    node: &Value,
    classes: &[Class],
    used: &BTreeMap<String, BTreeMap<String, i64>>,
) -> Result<Choice, String> {
    let name = json::name(node).to_owned();
    if !super::node_ready_at(
        store,
        &name,
        ctx.now,
        ctx.settings.kube.node_grace_secs,
    ) {
        return Err(String::from("node(s) were unready"));
    }
    if json::bool_at(node, &["spec", "unschedulable"]) == Some(true) {
        return Err(String::from("node(s) were unschedulable"));
    }
    for taint in json::list(node, &["spec", "taints"]) {
        let effect = json::text(taint, &["effect"]);
        if matches!(effect, "NoSchedule" | "NoExecute")
            && !tolerates(pod, taint)
        {
            let value = json::text(taint, &["value"]);
            return Err(if value.is_empty() {
                format!(
                    "node(s) had untolerated taint {{{}: }}",
                    json::text(taint, &["key"])
                )
            } else {
                format!(
                    "node(s) had untolerated taint {{{}: {value}}}",
                    json::text(taint, &["key"])
                )
            });
        }
    }
    let labeled = node_labels(node);
    if let Some(Value::Object(selector)) =
        json::at(pod, &["spec", "nodeSelector"])
    {
        let admits = selector.iter().all(|(key, value)| {
            json::label(&labeled, key) == Some(json::scalar(value).as_str())
        });
        if !admits {
            return Err(String::from(
                "node(s) mismatched Pod's node affinity/selector",
            ));
        }
    }
    let required = json::list(
        pod,
        &[
            "spec",
            "affinity",
            "nodeAffinity",
            "requiredDuringSchedulingIgnoredDuringExecution",
            "nodeSelectorTerms",
        ],
    );
    if !required.is_empty() && !terms_admit(required, &labeled) {
        return Err(String::from(
            "node(s) mismatched Pod's node affinity/selector",
        ));
    }
    for volume in json::list(pod, &["spec", "volumes"]) {
        let Some(claim_name) =
            json::str_at(volume, &["persistentVolumeClaim", "claimName"])
        else {
            continue;
        };
        let Some(claim) = store.find(
            "persistentvolumeclaims",
            json::namespace(pod),
            claim_name,
        ) else {
            return Err(format!(
                "persistentvolumeclaim \"{claim_name}\" is absent"
            ));
        };
        let volume_name = json::text(claim, &["spec", "volumeName"]);
        if json::text(claim, &["status", "phase"]) == json::Phase::Bound.name()
            && !volume_name.is_empty()
        {
            if let Some(bound) =
                store.find("persistentvolumes", "", volume_name)
            {
                let terms = json::list(
                    bound,
                    &["spec", "nodeAffinity", "required", "nodeSelectorTerms"],
                );
                if !terms.is_empty() && !terms_admit(terms, &labeled) {
                    return Err(String::from(
                        "node(s) had volume node affinity conflict",
                    ));
                }
            }
            continue;
        }
        let class = store.find(
            "storageclasses.storage.k8s.io",
            "",
            json::text(claim, &["spec", "storageClassName"]),
        );
        let waits = class.is_some_and(|class| {
            json::text(class, &["volumeBindingMode"]) == "WaitForFirstConsumer"
        });
        if !waits {
            return Err(String::from(
                "pod has unbound immediate PersistentVolumeClaims",
            ));
        }
    }
    let wanted = requests(pod);
    let in_use = used.get(&name);
    let mut room = 0.0f64;
    let mut grants = Vec::new();
    for (resource, (request, limit)) in &wanted {
        if let Some(class) =
            classes.iter().find(|class| class.spec.name == *resource)
        {
            let request =
                u32::try_from(request.div_euclid(1000)).unwrap_or(u32::MAX);
            let limit =
                u32::try_from(limit.div_euclid(1000)).unwrap_or(u32::MAX);
            if limit == 0 {
                continue;
            }
            grants.push(grant(
                store,
                pod,
                node,
                class,
                resource,
                request.max(1),
                limit.max(1),
            )?);
            continue;
        }
        let Some(allocatable) =
            json::at(node, &["status", "allocatable", resource.as_str()])
                .and_then(quantity::milli_of)
        else {
            if *request > 0 && resource.contains('/') {
                return Err(format!("Insufficient {resource}"));
            }
            continue;
        };
        let taken = in_use
            .and_then(|use_| use_.get(resource))
            .copied()
            .unwrap_or(0);
        if taken + request > allocatable {
            return Err(format!("Insufficient {resource}"));
        }
        if allocatable > 0 && matches!(resource.as_str(), "cpu" | "memory") {
            let left = allocatable - taken - request;
            room += f64::from(
                u32::try_from(left.saturating_mul(1000) / allocatable)
                    .unwrap_or(0),
            ) / 1000.0;
        }
    }
    if let Some(pods) = json::at(node, &["status", "allocatable", "pods"])
        .and_then(quantity::milli_of)
    {
        let taken = in_use
            .and_then(|use_| use_.get("pods"))
            .copied()
            .unwrap_or(0);
        if taken + 1000 > pods {
            return Err(String::from("Too many pods"));
        }
    }
    Ok(Choice {
        node: name,
        grants,
        room,
    })
}

fn pending(pod: &Value) -> bool {
    json::text(pod, &["spec", "nodeName"]).is_empty()
        && !json::deleting(pod)
        && !super::pod_terminal(pod)
        && matches!(
            json::str_at(pod, &["spec", "schedulerName"])
                .unwrap_or("default-scheduler"),
            "default-scheduler" | "polylogy"
        )
}

/// Pods bound to a node from their creation (`spec.nodeName`) that ask for
/// an accelerator class: the DeviceLease allocator grants on that node, and
/// a node short of cards fails the pod as a kubelet admission does.
async fn admit(
    store: &mut Store,
    ctx: Ctx<'_>,
    classes: &[Class],
) -> ApiResult<()> {
    let bound: Vec<(String, Value)> = store
        .range("pods", None)
        .filter(|(_, pod)| {
            !json::text(pod, &["spec", "nodeName"]).is_empty()
                && super::pod_active(pod)
                && json::annotation(pod, GRANTS).is_none()
                && requests(pod).iter().any(|(resource, (_, limit))| {
                    *limit > 0
                        && classes
                            .iter()
                            .any(|class| class.spec.name == *resource)
                })
        })
        .map(|(key, pod)| (key.clone(), pod.clone()))
        .collect();
    for (key, pod) in bound {
        let name = json::text(&pod, &["spec", "nodeName"]).to_owned();
        let Some(node) = store.find("nodes", "", &name).cloned() else {
            continue;
        };
        let mut grants = Vec::new();
        let mut shortfall = None;
        for (resource, (request, limit)) in requests(&pod) {
            let Some(class) =
                classes.iter().find(|class| class.spec.name == resource)
            else {
                continue;
            };
            let request = u32::try_from(request.div_euclid(1000))
                .unwrap_or(u32::MAX)
                .max(1);
            let limit = u32::try_from(limit.div_euclid(1000))
                .unwrap_or(u32::MAX)
                .max(1);
            match grant(store, &pod, &node, class, &resource, request, limit) {
                Ok(granted) => grants.push(granted),
                Err(reason) => {
                    shortfall = Some((resource, reason));
                    break;
                }
            }
        }
        match shortfall {
            None => {
                bind(
                    store,
                    ctx,
                    &key,
                    &pod,
                    &Choice {
                        node: name,
                        grants,
                        room: 0.0,
                    },
                )
                .await?
            }
            Some((resource, reason)) => {
                let message = format!("Pod was rejected: {reason}");
                let mut next = pod.clone();
                json::set(&mut next, &["status", "phase"], json!("Failed"));
                json::set(
                    &mut next,
                    &["status", "reason"],
                    json!(format!("OutOf{resource}")),
                );
                json::set(&mut next, &["status", "message"], json!(message));
                let stored = store.put(&key, next);
                super::record(
                    store,
                    ctx,
                    &stored,
                    "Warning",
                    "OutOfDevices",
                    &message,
                )
                .await?;
            }
        }
    }
    Ok(())
}

pub async fn run(store: &mut Store, ctx: Ctx<'_>) -> ApiResult<()> {
    let classes: Vec<Class> = store
        .range("acceleratorclasses.polylogy.io", None)
        .filter_map(|(_, object)| {
            let spec: AcceleratorClass =
                serde_json::from_value(object.get("spec")?.clone()).ok()?;
            Some(Class {
                object: json::name(object).to_owned(),
                spec,
            })
        })
        .collect();
    if !classes.is_empty() {
        admit(store, ctx, &classes).await?;
    }
    let mut queue: Vec<(String, Value)> = store
        .range("pods", None)
        .filter(|(_, pod)| pending(pod))
        .map(|(key, pod)| (key.clone(), pod.clone()))
        .collect();
    if queue.is_empty() {
        return Ok(());
    }
    // priority first, then creation; among pods created in the same second
    // the smaller accelerator minimum goes first, so an elastic grant takes
    // what the fixed ones leave
    let minimum = |pod: &Value| -> i64 {
        requests(pod)
            .iter()
            .filter(|(resource, _)| {
                classes.iter().any(|class| class.spec.name == **resource)
            })
            .map(|(_, (request, _))| *request)
            .sum()
    };
    queue.sort_by(|(_, a), (_, b)| {
        let priority =
            |pod: &Value| json::int_at(pod, &["spec", "priority"]).unwrap_or(0);
        priority(b)
            .cmp(&priority(a))
            .then_with(|| {
                json::text(a, &["metadata", "creationTimestamp"])
                    .cmp(json::text(b, &["metadata", "creationTimestamp"]))
            })
            .then_with(|| minimum(a).cmp(&minimum(b)))
    });
    for (key, pod) in queue {
        let nodes: Vec<Value> = store
            .range("nodes", None)
            .map(|(_, node)| node.clone())
            .collect();
        let used = usage(store);
        let mut best: Option<Choice> = None;
        let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
        for node in &nodes {
            match evaluate(store, ctx, &pod, node, &classes, &used) {
                Ok(choice) => {
                    if best.as_ref().is_none_or(|known| choice.better(known)) {
                        best = Some(choice);
                    }
                }
                Err(reason) => *reasons.entry(reason).or_insert(0) += 1,
            }
        }
        match best {
            Some(choice) => bind(store, ctx, &key, &pod, &choice).await?,
            None => {
                let mut parts: Vec<String> = reasons
                    .iter()
                    .map(|(reason, count)| format!("{count} {reason}"))
                    .collect();
                parts.sort();
                let message = if parts.is_empty() {
                    format!("0/{} nodes are available.", nodes.len())
                } else {
                    format!(
                        "0/{} nodes are available: {}.",
                        nodes.len(),
                        parts.join(", ")
                    )
                };
                unschedulable(store, ctx, &key, &pod, &message).await?;
            }
        }
    }
    Ok(())
}

async fn unschedulable(
    store: &mut Store,
    ctx: Ctx<'_>,
    key: &str,
    pod: &Value,
    message: &str,
) -> ApiResult<()> {
    let same = json::condition(pod, "PodScheduled").is_some_and(|condition| {
        json::text(condition, &["status"])
            == json::ConditionStatus::False.name()
            && json::text(condition, &["message"]) == message
    });
    if same {
        return Ok(());
    }
    let mut next = pod.clone();
    json::set_condition(
        &mut next,
        "PodScheduled",
        "False",
        "Unschedulable",
        message,
        &ctx.now.time(),
    );
    let stored = store.put(key, next);
    super::record(store, ctx, &stored, "Warning", "FailedScheduling", message)
        .await
}

async fn bind(
    store: &mut Store,
    ctx: Ctx<'_>,
    key: &str,
    pod: &Value,
    choice: &Choice,
) -> ApiResult<()> {
    let mut next = pod.clone();
    json::set(&mut next, &["spec", "nodeName"], json!(choice.node));
    json::set_condition(
        &mut next,
        "PodScheduled",
        "True",
        "",
        "",
        &ctx.now.time(),
    );
    let namespace = json::namespace(pod).to_owned();
    let pod_name = json::name(pod).to_owned();
    let mut grants = Map::new();
    for grant in &choice.grants {
        let lease_name =
            format!("{pod_name}-{}", super::dns_label(&grant.resource));
        let devices: Vec<Value> = grant
            .devices
            .iter()
            .map(|device| serde_json::to_value(device).unwrap_or(Value::Null))
            .collect();
        let bdfs: Vec<&str> = grant
            .devices
            .iter()
            .map(|device| device.bdf.as_str())
            .collect();
        grants.insert(
            grant.resource.clone(),
            json!({ "lease": lease_name, "count": grant.k, "devices": bdfs }),
        );
        let mode =
            if json::text(pod, &["spec", "runtimeClassName"]) == VFIO_RUNTIME {
                "vfio"
            } else {
                "host"
            };
        let mut lease = json!({
            "apiVersion": "polylogy.io/v1",
            "kind": "DeviceLease",
            "metadata": {
                "name": lease_name,
                "namespace": namespace,
                "labels": {
                    "polylogy.io/node": choice.node,
                    "polylogy.io/pod": pod_name,
                },
                "ownerReferences": [json::owner_reference(pod, true)],
            },
            "spec": {
                "nodeName": choice.node,
                "pod": { "namespace": namespace, "name": pod_name, "uid": json::uid(pod) },
                "class": grant.class_object,
                "resource": grant.resource,
                "request": grant.request,
                "limit": grant.limit,
                "count": grant.k,
                "free": grant.free,
                "mode": mode,
                "devices": devices,
                "score": {
                    "seconds": grant.seconds,
                    "efficiency": grant.efficiency,
                    "bottleneck": grant.bottleneck,
                },
            },
        });
        let lease_key =
            store::key("deviceleases.polylogy.io", &namespace, &lease_name);
        if store.get(&lease_key).is_some() {
            store.delete(&lease_key);
        }
        crate::defaults::metadata(
            &super::resource(
                &crate::registry::Registry::builtin(),
                "polylogy.io",
                "deviceleases",
            ),
            &mut lease,
            Some(&namespace),
            ctx.now,
        )
        .await?;
        json::set(
            &mut lease,
            &["status"],
            json!({ "phase": json::Phase::Pending.name() }),
        );
        let stored = store.put(&lease_key, lease);
        let message = format!(
            "granted {} {} of request {} limit {} on {}{}",
            grant.k,
            grant.resource,
            grant.request,
            grant.limit,
            choice.node,
            if bdfs.is_empty() {
                String::new()
            } else {
                format!(": {}", bdfs.join(","))
            }
        );
        super::record(store, ctx, &stored, "Normal", "Granted", &message)
            .await?;
    }
    if !grants.is_empty() {
        let text =
            serde_json::to_string(&Value::Object(grants)).unwrap_or_default();
        json::annotate(&mut next, GRANTS, &text);
    }
    let stored = store.put(key, next);
    for volume in json::list(pod, &["spec", "volumes"]) {
        let Some(claim_name) =
            json::str_at(volume, &["persistentVolumeClaim", "claimName"])
        else {
            continue;
        };
        let claim_key =
            store::key("persistentvolumeclaims", &namespace, claim_name);
        if let Some(mut claim) = store.get(&claim_key).cloned()
            && json::text(&claim, &["status", "phase"])
                != json::Phase::Bound.name()
            && json::annotation(&claim, SELECTED_NODE).is_none()
        {
            json::annotate(&mut claim, SELECTED_NODE, &choice.node);
            store.put(&claim_key, claim);
        }
    }
    let message = format!(
        "Successfully assigned {namespace}/{pod_name} to {}",
        choice.node
    );
    super::record(store, ctx, &stored, "Normal", "Scheduled", &message).await
}
