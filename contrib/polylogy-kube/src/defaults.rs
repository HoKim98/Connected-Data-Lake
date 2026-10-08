//! What the API fills into an object it creates or updates: the server
//! metadata, the defaults of each kind, and the fields only the server
//! writes.

use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec::Vec,
};

use base64::Engine as _;
use serde_json::{Map, Value, json};
use wasm_direct_core::result::Result;

pub use crate::consts::defaults::NAMESPACE_FINALIZER;
use crate::{
    clock::{self, Instant},
    json,
    registry::Resource,
    settings::Kube,
    store::Store,
};

/// Fills the server metadata of a new object.
pub async fn metadata(
    resource: &Resource,
    object: &mut Value,
    namespace: Option<&str>,
    now: Instant,
) -> Result<()> {
    let uid = clock::uid().await?;
    if let Value::Object(map) = object {
        map.insert("apiVersion".to_string(), json!(resource.api_version()));
        map.insert("kind".to_string(), json!(resource.kind));
    }
    let meta = json::object_mut(object, &["metadata"]);
    meta.insert("uid".to_string(), json!(uid));
    meta.insert("creationTimestamp".to_string(), json!(now.time()));
    meta.remove("resourceVersion");
    meta.remove("deletionTimestamp");
    meta.remove("deletionGracePeriodSeconds");
    meta.remove("selfLink");
    if resource.namespaced {
        meta.insert(
            "namespace".to_string(),
            json!(namespace.unwrap_or("default")),
        );
    } else {
        meta.remove("namespace");
    }
    if has_spec(resource) {
        meta.insert("generation".to_string(), json!(1));
    } else {
        meta.remove("generation");
    }
    Ok(())
}

/// Whether the kind counts generations (its desired state lives apart from
/// `metadata` and `status`).
pub fn has_spec(resource: &Resource) -> bool {
    !matches!(
        (resource.group.as_str(), resource.kind.as_str()),
        (
            "",
            "ConfigMap"
                | "Secret"
                | "Event"
                | "Endpoints"
                | "ServiceAccount"
                | "Binding"
        ) | ("discovery.k8s.io", "EndpointSlice")
            | ("storage.k8s.io", "StorageClass")
            | ("node.k8s.io", "RuntimeClass")
            | ("scheduling.k8s.io", "PriorityClass")
            | ("apps", "ControllerRevision")
    )
}

/// The desired state of an object: everything outside `metadata` and
/// `status`.
pub fn desired(object: &Value) -> Value {
    match object {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, _)| {
                    !matches!(
                        key.as_str(),
                        "metadata" | "status" | "apiVersion" | "kind"
                    )
                })
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Raises `metadata.generation` when the desired state changed.
pub fn bump_generation(resource: &Resource, before: &Value, after: &mut Value) {
    if !has_spec(resource) {
        return;
    }
    let generation =
        json::int_at(before, &["metadata", "generation"]).unwrap_or(1);
    let next = if desired(before) == desired(after) {
        generation
    } else {
        generation + 1
    };
    json::object_mut(after, &["metadata"])
        .insert("generation".to_string(), json!(next));
}

fn default_str(object: &mut Value, path: &[&str], value: &str) {
    if json::at(object, path).is_none_or(Value::is_null) {
        json::set(object, path, json!(value));
    }
}

fn default_value(object: &mut Value, path: &[&str], value: Value) {
    if json::at(object, path).is_none_or(Value::is_null) {
        json::set(object, path, value);
    }
}

/// The pull policy Kubernetes picks for an image reference: a reference with
/// a tag or an `@` reference pulls when absent, a bare name always pulls.
fn pull_policy(image: &str) -> &'static str {
    let last = image.rsplit('/').next().unwrap_or(image);
    if image.contains('@') || last.contains(':') {
        "IfNotPresent"
    } else {
        "Always"
    }
}

/// The defaults of a PodSpec at `path`.
pub fn pod_spec(object: &mut Value, path: &[&str]) {
    let mut at = path.to_vec();
    let Some(spec) = json::at_mut(object, &at) else {
        return;
    };
    if !spec.is_object() {
        return;
    }
    for (field, value) in [
        ("restartPolicy", json!("Always")),
        ("dnsPolicy", json!("ClusterFirst")),
        ("schedulerName", json!("default-scheduler")),
        ("terminationGracePeriodSeconds", json!(30)),
        ("securityContext", json!({})),
        ("enableServiceLinks", json!(true)),
    ] {
        if let Value::Object(map) = spec {
            map.entry(field.to_owned()).or_insert(value);
        }
    }
    for list in ["initContainers", "containers"] {
        at.push(list);
        if let Some(Value::Array(containers)) = json::at_mut(object, &at) {
            for container in containers.iter_mut() {
                let image = json::text(container, &["image"]).to_owned();
                if let Value::Object(map) = container {
                    map.entry("imagePullPolicy".to_owned())
                        .or_insert_with(|| json!(pull_policy(&image)));
                    map.entry("terminationMessagePath".to_owned())
                        .or_insert_with(|| json!("/dev/termination-log"));
                    map.entry("terminationMessagePolicy".to_owned())
                        .or_insert_with(|| json!("File"));
                    map.entry("resources".to_owned())
                        .or_insert_with(|| json!({}));
                    if let Some(Value::Array(ports)) = map.get_mut("ports") {
                        for port in ports.iter_mut() {
                            if let Value::Object(port) = port {
                                port.entry("protocol".to_owned())
                                    .or_insert_with(|| json!("TCP"));
                            }
                        }
                    }
                    // A limit with no request requests the limit. A request
                    // below its limit stays as given: for an accelerator
                    // class the request names the fewest cards and the
                    // limit the most, and the scheduler grants in between.
                    let limits = map
                        .get("resources")
                        .and_then(|resources| resources.get("limits"))
                        .and_then(Value::as_object)
                        .cloned();
                    if let Some(limits) = limits
                        && let Some(Value::Object(resources)) =
                            map.get_mut("resources")
                    {
                        let requests = resources
                            .entry("requests".to_owned())
                            .or_insert_with(|| json!({}));
                        if let Value::Object(requests) = requests {
                            for (name, quantity) in limits {
                                requests.entry(name).or_insert(quantity);
                            }
                        }
                    }
                }
            }
        }
        at.pop();
    }
}

/// The QoS class of a pod.
pub fn qos(pod: &Value) -> &'static str {
    let containers = json::list(pod, &["spec", "containers"]);
    let mut any = false;
    let mut guaranteed = true;
    for container in containers {
        let requests = json::at(container, &["resources", "requests"])
            .and_then(Value::as_object);
        let limits = json::at(container, &["resources", "limits"])
            .and_then(Value::as_object);
        for resource in ["cpu", "memory"] {
            let request = requests.and_then(|map| map.get(resource));
            let limit = limits.and_then(|map| map.get(resource));
            if request.is_some() || limit.is_some() {
                any = true;
            }
            if limit.is_none()
                || request.is_some_and(|request| Some(request) != limit)
            {
                guaranteed = false;
            }
        }
    }
    if !any {
        "BestEffort"
    } else if guaranteed {
        "Guaranteed"
    } else {
        "Burstable"
    }
}

/// The defaults of a new object of a kind.
pub fn on_create(
    resource: &Resource,
    object: &mut Value,
    store: &Store,
    kube: &Kube,
    now: Instant,
) {
    match (resource.group.as_str(), resource.kind.as_str()) {
        ("", "Namespace") => {
            let name = json::name(object).to_owned();
            json::object_mut(object, &["metadata", "labels"])
                .insert("kubernetes.io/metadata.name".to_owned(), json!(name));
            default_value(
                object,
                &["spec", "finalizers"],
                json!([NAMESPACE_FINALIZER]),
            );
            json::set(object, &["status"], json!({ "phase": "Active" }));
        }
        ("", "Pod") => {
            pod_spec(object, &["spec"]);
            let qos = qos(object);
            let status = json::object_mut(object, &["status"]);
            status
                .entry("phase".to_owned())
                .or_insert_with(|| json!("Pending"));
            status.insert("qosClass".to_owned(), json!(qos));
            if json::text(object, &["spec", "nodeName"]).is_empty() {
                // the scheduler fills the conditions
            } else {
                json::set_condition(
                    object,
                    "PodScheduled",
                    "True",
                    "",
                    "",
                    &now.time(),
                );
            }
            default_value(
                object,
                &["spec", "serviceAccountName"],
                json!("default"),
            );
            default_value(object, &["spec", "priority"], json!(0));
        }
        ("", "Secret") => {
            default_str(object, &["type"], "Opaque");
            string_data(object);
        }
        ("", "Service") => {
            default_str(object, &["spec", "type"], "ClusterIP");
            addresses(object, store, kube);
            default_str(object, &["spec", "sessionAffinity"], "None");
            if let Some(Value::Array(ports)) =
                json::at_mut(object, &["spec", "ports"])
            {
                for port in ports.iter_mut() {
                    let number =
                        port.get("port").cloned().unwrap_or(Value::Null);
                    if let Value::Object(port) = port {
                        port.entry("protocol".to_owned())
                            .or_insert_with(|| json!("TCP"));
                        port.entry("targetPort".to_owned()).or_insert(number);
                    }
                }
            }
            json::object_mut(object, &["status", "loadBalancer"]);
        }
        ("", "PersistentVolumeClaim") => {
            default_str(object, &["spec", "volumeMode"], "Filesystem");
            if json::at(object, &["spec", "storageClassName"]).is_none()
                && let Some(class) = default_storage_class(store)
            {
                json::set(object, &["spec", "storageClassName"], json!(class));
            }
            json::set(object, &["status"], json!({ "phase": "Pending" }));
        }
        ("", "PersistentVolume") => {
            default_str(object, &["spec", "volumeMode"], "Filesystem");
            default_str(
                object,
                &["spec", "persistentVolumeReclaimPolicy"],
                "Retain",
            );
            let phase = if json::at(object, &["spec", "claimRef"]).is_some() {
                "Bound"
            } else {
                "Available"
            };
            json::set(object, &["status"], json!({ "phase": phase }));
        }
        ("", "ServiceAccount") | ("", "ConfigMap") | ("", "Endpoints") => {}
        ("", "Event") => {
            default_str(object, &["type"], "Normal");
            default_value(object, &["count"], json!(1));
            default_str(object, &["firstTimestamp"], &now.time());
            default_str(object, &["lastTimestamp"], &now.time());
        }
        ("apps", "Deployment") => {
            default_value(object, &["spec", "replicas"], json!(1));
            default_value(
                object,
                &["spec", "strategy"],
                json!({
                    "type": "RollingUpdate",
                    "rollingUpdate": { "maxSurge": "25%", "maxUnavailable": "25%" }
                }),
            );
            default_value(
                object,
                &["spec", "progressDeadlineSeconds"],
                json!(600),
            );
            pod_spec(object, &["spec", "template", "spec"]);
        }
        ("apps", "ReplicaSet") | ("", "ReplicationController") => {
            default_value(object, &["spec", "replicas"], json!(1));
            pod_spec(object, &["spec", "template", "spec"]);
        }
        ("apps", "StatefulSet") => {
            default_value(object, &["spec", "replicas"], json!(1));
            default_str(
                object,
                &["spec", "podManagementPolicy"],
                "OrderedReady",
            );
            default_value(
                object,
                &["spec", "updateStrategy"],
                json!({ "type": "RollingUpdate", "rollingUpdate": { "partition": 0 } }),
            );
            pod_spec(object, &["spec", "template", "spec"]);
        }
        ("apps", "DaemonSet") => {
            default_value(
                object,
                &["spec", "updateStrategy"],
                json!({ "type": "RollingUpdate", "rollingUpdate": { "maxUnavailable": 1, "maxSurge": 0 } }),
            );
            pod_spec(object, &["spec", "template", "spec"]);
        }
        ("batch", "Job") => {
            default_value(object, &["spec", "completions"], json!(1));
            default_value(object, &["spec", "parallelism"], json!(1));
            default_value(object, &["spec", "backoffLimit"], json!(6));
            default_str(object, &["spec", "completionMode"], "NonIndexed");
            default_value(object, &["spec", "suspend"], json!(false));
            let uid = json::uid(object).to_owned();
            if json::at(object, &["spec", "selector"]).is_none() {
                json::set(
                    object,
                    &["spec", "selector"],
                    json!({ "matchLabels": { "batch.kubernetes.io/controller-uid": uid } }),
                );
            }
            let labels = json::object_mut(
                object,
                &["spec", "template", "metadata", "labels"],
            );
            labels.insert(
                "batch.kubernetes.io/controller-uid".to_owned(),
                json!(uid),
            );
            json::object_mut(object, &["spec", "template", "spec"])
                .entry("restartPolicy".to_owned())
                .or_insert_with(|| json!("Never"));
            pod_spec(object, &["spec", "template", "spec"]);
        }
        ("batch", "CronJob") => {
            default_str(object, &["spec", "concurrencyPolicy"], "Allow");
            default_value(object, &["spec", "suspend"], json!(false));
            pod_spec(
                object,
                &["spec", "jobTemplate", "spec", "template", "spec"],
            );
        }
        ("storage.k8s.io", "StorageClass") => {
            default_str(object, &["reclaimPolicy"], "Delete");
            default_str(object, &["volumeBindingMode"], "Immediate");
        }
        ("apiextensions.k8s.io", "CustomResourceDefinition") => {
            let names = json::at(object, &["spec", "names"])
                .cloned()
                .unwrap_or(Value::Null);
            let mut accepted = names.clone();
            if let Value::Object(map) = &mut accepted {
                let kind = json::text(&names, &["kind"]).to_ascii_lowercase();
                map.entry("singular".to_owned())
                    .or_insert_with(|| json!(kind));
                let list = format!("{}List", json::text(&names, &["kind"]));
                map.entry("listKind".to_owned())
                    .or_insert_with(|| json!(list));
            }
            json::set(object, &["status", "acceptedNames"], accepted);
            let stamp = now.time();
            json::set_condition(
                object,
                "NamesAccepted",
                "True",
                "NoConflicts",
                "no conflicts found",
                &stamp,
            );
            json::set_condition(
                object,
                "Established",
                "True",
                "InitialNamesAccepted",
                "the initial names have been accepted",
                &stamp,
            );
            let stored: Vec<Value> = json::list(object, &["spec", "versions"])
                .iter()
                .filter(|version| {
                    json::bool_at(version, &["storage"]) == Some(true)
                })
                .map(|version| json!(json::text(version, &["name"])))
                .collect();
            json::set(
                object,
                &["status", "storedVersions"],
                Value::Array(stored),
            );
        }
        ("polylogy.io", "DeviceLease") => {
            default_value(object, &["status"], json!({ "phase": "Pending" }));
        }
        _ => {}
    }
}

/// Folds `stringData` into base64 `data`.
pub fn string_data(object: &mut Value) {
    let Some(Value::Object(strings)) = json::remove(object, &["stringData"])
    else {
        return;
    };
    let data = json::object_mut(object, &["data"]);
    for (key, value) in strings {
        let text = json::scalar(&value);
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
        data.insert(key, Value::String(encoded));
    }
}

/// The StorageClass marked as the default.
pub fn default_storage_class(store: &Store) -> Option<String> {
    store
        .range("storageclasses.storage.k8s.io", None)
        .find(|(_, class)| {
            json::annotation(
                class,
                "storageclass.kubernetes.io/is-default-class",
            ) == Some("true")
        })
        .map(|(_, class)| json::name(class).to_owned())
}

/// The objects a fresh store holds: the system namespaces, the polylogy
/// runtime classes and the local storage class.
pub fn bootstrap(local_provisioner: &str) -> Vec<(&'static str, Value)> {
    let mut objects = Vec::new();
    for name in ["default", "kube-system", "kube-public", "kube-node-lease"] {
        objects.push((
            "namespaces",
            json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": name } }),
        ));
    }
    for (name, handler) in [
        ("polylogy-work", "polylogy-work"),
        ("polylogy-oci", "polylogy-oci"),
        ("polylogy-vfio", "polylogy-vfio"),
    ] {
        objects.push((
            "runtimeclasses",
            json!({
                "apiVersion": "node.k8s.io/v1",
                "kind": "RuntimeClass",
                "metadata": { "name": name },
                "handler": handler,
            }),
        ));
    }
    objects.push((
        "storageclasses",
        json!({
            "apiVersion": "storage.k8s.io/v1",
            "kind": "StorageClass",
            "metadata": {
                "name": "polylogy-local",
                "annotations": { "storageclass.kubernetes.io/is-default-class": "true" }
            },
            "provisioner": local_provisioner,
            "reclaimPolicy": "Delete",
            "volumeBindingMode": "WaitForFirstConsumer",
        }),
    ));
    objects
}

/// The `metadata` map of a fresh object.
pub fn meta(name: &str, namespace: Option<&str>) -> Value {
    let mut meta = Map::new();
    meta.insert("name".to_owned(), json!(name));
    if let Some(namespace) = namespace {
        meta.insert("namespace".to_owned(), json!(namespace));
    }
    Value::Object(meta)
}

/// An IPv4 range as (first address, address count).
fn cidr(text: &str) -> Option<(u32, u32)> {
    let (address, bits) = text.split_once('/')?;
    let bits: u32 = bits.parse().ok().filter(|bits| *bits <= 32)?;
    let mut base: u32 = 0;
    let mut octets = 0;
    for octet in address.split('.') {
        base = (base << 8) | u32::from(octet.parse::<u8>().ok()?);
        octets += 1;
    }
    if octets != 4 {
        return None;
    }
    let size = 1u64 << (32 - bits);
    let mask = u32::try_from((1u64 << 32) - size).unwrap_or(0);
    Some((base & mask, u32::try_from(size).unwrap_or(u32::MAX)))
}

fn dotted(address: u32) -> String {
    let [a, b, c, d] = address.to_be_bytes();
    format!("{a}.{b}.{c}.{d}")
}

/// The cluster IP and the node ports of a new Service: the lowest free
/// address of `kube.serviceCidr` past its network address, and the lowest
/// free port of `kube.nodePorts` for each port of a NodePort or LoadBalancer
/// Service.
fn addresses(object: &mut Value, store: &Store, kube: &Kube) {
    let kind = json::text(object, &["spec", "type"]).to_owned();
    let services: Vec<&Value> = store
        .range("services", None)
        .map(|(_, service)| service)
        .collect();
    let given = json::text(object, &["spec", "clusterIP"]).to_owned();
    if kind != "ExternalName" {
        let ip = if given.is_empty() {
            cidr(&kube.service_cidr).and_then(|(base, size)| {
                (1..size.saturating_sub(1))
                    .map(|offset| dotted(base.wrapping_add(offset)))
                    .find(|ip| {
                        !services.iter().any(|service| {
                            json::text(service, &["spec", "clusterIP"]) == ip
                        })
                    })
            })
        } else {
            Some(given)
        };
        if let Some(ip) = ip {
            json::set(object, &["spec", "clusterIP"], json!(ip));
            json::set(object, &["spec", "clusterIPs"], json!([ip]));
            if ip != "None" {
                default_value(object, &["spec", "ipFamilies"], json!(["IPv4"]));
                default_str(object, &["spec", "ipFamilyPolicy"], "SingleStack");
            }
        }
        default_str(object, &["spec", "internalTrafficPolicy"], "Cluster");
    }
    if matches!(kind.as_str(), "NodePort" | "LoadBalancer") {
        let mut taken: Vec<i64> = services
            .iter()
            .flat_map(|service| json::list(service, &["spec", "ports"]).iter())
            .filter_map(|port| json::int_at(port, &["nodePort"]))
            .collect();
        default_str(object, &["spec", "externalTrafficPolicy"], "Cluster");
        if let Some(Value::Array(ports)) =
            json::at_mut(object, &["spec", "ports"])
        {
            for port in ports.iter_mut() {
                if json::int_at(port, &["nodePort"])
                    .is_some_and(|node| node > 0)
                {
                    continue;
                }
                let free = (i64::from(kube.node_ports.0)
                    ..=i64::from(kube.node_ports.1))
                    .find(|candidate| !taken.contains(candidate));
                if let Some(free) = free {
                    taken.push(free);
                    json::set(port, &["nodePort"], json!(free));
                }
            }
        }
    }
}
