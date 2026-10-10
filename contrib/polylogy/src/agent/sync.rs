//! The store side of the node agent: the objects one node acts on, read
//! from `<state>/kube`, and the report one agent pass writes back, applied
//! under the store lock with one reconcile pass before the commit.
//!
//! An agent on the machine of the store calls [`view`] and [`apply`]
//! directly; an agent elsewhere reaches them through the node API routes
//! `GET /polylogy/v1/agent/view` and `POST /polylogy/v1/agent/sync` of the
//! control-plane gateway.

use alloc::{
    borrow::ToOwned, collections::BTreeSet, format, string::String, vec::Vec,
};

use polylogy_graph::AcceleratorClass;
use polylogy_kube::{
    api::{self, Ctx},
    clock::Instant,
    control, json,
    registry::Registry,
    status::ApiError,
    store::{self, Store},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wasm_direct_core::error::ErrorKind;

use crate::{Fault, Result, api::kind_of, settings::Settings};

/// The objects one node agent acts on.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct View {
    /// The store sequence the view reads.
    pub seq: u64,
    pub node: Option<Value>,
    /// Pods bound to the node.
    pub pods: Vec<Value>,
    /// DeviceLeases on the node.
    pub device_leases: Vec<Value>,
    /// Claims the pods mount and the volumes bound to them.
    pub claims: Vec<Value>,
    pub volumes: Vec<Value>,
    /// Secrets and ConfigMaps the pods name.
    pub secrets: Vec<Value>,
    pub config_maps: Vec<Value>,
}

/// One status an agent writes.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct StatusWrite {
    pub namespace: String,
    pub name: String,
    pub uid: String,
    pub status: Value,
}

impl StatusWrite {
    /// The write of `status` onto `object`.
    pub fn of(object: &Value, status: Value) -> Self {
        let ObjectRef {
            namespace,
            name,
            uid,
        } = ObjectRef::of(object);
        Self {
            namespace,
            name,
            uid,
            status,
        }
    }
}

/// One object an agent names.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ObjectRef {
    pub namespace: String,
    pub name: String,
    pub uid: String,
}

impl ObjectRef {
    /// The namespace, name and uid of `object`.
    pub fn of(object: &Value) -> Self {
        Self {
            namespace: json::namespace(object).to_owned(),
            name: json::name(object).to_owned(),
            uid: json::uid(object).to_owned(),
        }
    }
}

/// What one agent pass reports.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Sync {
    /// The node name.
    pub node_name: String,
    /// The Node object; its labels merge and its status replaces the stored
    /// one.
    pub node: Option<Value>,
    /// Renews the node's `kube-node-lease` Lease.
    pub heartbeat: bool,
    /// Seconds the Lease names as its duration.
    pub lease_secs: i64,
    /// The node's Topology object.
    pub topology: Option<Value>,
    /// The accelerator classes the node serves.
    pub classes: Vec<AcceleratorClass>,
    pub pods: Vec<StatusWrite>,
    pub device_leases: Vec<StatusWrite>,
    /// Deleting pods whose containers and cards are gone.
    pub deleted: Vec<ObjectRef>,
}

/// What [`apply`] wrote.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Applied {
    pub seq_before: u64,
    pub seq_after: u64,
    pub writes: Vec<String>,
    /// What the reconcile pass after the writes left undone.
    #[serde(default)]
    pub problems: Vec<String>,
}

/// A store failure as a polylogy fault.
pub fn api_fault(error: ApiError) -> Fault {
    Fault::new(
        kind_of(error.code),
        format!("{} {}: {}", error.code, error.reason, error.message),
    )
}

/// An object name from free text: lowercase alphanumerics, dots and
/// dashes.
pub fn object_name(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '.' {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    String::from(out.trim_matches(|c| c == '-' || c == '.'))
}

/// Names a pod's volumes, environment and image pull secrets refer to.
fn references(pod: &Value, kind: &str) -> BTreeSet<String> {
    let (env_key, from_key, volume_key, volume_name) = match kind {
        "secrets" => ("secretKeyRef", "secretRef", "secret", "secretName"),
        _ => ("configMapKeyRef", "configMapRef", "configMap", "name"),
    };
    let mut names = BTreeSet::new();
    let containers = json::list(pod, &["spec", "containers"])
        .iter()
        .chain(json::list(pod, &["spec", "initContainers"]));
    for container in containers {
        for env in json::list(container, &["env"]) {
            if let Some(name) =
                json::str_at(env, &["valueFrom", env_key, "name"])
            {
                names.insert(name.to_owned());
            }
        }
        for from in json::list(container, &["envFrom"]) {
            if let Some(name) = json::str_at(from, &[from_key, "name"]) {
                names.insert(name.to_owned());
            }
        }
    }
    for volume in json::list(pod, &["spec", "volumes"]) {
        if let Some(name) = json::str_at(volume, &[volume_key, volume_name]) {
            names.insert(name.to_owned());
        }
    }
    names
}

/// Opens the store of `settings`, `exclusive` for a writer, with the context
/// of this instant.
pub(crate) async fn open(
    settings: &Settings,
    exclusive: bool,
) -> Result<(Store, Ctx<'_>)> {
    let ctx = Ctx {
        settings: &settings.kube,
        now: Instant::now().await?,
    };
    let store = api::open(ctx, exclusive).await.map_err(api_fault)?;
    Ok((store, ctx))
}

/// One reconcile pass over `store`; answers what the controllers left
/// undone.
pub(crate) async fn reconcile(store: &mut Store, ctx: Ctx<'_>) -> Vec<String> {
    control::reconcile(store, ctx)
        .await
        .into_iter()
        .map(|problem| String::from(api_fault(problem).message()))
        .collect()
}

/// Reads the objects one node acts on.
pub async fn view(settings: &Settings, node: &str) -> Result<View> {
    let (store, _) = open(settings, false).await?;
    let mut out = View {
        seq: store.seq,
        node: store.find("nodes", "", node).cloned(),
        ..View::default()
    };
    for (_, pod) in store.range("pods", None) {
        if json::text(pod, &["spec", "nodeName"]) == node {
            out.pods.push(pod.clone());
        }
    }
    for (_, lease) in store.range("deviceleases.polylogy.io", None) {
        if json::text(lease, &["spec", "nodeName"]) == node {
            out.device_leases.push(lease.clone());
        }
    }
    for pod in &out.pods {
        let namespace = json::namespace(pod);
        for volume in json::list(pod, &["spec", "volumes"]) {
            let Some(claim) =
                json::str_at(volume, &["persistentVolumeClaim", "claimName"])
                    .and_then(|name| {
                        store.find("persistentvolumeclaims", namespace, name)
                    })
            else {
                continue;
            };
            let bound = json::text(claim, &["spec", "volumeName"]);
            if let Some(volume) = store.find("persistentvolumes", "", bound) {
                out.volumes.push(volume.clone());
            }
            out.claims.push(claim.clone());
        }
        for name in references(pod, "secrets") {
            if let Some(secret) = store.find("secrets", namespace, &name) {
                out.secrets.push(secret.clone());
            }
        }
        for name in references(pod, "configmaps") {
            if let Some(map) = store.find("configmaps", namespace, &name) {
                out.config_maps.push(map.clone());
            }
        }
    }
    store.release().await?;
    Ok(out)
}

/// Writes one object: a new one through the create path, a stored one with
/// its labels merged and the given fields replaced.
async fn upsert(
    ctx: Ctx<'_>,
    store: &mut Store,
    registry: &Registry,
    (group, version, plural): (&str, &str, &str),
    object: Value,
    fields: &[&str],
    writes: &mut Vec<String>,
) -> Result<()> {
    let Some(resource) = registry.find(group, version, plural) else {
        return Err(Fault::new(
            ErrorKind::NotFound,
            format!("resource {plural}.{group}/{version}"),
        ));
    };
    let name = json::name(&object).to_owned();
    let namespace = json::namespace(&object).to_owned();
    let key = store::key(&resource.storage(), &namespace, &name);
    let namespace = resource.namespaced.then_some(namespace.as_str());
    match store.get(&key).cloned() {
        None => {
            api::create(ctx, store, resource, namespace, object)
                .await
                .map_err(api_fault)?;
        }
        Some(current) => {
            let mut next = current;
            if let Some(labels) = json::labels(&object) {
                let stored =
                    json::object_mut(&mut next, &["metadata", "labels"]);
                for (key, value) in labels {
                    stored.insert(key.clone(), value.clone());
                }
            }
            for field in fields {
                if let Some(value) = object.get(*field) {
                    json::set(&mut next, &[*field], value.clone());
                }
            }
            store.put(&key, next);
        }
    }
    writes.push(key);
    Ok(())
}

/// Writes one status onto the stored object of the same uid.
fn write_status(
    store: &mut Store,
    storage: &str,
    write: &StatusWrite,
    writes: &mut Vec<String>,
) {
    let key = store::key(storage, &write.namespace, &write.name);
    let Some(mut next) = store.get(&key).cloned() else {
        return;
    };
    if !write.uid.is_empty() && json::uid(&next) != write.uid {
        return;
    }
    json::set(&mut next, &["status"], write.status.clone());
    store.put(&key, next);
    writes.push(key);
}

/// Applies one agent report.
pub async fn apply(settings: &Settings, sync: &Sync) -> Result<Applied> {
    let (mut store, ctx) = open(settings, true).await?;
    let seq_before = store.seq;
    let mut writes = Vec::new();
    let result = async {
        let registry = Registry::of(&store);
        for class in &sync.classes {
            let object = json!({
                "apiVersion": "polylogy.io/v1",
                "kind": "AcceleratorClass",
                "metadata": { "name": object_name(&class.name) },
                "spec": class,
            });
            upsert(
                ctx,
                &mut store,
                &registry,
                ("polylogy.io", "v1", "acceleratorclasses"),
                object,
                &["spec"],
                &mut writes,
            )
            .await?;
        }
        if let Some(node) = &sync.node {
            upsert(
                ctx,
                &mut store,
                &registry,
                ("", "v1", "nodes"),
                node.clone(),
                &["status"],
                &mut writes,
            )
            .await?;
        }
        if sync.heartbeat && !sync.node_name.is_empty() {
            let lease = json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {
                    "name": sync.node_name,
                    "namespace": "kube-node-lease",
                },
                "spec": {
                    "holderIdentity": sync.node_name,
                    "leaseDurationSeconds": sync.lease_secs,
                    "renewTime": ctx.now.micro(),
                },
            });
            upsert(
                ctx,
                &mut store,
                &registry,
                ("coordination.k8s.io", "v1", "leases"),
                lease,
                &["spec"],
                &mut writes,
            )
            .await?;
        }
        if let Some(topology) = &sync.topology {
            upsert(
                ctx,
                &mut store,
                &registry,
                ("polylogy.io", "v1", "topologies"),
                topology.clone(),
                &["spec", "status"],
                &mut writes,
            )
            .await?;
        }
        for write in &sync.pods {
            write_status(&mut store, "pods", write, &mut writes);
        }
        for write in &sync.device_leases {
            write_status(
                &mut store,
                "deviceleases.polylogy.io",
                write,
                &mut writes,
            );
        }
        for gone in &sync.deleted {
            let key = store::key("pods", &gone.namespace, &gone.name);
            let confirmed = store.get(&key).is_some_and(|pod| {
                json::deleting(pod)
                    && (gone.uid.is_empty() || json::uid(pod) == gone.uid)
            });
            if confirmed {
                store.delete(&key);
                writes.push(key);
            }
        }
        Ok::<_, Fault>(reconcile(&mut store, ctx).await)
    }
    .await;
    let seq_after = store.seq;
    let problems = match result {
        Ok(problems) => {
            store.commit().await?;
            problems
        }
        Err(fault) => {
            store.release().await?;
            return Err(fault);
        }
    };
    Ok(Applied {
        seq_before,
        seq_after,
        writes,
        problems,
    })
}
