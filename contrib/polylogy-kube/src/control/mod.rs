//! The control plane: the controllers that move the store toward the
//! objects' desired state.
//!
//! [`reconcile`] runs every controller in passes until a pass writes
//! nothing. Every write request runs it under the store lock before the
//! commit, and the control-plane work runs it on a period for the
//! transitions time alone drives (heartbeats, grace periods, schedules).

mod events;
mod gc;
mod namespaces;
mod nodes;
mod scheduler;
mod services;
mod volumes;
mod workloads;

use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec::Vec,
};

use serde_json::{Value, json};

use crate::{
    api::{self, Ctx},
    clock::ALPHABET,
    consts::control::PASSES,
    json,
    registry::{Registry, Resource},
    status::{ApiError, ApiResult},
    store::{self, Store},
};

pub use self::{
    events::record,
    nodes::{node_ready, node_ready_at},
};

/// Runs every controller until the store settles; answers what the
/// controllers left undone. A controller that stops leaves the others
/// running, and the request that triggered the pass keeps its own answer.
pub async fn reconcile(store: &mut Store, ctx: Ctx<'_>) -> Vec<ApiError> {
    let registry = Registry::of(store);
    let mut problems = Vec::new();
    for _ in 0..PASSES {
        let before = store.seq;
        let results = [
            namespaces::run(store, ctx, &registry),
            gc::run(store, ctx, &registry),
            nodes::run(store, ctx).await,
            workloads::run(store, ctx, &registry).await,
            volumes::run(store, ctx).await,
            scheduler::run(store, ctx).await,
            services::run(store, ctx, &registry).await,
        ];
        problems.extend(results.into_iter().filter_map(Result::err));
        events::expire(store, ctx);
        if store.seq == before {
            break;
        }
    }
    problems
}

/// Whether a namespace takes new objects.
pub(crate) fn namespace_live(store: &Store, namespace: &str) -> bool {
    store
        .find("namespaces", "", namespace)
        .is_some_and(|object| !json::deleting(object))
}

/// The built-in resource of a group and plural.
pub(crate) fn resource(
    registry: &Registry,
    group: &str,
    plural: &str,
) -> Resource {
    registry
        .resources
        .iter()
        .find(|resource| resource.group == group && resource.plural == plural)
        .cloned()
        .unwrap_or_else(|| {
            let builtin = Registry::builtin();
            builtin
                .resources
                .into_iter()
                .find(|resource| {
                    resource.group == group && resource.plural == plural
                })
                .unwrap_or_else(|| Resource {
                    group: group.to_owned(),
                    version: String::from("v1"),
                    kind: String::new(),
                    plural: plural.to_owned(),
                    singular: String::new(),
                    namespaced: true,
                    short_names: Vec::new(),
                    categories: Vec::new(),
                    subresources: Vec::new(),
                    create_only: false,
                    columns: Vec::new(),
                    custom: false,
                })
        })
}

/// The resource of an object's `apiVersion` and `kind`.
pub(crate) fn resource_of<'r>(
    registry: &'r Registry,
    object: &Value,
) -> Option<&'r Resource> {
    registry
        .by_api_version(
            json::text(object, &["apiVersion"]),
            json::text(object, &["kind"]),
        )
        .or_else(|| {
            let (group, _) = crate::registry::split_api_version(json::text(
                object,
                &["apiVersion"],
            ));
            registry.by_kind(group, json::text(object, &["kind"]))
        })
}

/// The storage key of an object of a resource.
pub(crate) fn key_of(resource: &Resource, object: &Value) -> String {
    let namespace = if resource.namespaced {
        json::namespace(object)
    } else {
        ""
    };
    store::key(&resource.storage(), namespace, json::name(object))
}

/// Deletes an object the way a client delete does, with background
/// propagation.
pub(crate) fn remove(
    store: &mut Store,
    ctx: Ctx<'_>,
    resource: &Resource,
    key: &str,
) -> ApiResult<()> {
    if store.get(key).is_none() {
        return Ok(());
    }
    api::delete(
        ctx,
        store,
        resource,
        key,
        &Value::Null,
        &api::Query::default(),
    )?;
    Ok(())
}

/// Deletes a pod at once, past its grace period.
pub(crate) fn remove_now(
    store: &mut Store,
    ctx: Ctx<'_>,
    resource: &Resource,
    key: &str,
) -> ApiResult<()> {
    if store.get(key).is_none() {
        return Ok(());
    }
    api::delete(
        ctx,
        store,
        resource,
        key,
        &json!({ "gracePeriodSeconds": 0 }),
        &api::Query::default(),
    )?;
    Ok(())
}

/// Whether a pod reports the Ready condition.
pub(crate) fn pod_ready(pod: &Value) -> bool {
    json::condition(pod, "Ready")
        .is_some_and(|condition| json::text(condition, &["status"]) == "True")
}

/// Whether a pod ended.
pub(crate) fn pod_terminal(pod: &Value) -> bool {
    matches!(
        json::text(pod, &["status", "phase"]),
        "Succeeded" | "Failed"
    )
}

/// Whether a pod counts as active (neither deleting nor ended).
pub(crate) fn pod_active(pod: &Value) -> bool {
    !json::deleting(pod) && !pod_terminal(pod)
}

/// The pods an owner controls.
pub(crate) fn owned_pods(store: &Store, owner: &Value) -> Vec<(String, Value)> {
    let uid = json::uid(owner);
    store
        .range("pods", Some(json::namespace(owner)))
        .filter(|(_, pod)| {
            json::controller(pod)
                .is_some_and(|reference| json::text(reference, &["uid"]) == uid)
        })
        .map(|(key, pod)| (key.clone(), pod.clone()))
        .collect()
}

/// A pod from a template, owned by `owner`.
pub(crate) fn pod_from_template(
    owner: &Value,
    template_path: &[&str],
    name: Option<&str>,
    prefix: &str,
) -> Value {
    let template = json::at(owner, template_path)
        .cloned()
        .unwrap_or_else(|| json!({}));
    let mut pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": template.get("metadata").cloned().unwrap_or_else(|| json!({})),
        "spec": template.get("spec").cloned().unwrap_or_else(|| json!({})),
    });
    let meta = json::object_mut(&mut pod, &["metadata"]);
    meta.remove("name");
    meta.remove("namespace");
    meta.remove("generateName");
    match name {
        Some(name) => {
            meta.insert("name".to_string(), json!(name));
        }
        None => {
            meta.insert(
                "generateName".to_string(),
                json!(format!("{prefix}-")),
            );
        }
    }
    meta.insert("namespace".to_string(), json!(json::namespace(owner)));
    meta.insert(
        "ownerReferences".to_string(),
        json!([json::owner_reference(owner, true)]),
    );
    pod
}

/// Sets `status` of an object when it changed.
pub(crate) fn put_status(store: &mut Store, key: &str, status: Value) {
    let Some(mut object) = store.get(key).cloned() else {
        return;
    };
    let mut merged = object.get("status").cloned().unwrap_or_else(|| json!({}));
    crate::patch::merge(&mut merged, &status);
    if object.get("status") == Some(&merged) {
        return;
    }
    json::set(&mut object, &["status"], merged);
    store.put(key, object);
}

/// A name fit for an object: lowercase alphanumerics and dashes.
pub(crate) fn dns_label(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_owned()
}

/// A short fingerprint of a JSON value (FNV-1a over its canonical text).
pub(crate) fn fingerprint(value: &Value) -> String {
    let mut state: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in json::bytes(value) {
        state ^= u64::from(byte);
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut out = String::new();
    let mut rest = state;
    for _ in 0..10 {
        let index = usize::try_from(rest % 27).unwrap_or(0);
        out.push(char::from(ALPHABET[index]));
        rest /= 27;
    }
    out
}
