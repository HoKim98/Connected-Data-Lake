//! The garbage collector of owner references.
//!
//! - A dependent whose owners are all gone leaves (background propagation).
//! - An owner deleting with the `orphan` finalizer drops its references from
//!   its dependents, then the finalizer.
//! - An owner deleting with the `foregroundDeletion` finalizer deletes its
//!   dependents first and leaves once none blocks it.
//! - A deleting object with an empty finalizer list leaves the store (a pod on
//!   a node waits for its node agent; the node controller ends that wait).
//! - A DeviceLease whose pod ended leaves, so its cards count as free.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use serde_json::Value;

use crate::{
    api::Ctx, json, registry::Registry, status::ApiResult, store::Store,
};

pub fn run(
    store: &mut Store,
    ctx: Ctx<'_>,
    registry: &Registry,
) -> ApiResult<()> {
    let mut uids: BTreeMap<String, String> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<(String, bool)>> = BTreeMap::new();
    for key in store.keys() {
        let Some(object) = store.get(key) else {
            continue;
        };
        uids.insert(json::uid(object).into(), key.clone());
        for owner in json::owners(object) {
            let blocks =
                json::bool_at(owner, &["blockOwnerDeletion"]) == Some(true);
            dependents
                .entry(json::text(owner, &["uid"]).into())
                .or_default()
                .push((key.clone(), blocks));
        }
    }

    // dependents of gone owners, orphaning and foreground deletion
    let keys: Vec<String> = store.keys().cloned().collect();
    for key in &keys {
        let Some(object) = store.get(key).cloned() else {
            continue;
        };
        let owners = json::owners(&object);
        if owners.is_empty() {
            continue;
        }
        let alive: Vec<&Value> = owners
            .iter()
            .filter(|owner| uids.contains_key(json::text(owner, &["uid"])))
            .collect();
        if alive.is_empty() {
            if !json::deleting(&object)
                && let Some(resource) =
                    super::resource_of(registry, &object).cloned()
            {
                super::remove(store, ctx, &resource, key)?;
            }
            continue;
        }
        let mut orphaned = Vec::new();
        let mut foreground = false;
        for owner in &alive {
            let uid = json::text(owner, &["uid"]);
            let Some(owner_object) =
                uids.get(uid).and_then(|owner| store.get(owner))
            else {
                continue;
            };
            if !json::deleting(owner_object) {
                continue;
            }
            let finalizers = json::finalizers(owner_object);
            if finalizers
                .iter()
                .any(|f| f == json::Finalizer::Orphan.name())
            {
                orphaned.push(String::from(uid));
            } else if finalizers
                .iter()
                .any(|f| f == json::Finalizer::ForegroundDeletion.name())
            {
                foreground = true;
            }
        }
        if !orphaned.is_empty() {
            let mut next = object.clone();
            let kept: Vec<Value> = json::owners(&object)
                .iter()
                .filter(|owner| {
                    !orphaned
                        .iter()
                        .any(|uid| uid == json::text(owner, &["uid"]))
                })
                .cloned()
                .collect();
            let meta = json::object_mut(&mut next, &["metadata"]);
            if kept.is_empty() {
                meta.remove("ownerReferences");
            } else {
                meta.insert(
                    String::from("ownerReferences"),
                    Value::Array(kept),
                );
            }
            store.put(key, next);
        } else if foreground
            && !json::deleting(&object)
            && let Some(resource) =
                super::resource_of(registry, &object).cloned()
        {
            super::remove(store, ctx, &resource, key)?;
        }
    }

    // owners whose orphan or foreground finalizer is done
    for key in &keys {
        let Some(object) = store.get(key).cloned() else {
            continue;
        };
        if !json::deleting(&object) {
            continue;
        }
        let uid = json::uid(&object);
        let mut finalizers = json::finalizers(&object);
        let before = finalizers.len();
        let remaining: Vec<&(String, bool)> = dependents
            .get(uid)
            .map(|list| {
                list.iter()
                    .filter(|(dependent, _)| {
                        store.get(dependent).is_some_and(|d| {
                            json::owners(d)
                                .iter()
                                .any(|owner| json::text(owner, &["uid"]) == uid)
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        if finalizers
            .iter()
            .any(|f| f == json::Finalizer::Orphan.name())
            && remaining.is_empty()
        {
            finalizers.retain(|f| f != json::Finalizer::Orphan.name());
        }
        if finalizers
            .iter()
            .any(|f| f == json::Finalizer::ForegroundDeletion.name())
            && !remaining.iter().any(|(_, blocks)| *blocks)
        {
            finalizers
                .retain(|f| f != json::Finalizer::ForegroundDeletion.name());
        }
        if finalizers.len() != before {
            let mut next = object.clone();
            json::set_finalizers(&mut next, &finalizers);
            if finalizers.is_empty() && !waits_for_agent(&next) {
                store.delete(key);
            } else {
                store.put(key, next);
            }
        } else if finalizers.is_empty() && !waits_for_agent(&object) {
            store.delete(key);
        }
    }

    // leases of ended pods
    let leases: Vec<(String, String, String)> = store
        .range("deviceleases.polylogy.io", None)
        .map(|(key, lease)| {
            (
                key.clone(),
                String::from(json::text(lease, &["spec", "pod", "namespace"])),
                String::from(json::text(lease, &["spec", "pod", "name"])),
            )
        })
        .collect();
    for (key, namespace, pod) in leases {
        let ended = store
            .find("pods", &namespace, &pod)
            .is_some_and(super::pod_terminal);
        if ended {
            store.delete(&key);
        }
    }
    Ok(())
}

/// Whether a deleting object still waits for someone besides its
/// finalizers: a pod for its node agent, a namespace for its content.
fn waits_for_agent(object: &Value) -> bool {
    let pod = json::text(object, &["kind"]) == "Pod"
        && !json::text(object, &["spec", "nodeName"]).is_empty()
        && json::int_at(object, &["metadata", "deletionGracePeriodSeconds"])
            .unwrap_or(0)
            > 0;
    pod || !json::list(object, &["spec", "finalizers"]).is_empty()
}
