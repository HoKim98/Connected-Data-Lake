//! The volume binder and the local provisioner.
//!
//! A pending claim binds to the smallest Available volume of its class that
//! holds its request, its access modes and its volume mode. When none
//! does and its class names the local provisioner, the claim gets a volume
//! of its own: a `local` volume under `kube.localRoot` on the node the
//! claim's first consumer runs on (`WaitForFirstConsumer`, the node the
//! scheduler writes into `volume.kubernetes.io/selected-node`), or a
//! `hostPath` volume for an `Immediate` class. A volume whose claim is gone
//! turns Released, and its reclaim policy `Delete` removes it.

use alloc::{borrow::ToOwned, format, string::String, vec::Vec};

use serde_json::{Value, json};

pub use crate::consts::control::volumes::SELECTED_NODE;
use crate::{
    api::Ctx,
    clock, json, quantity,
    status::ApiResult,
    store::{self, Store},
};

fn request_of(claim: &Value) -> i64 {
    json::at(claim, &["spec", "resources", "requests", "storage"])
        .and_then(quantity::milli_of)
        .unwrap_or(0)
}

fn capacity_of(volume: &Value) -> i64 {
    json::at(volume, &["spec", "capacity", "storage"])
        .and_then(quantity::milli_of)
        .unwrap_or(0)
}

fn modes(object: &Value, path: &[&str]) -> Vec<String> {
    json::list(object, path).iter().map(json::scalar).collect()
}

fn fits(volume: &Value, claim: &Value) -> bool {
    if json::text(volume, &["status", "phase"]) != "Available"
        || json::at(volume, &["spec", "claimRef"]).is_some()
    {
        return false;
    }
    if json::text(volume, &["spec", "storageClassName"])
        != json::text(claim, &["spec", "storageClassName"])
    {
        return false;
    }
    let volume_mode =
        json::str_at(volume, &["spec", "volumeMode"]).unwrap_or("Filesystem");
    let claim_mode =
        json::str_at(claim, &["spec", "volumeMode"]).unwrap_or("Filesystem");
    if volume_mode != claim_mode {
        return false;
    }
    let offered = modes(volume, &["spec", "accessModes"]);
    if !modes(claim, &["spec", "accessModes"])
        .iter()
        .all(|mode| offered.contains(mode))
    {
        return false;
    }
    let selector = crate::select::Selector::from_object(json::at(
        claim,
        &["spec", "selector"],
    ));
    if json::at(claim, &["spec", "selector"]).is_some()
        && !selector.matches_labels(volume)
    {
        return false;
    }
    capacity_of(volume) >= request_of(claim)
}

fn claim_ref(claim: &Value) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "namespace": json::namespace(claim),
        "name": json::name(claim),
        "uid": json::uid(claim),
        "resourceVersion": json::text(claim, &["metadata", "resourceVersion"]),
    })
}

fn bind(
    store: &mut Store,
    claim_key: &str,
    claim: &Value,
    volume_key: &str,
    volume: &Value,
) {
    let mut volume = volume.clone();
    json::set(&mut volume, &["spec", "claimRef"], claim_ref(claim));
    json::set(
        &mut volume,
        &["status", "phase"],
        json!(json::Phase::Bound.name()),
    );
    json::annotate(&mut volume, "pv.kubernetes.io/bound-by-controller", "yes");
    let volume = store.put(volume_key, volume);
    let mut claim = claim.clone();
    json::set(
        &mut claim,
        &["spec", "volumeName"],
        json!(json::name(&volume)),
    );
    json::annotate(&mut claim, "pv.kubernetes.io/bind-completed", "yes");
    json::annotate(&mut claim, "pv.kubernetes.io/bound-by-controller", "yes");
    json::set(
        &mut claim,
        &["status", "phase"],
        json!(json::Phase::Bound.name()),
    );
    json::set(
        &mut claim,
        &["status", "accessModes"],
        json::at(&volume, &["spec", "accessModes"])
            .cloned()
            .unwrap_or(json!([])),
    );
    json::set(
        &mut claim,
        &["status", "capacity"],
        json::at(&volume, &["spec", "capacity"])
            .cloned()
            .unwrap_or_else(|| json!({})),
    );
    store.put(claim_key, claim);
}

pub async fn run(store: &mut Store, ctx: Ctx<'_>) -> ApiResult<()> {
    let claims: Vec<(String, Value)> = store
        .range("persistentvolumeclaims", None)
        .filter(|(_, claim)| {
            !json::deleting(claim)
                && json::text(claim, &["status", "phase"])
                    != json::Phase::Bound.name()
        })
        .map(|(key, claim)| (key.clone(), claim.clone()))
        .collect();
    for (claim_key, claim) in claims {
        let named = json::text(&claim, &["spec", "volumeName"]).to_owned();
        let volumes: Vec<(String, Value)> = store
            .range("persistentvolumes", None)
            .filter(|(_, volume)| {
                named.is_empty() || json::name(volume) == named
            })
            .filter(|(_, volume)| fits(volume, &claim))
            .map(|(key, volume)| (key.clone(), volume.clone()))
            .collect();
        if let Some((volume_key, volume)) =
            volumes.iter().min_by_key(|(_, volume)| capacity_of(volume))
        {
            bind(store, &claim_key, &claim, volume_key, volume);
            continue;
        }
        if !named.is_empty() {
            continue;
        }
        let class_name =
            json::text(&claim, &["spec", "storageClassName"]).to_owned();
        let Some(class) = store
            .find("storageclasses.storage.k8s.io", "", &class_name)
            .cloned()
        else {
            continue;
        };
        if json::text(&class, &["provisioner"])
            != ctx.settings.kube.local_provisioner
        {
            continue;
        }
        let wait = json::text(&class, &["volumeBindingMode"])
            == "WaitForFirstConsumer";
        let node =
            json::annotation(&claim, SELECTED_NODE).map(ToOwned::to_owned);
        if wait && node.is_none() {
            continue;
        }
        let name = format!("pvc-{}", json::uid(&claim));
        let root = json::str_at(&class, &["parameters", "root"])
            .unwrap_or(ctx.settings.kube.local_root.as_str());
        if !root.starts_with('/') {
            continue;
        }
        let root = root.trim_end_matches('/');
        let path = format!("{root}/{name}");
        let storage =
            json::at(&claim, &["spec", "resources", "requests", "storage"])
                .cloned()
                .unwrap_or_else(|| json!("0"));
        let mut volume = json!({
            "apiVersion": "v1",
            "kind": "PersistentVolume",
            "metadata": {
                "name": name,
                "uid": clock::uid().await?,
                "creationTimestamp": ctx.now.time(),
                "annotations": {
                    "pv.kubernetes.io/provisioned-by": ctx.settings.kube.local_provisioner,
                },
            },
            "spec": {
                "capacity": { "storage": storage },
                "accessModes": json::at(&claim, &["spec", "accessModes"]).cloned().unwrap_or_else(|| json!(["ReadWriteOnce"])),
                "persistentVolumeReclaimPolicy": json::str_at(&class, &["reclaimPolicy"]).unwrap_or("Delete"),
                "storageClassName": class_name,
                "volumeMode": json::str_at(&claim, &["spec", "volumeMode"]).unwrap_or("Filesystem"),
            },
            "status": { "phase": "Available" },
        });
        match &node {
            Some(node) => {
                json::set(
                    &mut volume,
                    &["spec", "local"],
                    json!({ "path": path }),
                );
                json::set(
                    &mut volume,
                    &["spec", "nodeAffinity"],
                    json!({
                        "required": {
                            "nodeSelectorTerms": [{
                                "matchExpressions": [{
                                    "key": "kubernetes.io/hostname",
                                    "operator": "In",
                                    "values": [node],
                                }],
                            }],
                        },
                    }),
                );
            }
            None => {
                json::set(
                    &mut volume,
                    &["spec", "hostPath"],
                    json!({ "path": path, "type": "DirectoryOrCreate" }),
                );
            }
        }
        let volume_key = store::key("persistentvolumes", "", &name);
        let volume = store.put(&volume_key, volume);
        bind(store, &claim_key, &claim, &volume_key, &volume);
    }

    // volumes whose claims are gone
    let bound: Vec<(String, Value)> = store
        .range("persistentvolumes", None)
        .filter(|(_, volume)| json::at(volume, &["spec", "claimRef"]).is_some())
        .map(|(key, volume)| (key.clone(), volume.clone()))
        .collect();
    for (key, volume) in bound {
        let namespace = json::text(&volume, &["spec", "claimRef", "namespace"]);
        let name = json::text(&volume, &["spec", "claimRef", "name"]);
        let uid = json::text(&volume, &["spec", "claimRef", "uid"]);
        let present = store
            .find("persistentvolumeclaims", namespace, name)
            .is_some_and(|claim| uid.is_empty() || json::uid(claim) == uid);
        if present {
            if json::text(&volume, &["status", "phase"])
                != json::Phase::Bound.name()
            {
                let mut next = volume.clone();
                json::set(
                    &mut next,
                    &["status", "phase"],
                    json!(json::Phase::Bound.name()),
                );
                store.put(&key, next);
            }
            continue;
        }
        if json::text(&volume, &["spec", "persistentVolumeReclaimPolicy"])
            == "Delete"
        {
            store.delete(&key);
        } else if json::text(&volume, &["status", "phase"]) != "Released" {
            let mut next = volume.clone();
            json::set(&mut next, &["status", "phase"], json!("Released"));
            store.put(&key, next);
        }
    }
    Ok(())
}
