//! Node lifecycle: the heartbeat of each node (its `kube-node-lease` Lease
//! and its Ready condition) against the grace period, the `unreachable`
//! taints, the eviction of pods from a lost node, and the end of the grace
//! period of pods whose node agent is gone.

use alloc::{borrow::ToOwned, string::String, vec::Vec};

use serde_json::{Value, json};

use crate::{
    api::Ctx,
    clock::Instant,
    consts::control::nodes::{NOT_READY, UNREACHABLE},
    json,
    registry::Registry,
    status::ApiResult,
    store::Store,
};

/// The last heartbeat of a node.
pub fn heartbeat(store: &Store, node: &Value) -> Option<Instant> {
    let name = json::name(node);
    let lease = store
        .find("leases.coordination.k8s.io", "kube-node-lease", name)
        .and_then(|lease| json::str_at(lease, &["spec", "renewTime"]))
        .and_then(Instant::parse);
    let condition = json::condition(node, "Ready")
        .and_then(|ready| json::str_at(ready, &["lastHeartbeatTime"]))
        .and_then(Instant::parse);
    lease.max(condition)
}

/// Whether a node is Ready with a heartbeat inside the grace period.
pub fn node_ready_at(
    store: &Store,
    name: &str,
    now: Instant,
    grace_secs: i64,
) -> bool {
    let Some(node) = store.find("nodes", "", name) else {
        return false;
    };
    let ready = json::condition(node, "Ready").is_some_and(|c| {
        json::text(c, &["status"]) == json::ConditionStatus::True.name()
    });
    ready
        && heartbeat(store, node)
            .is_some_and(|beat| beat.secs_until(now) <= grace_secs)
}

/// Whether a node is Ready by its condition alone.
pub fn node_ready(store: &Store, name: &str) -> bool {
    store
        .find("nodes", "", name)
        .and_then(|node| json::condition(node, "Ready"))
        .is_some_and(|c| {
            json::text(c, &["status"]) == json::ConditionStatus::True.name()
        })
}

fn taint(key: &str, effect: &str, now: &str) -> Value {
    json!({ "key": key, "effect": effect, "timeAdded": now })
}

pub async fn run(store: &mut Store, ctx: Ctx<'_>) -> ApiResult<()> {
    let grace = ctx.settings.kube.node_grace_secs;
    let stamp = ctx.now.time();
    let nodes: Vec<(String, Value)> = store
        .range("nodes", None)
        .map(|(key, node)| (key.clone(), node.clone()))
        .collect();
    let mut lost: Vec<(String, Instant)> = Vec::new();
    for (key, node) in nodes {
        let name = json::name(&node).to_owned();
        let beat = heartbeat(store, &node);
        let created = json::str_at(&node, &["metadata", "creationTimestamp"])
            .and_then(Instant::parse);
        let since = beat.or(created).unwrap_or(ctx.now);
        let stale = since.secs_until(ctx.now) > grace;
        let ready = json::condition(&node, "Ready")
            .map(|c| json::text(c, &["status"]).to_owned());
        let mut next = node.clone();
        if stale {
            if ready.as_deref() != Some("Unknown") {
                json::set_condition(
                    &mut next,
                    "Ready",
                    "Unknown",
                    "NodeStatusUnknown",
                    "Kubelet stopped posting node status.",
                    &stamp,
                );
                if let Some(Value::Array(conditions)) =
                    json::at_mut(&mut next, &["status", "conditions"])
                {
                    for condition in conditions.iter_mut() {
                        if json::text(condition, &["type"]) == "Ready" {
                            json::set(
                                condition,
                                &["lastHeartbeatTime"],
                                json!(since.time()),
                            );
                        }
                    }
                }
            }
            lost.push((name, since.plus_secs(grace)));
        }
        let wanted: Vec<(&str, &str)> = match (stale, ready.as_deref()) {
            (true, _) => alloc::vec![
                (UNREACHABLE, "NoSchedule"),
                (UNREACHABLE, "NoExecute")
            ],
            (false, Some("False")) => {
                alloc::vec![(NOT_READY, "NoSchedule"), (NOT_READY, "NoExecute")]
            }
            _ => Vec::new(),
        };
        let mut taints: Vec<Value> = json::list(&next, &["spec", "taints"])
            .iter()
            .filter(|t| {
                let key = json::text(t, &["key"]);
                (key != UNREACHABLE && key != NOT_READY)
                    || wanted.iter().any(|(k, e)| {
                        *k == key && *e == json::text(t, &["effect"])
                    })
            })
            .cloned()
            .collect();
        for (key, effect) in &wanted {
            if !taints.iter().any(|t| {
                json::text(t, &["key"]) == *key
                    && json::text(t, &["effect"]) == *effect
            }) {
                taints.push(taint(key, effect, &stamp));
            }
        }
        if taints.is_empty() {
            json::remove(&mut next, &["spec", "taints"]);
        } else {
            json::set(&mut next, &["spec", "taints"], Value::Array(taints));
        }
        if next != node {
            store.put(&key, next);
        }
    }

    // pods on lost nodes and pods whose agent leaves the delete unconfirmed
    let registry = Registry::builtin();
    let pods = super::resource(&registry, "", "pods");
    let candidates: Vec<(String, Value)> = store
        .range("pods", None)
        .filter(|(_, pod)| !json::text(pod, &["spec", "nodeName"]).is_empty())
        .map(|(key, pod)| (key.clone(), pod.clone()))
        .collect();
    for (key, pod) in candidates {
        let node = json::text(&pod, &["spec", "nodeName"]);
        let exists = store.find("nodes", "", node).is_some();
        let lost_since = lost
            .iter()
            .find(|(name, _)| name == node)
            .map(|(_, at)| *at);
        if json::deleting(&pod) {
            let due = json::str_at(&pod, &["metadata", "deletionTimestamp"])
                .and_then(Instant::parse)
                .is_some_and(|due| due <= ctx.now);
            if !exists
                || lost_since.is_some()
                || due && !node_ready_at(store, node, ctx.now, grace)
            {
                super::remove_now(store, ctx, &pods, &key)?;
            }
            continue;
        }
        if !exists {
            super::remove_now(store, ctx, &pods, &key)?;
            continue;
        }
        if let Some(lost_at) = lost_since {
            let tolerated = toleration_secs(&pod, UNREACHABLE)
                .unwrap_or(ctx.settings.kube.eviction_secs);
            if lost_at.plus_secs(tolerated) <= ctx.now {
                let mut next = pod.clone();
                json::set(&mut next, &["status", "reason"], json!("NodeLost"));
                json::set(
                    &mut next,
                    &["status", "message"],
                    json!(alloc::format!(
                        "Node {node} which was running pod {} is unresponsive",
                        json::name(&pod)
                    )),
                );
                store.put(&key, next);
                super::remove_now(store, ctx, &pods, &key)?;
            }
        }
    }
    Ok(())
}

/// The seconds a pod tolerates a NoExecute taint, if it says.
fn toleration_secs(pod: &Value, key: &str) -> Option<i64> {
    json::list(pod, &["spec", "tolerations"])
        .iter()
        .find(|toleration| {
            let effect = json::text(toleration, &["effect"]);
            let matches_key = match json::text(toleration, &["operator"]) {
                "Exists" => {
                    json::text(toleration, &["key"]).is_empty()
                        || json::text(toleration, &["key"]) == key
                }
                _ => json::text(toleration, &["key"]) == key,
            };
            matches_key && (effect.is_empty() || effect == "NoExecute")
        })
        .map(|toleration| {
            json::int_at(toleration, &["tolerationSeconds"])
                .unwrap_or(i64::MAX / 4)
        })
}
