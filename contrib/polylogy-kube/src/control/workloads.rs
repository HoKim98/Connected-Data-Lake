//! The workload controllers of `apps/v1` and `batch/v1`.
//!
//! - Deployment: one ReplicaSet per pod template, named after the template's
//!   fingerprint (label `polylogy.io/template`); the current set takes the
//!   desired replicas, older sets scale to zero and leave once empty.
//! - ReplicaSet and ReplicationController: pods from the template until the
//!   active count equals `spec.replicas`.
//! - StatefulSet: pods `<name>-<ordinal>` with their claims from
//!   `volumeClaimTemplates`; `OrderedReady` creates an ordinal once every lower
//!   one is Ready.
//! - DaemonSet: one pod per node the template's selector, affinity and
//!   tolerations admit.
//! - Job: pods until `completions` succeed or more than `backoffLimit` fail.
//! - CronJob: one Job per schedule tick (minute, hour, day of month, month, day
//!   of week), with the concurrency policy, keeping the newest finished jobs.

use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec::Vec,
};

use serde_json::{Value, json};

pub use crate::consts::control::workloads::TEMPLATE;
use crate::{
    api::{self, Ctx},
    clock::Instant,
    consts::control::workloads::{ANY, FINISHED_KEPT, JOB_TRACKING},
    json,
    registry::{Registry, Resource},
    select::Selector,
    status::ApiResult,
    store::{self, Store},
};

pub async fn run(
    store: &mut Store,
    ctx: Ctx<'_>,
    registry: &Registry,
) -> ApiResult<()> {
    deployments(store, ctx, registry).await?;
    replica_sets(store, ctx, registry, "replicasets.apps").await?;
    replica_sets(store, ctx, registry, "replicationcontrollers").await?;
    stateful_sets(store, ctx, registry).await?;
    daemon_sets(store, ctx, registry).await?;
    cron_jobs(store, ctx, registry).await?;
    jobs(store, ctx, registry).await?;
    Ok(())
}

fn objects(store: &Store, storage: &str) -> Vec<(String, Value)> {
    store
        .range(storage, None)
        .filter(|(_, object)| {
            !json::deleting(object)
                && super::namespace_live(store, json::namespace(object))
        })
        .map(|(key, object)| (key.clone(), object.clone()))
        .collect()
}

fn replicas(object: &Value) -> i64 {
    json::int_at(object, &["spec", "replicas"])
        .unwrap_or(1)
        .max(0)
}

fn owned(store: &Store, storage: &str, owner: &Value) -> Vec<(String, Value)> {
    let uid = json::uid(owner);
    store
        .range(storage, Some(json::namespace(owner)))
        .filter(|(_, object)| {
            json::controller(object)
                .is_some_and(|reference| json::text(reference, &["uid"]) == uid)
        })
        .map(|(key, object)| (key.clone(), object.clone()))
        .collect()
}

async fn create(
    store: &mut Store,
    ctx: Ctx<'_>,
    resource: &Resource,
    object: Value,
) -> ApiResult<Value> {
    let namespace = json::namespace(&object).to_owned();
    api::create(ctx, store, resource, Some(&namespace), object).await
}

async fn deployments(
    store: &mut Store,
    ctx: Ctx<'_>,
    registry: &Registry,
) -> ApiResult<()> {
    let sets = super::resource(registry, "apps", "replicasets");
    for (key, deployment) in objects(store, "deployments.apps") {
        let template = json::at(&deployment, &["spec", "template"])
            .cloned()
            .unwrap_or(Value::Null);
        let id = super::fingerprint(&template);
        let owned_sets = owned(store, "replicasets.apps", &deployment);
        let desired = replicas(&deployment);
        let current = owned_sets
            .iter()
            .find(|(_, set)| json::label(set, TEMPLATE) == Some(id.as_str()))
            .cloned();
        let current = match current {
            Some(current) => current,
            None => {
                let name = format!("{}-{id}", json::name(&deployment));
                let mut set_template = template.clone();
                json::object_mut(&mut set_template, &["metadata", "labels"])
                    .insert(TEMPLATE.to_owned(), json!(id));
                let mut selector = json::at(&deployment, &["spec", "selector"])
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                json::object_mut(&mut selector, &["matchLabels"])
                    .insert(TEMPLATE.to_owned(), json!(id));
                let mut labels = json::at(&template, &["metadata", "labels"])
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                json::object_mut(&mut labels, &[])
                    .insert(TEMPLATE.to_owned(), json!(id));
                let set = json!({
                    "apiVersion": "apps/v1",
                    "kind": "ReplicaSet",
                    "metadata": {
                        "name": name,
                        "namespace": json::namespace(&deployment),
                        "labels": labels,
                        "ownerReferences": [json::owner_reference(&deployment, true)],
                    },
                    "spec": {
                        "replicas": desired,
                        "selector": selector,
                        "template": set_template,
                    },
                });
                let created = create(store, ctx, &sets, set).await?;
                (super::key_of(&sets, &created), created)
            }
        };
        let (current_key, current_set) = current;
        if replicas(&current_set) != desired {
            let mut next = current_set.clone();
            json::set(&mut next, &["spec", "replicas"], json!(desired));
            store.put(&current_key, next);
        }
        let mut total = 0i64;
        let mut ready = 0i64;
        let mut available = 0i64;
        for (set_key, set) in &owned_sets {
            if *set_key == current_key {
                continue;
            }
            let running =
                json::int_at(set, &["status", "replicas"]).unwrap_or(0);
            if replicas(set) != 0 {
                let mut next = set.clone();
                json::set(&mut next, &["spec", "replicas"], json!(0));
                store.put(set_key, next);
            } else if running == 0 {
                super::remove(store, ctx, &sets, set_key)?;
            }
        }
        for (_, set) in owned(store, "replicasets.apps", &deployment) {
            total += json::int_at(&set, &["status", "replicas"]).unwrap_or(0);
            ready +=
                json::int_at(&set, &["status", "readyReplicas"]).unwrap_or(0);
            available += json::int_at(&set, &["status", "availableReplicas"])
                .unwrap_or(0);
        }
        let updated = store
            .get(&current_key)
            .and_then(|set| json::int_at(set, &["status", "replicas"]))
            .unwrap_or(0);
        let generation =
            json::int_at(&deployment, &["metadata", "generation"]).unwrap_or(1);
        let mut with_conditions = deployment.clone();
        let stamp = ctx.now.time();
        if available >= desired {
            json::set_condition(
                &mut with_conditions,
                "Available",
                "True",
                "MinimumReplicasAvailable",
                "Deployment has minimum availability.",
                &stamp,
            );
        } else {
            json::set_condition(
                &mut with_conditions,
                "Available",
                "False",
                "MinimumReplicasUnavailable",
                "Deployment does not have minimum availability.",
                &stamp,
            );
        }
        let progressing = if updated >= desired && total == desired {
            (
                "NewReplicaSetAvailable",
                format!(
                    "ReplicaSet \"{}\" has successfully progressed.",
                    json::name(&current_set)
                ),
            )
        } else {
            (
                "ReplicaSetUpdated",
                format!(
                    "ReplicaSet \"{}\" is progressing.",
                    json::name(&current_set)
                ),
            )
        };
        json::set_condition(
            &mut with_conditions,
            "Progressing",
            "True",
            progressing.0,
            &progressing.1,
            &stamp,
        );
        let conditions = json::at(&with_conditions, &["status", "conditions"])
            .cloned()
            .unwrap_or_else(|| json!([]));
        super::put_status(
            store,
            &key,
            json!({
                "observedGeneration": generation,
                "replicas": total,
                "updatedReplicas": updated,
                "readyReplicas": ready,
                "availableReplicas": available,
                "unavailableReplicas": (desired - available).max(0),
                "conditions": conditions,
            }),
        );
    }
    Ok(())
}

async fn replica_sets(
    store: &mut Store,
    ctx: Ctx<'_>,
    registry: &Registry,
    storage: &str,
) -> ApiResult<()> {
    let pods = super::resource(registry, "", "pods");
    for (key, set) in objects(store, storage) {
        let selector = match storage {
            "replicationcontrollers" => {
                let mut selector = Selector::default();
                if let Some(Value::Object(labels)) =
                    json::at(&set, &["spec", "selector"])
                {
                    for (label, value) in labels {
                        selector.requirements.push(
                            crate::select::Requirement::Equals(
                                label.clone(),
                                json::scalar(value),
                            ),
                        );
                    }
                }
                selector
            }
            _ => Selector::from_object(json::at(&set, &["spec", "selector"])),
        };
        let mut active: Vec<(String, Value)> = super::owned_pods(store, &set)
            .into_iter()
            .filter(|(_, pod)| {
                super::pod_active(pod) && selector.matches_labels(pod)
            })
            .collect();
        let desired = usize::try_from(replicas(&set)).unwrap_or(0);
        while active.len() < desired {
            let pod = super::pod_from_template(
                &set,
                &["spec", "template"],
                None,
                json::name(&set),
            );
            let created = create(store, ctx, &pods, pod).await?;
            active.push((super::key_of(&pods, &created), created));
        }
        if active.len() > desired {
            // unscheduled first, then unready, then the newest
            active.sort_by(|(_, a), (_, b)| {
                let rank = |pod: &Value| {
                    (
                        !json::text(pod, &["spec", "nodeName"]).is_empty(),
                        super::pod_ready(pod),
                        core::cmp::Reverse(
                            json::text(pod, &["metadata", "creationTimestamp"])
                                .to_owned(),
                        ),
                    )
                };
                rank(a).cmp(&rank(b))
            });
            for (pod_key, _) in active.drain(..active.len() - desired) {
                super::remove(store, ctx, &pods, &pod_key)?;
            }
        }
        let ready = i64::try_from(
            active
                .iter()
                .filter(|(_, pod)| super::pod_ready(pod))
                .count(),
        )
        .unwrap_or(0);
        let count = i64::try_from(active.len()).unwrap_or(0);
        super::put_status(
            store,
            &key,
            json!({
                "observedGeneration": json::int_at(&set, &["metadata", "generation"]).unwrap_or(1),
                "replicas": count,
                "fullyLabeledReplicas": count,
                "readyReplicas": ready,
                "availableReplicas": ready,
            }),
        );
    }
    Ok(())
}

async fn stateful_sets(
    store: &mut Store,
    ctx: Ctx<'_>,
    registry: &Registry,
) -> ApiResult<()> {
    let pods = super::resource(registry, "", "pods");
    let claims = super::resource(registry, "", "persistentvolumeclaims");
    for (key, set) in objects(store, "statefulsets.apps") {
        let name = json::name(&set).to_owned();
        let namespace = json::namespace(&set).to_owned();
        let desired = replicas(&set);
        let ordered = json::str_at(&set, &["spec", "podManagementPolicy"])
            .unwrap_or("OrderedReady")
            == "OrderedReady";
        let templates: Vec<Value> =
            json::list(&set, &["spec", "volumeClaimTemplates"]).to_vec();
        let mut ready = 0i64;
        let mut running = 0i64;
        for ordinal in 0..desired {
            let pod_name = format!("{name}-{ordinal}");
            let pod_key = store::key("pods", &namespace, &pod_name);
            if let Some(pod) = store.get(&pod_key) {
                running += 1;
                if super::pod_ready(pod) {
                    ready += 1;
                    continue;
                }
                if ordered {
                    break;
                }
                continue;
            }
            for template in &templates {
                let claim_name = format!("{}-{pod_name}", json::name(template));
                if store
                    .find("persistentvolumeclaims", &namespace, &claim_name)
                    .is_some()
                {
                    continue;
                }
                let mut claim = template.clone();
                if let Value::Object(map) = &mut claim {
                    map.insert(String::from("apiVersion"), json!("v1"));
                    map.insert(
                        String::from("kind"),
                        json!("PersistentVolumeClaim"),
                    );
                }
                let meta = json::object_mut(&mut claim, &["metadata"]);
                meta.insert(String::from("name"), json!(claim_name));
                meta.insert(String::from("namespace"), json!(namespace));
                let mut labels =
                    json::at(&set, &["spec", "selector", "matchLabels"])
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                if let Some(Value::Object(extra)) =
                    json::at(template, &["metadata", "labels"])
                {
                    for (label, value) in extra {
                        json::object_mut(&mut labels, &[])
                            .insert(label.clone(), value.clone());
                    }
                }
                json::set(&mut claim, &["metadata", "labels"], labels);
                create(store, ctx, &claims, claim).await?;
            }
            let mut pod = super::pod_from_template(
                &set,
                &["spec", "template"],
                Some(&pod_name),
                &name,
            );
            json::object_mut(&mut pod, &["metadata", "labels"]).insert(
                String::from("statefulset.kubernetes.io/pod-name"),
                json!(pod_name),
            );
            json::object_mut(&mut pod, &["metadata", "labels"]).insert(
                String::from("apps.kubernetes.io/pod-index"),
                json!(ordinal.to_string()),
            );
            json::set(&mut pod, &["spec", "hostname"], json!(pod_name));
            if let Some(service) = json::str_at(&set, &["spec", "serviceName"])
            {
                json::set(&mut pod, &["spec", "subdomain"], json!(service));
            }
            let mut volumes: Vec<Value> =
                json::list(&pod, &["spec", "volumes"]).to_vec();
            for template in &templates {
                let volume_name = json::name(template).to_owned();
                volumes.retain(|volume| {
                    json::text(volume, &["name"]) != volume_name
                });
                volumes.push(json!({
                    "name": volume_name,
                    "persistentVolumeClaim": { "claimName": format!("{volume_name}-{pod_name}") },
                }));
            }
            if !volumes.is_empty() {
                json::set(
                    &mut pod,
                    &["spec", "volumes"],
                    Value::Array(volumes),
                );
            }
            create(store, ctx, &pods, pod).await?;
            running += 1;
            if ordered {
                break;
            }
        }
        let last = super::owned_pods(store, &set)
            .into_iter()
            .filter(|(_, pod)| {
                json::name(pod)
                    .rsplit_once('-')
                    .and_then(|(_, ordinal)| ordinal.parse::<i64>().ok())
                    .is_some_and(|ordinal| ordinal >= desired)
                    && !json::deleting(pod)
            })
            .map(|(pod_key, _)| pod_key)
            .max();
        if let Some(last) = last {
            super::remove(store, ctx, &pods, &last)?;
        }
        super::put_status(
            store,
            &key,
            json!({
                "observedGeneration": json::int_at(&set, &["metadata", "generation"]).unwrap_or(1),
                "replicas": running,
                "readyReplicas": ready,
                "currentReplicas": running,
                "updatedReplicas": running,
                "availableReplicas": ready,
            }),
        );
    }
    Ok(())
}

fn admits(template: &Value, node: &Value) -> bool {
    let name = json::name(node).to_owned();
    let mut labeled = node.clone();
    json::object_mut(&mut labeled, &["metadata", "labels"])
        .entry(String::from("kubernetes.io/hostname"))
        .or_insert(json!(name));
    if let Some(Value::Object(selector)) =
        json::at(template, &["spec", "nodeSelector"])
        && !selector.iter().all(|(key, value)| {
            json::label(&labeled, key) == Some(json::scalar(value).as_str())
        })
    {
        return false;
    }
    let terms = json::list(
        template,
        &[
            "spec",
            "affinity",
            "nodeAffinity",
            "requiredDuringSchedulingIgnoredDuringExecution",
            "nodeSelectorTerms",
        ],
    );
    if !terms.is_empty() {
        let field_view = json!({ "metadata": { "name": name } });
        let admitted = terms.iter().any(|term| {
            let (labels, fields) = Selector::from_node_term(term);
            labels.matches_labels(&labeled)
                && fields.matches_fields(&field_view)
        });
        if !admitted {
            return false;
        }
    }
    json::list(node, &["spec", "taints"]).iter().all(|taint| {
        let effect = json::text(taint, &["effect"]);
        if !matches!(effect, "NoSchedule" | "NoExecute") {
            return true;
        }
        json::list(template, &["spec", "tolerations"]).iter().any(
            |toleration| {
                let toleration_effect = json::text(toleration, &["effect"]);
                (toleration_effect.is_empty() || toleration_effect == effect)
                    && match json::str_at(toleration, &["operator"])
                        .unwrap_or("Equal")
                    {
                        "Exists" => {
                            json::text(toleration, &["key"]).is_empty()
                                || json::text(toleration, &["key"])
                                    == json::text(taint, &["key"])
                        }
                        _ => {
                            json::text(toleration, &["key"])
                                == json::text(taint, &["key"])
                                && json::text(toleration, &["value"])
                                    == json::text(taint, &["value"])
                        }
                    }
            },
        )
    })
}

async fn daemon_sets(
    store: &mut Store,
    ctx: Ctx<'_>,
    registry: &Registry,
) -> ApiResult<()> {
    let pods = super::resource(registry, "", "pods");
    let nodes: Vec<Value> = store
        .range("nodes", None)
        .map(|(_, node)| node.clone())
        .collect();
    for (key, set) in objects(store, "daemonsets.apps") {
        let template = json::at(&set, &["spec", "template"])
            .cloned()
            .unwrap_or(Value::Null);
        let owned_pods = super::owned_pods(store, &set);
        let mut desired = 0i64;
        let mut current = 0i64;
        let mut ready = 0i64;
        for node in &nodes {
            let node_name = json::name(node);
            let on_node: Vec<&(String, Value)> = owned_pods
                .iter()
                .filter(|(_, pod)| {
                    json::text(pod, &["spec", "nodeName"]) == node_name
                        && super::pod_active(pod)
                })
                .collect();
            if admits(&template, node) {
                desired += 1;
                match on_node.first() {
                    Some((_, pod)) => {
                        current += 1;
                        if super::pod_ready(pod) {
                            ready += 1;
                        }
                    }
                    None => {
                        let mut pod = super::pod_from_template(
                            &set,
                            &["spec", "template"],
                            None,
                            json::name(&set),
                        );
                        json::set(
                            &mut pod,
                            &["spec", "nodeName"],
                            json!(node_name),
                        );
                        create(store, ctx, &pods, pod).await?;
                        current += 1;
                    }
                }
            } else {
                for (pod_key, _) in on_node {
                    super::remove(store, ctx, &pods, pod_key)?;
                }
            }
        }
        super::put_status(
            store,
            &key,
            json!({
                "observedGeneration": json::int_at(&set, &["metadata", "generation"]).unwrap_or(1),
                "desiredNumberScheduled": desired,
                "currentNumberScheduled": current,
                "updatedNumberScheduled": current,
                "numberReady": ready,
                "numberAvailable": ready,
                "numberMisscheduled": 0,
            }),
        );
    }
    Ok(())
}

/// Drops the tracking finalizer from pods whose job is gone.
fn release_orphans(store: &mut Store) {
    let jobs: Vec<String> = store
        .range("jobs.batch", None)
        .map(|(_, job)| String::from(json::uid(job)))
        .collect();
    let orphans: Vec<(String, Value)> = store
        .range("pods", None)
        .filter(|(_, pod)| {
            json::finalizers(pod)
                .iter()
                .any(|finalizer| finalizer == JOB_TRACKING)
                && json::controller(pod).is_none_or(|owner| {
                    !jobs.iter().any(|uid| uid == json::text(owner, &["uid"]))
                })
        })
        .map(|(key, pod)| (key.clone(), pod.clone()))
        .collect();
    for (key, pod) in orphans {
        let kept: Vec<String> = json::finalizers(&pod)
            .into_iter()
            .filter(|finalizer| finalizer != JOB_TRACKING)
            .collect();
        let mut next = pod;
        json::set_finalizers(&mut next, &kept);
        if json::deleting(&next)
            && kept.is_empty()
            && json::int_at(&next, &["metadata", "deletionGracePeriodSeconds"])
                .unwrap_or(0)
                == 0
        {
            store.delete(&key);
        } else {
            store.put(&key, next);
        }
    }
}

async fn jobs(
    store: &mut Store,
    ctx: Ctx<'_>,
    registry: &Registry,
) -> ApiResult<()> {
    let pods = super::resource(registry, "", "pods");
    release_orphans(store);
    for (key, job) in objects(store, "jobs.batch") {
        let stamp = ctx.now.time();
        let finished = ["Complete", "Failed"].iter().any(|kind| {
            json::condition(&job, kind).is_some_and(|condition| {
                json::text(condition, &["status"])
                    == json::ConditionStatus::True.name()
            })
        });
        // count the pods that ended or left since the last pass, then let
        // them go: the counts accumulate in the job's status
        let mut succeeded =
            json::int_at(&job, &["status", "succeeded"]).unwrap_or(0);
        let mut failed = json::int_at(&job, &["status", "failed"]).unwrap_or(0);
        let owned_pods = super::owned_pods(store, &job);
        for (pod_key, pod) in &owned_pods {
            let tracked = json::finalizers(pod)
                .iter()
                .any(|finalizer| finalizer == JOB_TRACKING);
            if !tracked {
                continue;
            }
            let outcome = match json::text(pod, &["status", "phase"]) {
                "Succeeded" => Some(true),
                "Failed" => Some(false),
                _ if json::deleting(pod) => Some(false),
                _ => None,
            };
            let Some(success) = outcome else {
                continue;
            };
            if success {
                succeeded += 1;
            } else {
                failed += 1;
            }
            let mut next = pod.clone();
            let kept: Vec<String> = json::finalizers(pod)
                .into_iter()
                .filter(|finalizer| finalizer != JOB_TRACKING)
                .collect();
            json::set_finalizers(&mut next, &kept);
            if json::deleting(&next)
                && kept.is_empty()
                && json::int_at(
                    &next,
                    &["metadata", "deletionGracePeriodSeconds"],
                )
                .unwrap_or(0)
                    == 0
            {
                store.delete(pod_key);
            } else {
                store.put(pod_key, next);
            }
        }
        let active: Vec<String> = owned_pods
            .iter()
            .filter(|(_, pod)| super::pod_active(pod))
            .map(|(pod_key, _)| pod_key.clone())
            .collect();
        let completions =
            json::int_at(&job, &["spec", "completions"]).unwrap_or(1);
        let parallelism =
            json::int_at(&job, &["spec", "parallelism"]).unwrap_or(1);
        let backoff =
            json::int_at(&job, &["spec", "backoffLimit"]).unwrap_or(6);
        let suspended = json::bool_at(&job, &["spec", "suspend"]) == Some(true);
        let mut next = job.clone();
        let mut status = json!({
            "succeeded": succeeded,
            "failed": failed,
            "active": i64::try_from(active.len()).unwrap_or(0),
            "ready": i64::try_from(owned_pods.iter().filter(|(_, pod)| super::pod_active(pod) && super::pod_ready(pod)).count()).unwrap_or(0),
        });
        if json::at(&job, &["status", "startTime"]).is_none() && !suspended {
            json::set(&mut status, &["startTime"], json!(stamp));
        }
        if !finished {
            if succeeded >= completions {
                json::set_condition(
                    &mut next, "Complete", "True", "", "", &stamp,
                );
                json::set(&mut status, &["completionTime"], json!(stamp));
            } else if failed > backoff {
                json::set_condition(
                    &mut next,
                    "Failed",
                    "True",
                    "BackoffLimitExceeded",
                    "Job has reached the specified backoff limit",
                    &stamp,
                );
                for pod_key in &active {
                    super::remove(store, ctx, &pods, pod_key)?;
                }
            } else if !suspended {
                let wanted = parallelism.min(completions - succeeded).max(0);
                let mut running = i64::try_from(active.len()).unwrap_or(0);
                while running < wanted {
                    let mut pod = super::pod_from_template(
                        &job,
                        &["spec", "template"],
                        None,
                        json::name(&job),
                    );
                    json::set_finalizers(
                        &mut pod,
                        &[String::from(JOB_TRACKING)],
                    );
                    create(store, ctx, &pods, pod).await?;
                    running += 1;
                }
                json::set(&mut status, &["active"], json!(running));
            }
        }
        if let Some(conditions) = json::at(&next, &["status", "conditions"]) {
            json::set(&mut status, &["conditions"], conditions.clone());
        }
        super::put_status(store, &key, status);
    }
    Ok(())
}

/// One field of a cron schedule as the set of values it names.
fn cron_field(text: &str, low: u32, high: u32) -> Option<Vec<bool>> {
    let mut set = alloc::vec![false; usize::try_from(high + 1).ok()?];
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => (range, step.parse::<u32>().ok()?.max(1)),
            None => (part, 1),
        };
        let (start, end) = match range {
            ANY | "?" => (low, high),
            range => match range.split_once('-') {
                Some((start, end)) => (start.parse().ok()?, end.parse().ok()?),
                None => {
                    let value: u32 = range.parse().ok()?;
                    (value, if part.contains('/') { high } else { value })
                }
            },
        };
        if start < low || end > high || start > end {
            return None;
        }
        let mut value = start;
        while value <= end {
            set[usize::try_from(value).ok()?] = true;
            value += step;
        }
    }
    Some(set)
}

/// Whether a cron schedule fires at a minute (UTC).
fn cron_fires(schedule: &str, minute: i64) -> Option<bool> {
    let schedule = match schedule.trim() {
        "@hourly" => "0 * * * *",
        "@daily" | "@midnight" => "0 0 * * *",
        "@weekly" => "0 0 * * 0",
        "@monthly" => "0 0 1 * *",
        "@yearly" | "@annually" => "0 0 1 1 *",
        other => other,
    };
    let fields: Vec<&str> = schedule.split_whitespace().collect();
    let [minutes, hours, days, months, weekdays] = fields.as_slice() else {
        return None;
    };
    let stamp = jiff::Timestamp::from_second(minute.checked_mul(60)?).ok()?;
    let date = stamp.to_zoned(jiff::tz::TimeZone::UTC);
    let minute_of = u32::try_from(date.minute()).ok()?;
    let hour = u32::try_from(date.hour()).ok()?;
    let day = u32::try_from(date.day()).ok()?;
    let month = u32::try_from(date.month()).ok()?;
    let weekday = u32::try_from(date.weekday().to_sunday_zero_offset()).ok()?;
    let minute_set = cron_field(minutes, 0, 59)?;
    let hour_set = cron_field(hours, 0, 23)?;
    let day_set = cron_field(days, 1, 31)?;
    let month_set = cron_field(months, 1, 12)?;
    let weekday_set = cron_field(&weekdays.replace('7', "0"), 0, 6)?;
    let at = |set: &[bool], value: u32| {
        set.get(usize::try_from(value).unwrap_or(usize::MAX))
            .copied()
            .unwrap_or(false)
    };
    let day_match = match (*days == ANY, *weekdays == ANY) {
        (true, true) => true,
        (false, true) => at(&day_set, day),
        (true, false) => at(&weekday_set, weekday),
        (false, false) => at(&day_set, day) || at(&weekday_set, weekday),
    };
    Some(
        at(&minute_set, minute_of)
            && at(&hour_set, hour)
            && at(&month_set, month)
            && day_match,
    )
}

async fn cron_jobs(
    store: &mut Store,
    ctx: Ctx<'_>,
    registry: &Registry,
) -> ApiResult<()> {
    let jobs = super::resource(registry, "batch", "jobs");
    for (key, cron) in objects(store, "cronjobs.batch") {
        let schedule = json::text(&cron, &["spec", "schedule"]).to_owned();
        let owned_jobs = owned(store, "jobs.batch", &cron);
        let finished = |job: &Value| {
            ["Complete", "Failed"].iter().any(|kind| {
                json::condition(job, kind).is_some_and(|condition| {
                    json::text(condition, &["status"])
                        == json::ConditionStatus::True.name()
                })
            })
        };
        let active: Vec<&(String, Value)> = owned_jobs
            .iter()
            .filter(|(_, job)| !finished(job))
            .collect();
        let last = json::str_at(&cron, &["status", "lastScheduleTime"])
            .and_then(Instant::parse)
            .or_else(|| {
                json::str_at(&cron, &["metadata", "creationTimestamp"])
                    .and_then(Instant::parse)
            })
            .unwrap_or(ctx.now);
        let now_minute = ctx.now.secs().div_euclid(60);
        let mut due = None;
        // the newest tick after the last one, looking back one day at most
        let first = (last.secs().div_euclid(60) + 1).max(now_minute - 24 * 60);
        let mut minute = now_minute;
        while minute >= first {
            if cron_fires(&schedule, minute) == Some(true) {
                due = Some(minute);
                break;
            }
            minute -= 1;
        }
        let suspended =
            json::bool_at(&cron, &["spec", "suspend"]) == Some(true);
        let mut status = json!({});
        if let Some(minute) = due.filter(|_| !suspended) {
            let policy = json::str_at(&cron, &["spec", "concurrencyPolicy"])
                .unwrap_or("Allow");
            let skip = policy == "Forbid" && !active.is_empty();
            if !skip {
                if policy == "Replace" {
                    for (job_key, _) in &active {
                        super::remove(store, ctx, &jobs, job_key)?;
                    }
                }
                let template = json::at(&cron, &["spec", "jobTemplate"])
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let mut job = json!({
                    "apiVersion": "batch/v1",
                    "kind": "Job",
                    "metadata": template.get("metadata").cloned().unwrap_or_else(|| json!({})),
                    "spec": template.get("spec").cloned().unwrap_or_else(|| json!({})),
                });
                let meta = json::object_mut(&mut job, &["metadata"]);
                meta.insert(
                    String::from("name"),
                    json!(format!("{}-{minute}", json::name(&cron))),
                );
                meta.insert(
                    String::from("namespace"),
                    json!(json::namespace(&cron)),
                );
                meta.insert(
                    String::from("ownerReferences"),
                    json!([json::owner_reference(&cron, true)]),
                );
                if store
                    .find(
                        "jobs.batch",
                        json::namespace(&cron),
                        &format!("{}-{minute}", json::name(&cron)),
                    )
                    .is_none()
                {
                    create(store, ctx, &jobs, job).await?;
                }
            }
            if let Ok(stamp) = jiff::Timestamp::from_second(minute * 60) {
                json::set(
                    &mut status,
                    &["lastScheduleTime"],
                    json!(format!("{stamp}")),
                );
            }
        }
        let mut done: Vec<&(String, Value)> =
            owned_jobs.iter().filter(|(_, job)| finished(job)).collect();
        done.sort_by(|(_, a), (_, b)| {
            json::text(b, &["metadata", "creationTimestamp"])
                .cmp(json::text(a, &["metadata", "creationTimestamp"]))
        });
        for (job_key, _) in done.iter().skip(FINISHED_KEPT) {
            super::remove(store, ctx, &jobs, job_key)?;
        }
        let refs: Vec<Value> = owned(store, "jobs.batch", &cron)
            .iter()
            .filter(|(_, job)| !finished(job))
            .map(|(_, job)| {
                json!({
                    "apiVersion": "batch/v1",
                    "kind": "Job",
                    "name": json::name(job),
                    "namespace": json::namespace(job),
                    "uid": json::uid(job),
                })
            })
            .collect();
        json::set(&mut status, &["active"], Value::Array(refs));
        super::put_status(store, &key, status);
    }
    Ok(())
}
