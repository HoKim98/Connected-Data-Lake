//! The endpoints controller: every Service with a selector keeps one
//! Endpoints object listing the pods it selects, ready ones under
//! `addresses` and the rest under `notReadyAddresses`, with the target port
//! of each Service port resolved against the pod's named container ports,
//! and one EndpointSlice (`<service>-polylogy`, label
//! `kubernetes.io/service-name`) with the same pods.

use alloc::{borrow::ToOwned, format, string::String, vec::Vec};

use serde_json::{Map, Value, json};

use crate::{
    api::Ctx,
    consts::control::services::{MANAGED_BY, MANAGER, SERVICE_NAME},
    json,
    registry::Registry,
    select::{Requirement, Selector},
    status::ApiResult,
    store::{self, Store},
};

fn target_port(port: &Value, pod: &Value) -> Option<i64> {
    match port.get("targetPort") {
        Some(Value::Number(number)) => number.as_i64(),
        Some(Value::String(name)) => {
            for container in json::list(pod, &["spec", "containers"]) {
                for declared in json::list(container, &["ports"]) {
                    if json::text(declared, &["name"]) == name {
                        return json::int_at(declared, &["containerPort"]);
                    }
                }
            }
            None
        }
        _ => json::int_at(port, &["port"]),
    }
}

pub async fn run(
    store: &mut Store,
    ctx: Ctx<'_>,
    registry: &Registry,
) -> ApiResult<()> {
    let endpoints = super::resource(registry, "", "endpoints");
    let services: Vec<Value> = store
        .range("services", None)
        .filter(|(_, service)| !json::deleting(service))
        .map(|(_, service)| service.clone())
        .collect();
    for service in services {
        let Some(Value::Object(labels)) =
            json::at(&service, &["spec", "selector"])
        else {
            continue;
        };
        if labels.is_empty() {
            continue;
        }
        let selector = Selector {
            requirements: labels
                .iter()
                .map(|(key, value)| {
                    Requirement::Equals(key.clone(), json::scalar(value))
                })
                .collect(),
            nothing: false,
        };
        let namespace = json::namespace(&service).to_owned();
        if !super::namespace_live(store, &namespace) {
            continue;
        }
        let name = json::name(&service).to_owned();
        let pods: Vec<Value> = store
            .range("pods", Some(&namespace))
            .map(|(_, pod)| pod)
            .filter(|pod| {
                selector.matches_labels(pod)
                    && !json::deleting(pod)
                    && !json::text(pod, &["status", "podIP"]).is_empty()
            })
            .cloned()
            .collect();
        let mut subsets = Vec::new();
        let mut groups: Vec<(Vec<Value>, Vec<Value>, Vec<Value>)> = Vec::new();
        for pod in &pods {
            let ports: Vec<Value> = json::list(&service, &["spec", "ports"])
                .iter()
                .filter_map(|port| {
                    let mut entry = Map::new();
                    if let Some(port_name) = json::str_at(port, &["name"]) {
                        entry.insert(String::from("name"), json!(port_name));
                    }
                    entry.insert(
                        String::from("port"),
                        json!(target_port(port, pod)?),
                    );
                    entry.insert(
                        String::from("protocol"),
                        json!(
                            json::str_at(port, &["protocol"]).unwrap_or("TCP")
                        ),
                    );
                    Some(Value::Object(entry))
                })
                .collect();
            let address = json!({
                "ip": json::text(pod, &["status", "podIP"]),
                "nodeName": json::text(pod, &["spec", "nodeName"]),
                "targetRef": {
                    "kind": "Pod",
                    "namespace": namespace,
                    "name": json::name(pod),
                    "uid": json::uid(pod),
                },
            });
            let slot =
                match groups.iter_mut().find(|(known, ..)| *known == ports) {
                    Some(slot) => slot,
                    None => {
                        groups.push((ports, Vec::new(), Vec::new()));
                        groups.last_mut().unwrap_or_else(|| {
                            unreachable!("a group was just pushed")
                        })
                    }
                };
            if super::pod_ready(pod) {
                slot.1.push(address);
            } else {
                slot.2.push(address);
            }
        }
        for (ports, ready, waiting) in groups {
            let mut subset = Map::new();
            if !ready.is_empty() {
                subset.insert(String::from("addresses"), Value::Array(ready));
            }
            if !waiting.is_empty() {
                subset.insert(
                    String::from("notReadyAddresses"),
                    Value::Array(waiting),
                );
            }
            subset.insert(String::from("ports"), Value::Array(ports));
            subsets.push(Value::Object(subset));
        }
        slice(store, ctx, registry, &service, &pods).await?;
        let key = store::key("endpoints", &namespace, &name);
        match store.get(&key).cloned() {
            Some(mut current) => {
                let next = if subsets.is_empty() {
                    Value::Null
                } else {
                    Value::Array(subsets)
                };
                if current.get("subsets").unwrap_or(&Value::Null) != &next {
                    match next {
                        Value::Null => {
                            json::remove(&mut current, &["subsets"]);
                        }
                        next => json::set(&mut current, &["subsets"], next),
                    }
                    store.put(&key, current);
                }
            }
            None => {
                let mut object = json!({
                    "apiVersion": "v1",
                    "kind": "Endpoints",
                    "metadata": {
                        "name": name,
                        "namespace": namespace,
                        "labels": json::at(&service, &["metadata", "labels"]).cloned().unwrap_or_else(|| json!({})),
                    },
                });
                json::object_mut(&mut object, &["metadata", "labels"])
                    .insert(String::from(MANAGED_BY), json!(MANAGER));
                if !subsets.is_empty() {
                    json::set(&mut object, &["subsets"], Value::Array(subsets));
                }
                crate::api::create(
                    ctx,
                    store,
                    &endpoints,
                    Some(&namespace),
                    object,
                )
                .await?;
            }
        }
    }
    // the endpoints and slices this controller made whose service is gone
    let mut orphans: Vec<String> = store
        .range("endpointslices.discovery.k8s.io", None)
        .filter(|(_, object)| {
            json::label(object, MANAGED_BY) == Some(MANAGER)
                && store
                    .find(
                        "services",
                        json::namespace(object),
                        json::label(object, SERVICE_NAME).unwrap_or_default(),
                    )
                    .is_none()
        })
        .map(|(key, _)| key.to_owned())
        .collect();
    orphans.extend(
        store
            .range("endpoints", None)
            .filter(|(_, object)| {
                json::label(object, MANAGED_BY) == Some(MANAGER)
                    && store
                        .find(
                            "services",
                            json::namespace(object),
                            json::name(object),
                        )
                        .is_none()
            })
            .map(|(key, _)| key.to_owned()),
    );
    for key in orphans {
        store.delete(&key);
    }
    Ok(())
}

/// The EndpointSlice of one Service.
async fn slice(
    store: &mut Store,
    ctx: Ctx<'_>,
    registry: &Registry,
    service: &Value,
    pods: &[Value],
) -> ApiResult<()> {
    let namespace = json::namespace(service).to_owned();
    let name = format!("{}-polylogy", json::name(service));
    let first = pods.first();
    let ports: Vec<Value> = json::list(service, &["spec", "ports"])
        .iter()
        .filter_map(|port| {
            let mut entry = Map::new();
            // a slice port always names itself, the empty name for an
            // unnamed Service port
            entry.insert(
                String::from("name"),
                json!(json::text(port, &["name"])),
            );
            let number = match first {
                Some(pod) => target_port(port, pod)?,
                None => json::int_at(port, &["port"])?,
            };
            entry.insert(String::from("port"), json!(number));
            entry.insert(
                String::from("protocol"),
                json!(json::str_at(port, &["protocol"]).unwrap_or("TCP")),
            );
            Some(Value::Object(entry))
        })
        .collect();
    let endpoints: Vec<Value> = pods
        .iter()
        .map(|pod| {
            let ready = super::pod_ready(pod);
            json!({
                "addresses": [json::text(pod, &["status", "podIP"])],
                "conditions": { "ready": ready, "serving": ready, "terminating": false },
                "nodeName": json::text(pod, &["spec", "nodeName"]),
                "targetRef": { "kind": "Pod", "namespace": namespace, "name": json::name(pod), "uid": json::uid(pod) },
            })
        })
        .collect();
    let key = store::key("endpointslices.discovery.k8s.io", &namespace, &name);
    match store.get(&key).cloned() {
        Some(mut current) => {
            if current.get("endpoints")
                != Some(&Value::Array(endpoints.clone()))
                || current.get("ports") != Some(&Value::Array(ports.clone()))
            {
                json::set(
                    &mut current,
                    &["endpoints"],
                    Value::Array(endpoints),
                );
                json::set(&mut current, &["ports"], Value::Array(ports));
                store.put(&key, current);
            }
        }
        None => {
            let object = json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": name,
                    "namespace": namespace,
                    "labels": { SERVICE_NAME: json::name(service), MANAGED_BY: MANAGER },
                    "ownerReferences": [json::owner_reference(service, true)],
                },
                "addressType": "IPv4",
                "endpoints": endpoints,
                "ports": ports,
            });
            let resource =
                super::resource(registry, "discovery.k8s.io", "endpointslices");
            crate::api::create(ctx, store, &resource, Some(&namespace), object)
                .await?;
        }
    }
    Ok(())
}
