//! `/version`, `/api`, `/apis`, `/apis/<group>` and the resource lists of
//! each group version, in the per-version form and in the aggregated
//! `apidiscovery.k8s.io/v2` form kubectl asks for first.

use alloc::{
    borrow::ToOwned,
    string::{String, ToString},
    vec::Vec,
};

use serde_json::{Map, Value, json};

use crate::registry::{self, Registry, Resource};

/// The media type of aggregated discovery.
pub const AGGREGATED: &str = "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList";
/// The media type of aggregated discovery at v2beta1.
pub const AGGREGATED_BETA: &str =
    "application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList";

/// Which aggregated form an `Accept` header asks for, if any.
pub fn aggregated(accept: &str) -> Option<&'static str> {
    for media in accept.split(',') {
        let media = media.trim();
        if !media.contains("as=APIGroupDiscoveryList") {
            continue;
        }
        if media.contains("v=v2beta1") {
            return Some(AGGREGATED_BETA);
        }
        if media.contains("v=v2") {
            return Some(AGGREGATED);
        }
    }
    None
}

/// `/version`.
pub fn version(text: &str) -> Value {
    let mut parts = text.split('.');
    let major = parts.next().unwrap_or("1");
    let minor = parts.next().unwrap_or("0");
    json!({
        "major": major,
        "minor": minor,
        "emulationMajor": major,
        "emulationMinor": minor,
        "minCompatibilityMajor": major,
        "minCompatibilityMinor": minor,
        "gitVersion": alloc::format!("v{text}+polylogy"),
        "gitCommit": "",
        "gitTreeState": "clean",
        "buildDate": "",
        "goVersion": "",
        "compiler": "rustc",
        "platform": "linux/amd64",
    })
}

/// `/api`.
pub fn core_versions(host: &str) -> Value {
    json!({
        "kind": "APIVersions",
        "versions": ["v1"],
        "serverAddressByClientCIDRs": [
            { "clientCIDR": "0.0.0.0/0", "serverAddress": host }
        ],
    })
}

fn group_entry(group: &str, versions: &[String]) -> Value {
    let entries: Vec<Value> = versions
        .iter()
        .map(|version| {
            json!({ "groupVersion": alloc::format!("{group}/{version}"), "version": version })
        })
        .collect();
    let preferred = entries.first().cloned().unwrap_or(Value::Null);
    json!({ "name": group, "versions": entries, "preferredVersion": preferred })
}

/// `/apis`.
pub fn groups(registry: &Registry) -> Value {
    let groups: Vec<Value> = registry
        .groups()
        .iter()
        .filter(|(group, _)| !group.is_empty())
        .map(|(group, versions)| group_entry(group, versions))
        .collect();
    json!({ "kind": "APIGroupList", "apiVersion": "v1", "groups": groups })
}

/// `/apis/<group>`.
pub fn group(registry: &Registry, name: &str) -> Option<Value> {
    let groups = registry.groups();
    let (group, versions) = groups.iter().find(|(group, _)| group == name)?;
    let mut entry = group_entry(group, versions);
    if let Value::Object(map) = &mut entry {
        map.insert("kind".to_string(), json!("APIGroup"));
        map.insert("apiVersion".to_string(), json!("v1"));
    }
    Some(entry)
}

fn resource_entry(resource: &Resource) -> Value {
    let mut entry = Map::new();
    entry.insert("name".to_string(), json!(resource.plural));
    entry.insert("singularName".to_string(), json!(resource.singular));
    entry.insert("namespaced".to_string(), json!(resource.namespaced));
    entry.insert("kind".to_string(), json!(resource.kind));
    entry.insert("verbs".to_string(), json!(resource.verbs()));
    if !resource.short_names.is_empty() {
        entry.insert("shortNames".to_string(), json!(resource.short_names));
    }
    if !resource.categories.is_empty() {
        entry.insert("categories".to_string(), json!(resource.categories));
    }
    Value::Object(entry)
}

/// `/api/v1` and `/apis/<group>/<version>`.
pub fn resources(registry: &Registry, group: &str, version: &str) -> Option<Value> {
    let resources = registry.of_group_version(group, version);
    if resources.is_empty() {
        return None;
    }
    let mut entries = Vec::new();
    for resource in resources {
        entries.push(resource_entry(resource));
        for sub in &resource.subresources {
            let (verbs, kind) = registry::subresource(sub);
            let mut entry = Map::new();
            entry.insert("name".to_string(), json!(alloc::format!("{}/{sub}", resource.plural)));
            entry.insert("singularName".to_string(), json!(""));
            entry.insert("namespaced".to_string(), json!(resource.namespaced));
            match kind {
                Some((group, version, kind)) => {
                    if !group.is_empty() {
                        entry.insert("group".to_string(), json!(group));
                    }
                    entry.insert("version".to_string(), json!(version));
                    entry.insert("kind".to_string(), json!(kind));
                }
                None => {
                    entry.insert("kind".to_string(), json!(resource.kind));
                }
            }
            entry.insert("verbs".to_string(), json!(verbs));
            entries.push(Value::Object(entry));
        }
    }
    let group_version = if group.is_empty() {
        version.to_owned()
    } else {
        alloc::format!("{group}/{version}")
    };
    Some(json!({
        "kind": "APIResourceList",
        "apiVersion": "v1",
        "groupVersion": group_version,
        "resources": entries,
    }))
}

fn discovery_resource(resource: &Resource) -> Value {
    let mut entry = Map::new();
    entry.insert("resource".to_string(), json!(resource.plural));
    entry.insert(
        "responseKind".to_string(),
        json!({ "group": resource.group, "version": resource.version, "kind": resource.kind }),
    );
    entry.insert(
        "scope".to_string(),
        json!(if resource.namespaced { "Namespaced" } else { "Cluster" }),
    );
    entry.insert("singularResource".to_string(), json!(resource.singular));
    entry.insert("verbs".to_string(), json!(resource.verbs()));
    if !resource.short_names.is_empty() {
        entry.insert("shortNames".to_string(), json!(resource.short_names));
    }
    if !resource.categories.is_empty() {
        entry.insert("categories".to_string(), json!(resource.categories));
    }
    if !resource.subresources.is_empty() {
        let subs: Vec<Value> = resource
            .subresources
            .iter()
            .map(|sub| {
                let (verbs, kind) = registry::subresource(sub);
                let (group, version, kind) = kind.unwrap_or((
                    resource.group.as_str(),
                    resource.version.as_str(),
                    resource.kind.as_str(),
                ));
                json!({
                    "subresource": sub,
                    "responseKind": { "group": group, "version": version, "kind": kind },
                    "verbs": verbs,
                })
            })
            .collect();
        entry.insert("subresources".to_string(), Value::Array(subs));
    }
    Value::Object(entry)
}

/// The aggregated document of `/api` (`core`) or `/apis` (every named
/// group).
pub fn aggregated_document(registry: &Registry, core: bool, media: &str) -> Value {
    let mut items = Vec::new();
    for (group, versions) in registry.groups() {
        if group.is_empty() != core {
            continue;
        }
        let versions: Vec<Value> = versions
            .iter()
            .map(|version| {
                let resources: Vec<Value> = registry
                    .of_group_version(&group, version)
                    .into_iter()
                    .map(discovery_resource)
                    .collect();
                json!({ "version": version, "resources": resources, "freshness": "Current" })
            })
            .collect();
        items.push(json!({ "metadata": { "name": group }, "versions": versions }));
    }
    let api_version = if media == AGGREGATED_BETA {
        "apidiscovery.k8s.io/v2beta1"
    } else {
        "apidiscovery.k8s.io/v2"
    };
    json!({
        "kind": "APIGroupDiscoveryList",
        "apiVersion": api_version,
        "metadata": {},
        "items": items,
    })
}
