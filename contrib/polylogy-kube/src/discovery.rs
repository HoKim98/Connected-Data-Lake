//! `/version`, `/api`, `/apis`, `/apis/<group>` and the resource lists of
//! each group version, in the per-version form and in the aggregated
//! `apidiscovery.k8s.io/v2` form kubectl asks for first.

use alloc::{
    borrow::ToOwned,
    string::{String, ToString},
    vec::Vec,
};

use serde_json::{Map, Value, json};

pub use crate::consts::discovery::{AGGREGATED, AGGREGATED_BETA};
use crate::{
    io,
    registry::{self, Registry, Resource},
};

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

/// The operating system and architecture of the gateway that serves the API.
async fn host_platform() -> Option<String> {
    let procfs = io::procfs().await?;
    let procfs = procfs.trim_end_matches('/');
    let os = io::read(&alloc::format!("{procfs}/sys/kernel/ostype"))
        .await
        .ok()??;
    let os = core::str::from_utf8(&os).ok()?.trim().to_ascii_lowercase();
    if os.is_empty() {
        return None;
    }

    // The host executable is ELF even when the handler itself is a guest.
    // EI_DATA is byte 5 and e_machine is the 16-bit field at offset 18.
    let elf = io::read_head(&alloc::format!("{procfs}/self/exe"), 20)
        .await
        .ok()??;
    if elf.len() < 20 || !elf.starts_with(b"\x7fELF") {
        return None;
    }
    let machine = [elf[18], elf[19]];
    let machine = match elf[5] {
        1 => u16::from_le_bytes(machine),
        2 => u16::from_be_bytes(machine),
        _ => return None,
    };
    let arch = match (machine, elf[5]) {
        (3, _) => "386",
        (21, 1) => "ppc64le",
        (21, 2) => "ppc64",
        (22, _) => "s390x",
        (40, _) => "arm",
        (62, _) => "amd64",
        (183, _) => "arm64",
        (243, _) => "riscv64",
        (258, _) => "loong64",
        _ => return None,
    };
    Some(alloc::format!("{os}/{arch}"))
}

/// `/version`.
pub async fn version(text: &str) -> Value {
    let configured = text.trim();
    let configured = configured.strip_prefix('v').unwrap_or(configured);
    let (text, major, minor) = if let Some((major, minor)) =
        version_components(configured)
    {
        (configured, major, minor)
    } else {
        let package = env!("CARGO_PKG_VERSION");
        let (major, minor) = version_components(package).unwrap_or_default();
        (package, major, minor)
    };
    json!({
        "major": major,
        "minor": minor,
        "emulationMajor": major,
        "emulationMinor": minor,
        "minCompatibilityMajor": major,
        "minCompatibilityMinor": minor,
        "gitVersion": if text.contains('+') {
            alloc::format!("v{text}")
        } else {
            alloc::format!("v{text}+polylogy")
        },
        "gitCommit": "",
        "gitTreeState": "clean",
        "buildDate": "",
        "goVersion": "",
        "compiler": "rustc",
        "platform": host_platform().await.unwrap_or_default(),
    })
}

fn version_components(version: &str) -> Option<(&str, &str)> {
    let release = version.split(['-', '+']).next()?;
    let mut parts = release.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    [major, minor]
        .iter()
        .all(|part| {
            !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
        })
        .then_some((major, minor))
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
pub fn resources(
    registry: &Registry,
    group: &str,
    version: &str,
) -> Option<Value> {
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
            entry.insert(
                "name".to_string(),
                json!(alloc::format!("{}/{sub}", resource.plural)),
            );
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
        json!(if resource.namespaced {
            "Namespaced"
        } else {
            "Cluster"
        }),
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
pub fn aggregated_document(
    registry: &Registry,
    core: bool,
    media: &str,
) -> Value {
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
        items.push(
            json!({ "metadata": { "name": group }, "versions": versions }),
        );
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
