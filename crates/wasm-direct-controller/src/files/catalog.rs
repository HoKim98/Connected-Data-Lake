//! Mounted directories retain their own UUID-backed Windows drive roots.

use super::consts::{MOUNTED, MOUNTED_FILESYSTEM};
use alloc::{collections::BTreeMap, string::String, vec::Vec};
use serde::Deserialize;
use serde_json::{Value, json};
use wasm_direct_console::{Resource, ResourceKind, model::Mount};
use wasm_direct_core::{error::ErrorKind, result::Result};

// 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
// Read mount ownership without allocating the resource and topology trees.
#[derive(Deserialize)]
struct Workspace {
    document: Controllers,
}

#[derive(Deserialize)]
struct Controllers {
    controllers: BTreeMap<String, Controller>,
}

#[derive(Deserialize)]
struct Controller {
    snapshot: Mounts,
}

#[derive(Deserialize)]
struct Mounts {
    mounts: BTreeMap<String, Mount>,
}

// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
// Ordinary resource reads retain the owner's complete document. Native
// directory mounts alone require the current drive-root projection.
pub(crate) fn local(bytes: Vec<u8>) -> Result<Vec<u8>> {
    let document: Mounts = serde_json::from_slice(&bytes)?;
    if document
        .mounts
        .values()
        .any(|mount| mount.state == MOUNTED && !mount.path.is_empty())
    {
        let mut value: Value = serde_json::from_slice(&bytes)?;
        project(&mut value)?;
        Ok(serde_json::to_vec(&value)?)
    } else {
        Ok(bytes)
    }
}

// 교시: "인지가능한 모든 리소스를 등록해야 하므로, 클러스터 등록이나
// 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는
// 경우가 없어야 한다."
// Keep every resident resource unchanged unless a mounted directory adds a
// native drive root. That projection still uses the current owner records.
pub(crate) fn workspace(bytes: Vec<u8>, controller: &str) -> Result<Vec<u8>> {
    let workspace: Workspace = serde_json::from_slice(&bytes)?;
    let mounts = &workspace
        .document
        .controllers
        .get(controller)
        .ok_or(ErrorKind::InvalidData)?
        .snapshot
        .mounts;
    if mounts
        .values()
        .any(|mount| mount.state == MOUNTED && !mount.path.is_empty())
    {
        let mut value: Value = serde_json::from_slice(&bytes)?;
        project(&mut value["document"]["controllers"][controller]["snapshot"])?;
        Ok(serde_json::to_vec(&value)?)
    } else {
        Ok(bytes)
    }
}

// 교시: "인지가능한 모든 리소스를 등록해야 하므로, 클러스터 등록이나
// 파일시스템 등록, 설정 가져오기, 새로고침 따위를 사용자가 직접 하는
// 경우가 없어야 한다."
// A directory projection has the mount UUID and its native drive pathname.
// The source volume keeps its existing identity and browsing root.
pub(super) fn mounted(
    resources: &BTreeMap<String, Resource>,
    mounts: &BTreeMap<String, Mount>,
) -> Result<Vec<Resource>> {
    let mut entries = Vec::new();
    for mount in mounts
        .values()
        .filter(|mount| mount.state == MOUNTED && !mount.path.is_empty())
    {
        // 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수
        // 없다."
        // Native ejection removes the drive before periodic owner collection.
        // The catalog follows the current Windows mount table immediately.
        if !crate::mount::snapshot(&mount.target)? {
            continue;
        }
        if let Some(source) = resources.get(&mount.resource) {
            let name = mount.path.rsplit('/').next().unwrap_or(&source.name);
            entries.push(Resource {
                id: mount.id.clone(),
                uuid: mount.id.clone(),
                kind: ResourceKind::BlockDevice,
                name: crate::platform::volume_name(name, &mount.target),
                group: source.group.clone(),
                namespace: source.namespace.clone(),
                machine: mount.machine.clone(),
                labels: source.labels.clone(),
                details: json!({
                    "filesystem":MOUNTED_FILESYSTEM,"filesystemRoot":true,
                    "mountPoint":mount.target,"readOnly":mount.read_only,
                    "sourceResource":source.id,
                    "totalBytes":source.details["totalBytes"],
                    "availableBytes":source.details["availableBytes"],
                }),
            });
        }
    }
    Ok(entries)
}

// 교시: "사용자가 수동으로 추가하거나 갱신하는 기능은 존재할 수 없다."
// Presentation is derived from the current owner records on every response.
// Native discovery continues to register each physical volume once.
pub(crate) fn project(value: &mut Value) -> Result<()> {
    let mounts: BTreeMap<String, Mount> =
        serde_json::from_value(value["mounts"].clone())?;
    // 교시: "0.1초 반응도 안 지키고? 병렬 독립 에이전트도 안 하고?"
    // Mounted roots need only their own sources. Keep the remaining native
    // and cluster inventory in its existing response representation.
    let mut resources = BTreeMap::new();
    for mount in mounts
        .values()
        .filter(|mount| mount.state == MOUNTED && !mount.path.is_empty())
    {
        if let Some(source) = value["resources"].get(&mount.resource) {
            resources.insert(
                mount.resource.clone(),
                serde_json::from_value(source.clone())?,
            );
        }
    }
    let entries = value["resources"]
        .as_object_mut()
        .ok_or(ErrorKind::InvalidData)?;
    for resource in mounted(&resources, &mounts)? {
        entries.insert(resource.id.clone(), serde_json::to_value(resource)?);
    }
    Ok(())
}
