//! Linux resource identity follows native device keys independently of labels.
mod consts;

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
};
use consts::*;
use polylogy_probe::sysfs;
use serde_json::Value;
use wasm_direct_console::identity as uuid;
use wasm_direct_core::{
    builtins, error::ErrorKind, path::PathBuf, result::Result,
};

// 교시: "모든 리소스는 고유한 UUID 를 가지도록 하라. 고유 UUID 를
// 지원하는 경우 그 값을 그대로 사용하고, 그렇지 않다면 식별가능하고
// 불변하며 고유한 물리적 값들을 활용해 재현가능한 UUID 를 사용하라."
pub(super) async fn networks(
    machine: &str,
    networks: &[crate::telemetry::linux::Interface],
) -> Result<BTreeMap<String, String>> {
    let mut identities = BTreeMap::new();
    for network in networks {
        let name = &network.name;
        let root = format!("{NETWORKS}/{name}");
        // 교시: "식별가능하고 불변하며 고유한 물리적 값들을 활용해
        // 재현가능한 UUID 를 사용하라."
        // Bond slaves expose their permanent hardware address separately
        // from the address currently shared with the logical link.
        if let Some(mac) =
            sysfs::text(&format!("{root}/bonding_slave/perm_hwaddr")).await
        {
            identities.insert(
                name.clone(),
                uuid::hardware("network", &[machine, &mac]),
            );
            continue;
        }
        let logical = sysfs::exists(&format!("{root}/bonding")).await
            || sysfs::exists(&format!("{root}/bridge")).await
            || sysfs::exists(&format!("{VLANS}/{name}")).await;
        if !logical {
            continue;
        }
        let index = sysfs::number::<u32>(&format!("{root}/ifindex"))
            .await
            .ok_or(ErrorKind::NotFound)?;
        // 교시: "별칭이나 human-readable UI/UX 등 표현법과는 구분하라."
        // A logical link owns its kernel identity while its physical port
        // keeps the existing hardware MAC identity, including during bonding.
        identities.insert(
            name.clone(),
            uuid::hardware("network-link", &[machine, &index.to_string()]),
        );
    }
    Ok(identities)
}

// 교시: "고유 UUID 를 지원하는 경우 그 값을 그대로 사용하고, 그렇지
// 않다면 식별가능하고 불변하며 고유한 물리적 값들을 활용해 재현가능한
// UUID 를 사용하라."
pub(super) async fn block(machine: &str, block: &Value) -> Result<String> {
    let partition = block["type"] == "part";
    if let Some(native) = block["uuid"]
        .as_str()
        .and_then(uuid::native)
        .or_else(|| block["partuuid"].as_str().and_then(uuid::native))
        .or_else(|| {
            (!partition)
                .then(|| block["ptuuid"].as_str().and_then(uuid::native))
                .flatten()
        })
    {
        return Ok(native);
    }
    let name = block["name"].as_str().ok_or(ErrorKind::InvalidData)?;
    let root = format!("{BLOCKS}/{name}");
    if partition {
        let parent = match sysfs::text(&format!("{root}/../wwid")).await {
            Some(parent) => parent,
            None => {
                let device =
                    builtins::fs::read_link(&PathBuf::try_from(root.as_str())?)
                        .await?;
                device.parent().ok_or(ErrorKind::InvalidData)?.into()
            }
        };
        let start = sysfs::read_text(&format!("{root}/start")).await?;
        return Ok(uuid::hardware(
            "block-partition",
            &[machine, &parent, &start],
        ));
    }
    let wwn = block["wwn"].as_str().unwrap_or_default();
    let serial = block["serial"].as_str().unwrap_or_default();
    if !wwn.is_empty() || !serial.is_empty() {
        return Ok(uuid::hardware("block", &[machine, wwn, serial]));
    }
    if let Some(backing) =
        sysfs::text(&format!("{root}/loop/backing_file")).await
    {
        let offset = sysfs::read_text(&format!("{root}/loop/offset")).await?;
        return Ok(uuid::hardware("block-loop", &[machine, &backing, &offset]));
    }
    let device = builtins::fs::read_link(&PathBuf::try_from(root)?).await?;
    Ok(uuid::hardware("block-device", &[machine, &device]))
}
