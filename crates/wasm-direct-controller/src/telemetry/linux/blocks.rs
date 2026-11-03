//! Linux block inventory reads the kernel and native device metadata.
use super::{consts, unescape};
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};
use polylogy_probe::sysfs;
use serde_json::{Value, json};
use wasm_direct_core::{builtins, path::PathBuf, result::Result};

// 교시: "컨트롤러가 ip 등 외부 프로그램 실행을 실행하는 역겨운 행위는
// gst-launch-1.0 등 내가 친히 명시적 허가한 것들 외에 절대 허가하지 않는다."
pub(crate) async fn read() -> Result<Value> {
    let mounts = sysfs::read_text(consts::MOUNT_INFO).await?;
    let mut native = BTreeMap::<String, Value>::new();
    for (directory, field) in consts::BLOCK_UUID_LINKS {
        for name in sysfs::names(directory).await {
            let path = PathBuf::try_from(format!("{directory}/{name}"))?;
            if let Ok(target) = builtins::fs::read_link(&path).await {
                let target = target.to_string();
                if let Some(device) = target.rsplit('/').next() {
                    native
                        .entry(device.to_string())
                        .or_insert_with(|| json!({}))[field] = json!(name);
                }
            }
        }
    }
    let mut blocks = Vec::new();
    for name in sysfs::names(consts::BLOCKS).await {
        let root = format!("{}/{name}", consts::BLOCKS);
        let Some(device) = sysfs::text(&format!("{root}/dev")).await else {
            continue;
        };
        let properties =
            sysfs::text(&format!("{}{device}", consts::UDEV_BLOCKS))
                .await
                .unwrap_or_default();
        let properties = properties
            .lines()
            .filter_map(|line| line.strip_prefix("E:")?.split_once('='))
            .collect::<BTreeMap<_, _>>();
        let kind = if sysfs::exists(&format!("{root}/partition")).await {
            "part"
        } else if sysfs::exists(&format!("{root}/loop")).await {
            "loop"
        } else if sysfs::exists(&format!("{root}/dm")).await {
            "dm"
        } else if sysfs::exists(&format!("{root}/md")).await {
            "raid"
        } else {
            "disk"
        };
        let size = sysfs::number::<u64>(&format!("{root}/size"))
            .await
            .unwrap_or_default()
            .saturating_mul(consts::BLOCK_SECTOR_BYTES);
        let read_only = sysfs::number::<u32>(&format!("{root}/ro"))
            .await
            .unwrap_or_default()
            != 0;
        let mountpoints = mounts
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                (fields.nth(2)? == device).then_some(())?;
                fields.nth(1).map(unescape)
            })
            .collect::<Vec<_>>();
        let model = match properties.get("ID_MODEL") {
            Some(value) => Some((*value).to_string()),
            None => sysfs::text(&format!("{root}/device/model")).await,
        };
        let serial = match properties.get("ID_SERIAL_SHORT") {
            Some(value) => Some((*value).to_string()),
            None => sysfs::text(&format!("{root}/device/serial")).await,
        };
        let wwn = match properties
            .get("ID_WWN_WITH_EXTENSION")
            .or_else(|| properties.get("ID_WWN"))
        {
            Some(value) => Some((*value).to_string()),
            None => sysfs::text(&format!("{root}/wwid")).await,
        };
        let mut block = json!({
            "name": name, "path": format!("/dev/{name}"),
            "size": size, "type": kind, "ro": read_only,
            "model": model, "serial": serial, "wwn": wwn,
            "fstype": properties.get("ID_FS_TYPE"),
            "uuid": properties.get("ID_FS_UUID"),
            "partuuid": properties.get("ID_PART_ENTRY_UUID"),
            "ptuuid": properties.get("ID_PART_TABLE_UUID"),
            "mountpoints": mountpoints,
            "log-sec": sysfs::number::<u64>(
                &format!("{root}/queue/logical_block_size")).await,
            "phy-sec": sysfs::number::<u64>(
                &format!("{root}/queue/physical_block_size")).await,
        });
        if let Some(native) = native.get(&name).and_then(Value::as_object) {
            for (field, value) in native {
                block[field] = value.clone();
            }
        }
        blocks.push(block);
    }
    Ok(json!({"blockdevices": blocks}))
}
