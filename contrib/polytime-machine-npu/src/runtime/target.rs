//! The target a held RNGD lease describes, for the compiler and the runtime.
//!
//! The architecture contributes what every card of the kind carries (units,
//! scratch memory, cluster width, counter rate, the PE task cells); the
//! device record the own module publishes under each leased card's
//! management device contributes what the card itself answers: `hbm_bytes`,
//! `pe_count`, `firmware_slots` (written by the image loader that installed
//! the PE runtime), `peer_windows` and `atu_state`. A group's target takes
//! the smallest memory and element count of its cards, the firmware cells
//! its cards agree on, and the peer windows in ring order.

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

use crate::target::{Attributes, Target};
use polylogy_graph::Lease;

pub(crate) use crate::consts::runtime::target::FIRMWARE_SLOTS;
use crate::{
    arch::furiosa::{Architecture, rngd},
    pci::Address,
};

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// The management device directory of the function at `address`, found by
/// the function name each management device publishes.
pub(crate) fn management_dir(
    sysfs: &Path,
    address: &Address,
) -> io::Result<Option<PathBuf>> {
    let class = sysfs
        .join("class")
        .join(Architecture::Rngd.management_class());
    let Ok(entries) = fs::read_dir(&class) else {
        return Ok(None);
    };
    for entry in entries {
        let path = entry?.path();
        let named = fs::read_to_string(path.join(rngd::BUSNAME))
            .ok()
            .and_then(|text| text.trim().parse::<Address>().ok());
        if named.as_ref() == Some(address) {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

/// The management device directory of the function the own module serves as
/// management index `chip`.
pub(crate) fn chip_dir(sysfs: &Path, chip: u32) -> PathBuf {
    sysfs
        .join("class")
        .join(Architecture::Rngd.management_class())
        .join(format!("rngd!npu{chip}mgmt"))
}

/// The record attributes `names` under one management device, as text;
/// the map holds the attributes the module publishes with a value.
pub(crate) fn read_record(
    dir: &Path,
    names: &[String],
) -> BTreeMap<String, String> {
    names
        .iter()
        .filter_map(|name| {
            let text = fs::read_to_string(dir.join(name)).ok()?;
            let text = text.trim();
            (!text.is_empty()).then(|| (name.clone(), text.to_owned()))
        })
        .collect()
}

/// The target of one or more card records of a class: the architecture's
/// attributes, then the records joined as the module doc states.
pub(crate) fn of_records(
    class: &str,
    records: &[BTreeMap<String, String>],
) -> Result<Target, String> {
    let mut attributes: Attributes = rngd::attributes();
    attributes.insert(String::from("class"), String::from(class));
    for name in ["hbm_bytes", "pe_count"] {
        let values = records
            .iter()
            .filter_map(|record| record.get(name))
            .map(|text| crate::target::number(text))
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(least) = values.into_iter().min() {
            attributes.insert(String::from(name), least.to_string());
        }
    }
    let mut cells = records
        .iter()
        .filter_map(|record| record.get(FIRMWARE_SLOTS));
    if let Some(first) = cells.next() {
        if cells.any(|other| other != first) {
            return Err(format!(
                "the cards of one group carry different {FIRMWARE_SLOTS}"
            ));
        }
        attributes.insert(String::from(FIRMWARE_SLOTS), first.clone());
    }
    let windows = records
        .iter()
        .filter_map(|record| record.get("peer_windows"))
        .cloned()
        .collect::<Vec<_>>();
    if !windows.is_empty() {
        attributes.insert(String::from("peer_windows"), windows.join(" "));
    }
    Target::from_attributes(&attributes)
}

/// The target a held lease describes: each card's record as the grant
/// snapshotted it, refreshed from the card's management device where the
/// module publishes it now.
pub(crate) fn of_lease(
    lease: &Lease,
    sysfs: &Path,
    names: &[String],
) -> io::Result<Target> {
    let mut records = Vec::new();
    let mut devices = lease.devices.iter().collect::<Vec<_>>();
    devices.sort_by_key(|device| device.ordinal);
    for device in devices {
        let mut record = device.record.clone();
        if let Ok(address) = device.bdf.parse::<Address>()
            && let Some(dir) = management_dir(sysfs, &address)?
        {
            record.extend(read_record(&dir, names));
        }
        records.push(record);
    }
    of_records(&lease.class, &records).map_err(invalid)
}
