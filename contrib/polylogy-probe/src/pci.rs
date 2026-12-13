//! The PCI hierarchy, read top-down from `/sys/devices/pci*`.
//!
//! Every host bridge directory `pciDDDD:BB` is one root complex. A function
//! directory named `DDDD:BB:DD.F` sits inside the bridge that forwards to it,
//! so the parent of every function is the directory it was found in. The
//! bound driver and the vendor, device, subsystem and class codes come from
//! `uevent`, the revision from configuration space, and IOMMU groups from
//! the member lists under `/sys/kernel/iommu_groups`.

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    vec::Vec,
};
use core::{future::Future, pin::Pin};

use serde::{Deserialize, Serialize};
use wasm_direct_core::{futures::join, result::Result};

use crate::{
    config::Capabilities,
    consts::pci::IORESOURCE_MEM,
    sysfs::{self, EntryKind},
};

/// Answers whether a directory name spells a PCI address `DDDD:BB:DD.F`.
pub fn is_bdf(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 12
        && bytes[4] == b':'
        && bytes[7] == b':'
        && bytes[10] == b'.'
        && bytes.iter().enumerate().all(|(index, byte)| {
            matches!(index, 4 | 7 | 10) || byte.is_ascii_hexdigit()
        })
}

/// One host bridge: a root complex and the bus it opens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootComplex {
    /// The directory name, `pciDDDD:BB`.
    pub name: String,
    pub domain: u32,
    pub bus: u32,
    /// NUMA node of the first function that reports one.
    pub numa_node: Option<i32>,
}

/// One class device a function publishes with a node under `/dev`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassDevice {
    /// The class directory (`nvme`, `vfio-dev`, `infiniband_verbs`, ...).
    pub class: String,
    pub name: String,
    /// `DEVNAME=` of `uevent`: the node under `/dev`.
    pub devname: Option<String>,
    /// `MAJOR=`/`MINOR=` of `uevent`.
    pub dev: Option<(u32, u32)>,
}

/// One PCI function with the attributes the kernel publishes for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    pub bdf: String,
    /// The root complex directory the function sits under.
    pub root: String,
    /// The bridge function the function sits behind.
    pub parent: Option<String>,
    pub vendor: u32,
    pub device: u32,
    pub subsystem_vendor: Option<u32>,
    pub subsystem_device: Option<u32>,
    pub class: u32,
    pub revision: Option<u32>,
    pub numa_node: Option<i32>,
    pub local_cpus: Vec<u32>,
    pub driver: Option<String>,
    pub driver_override: Option<String>,
    pub enabled: Option<bool>,
    pub current_link_speed: Option<String>,
    pub current_link_width: Option<u32>,
    pub max_link_speed: Option<String>,
    pub max_link_width: Option<u32>,
    pub reset_methods: Vec<String>,
    pub sriov_totalvfs: Option<u32>,
    pub sriov_numvfs: Option<u32>,
    /// Bytes of every memory BAR, from `resource`.
    pub bar_bytes: u64,
    pub iommu_group: Option<u32>,
    /// Secondary and subordinate bus numbers of a bridge.
    pub secondary_bus: Option<u8>,
    pub subordinate_bus: Option<u8>,
    pub capabilities: Capabilities,
    pub class_devices: Vec<ClassDevice>,
}

impl Function {
    /// Answers whether the function is a PCI-to-PCI bridge by class code.
    pub const fn is_bridge(&self) -> bool {
        self.class >> 8 == 0x0604
    }
}

/// The PCI part of one machine.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pci {
    pub roots: Vec<RootComplex>,
    pub functions: Vec<Function>,
    /// IOMMU group number, its type and its member addresses.
    pub iommu_groups: BTreeMap<u32, IommuGroup>,
}

/// One IOMMU group.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IommuGroup {
    pub kind: Option<String>,
    pub members: Vec<String>,
}

fn parse_root(name: &str) -> Option<(u32, u32)> {
    let rest = name.strip_prefix("pci")?;
    let (domain, bus) = rest.split_once(':')?;
    Some((
        u32::from_str_radix(domain, 16).ok()?,
        u32::from_str_radix(bus, 16).ok()?,
    ))
}

/// Sums the sizes of the memory BARs `resource` lists.
fn bar_bytes(text: &str) -> u64 {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace().map(|field| {
                u64::from_str_radix(field.trim_start_matches("0x"), 16).ok()
            });
            let (Some(Some(start)), Some(Some(end)), Some(Some(flags))) =
                (fields.next(), fields.next(), fields.next())
            else {
                return None;
            };
            (flags & IORESOURCE_MEM != 0 && end > start)
                .then(|| end - start + 1)
        })
        .sum()
}

/// Finds the class devices one function directory carries: the device
/// directories with a node under `/dev` inside a subdirectory named after a
/// class of `/sys/class`.
async fn class_devices(
    dir: &str,
    entries: &[sysfs::Entry],
    classes: &BTreeSet<String>,
) -> Vec<ClassDevice> {
    let mut out = Vec::new();
    for entry in entries {
        if entry.kind != EntryKind::Directory || !classes.contains(&entry.name)
        {
            continue;
        }
        let child = sysfs::join(dir, &entry.name);
        let Ok(inner) = sysfs::list(&child).await else {
            continue;
        };
        for device in inner.iter().filter(|it| it.kind == EntryKind::Directory)
        {
            let path =
                sysfs::join(&sysfs::join(&child, &device.name), "uevent");
            if let Some(uevent) = sysfs::text(&path).await {
                let pairs = sysfs::pairs(&uevent);
                if pairs.contains_key("DEVNAME") {
                    out.push(class_device(
                        entry.name.clone(),
                        device.name.clone(),
                        &pairs,
                    ));
                }
            }
        }
    }
    out
}

fn class_device(
    class: String,
    name: String,
    pairs: &BTreeMap<String, String>,
) -> ClassDevice {
    let dev = match (pairs.get("MAJOR"), pairs.get("MINOR")) {
        (Some(major), Some(minor)) => {
            major.parse().ok().zip(minor.parse().ok())
        }
        _ => None,
    };
    ClassDevice {
        class,
        name,
        devname: pairs.get("DEVNAME").cloned(),
        dev,
    }
}

/// One `VVVV:DDDD` pair of `uevent` (`PCI_ID`, `PCI_SUBSYS_ID`).
fn id_pair(
    pairs: &BTreeMap<String, String>,
    key: &str,
) -> (Option<u32>, Option<u32>) {
    let Some((first, second)) =
        pairs.get(key).and_then(|text| text.split_once(':'))
    else {
        return (None, None);
    };
    (
        u32::from_str_radix(first, 16).ok(),
        u32::from_str_radix(second, 16).ok(),
    )
}

/// Reads one function. `uevent` carries the vendor, device, subsystem and
/// class codes and the driver, configuration space byte 8 the revision, and
/// the directory listing names the attributes the function publishes; the
/// reads of one function run concurrently.
async fn function(
    dir: &str,
    bdf: &str,
    root: &str,
    parent: Option<&str>,
    classes: &BTreeSet<String>,
) -> Function {
    let entries = sysfs::list(dir).await.unwrap_or_default();
    let published: BTreeSet<&str> =
        entries.iter().map(|entry| entry.name.as_str()).collect();
    let read = |name: &str| {
        let path = published.contains(name).then(|| sysfs::join(dir, name));
        async move {
            match path {
                Some(path) => sysfs::text(&path).await,
                None => None,
            }
        }
    };
    let (
        (uevent, config, numa_node, local_cpus, driver_override, enabled),
        (
            current_link_speed,
            current_link_width,
            max_link_speed,
            max_link_width,
        ),
        (reset_methods, sriov_totalvfs, sriov_numvfs, resource, class_devices),
    ) = join!(
        async {
            join!(
                read("uevent"),
                async {
                    sysfs::read_attr(&sysfs::join(dir, "config"))
                        .await
                        .unwrap_or_default()
                },
                read("numa_node"),
                read("local_cpulist"),
                read("driver_override"),
                read("enable"),
            )
        },
        async {
            join!(
                read("current_link_speed"),
                read("current_link_width"),
                read("max_link_speed"),
                read("max_link_width"),
            )
        },
        async {
            join!(
                read("reset_method"),
                read("sriov_totalvfs"),
                read("sriov_numvfs"),
                read("resource"),
                class_devices(dir, &entries, classes),
            )
        },
    );
    let uevent = sysfs::pairs(&uevent.unwrap_or_default());
    let (vendor, device) = id_pair(&uevent, "PCI_ID");
    let (subsystem_vendor, subsystem_device) =
        id_pair(&uevent, "PCI_SUBSYS_ID");
    Function {
        bdf: bdf.to_string(),
        root: root.to_string(),
        parent: parent.map(ToString::to_string),
        vendor: vendor.unwrap_or(0),
        device: device.unwrap_or(0),
        subsystem_vendor,
        subsystem_device,
        class: uevent
            .get("PCI_CLASS")
            .and_then(|text| u32::from_str_radix(text, 16).ok())
            .unwrap_or(0),
        revision: config.get(8).map(|byte| u32::from(*byte)),
        numa_node: sysfs::parse::<i32>(numa_node).filter(|node| *node >= 0),
        local_cpus: sysfs::ranges(&local_cpus.unwrap_or_default()),
        driver: uevent.get("DRIVER").cloned(),
        driver_override: driver_override
            .filter(|text| text != "(null)" && !text.is_empty()),
        enabled: sysfs::parse::<u32>(enabled).map(|value| value != 0),
        current_link_speed,
        current_link_width: sysfs::parse(current_link_width),
        max_link_speed,
        max_link_width: sysfs::parse(max_link_width),
        reset_methods: reset_methods
            .map(|text| {
                text.split_whitespace().map(ToString::to_string).collect()
            })
            .unwrap_or_default(),
        sriov_totalvfs: sysfs::parse(sriov_totalvfs),
        sriov_numvfs: sysfs::parse(sriov_numvfs),
        bar_bytes: bar_bytes(&resource.unwrap_or_default()),
        iommu_group: None,
        secondary_bus: config
            .get(0x19)
            .copied()
            .filter(|_| config.len() > 0x1a),
        subordinate_bus: config.get(0x1a).copied(),
        capabilities: Capabilities::parse(&config),
        class_devices,
    }
}

type Walk<'a> = Pin<Box<dyn Future<Output = Result<()>> + 'a>>;

/// Walks one directory and every bridge below it.
fn walk<'a>(
    dir: String,
    root: &'a str,
    parent: Option<String>,
    classes: &'a BTreeSet<String>,
    out: &'a mut Vec<Function>,
) -> Walk<'a> {
    Box::pin(async move {
        let entries = sysfs::list(&dir).await?;
        for entry in entries {
            if entry.kind != EntryKind::Directory || !is_bdf(&entry.name) {
                continue;
            }
            let path = sysfs::join(&dir, &entry.name);
            let found =
                function(&path, &entry.name, root, parent.as_deref(), classes)
                    .await;
            out.push(found);
            walk(path, root, Some(entry.name), classes, out).await?;
        }
        Ok(())
    })
}

/// Reads the IOMMU groups and their members.
pub async fn iommu_groups() -> BTreeMap<u32, IommuGroup> {
    let procfs = sysfs::proc_root().await;
    iommu_groups_in(&sysfs::sys_root(&procfs).await).await
}

async fn iommu_groups_in(sys: &str) -> BTreeMap<u32, IommuGroup> {
    let directory = sysfs::join(sys, "kernel/iommu_groups");
    let mut groups = BTreeMap::new();
    for name in sysfs::names(&directory).await {
        let Ok(number) = name.parse::<u32>() else {
            continue;
        };
        let dir = sysfs::join(&directory, &name);
        let (kind, devices) =
            (sysfs::join(&dir, "type"), sysfs::join(&dir, "devices"));
        let (kind, members) = join!(sysfs::text(&kind), sysfs::names(&devices));
        groups.insert(number, IommuGroup { kind, members });
    }
    groups
}

/// Reads the whole PCI hierarchy of this machine.
pub async fn discover() -> Result<Pci> {
    let procfs = sysfs::proc_root().await;
    discover_in(&sysfs::sys_root(&procfs).await).await
}

pub(crate) async fn discover_in(sys: &str) -> Result<Pci> {
    let devices = sysfs::join(sys, "devices");
    let mut pci = Pci::default();
    let classes: BTreeSet<String> = sysfs::names(&sysfs::join(sys, "class"))
        .await
        .into_iter()
        .collect();
    for entry in sysfs::list(&devices).await? {
        let Some((domain, bus)) = parse_root(&entry.name) else {
            continue;
        };
        let mut functions = Vec::new();
        walk(
            sysfs::join(&devices, &entry.name),
            &entry.name,
            None,
            &classes,
            &mut functions,
        )
        .await?;
        pci.roots.push(RootComplex {
            numa_node: functions.iter().find_map(|function| function.numa_node),
            name: entry.name,
            domain,
            bus,
        });
        pci.functions.extend(functions);
    }
    pci.iommu_groups = iommu_groups_in(sys).await;
    let mut member_of = BTreeMap::new();
    for (number, group) in &pci.iommu_groups {
        for member in &group.members {
            member_of.insert(member.clone(), *number);
        }
    }
    for function in &mut pci.functions {
        function.iommu_group = member_of.get(&function.bdf).copied();
    }
    Ok(pci)
}
