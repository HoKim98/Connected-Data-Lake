//! The machine itself: identity, NUMA nodes, CPUs, memory tiers and CXL.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};

use serde::{Deserialize, Serialize};

use crate::{
    consts::system::{CPUS, CXL_DEVICES, DMI, MEMORY_TIERS, NODES},
    sysfs,
};

/// The identity of one machine.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    /// The machine ID exposed by the installation or service.
    pub machine_id: String,
    pub hostname: String,
    /// SMBIOS system uuid; a VM carries its lease id here.
    pub product_uuid: Option<String>,
    pub sys_vendor: Option<String>,
    pub product_name: Option<String>,
    pub board_name: Option<String>,
    pub kernel: Option<String>,
}

/// One NUMA node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub index: u32,
    pub cpus: Vec<u32>,
    /// Physical package of the node's first CPU.
    pub package: Option<u32>,
    /// `MemTotal` of the node, in bytes.
    pub memory_bytes: u64,
    /// SLIT distances to every node, in node order.
    pub distances: Vec<u32>,
    /// The memory tier the node belongs to.
    pub memory_tier: Option<u32>,
}

/// One CXL object on `/sys/bus/cxl/devices`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CxlDevice {
    pub name: String,
    pub devtype: Option<String>,
    pub numa_node: Option<i32>,
    pub serial: Option<String>,
    pub ram_bytes: Option<u64>,
    pub pmem_bytes: Option<u64>,
    pub size: Option<u64>,
}

/// The machine part of one discovery.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct System {
    pub identity: Identity,
    pub cpu_model: Option<String>,
    pub online_cpus: Vec<u32>,
    pub nodes: Vec<Node>,
    /// Memory tier id and the nodes it holds.
    pub memory_tiers: BTreeMap<u32, Vec<u32>>,
    pub cxl: Vec<CxlDevice>,
}

fn size(text: Option<String>) -> Option<u64> {
    let text = text?;
    let text = text.trim();
    match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

async fn identity(procfs: &str, sys: &str) -> Identity {
    let directory = sysfs::join(sys, DMI);
    let dmi = |name: &str| sysfs::join(&directory, name);
    Identity {
        machine_id: sysfs::machine_id(procfs).await.unwrap_or_default(),
        hostname: sysfs::proc_text(&sysfs::join(procfs, "sys/kernel/hostname"))
            .await
            .unwrap_or_default(),
        product_uuid: sysfs::text(&dmi("product_uuid")).await,
        sys_vendor: sysfs::text(&dmi("sys_vendor")).await,
        product_name: sysfs::text(&dmi("product_name")).await,
        board_name: sysfs::text(&dmi("board_name")).await,
        kernel: sysfs::proc_text(&sysfs::join(procfs, "sys/kernel/osrelease"))
            .await,
    }
}

async fn node(index: u32, nodes: &str, cpus_dir: &str) -> Node {
    let dir = sysfs::join(nodes, &alloc::format!("node{index}"));
    let cpus = sysfs::ranges(
        &sysfs::text(&sysfs::join(&dir, "cpulist"))
            .await
            .unwrap_or_default(),
    );
    let package = match cpus.first() {
        Some(cpu) => {
            let path = alloc::format!(
                "{cpus_dir}/cpu{cpu}/topology/physical_package_id"
            );
            sysfs::number(&path).await
        }
        None => None,
    };
    let memory_bytes = sysfs::text(&sysfs::join(&dir, "meminfo"))
        .await
        .and_then(|text| {
            text.lines().find_map(|line| {
                let (_, rest) = line.split_once("MemTotal:")?;
                let kib: u64 =
                    rest.trim().trim_end_matches("kB").trim().parse().ok()?;
                kib.checked_mul(1024)
            })
        })
        .unwrap_or(0);
    let distances = sysfs::text(&sysfs::join(&dir, "distance"))
        .await
        .map(|text| {
            text.split_whitespace()
                .filter_map(|it| it.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    Node {
        index,
        cpus,
        package,
        memory_bytes,
        distances,
        memory_tier: None,
    }
}

async fn cxl(sys: &str) -> Vec<CxlDevice> {
    let directory = sysfs::join(sys, CXL_DEVICES);
    let mut out = Vec::new();
    for name in sysfs::names(&directory).await {
        let dir = sysfs::join(&directory, &name);
        let uevent = sysfs::pairs(
            &sysfs::text(&sysfs::join(&dir, "uevent"))
                .await
                .unwrap_or_default(),
        );
        out.push(CxlDevice {
            devtype: uevent.get("DEVTYPE").cloned(),
            numa_node: sysfs::number::<i32>(&sysfs::join(&dir, "numa_node"))
                .await
                .filter(|node| *node >= 0),
            serial: sysfs::text(&sysfs::join(&dir, "serial")).await,
            ram_bytes: size(sysfs::text(&sysfs::join(&dir, "ram/size")).await),
            pmem_bytes: size(
                sysfs::text(&sysfs::join(&dir, "pmem/size")).await,
            ),
            size: size(sysfs::text(&sysfs::join(&dir, "size")).await),
            name,
        });
    }
    out
}

/// Reads the machine part of this machine.
pub async fn discover() -> System {
    let procfs = sysfs::proc_root().await;
    discover_in(&procfs, &sysfs::sys_root(&procfs).await).await
}

pub(crate) async fn discover_in(procfs: &str, sys: &str) -> System {
    let nodes_dir = sysfs::join(sys, NODES);
    let cpus_dir = sysfs::join(sys, CPUS);
    let tiers_dir = sysfs::join(sys, MEMORY_TIERS);
    let mut nodes = Vec::new();
    for name in sysfs::names(&nodes_dir).await {
        if let Some(index) =
            name.strip_prefix("node").and_then(|it| it.parse().ok())
        {
            nodes.push(node(index, &nodes_dir, &cpus_dir).await);
        }
    }
    nodes.sort_by_key(|node| node.index);
    let mut memory_tiers = BTreeMap::new();
    for name in sysfs::names(&tiers_dir).await {
        let Some(tier) = name
            .strip_prefix("memory_tier")
            .and_then(|it| it.parse().ok())
        else {
            continue;
        };
        let path = sysfs::join(&sysfs::join(&tiers_dir, &name), "nodelist");
        let members =
            sysfs::ranges(&sysfs::text(&path).await.unwrap_or_default());
        for node in &mut nodes {
            if members.contains(&node.index) {
                node.memory_tier = Some(tier);
            }
        }
        memory_tiers.insert(tier, members);
    }
    let cpu_model = sysfs::proc_text(&sysfs::join(procfs, "cpuinfo"))
        .await
        .and_then(|text| {
            text.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                (key.trim() == "model name").then(|| value.trim().to_string())
            })
        });
    System {
        identity: identity(procfs, sys).await,
        cpu_model,
        online_cpus: sysfs::ranges(
            &sysfs::text(&sysfs::join(&cpus_dir, "online"))
                .await
                .unwrap_or_default(),
        ),
        nodes,
        memory_tiers,
        cxl: cxl(sys).await,
    }
}

/// Returns the identity alone.
pub async fn machine() -> Identity {
    let procfs = sysfs::proc_root().await;
    identity(&procfs, &sysfs::sys_root(&procfs).await).await
}

/// Renders a CPU list in the kernel's `cpulist` form, `0-3,8,10-11`.
pub fn cpulist(cpus: &[u32]) -> String {
    let mut out = String::new();
    let mut index = 0;
    while index < cpus.len() {
        let start = cpus[index];
        let mut end = start;
        while index + 1 < cpus.len() && cpus[index + 1] == end + 1 {
            index += 1;
            end = cpus[index];
        }
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(&start.to_string());
        if end != start {
            out.push('-');
            out.push_str(&end.to_string());
        }
        index += 1;
    }
    out
}
