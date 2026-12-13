//! Availability of every PCI function: `Free`, `Held`, `Faulted` or
//! `Degraded`, from what the kernel shows read-only.
//!
//! A function of an accelerator class is free on the class's own module or
//! on vfio-pci with its group closed, and held by a lease, by another driver
//! or override, by an open VFIO group, by a per-card external lock of the
//! class, by the kernel through a block device of the function (a mount, a
//! swap area or a stacked device), or by busy processing elements. A
//! function outside every class is held by whatever driver serves it. Faults
//! come from configuration space reading all ones, a link the port above
//! reports down, DPC containment at the port above, and unmasked fatal AER
//! errors; a link trained below its maximum or below the class's host link,
//! and unmasked non-fatal AER errors, read as degraded.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};

use polylogy_graph::{
    AcceleratorClass, Availability, Graph, Holder, Lease, LockProtocol, id,
    vertex::{Body, LinkState},
};
use serde::{Deserialize, Serialize};

use crate::{
    discover::Observation,
    fragment,
    kernel::{self, BlockUse, Lock, VfioGroup},
    pci::Function,
    sysfs,
};

/// The state of one lock a class names free of per-card placeholders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineLock {
    pub class: String,
    pub path: String,
    pub held: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pids: Vec<i64>,
}

/// The availability of one function.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FunctionStatus {
    pub id: String,
    pub bdf: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vfio_group: Option<VfioGroup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pes_busy: Option<u32>,
    pub availability: Availability,
}

/// Counts of one class on this machine.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassCount {
    pub free: u32,
    pub held: u32,
    pub faulted: u32,
    pub degraded: u32,
}

/// The status report of one machine.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub machine: String,
    pub classes: BTreeMap<String, ClassCount>,
    pub functions: Vec<FunctionStatus>,
    pub machine_locks: Vec<MachineLock>,
}

/// Expands the per-card placeholders `{bdf}`, `{domain}`, `{bus}`,
/// `{slot}` and `{function}` of a lock path.
pub fn expand(path: &str, bdf: &str) -> String {
    let (domain, rest) = bdf.split_once(':').unwrap_or(("", bdf));
    let (bus, rest) = rest.split_once(':').unwrap_or(("", rest));
    let (slot, function) = rest.split_once('.').unwrap_or((rest, ""));
    path.replace("{bdf}", bdf)
        .replace("{domain}", domain)
        .replace("{bus}", bus)
        .replace("{slot}", slot)
        .replace("{function}", function)
}

fn per_card(path: &str) -> bool {
    ["{bdf}", "{domain}", "{bus}", "{slot}", "{function}"]
        .iter()
        .any(|placeholder| path.contains(placeholder))
}

fn pid32(pid: i64) -> u32 {
    u32::try_from(pid).unwrap_or(0)
}

/// One process: its pid, its command name and its command line.
struct Process {
    pid: i64,
    comm: String,
    cmdline: Vec<u8>,
}

/// Reads the command line of every process.
async fn processes(procfs: &str) -> Vec<Process> {
    let mut out = Vec::new();
    for entry in sysfs::names(procfs).await {
        let Ok(pid) = entry.parse::<i64>() else {
            continue;
        };
        let path = sysfs::join(procfs, &format!("{pid}/cmdline"));
        let Ok(cmdline) = sysfs::read_bytes(&path).await else {
            continue;
        };
        if cmdline.is_empty() {
            continue;
        }
        let comm = kernel::comm_in(procfs, pid).await.unwrap_or_default();
        out.push(Process { pid, comm, cmdline });
    }
    out
}

/// Processes whose command line names one PCI address.
fn naming(processes: &[Process], bdf: &str) -> Vec<(i64, String)> {
    processes
        .iter()
        .filter(|process| {
            process
                .cmdline
                .windows(bdf.len())
                .any(|window| window == bdf.as_bytes())
        })
        .map(|process| (process.pid, process.comm.clone()))
        .collect()
}

/// The use of one VFIO group read from `/proc` alone: open when a process
/// command line names one of the group's functions.
async fn named_group(
    dev: &str,
    observation: &Observation,
    processes: &[Process],
    group: u32,
) -> VfioGroup {
    if !sysfs::exists(&kernel::vfio_path(dev, group)).await {
        return VfioGroup::Absent;
    }
    let named = observation
        .pci
        .iommu_groups
        .get(&group)
        .is_some_and(|group| {
            group
                .members
                .iter()
                .any(|member| !naming(processes, member).is_empty())
        });
    if named {
        VfioGroup::Open
    } else {
        VfioGroup::Closed
    }
}

/// Reads the leases under `<state>/leases`.
pub async fn leases(state: &str) -> Vec<Lease> {
    let dir = sysfs::join(state, "leases");
    let mut out = Vec::new();
    for name in sysfs::names(&dir).await {
        if !name.ends_with(".json") {
            continue;
        }
        if let Ok(bytes) = sysfs::read_bytes(&sysfs::join(&dir, &name)).await
            && let Ok(lease) = ::serde_json::from_slice::<Lease>(&bytes)
        {
            out.push(lease);
        }
    }
    out
}

/// Reads the classes under `<state>/classes`.
pub async fn classes(state: &str) -> Vec<AcceleratorClass> {
    let dir = sysfs::join(state, "classes");
    let mut out = Vec::new();
    for name in sysfs::names(&dir).await {
        if !name.ends_with(".json") {
            continue;
        }
        if let Ok(bytes) = sysfs::read_bytes(&sysfs::join(&dir, &name)).await
            && let Ok(class) =
                ::serde_json::from_slice::<AcceleratorClass>(&bytes)
        {
            out.push(class);
        }
    }
    out
}

/// One line per processing element, `1` for a busy one.
async fn occupancy(
    sys: &str,
    class: &AcceleratorClass,
    function: &Function,
) -> Option<(u32, u32)> {
    let attribute = class.occupancy.as_deref()?;
    let path = match (
        class.management_class.as_deref(),
        class.management_function.as_deref(),
    ) {
        // A virtual management device names its function in an attribute.
        (Some(management), Some(named)) => {
            let dir = sysfs::join(sys, &format!("class/{management}"));
            let mut found = None;
            for name in sysfs::names(&dir).await {
                let device = sysfs::join(&dir, &name);
                if sysfs::text(&sysfs::join(&device, named)).await.as_deref()
                    == Some(function.bdf.as_str())
                {
                    found = Some(sysfs::join(&device, attribute));
                    break;
                }
            }
            found?
        }
        (Some(management), None) => {
            let device = function
                .class_devices
                .iter()
                .find(|device| device.class == management)?;
            sysfs::join(
                sys,
                &format!("class/{management}/{}/{attribute}", device.name),
            )
        }
        (None, _) => sysfs::join(
            sys,
            &format!("bus/pci/devices/{}/{attribute}", function.bdf),
        ),
    };
    let text = sysfs::text(&path).await?;
    let lines: Vec<&str> = text.split_whitespace().collect();
    let total = u32::try_from(lines.len()).ok()?;
    let busy = u32::try_from(lines.iter().filter(|line| **line != "0").count())
        .ok()?;
    Some((total, busy))
}

struct Context<'a> {
    machine: &'a str,
    procfs: &'a str,
    classes: &'a [AcceleratorClass],
    leases: &'a [Lease],
    locks: &'a [Lock],
    blocks: &'a [BlockUse],
    processes: &'a [Process],
    by_bdf: BTreeMap<&'a str, &'a Function>,
}

impl Context<'_> {
    fn faults(&self, function: &Function) -> Option<String> {
        let parent = function
            .parent
            .as_deref()
            .and_then(|bdf| self.by_bdf.get(bdf));
        // A function that answers its configuration reads sits on a live
        // link; one that stops answering names the parent's link state.
        if function.vendor == 0xffff
            || (function.vendor == 0 && function.capabilities.size == 0)
        {
            if let Some(parent) = parent
                && let Some(pcie) = &parent.capabilities.pcie
                && pcie.port_type.is_port()
                && !pcie.dll_active
            {
                return Some(format!("link down at {}", parent.bdf));
            }
            return Some(String::from("configuration space reads all ones"));
        }
        if let Some(parent) = parent
            && let Some(dpc) = &parent.capabilities.dpc
            && dpc.triggered()
        {
            return Some(format!("DPC containment at {}", parent.bdf));
        }
        if let Some(aer) = &function.capabilities.aer
            && aer.fatal() != 0
        {
            return Some(format!("AER fatal {:#010x}", aer.fatal()));
        }
        None
    }

    fn degraded(
        &self,
        function: &Function,
        class: Option<&AcceleratorClass>,
    ) -> Option<String> {
        let pci = fragment::pci_info(function);
        if let Some(link) = &pci.link {
            if link.degraded() {
                return Some(format!("link {}", link.text()));
            }
            if let Some(expected) =
                class.and_then(|class| class.host_link.as_ref())
                && (link.speed_gts < expected.speed_gts
                    || link.width < expected.width)
            {
                return Some(format!(
                    "link {} below {}",
                    link.text(),
                    LinkState::text(expected)
                ));
            }
        }
        if let Some(aer) = &function.capabilities.aer
            && aer.nonfatal() != 0
        {
            return Some(format!("AER non-fatal {:#010x}", aer.nonfatal()));
        }
        None
    }

    async fn holders(
        &self,
        function: &Function,
        class: Option<&AcceleratorClass>,
        vfio: Option<VfioGroup>,
        busy: Option<u32>,
    ) -> Vec<Holder> {
        let mut holders = Vec::new();
        for lease in self.leases {
            let ours = lease.machine == self.machine
                || lease.machine == id::machine(self.machine);
            if ours
                && lease
                    .devices
                    .iter()
                    .any(|device| device.bdf == function.bdf)
            {
                holders.push(Holder::Lease {
                    id: lease.id.clone(),
                });
            }
        }
        let own = class
            .and_then(|class| class.module.as_ref())
            .map(|module| module.name.as_str());
        let accepted = |name: &str| {
            class.is_some() && (Some(name) == own || name == "vfio-pci")
        };
        if let Some(driver) = &function.driver
            && !accepted(driver)
        {
            holders.push(Holder::Driver {
                name: driver.clone(),
            });
        }
        if let Some(name) = &function.driver_override
            && class.is_some()
            && !accepted(name)
        {
            holders.push(Holder::Driver { name: name.clone() });
        }
        if vfio == Some(VfioGroup::Open) {
            let named = naming(self.processes, &function.bdf);
            if named.is_empty() {
                holders.push(Holder::VfioGroupOpen {
                    pid: 0,
                    comm: String::new(),
                });
            }
            for (pid, comm) in named {
                holders.push(Holder::VfioGroupOpen {
                    pid: pid32(pid),
                    comm,
                });
            }
        }
        if let Some(class) = class {
            for lock in class
                .external_locks
                .iter()
                .filter(|lock| per_card(&lock.path))
            {
                let path = expand(&lock.path, &function.bdf);
                match &lock.protocol {
                    LockProtocol::Mkdir { owner_file } => {
                        if sysfs::exists(&path).await {
                            let owner = match owner_file {
                                Some(file) => {
                                    sysfs::text(&sysfs::join(&path, file)).await
                                }
                                None => None,
                            };
                            holders.push(Holder::ExternalLock { path, owner });
                        }
                    }
                    LockProtocol::Flock => {
                        for pid in
                            kernel::holders_in(self.procfs, &path, self.locks)
                                .await
                        {
                            holders.push(Holder::FileLock {
                                pid: pid32(pid),
                                path: path.clone(),
                            });
                        }
                    }
                }
            }
        }
        for block in
            self.blocks.iter().filter(|block| block.bdf == function.bdf)
        {
            holders.push(Holder::Kernel {
                device: block.device.clone(),
                user: block.user.clone(),
            });
        }
        if let Some(busy) = busy.filter(|busy| *busy > 0) {
            holders.push(Holder::Engines { busy });
        }
        holders
    }
}

/// Reports the availability of every function and annotates the graph.
///
/// With `open_probe`, a VFIO group reads open when its character device
/// answers `EBUSY`; otherwise the walk stays on `/proc` and `/sys` and a
/// group reads open when a process command line names one of its functions.
pub async fn status(
    observation: &Observation,
    classes: &[AcceleratorClass],
    leases: &[Lease],
    open_probe: bool,
    graph: &mut Graph,
) -> Status {
    let machine = observation.system.identity.machine_id.as_str();
    let procfs = sysfs::proc_root().await;
    let sys = sysfs::sys_root(&procfs).await;
    let dev = sysfs::dev_root(&procfs).await;
    let locks = kernel::locks_in(&procfs).await;
    let blocks = kernel::block_uses_in(&procfs, &sys).await;
    let vfio_bound = observation
        .pci
        .functions
        .iter()
        .any(|function| function.driver.as_deref() == Some("vfio-pci"));
    let processes = if vfio_bound {
        processes(&procfs).await
    } else {
        Vec::new()
    };
    let context = Context {
        machine,
        procfs: &procfs,
        classes,
        leases,
        locks: &locks,
        blocks: &blocks,
        processes: &processes,
        by_bdf: observation
            .pci
            .functions
            .iter()
            .map(|function| (function.bdf.as_str(), function))
            .collect(),
    };
    let mut groups: BTreeMap<u32, VfioGroup> = BTreeMap::new();
    let mut report = Status {
        machine: machine.to_string(),
        classes: BTreeMap::new(),
        functions: Vec::new(),
        machine_locks: Vec::new(),
    };
    let mut annotations = BTreeMap::new();
    for function in &observation.pci.functions {
        let info = fragment::pci_info(function);
        let class = context.classes.iter().find(|class| class.matches(&info));
        if class.is_none() && fragment::is_port(function) {
            continue;
        }
        let vfio = match function.iommu_group {
            Some(group) => match groups.get(&group) {
                Some(known) => Some(*known),
                None => {
                    let probed = match dev.as_deref() {
                        Some(dev) if open_probe => {
                            kernel::vfio_group_in(dev, group).await
                        }
                        Some(dev) => {
                            named_group(dev, observation, &processes, group).await
                        }
                        None => VfioGroup::Unknown,
                    };
                    groups.insert(group, probed);
                    Some(probed)
                }
            },
            None => None,
        };
        let pes = match class {
            Some(class) => occupancy(&sys, class, function).await,
            None => None,
        };
        let availability = match context.faults(function) {
            Some(reason) => Availability::Faulted { reason },
            None => {
                let holders = context
                    .holders(function, class, vfio, pes.map(|(_, busy)| busy))
                    .await;
                if holders.is_empty() {
                    match context.degraded(function, class) {
                        Some(reason) => Availability::Degraded { reason },
                        None => Availability::Free,
                    }
                } else {
                    Availability::Held { holders }
                }
            }
        };
        if let Some(class) = class {
            let count = report.classes.entry(class.name.clone()).or_default();
            match &availability {
                Availability::Free => count.free += 1,
                Availability::Held { .. } => count.held += 1,
                Availability::Faulted { .. } => count.faulted += 1,
                Availability::Degraded { .. } => count.degraded += 1,
            }
        }
        let vertex = id::pci(machine, &function.bdf);
        annotations.insert(
            vertex.clone(),
            (
                availability.clone(),
                class.map(|class| class.name.clone()),
                pes,
            ),
        );
        report.functions.push(FunctionStatus {
            id: vertex,
            bdf: function.bdf.clone(),
            class: class.map(|class| class.name.clone()),
            driver: function.driver.clone(),
            vfio_group: vfio,
            pes: pes.map(|(total, _)| total),
            pes_busy: pes.map(|(_, busy)| busy),
            availability,
        });
    }
    for class in classes {
        for lock in class
            .external_locks
            .iter()
            .filter(|lock| !per_card(&lock.path))
        {
            let mut state = MachineLock {
                class: class.name.clone(),
                path: lock.path.clone(),
                held: false,
                owner: None,
                pids: Vec::new(),
            };
            match &lock.protocol {
                LockProtocol::Mkdir { owner_file } => {
                    state.held = sysfs::exists(&lock.path).await;
                    if state.held
                        && let Some(file) = owner_file
                    {
                        state.owner =
                            sysfs::text(&sysfs::join(&lock.path, file)).await;
                    }
                }
                LockProtocol::Flock => {
                    state.pids =
                        kernel::holders_in(&procfs, &lock.path, &locks).await;
                    state.held = !state.pids.is_empty();
                }
            }
            report.machine_locks.push(state);
        }
    }
    for vertex in &mut graph.vertices {
        let Some((availability, class, pes)) = annotations.remove(&vertex.id)
        else {
            continue;
        };
        if let Body::PciFunction(function) = &mut vertex.body {
            function.accelerator = class;
            function.pes = pes.map(|(total, _)| total);
            function.pes_busy = pes.map(|(_, busy)| busy);
        }
        vertex.availability = Some(availability);
    }
    report
}
