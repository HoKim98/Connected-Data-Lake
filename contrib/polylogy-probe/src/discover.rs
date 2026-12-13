//! One read-only observation of this machine: PCI, NUMA, memory, network,
//! modules and the drivers they serve; and the reach past it: the switches
//! an SNMP crawl finds, the Kubernetes clusters the config names and the
//! network paths to them.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    vec::Vec,
};

use polylogy_graph::Graph;
use serde::{Deserialize, Serialize};
use wasm_direct_core::result::Result;

use crate::{
    consts::discover::MODULES,
    fragment,
    kernel::{self, Module},
    kube::{self, Reading},
    net::{self, Network},
    pci::{self, Pci},
    route::{self, Trace},
    sysfs,
    system::{self, System},
    tool::Tools,
};

/// Everything one walk observes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// `/proc/sys/kernel/arch`.
    pub arch: Option<String>,
    pub system: System,
    pub pci: Pci,
    pub network: Network,
    pub modules: Vec<Module>,
    /// Parameter names of every module serving a PCI driver.
    pub module_parameters: BTreeMap<String, Vec<String>>,
    /// The module each bound PCI driver belongs to.
    pub driver_modules: BTreeMap<String, String>,
}

/// Maps every bound driver to the module that registers it.
///
/// A module lists the drivers it registers under `drivers/` as
/// `<bus>:<driver>`; the walk asks the module whose name the driver spells
/// first and the remaining modules after it.
async fn driver_modules(
    module_dir: &str,
    pci: &Pci,
    modules: &[Module],
) -> BTreeMap<String, String> {
    let drivers: BTreeSet<&str> = pci
        .functions
        .iter()
        .filter_map(|function| function.driver.as_deref())
        .collect();
    let mut out = BTreeMap::new();
    let mut pending: BTreeSet<&str> = drivers.clone();
    let mut order: Vec<&str> = Vec::new();
    for driver in &drivers {
        let spelled = driver.replace('-', "_");
        if let Some(module) =
            modules.iter().find(|module| module.name == spelled)
        {
            order.push(module.name.as_str());
        }
    }
    for module in modules {
        if !order.contains(&module.name.as_str()) {
            order.push(module.name.as_str());
        }
    }
    for module in order {
        if pending.is_empty() {
            break;
        }
        let dir = sysfs::join(&sysfs::join(module_dir, module), "drivers");
        for entry in sysfs::names(&dir).await {
            let Some(driver) = entry.strip_prefix("pci:") else {
                continue;
            };
            if pending.remove(driver) {
                out.insert(driver.to_string(), module.to_string());
            }
        }
    }
    out
}

/// Observes this machine.
pub async fn observe() -> Result<Observation> {
    let procfs = sysfs::proc_root().await;
    let sys = sysfs::sys_root(&procfs).await;
    let module_dir = sysfs::join(&sys, MODULES);
    let system = system::discover_in(&procfs, &sys).await;
    let pci = pci::discover_in(&sys).await?;
    let network = net::discover_in(&procfs, &sys).await;
    let modules = kernel::modules_in(&procfs).await;
    let driver_modules = driver_modules(&module_dir, &pci, &modules).await;
    let mut module_parameters = BTreeMap::new();
    for module in driver_modules.values() {
        let dir = sysfs::join(&sysfs::join(&module_dir, module), "parameters");
        module_parameters.insert(module.clone(), sysfs::names(&dir).await);
    }
    Ok(Observation {
        arch: sysfs::proc_text(&sysfs::join(&procfs, "sys/kernel/arch")).await,
        system,
        pci,
        network,
        modules,
        module_parameters,
        driver_modules,
    })
}

/// What a discovery adds to the walk of this machine; each part present
/// joins it.
#[derive(Clone, Debug)]
pub struct Reach {
    pub tools: Tools,
    pub kubernetes: Option<kube::Config>,
    pub paths: Option<route::Config>,
    #[cfg(feature = "snmp")]
    pub network: Option<crate::snmp::crawl::Config>,
}

/// What the parts past the walk answer besides the graph.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub clusters: Vec<Reading>,
    pub traces: Vec<Trace>,
}

/// The fragment of this machine joined with every part of the reach: the
/// SNMP crawl, the Kubernetes clusters and the paths to them, the egress
/// interfaces tied to the switch ports that learned them and every route
/// hop the physical walk confirms drawn solid.
pub async fn reach(
    observation: &Observation,
    reach: &Reach,
) -> (Graph, Report) {
    let machine = observation.system.identity.machine_id.as_str();
    let mut graph = fragment::build(observation);
    let mut report = Report::default();
    #[cfg(feature = "snmp")]
    if let Some(config) = &reach.network {
        let crawl =
            crate::snmp::crawl::crawl(config, &observation.network).await;
        graph.merge(crate::snmp::join::build(
            &crawl,
            machine,
            &observation.network,
        ));
    }
    if let Some(config) = &reach.kubernetes {
        let (clusters, readings) = kube::read(config, &reach.tools).await;
        graph.merge(clusters);
        report.clusters = readings;
    }
    if let Some(config) = &reach.paths {
        let (paths, traces, devices) = route::trace(
            config,
            &reach.tools,
            machine,
            &observation.network,
            &report.clusters,
            &graph,
        )
        .await;
        graph.merge(paths);
        route::tie(&mut graph, machine, &observation.network, &devices);
        report.traces = traces;
    }
    graph.confirm_routes();
    graph.normalize();
    (graph, report)
}
