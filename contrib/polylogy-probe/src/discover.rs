//! One read-only observation of this machine: PCI, NUMA, memory, network,
//! modules and the drivers they serve.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    vec::Vec,
};

use serde::{Deserialize, Serialize};
use wasm_direct_core::result::Result;

use crate::{
    kernel::{self, Module},
    net::{self, Network},
    pci::{self, Pci},
    sysfs,
    system::{self, System},
};

const MODULES: &str = "/sys/module";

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
async fn driver_modules(pci: &Pci, modules: &[Module]) -> BTreeMap<String, String> {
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
        if let Some(module) = modules.iter().find(|module| module.name == spelled) {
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
        let dir = sysfs::join(&sysfs::join(MODULES, module), "drivers");
        for entry in sysfs::names(&dir).await {
            let Some(driver) = entry.strip_prefix("pci:") else { continue };
            if pending.remove(driver) {
                out.insert(driver.to_string(), module.to_string());
            }
        }
    }
    out
}

/// Observes this machine.
pub async fn observe() -> Result<Observation> {
    let system = system::discover().await;
    let pci = pci::discover().await?;
    let network = net::discover().await;
    let modules = kernel::modules().await;
    let driver_modules = driver_modules(&pci, &modules).await;
    let mut module_parameters = BTreeMap::new();
    for module in driver_modules.values() {
        let dir = sysfs::join(&sysfs::join(MODULES, module), "parameters");
        module_parameters.insert(module.clone(), sysfs::names(&dir).await);
    }
    Ok(Observation {
        arch: sysfs::text("/proc/sys/kernel/arch").await,
        system,
        pci,
        network,
        modules,
        module_parameters,
        driver_modules,
    })
}
