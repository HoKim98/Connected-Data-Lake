//! The grant of a card from the availability polylogy observes.
//!
//! polylogy walks this machine and answers the availability of each function
//! of the RNGD class: the session takes the first function that answers free
//! and opens it by the number of its management device, whose `busname`
//! record names the function.

use ::alloc::{format, string::String, vec, vec::Vec};
use ::std::{fs, thread};

use ::polylogy_graph::{AcceleratorClass, Availability, ModuleSpec};
use ::polylogy_probe::{discover, fragment, status};
use ::polytime_core::Result;
use ::wasm_direct_core::error::{bail, error};

use crate::consts::{
    CLASS_DEVICES, CLASS_FUNCTION, CLASS_HEALTH, CLASS_MANAGEMENT,
    CLASS_MODULE, CLASS_NAME, CLASS_OCCUPANCY, CLASS_VENDOR, CLUSTER_MASK,
};

/// Answers the number of the management device of the first card of the
/// RNGD class polylogy observes free on this machine, or `None` where the
/// machine holds zero management devices of the class.
pub(super) fn grant() -> Result<Option<u32>> {
    let directory = format!("/sys/class/{CLASS_MANAGEMENT}");
    if !fs::exists(&directory)? {
        return Ok(None);
    }
    let walk = thread::spawn(|| ::wasm_direct_core::try_block_on(self::free()));
    let free = walk.join().map_err(|_| error!(Other, "the walk stops"))??;
    for entry in fs::read_dir(&directory)?.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let chip = name.strip_prefix("rngd!npu").and_then(|rest| {
            rest.strip_suffix("mgmt").and_then(|chip| chip.parse().ok())
        });
        let function = fs::read_to_string(entry.path().join(CLASS_FUNCTION));
        let function = function.unwrap_or_default();
        if let Some(chip) =
            chip.filter(|_| free.contains(&function.trim().into()))
        {
            return Ok(Some(chip));
        }
    }
    bail!(
        NotFound,
        "polylogy observes zero free {CLASS_NAME} functions"
    )
}

/// Answers the PCI address of every function of the RNGD class this machine
/// holds free.
async fn free() -> Result<Vec<String>> {
    let observation = discover::observe().await?;
    let mut graph = fragment::build(&observation);
    let classes = [self::class()];
    let status = status::status(&observation, &classes, &[], false, &mut graph);
    let functions = status.await.functions.into_iter().filter(|function| {
        function.class.as_deref() == Some(CLASS_NAME)
            && function.availability == Availability::Free
    });
    Ok(functions.map(|function| function.bdf).collect())
}

/// Answers the accelerator class of the RNGD card, whose cards the own
/// driver serves.
fn class() -> AcceleratorClass {
    let [health, healthy] = CLASS_HEALTH;
    AcceleratorClass {
        name: CLASS_NAME.into(),
        vendor: CLASS_VENDOR,
        devices: vec![CLASS_DEVICES[0]],
        cluster_width: CLUSTER_MASK.count_ones(),
        occupancy: Some(CLASS_OCCUPANCY.into()),
        management_class: Some(CLASS_MANAGEMENT.into()),
        management_function: Some(CLASS_FUNCTION.into()),
        health_attribute: Some(health.into()),
        healthy: Some(healthy.into()),
        module: Some(ModuleSpec {
            name: CLASS_MODULE.into(),
            ..ModuleSpec::default()
        }),
        ..AcceleratorClass::default()
    }
}
