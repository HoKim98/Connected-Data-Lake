//! The target a compile lowers for. A runtime that holds a device installs
//! the [`Target`] its record and class describe before it compiles; a
//! compile with none installed lowers for the RNGD description the
//! architecture module publishes, the same description the class carries.

use std::sync::{Arc, RwLock};

use crate::target::{FirmwareTable, Target};

static INSTALLED: RwLock<Option<Arc<Target>>> = RwLock::new(None);

/// Makes `target` the target of every compile from here on.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub(crate) fn install(target: Target) {
    if let Ok(mut slot) = INSTALLED.write() {
        *slot = Some(Arc::new(target));
    }
}

/// The installed target, else the RNGD architecture description.
pub(crate) fn current() -> Arc<Target> {
    if let Some(target) = INSTALLED.read().ok().and_then(|slot| slot.clone()) {
        return target;
    }
    Arc::new(crate::arch::furiosa::rngd::target())
}

/// Firmware call cells of the current target.
pub(crate) fn firmware() -> Result<FirmwareTable, String> {
    let target = current();
    target.firmware.clone().ok_or_else(|| {
        format!("target {} names no firmware cells", target.key())
    })
}
