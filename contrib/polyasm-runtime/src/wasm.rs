extern crate alloc;

#[cfg(test)]
mod affinity;
mod artifact;
mod decode;
mod execute;
mod model;
mod protection;
mod static_memory;
#[cfg(test)]
mod tests;

pub(crate) use self::artifact::value_type;
#[cfg(test)]
use self::static_memory::{derive_static_memory, protection_plan};
pub use self::{
    artifact::WasmArtifact,
    protection::{
        WasmExecutionProfile, WasmMemoryProtection, WasmProtectionPlan,
    },
};
