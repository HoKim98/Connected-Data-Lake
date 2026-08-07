extern crate alloc;

mod analyzer;
mod cfg;
mod clock;
pub(crate) mod facts;
mod model;
mod proof;
mod rejection;
pub(crate) mod validate;

use self::rejection::RejectionCollector;
pub(crate) use self::validate::{
    module_call_types as validate_module_call_types,
    store_types as validate_store_types,
    syscall_types as validate_syscall_types,
};
pub use self::{
    analyzer::FunctionAnalyzer,
    cfg::FunctionCfg,
    clock::{AnalysisHints, InstructionClass, MachineClockHint},
    model::{Capability, Rejection, RejectionReason},
    proof::{
        Always, ArchitectureEligibility, ArchitectureMarker, CapabilityMarker,
        CapabilityReport, Verified, arch, marker,
    },
};
use crate::graph::{Function, Instruction};

#[derive(Copy, Clone)]
pub(crate) enum PortableBackend {
    Native,
    Rust,
    Wasm,
}

pub(crate) fn supports_portable_instruction(
    function: &Function,
    instruction: &Instruction,
    backend: PortableBackend,
) -> bool {
    let backend = match backend {
        PortableBackend::Native => facts::BACKEND_NATIVE,
        PortableBackend::Rust => facts::BACKEND_RUST,
        PortableBackend::Wasm => facts::BACKEND_WASM,
    };
    facts::InstructionFacts::new(function, instruction).supports(backend)
}

#[cfg(test)]
mod tests;
