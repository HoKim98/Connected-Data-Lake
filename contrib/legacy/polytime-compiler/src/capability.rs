extern crate alloc;

mod analyzer;
mod cfg;
mod clock;
pub(crate) mod facts;
mod model;
mod proof;
mod rejection;
mod scope;
pub(crate) mod validate;

use self::rejection::RejectionCollector;
pub use self::{
    analyzer::FunctionAnalyzer,
    cfg::FunctionCfg,
    clock::{AnalysisHints, InstructionClass, MachineClockHint},
    facts::native_abi_admits,
    model::{Capability, Rejection, RejectionReason},
    proof::{
        ArchitectureEligibility, ArchitectureMarker, CapabilityMarker,
        CapabilityReport, Verified, VerifiedScope, arch, marker,
    },
    scope::{ScopeKind, ScopeReport},
};
pub(crate) use self::{
    cfg::natural_loop_members,
    validate::{
        module_call_types as validate_module_call_types,
        store_types as validate_store_types,
        syscall_types as validate_syscall_types,
    },
};
#[cfg(test)]
mod tests;
