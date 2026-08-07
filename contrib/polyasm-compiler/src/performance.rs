//! FERIVer comparison primitives for compiler graph verification.

mod architecture;
mod canonical;
mod feriver;
mod throughput;

pub use self::{
    architecture::{
        FERIVER_ARCHITECTURE, POLYASM_VERIFICATION_ARCHITECTURE,
        VerificationArchitecture,
    },
    canonical::{
        CanonicalGraph, CanonicalTarget, CanonicalVerification, MismatchPolicy,
        canonical_state_word,
    },
    feriver::{FERIVER_SCENARIOS, FeriverErrorRate, FeriverWorkload},
    throughput::{
        FERIVER_PEAK_INSTRUCTIONS_PER_SECOND, VerificationThroughput,
    },
};
