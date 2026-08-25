//! FERIVer-compatible RV32I ISS/RTL co-verification.

pub mod affinity;
mod architecture;
mod feriver;
mod throughput;

pub use self::{
    architecture::{
        FERIVER_ARCHITECTURE, POLYASM_VERIFICATION_ARCHITECTURE,
        VerificationArchitecture,
    },
    feriver::{
        CHECKPOINT_CAPACITY, DualModelVerifier, FERIVER_SCENARIOS,
        FeriverErrorRate, FeriverProgram, FeriverWorkload, MismatchPolicy,
        RV32_MEMORY_BYTES, RV32_REGISTER_COUNT, RV32_STATE_WORDS,
        Rv32Checkpoint, Rv32Difference, Rv32State, Rv32Verification,
    },
    throughput::{
        FERIVER_PEAK_INSTRUCTIONS_PER_SECOND, VerificationCampaign,
        VerificationThroughput,
    },
};
