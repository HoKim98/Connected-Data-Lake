//! Every constant this crate defines.

use std::time::Duration;

use crate::{Arm, Fold};

/// Every stream arm, in rotation order.
pub const ARMS: [Arm; 5] =
    [Arm::Guest, Arm::Host, Arm::Window, Arm::Pipe, Arm::Tcp];

/// Two-sided 95 % confidence: the Student-t probability of its upper bound.
pub(crate) const CONFIDENCE: f64 = 0.975;

/// CRC32C state of the empty stream, and the final inversion mask.
pub(crate) const CRC32C_MASK: u32 = 0xffff_ffff;

/// Reflected CRC32C (Castagnoli) polynomial.
pub(crate) const CRC32C_POLYNOMIAL: u32 = 0x82f6_3b78;

/// 32-bit FNV-1a offset basis.
pub(crate) const FNV32_OFFSET: u32 = 0x811c_9dc5;

/// 32-bit FNV-1a prime.
pub(crate) const FNV32_PRIME: u32 = 0x0100_0193;

/// 64-bit FNV-1a offset basis.
pub(crate) const FNV64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

/// 64-bit FNV-1a prime.
pub(crate) const FNV64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Binary name of the pipe and TCP fold tool.
pub(crate) const FOLDPIPE_BINARY: &str = "exp-foldpipe";

/// Binary name of the staging-window fold tool.
pub(crate) const FOLDWINDOW_BINARY: &str = "exp-foldwindow";

/// Every payload fold, in schedule order.
pub const FOLDS: [Fold; 2] = [Fold::Fnv, Fold::Crc32c];

/// File name of the ahead-of-time compiled guest module.
pub(crate) const GUEST_AOT: &str = "wasm_direct_example_cxl_guest.cwasm";

/// The guest manifest, relative to the repository root.
pub(crate) const GUEST_MANIFEST: &str = "examples/cxl/guest/Cargo.toml";

/// File name of the guest WebAssembly module.
pub(crate) const GUEST_MODULE: &str = "wasm_direct_example_cxl_guest.wasm";

/// Target triple of the guest WebAssembly module.
pub(crate) const GUEST_TARGET: &str = "wasm32-unknown-unknown";

/// Coefficients of the Lanczos approximation of the log-gamma function.
pub(crate) const LANCZOS_COEFFICIENTS: [f64; 9] = [
    0.999_999_999_999_809_9,
    676.520_368_121_885_1,
    -1_259.139_216_722_402_8,
    771.323_428_777_653_1,
    -176.615_029_162_140_6,
    12.507_343_278_686_905,
    -0.138_571_095_265_720_12,
    9.984_369_578_019_572e-6,
    1.505_632_735_149_311_6e-7,
];

/// The experiment runner manifest, relative to the repository root.
pub const MANIFEST: &str = "examples/cxl-experiments/runner/Cargo.toml";

/// Interval between two looks at the running peers of an arm.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Bytes of one read of a folded stream, and of one generated input block.
pub(crate) const READ_BYTES: usize = 1 << 20;

/// Binary name of the shared-region runner.
pub(crate) const RUNNER_BINARY: &str = "cxl-guest-runner";

/// The shared-region runner manifest, relative to the repository root.
pub(crate) const RUNNER_MANIFEST: &str = "examples/cxl/runner/Cargo.toml";

/// Spins a staging-window peer waits through before it reports a stalled
/// peer.
pub const SPIN_CAP: u64 = 2_000_000_000;

/// SplitMix64 state increment (the golden ratio of 2^64).
pub(crate) const SPLITMIX_INCREMENT: u64 = 0x9e37_79b9_7f4a_7c15;

/// First SplitMix64 output multiplier.
pub(crate) const SPLITMIX_MIX_FIRST: u64 = 0xbf58_476d_1ce4_e5b9;

/// Second SplitMix64 output multiplier.
pub(crate) const SPLITMIX_MIX_SECOND: u64 = 0x94d0_49bb_1331_11eb;

/// Header of every summary file: one row per cell, fold and arm.
pub const SUMMARY_HEADER: &str = "cell,fold,arm,trials,completed,mean_s,median_s,guest_ratio,guest_ratio_low,guest_ratio_high";

/// Header of every trial file: one row per arm run.
pub const TRIAL_HEADER: &str = "cell,block,fold,rotation,position,arm,warmup,stream_bytes,status,elapsed_ns";

/// Constants of the auxiliary campaign.
pub mod auxiliary {
    use crate::Arm;

    /// The ePipe arms the profile and futex phases run.
    pub const EPIPE_ARMS: [Arm; 2] = [Arm::Guest, Arm::Host];

    /// The peers of an ePipe arm.
    pub const EPIPE_ROLES: [&str; 2] = ["producer", "consumer"];

    /// Header of the futex file: one row per traced arm run.
    pub const FUTEX_HEADER: &str =
        "block,fold,arm,status,elapsed_ns,futex_calls,futex_errors";

    /// Header of the profile file: one row per peer of an arm run.
    pub const PROFILE_HEADER: &str = "stream_bytes,block,fold,arm,role,status,elapsed_ns,max_rss_kib,user_s,system_s";

    /// Header of the profile slope file: one row per fold, arm and peer.
    pub const SLOPE_HEADER: &str = "fold,arm,role,points,rss_kib_per_mib";

    /// Name of the peer the futex phase traces.
    pub const TRACED_ROLE: &str = "consumer";
}

/// Constants of the capability campaign.
pub mod capability {
    /// Header of the case file: one row per case.
    pub const CASE_HEADER: &str = "case,status,elapsed_ns,record";

    /// Marker of the record line the runner logs on a turned-away graph.
    pub const RECORD_MARKER: &str = "EPIPE_REJECTION";
}
