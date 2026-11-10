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

/// The C library command that reads the file status flags.
pub const F_GETFL: i32 = 3;

/// The C library command that reads the pipe capacity.
#[cfg(target_os = "linux")]
pub const F_GETPIPE_SZ: i32 = 1032;

/// The C library command that sets the descriptor flags.
pub(crate) const F_SETFD: i32 = 2;

/// The C library command that sets the pipe capacity.
#[cfg(target_os = "linux")]
pub const F_SETPIPE_SZ: i32 = 1031;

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

/// The C library answer of a failed mapping.
pub const MAP_FAILED: *mut ::libc::c_void =
    ::core::ptr::without_provenance_mut(usize::MAX);

/// The C library flag of a private mapping.
pub const MAP_PRIVATE: i32 = 2;

/// The C library flag of a shared mapping.
pub const MAP_SHARED: i32 = 1;

/// The C library mask of the file access mode.
pub const O_ACCMODE: i32 = 3;

/// The C library access mode of a write-only descriptor.
pub const O_WRONLY: i32 = 1;

/// Interval between two looks at the running peers of an arm.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// The C library protection of readable pages.
pub const PROT_READ: i32 = 1;

/// The C library protection of writable pages.
pub const PROT_WRITE: i32 = 2;

/// Bytes of one read of a folded stream, and of one generated input block.
pub(crate) const READ_BYTES: usize = 1 << 20;

/// Binary name of the shared-region runner.
pub(crate) const RUNNER_BINARY: &str = "cxl-guest-runner";

/// The shared-region runner manifest, relative to the repository root.
pub(crate) const RUNNER_MANIFEST: &str = "examples/cxl/runner/Cargo.toml";

/// The C library number of the kill signal.
pub(crate) const SIGKILL: i32 = 9;

/// The C library level of socket options.
pub const SOL_SOCKET: i32 = cfg_select! {
    target_os = "macos" => 0xffff,
    _ => 1,
};

/// The C library option of the socket receive buffer size.
pub const SO_RCVBUF: i32 = cfg_select! {
    target_os = "macos" => 4098,
    _ => 8,
};

/// The C library option of the socket send buffer size.
pub const SO_SNDBUF: i32 = cfg_select! {
    target_os = "macos" => 4097,
    _ => 7,
};

/// Spins a staging-window peer waits through before it reports a stalled
/// peer.
pub const SPIN_CAP: u64 = 2_000_000_000;

/// SplitMix64 state increment (the golden ratio of 2^64).
pub(crate) const SPLITMIX_INCREMENT: u64 = 0x9e37_79b9_7f4a_7c15;

/// First SplitMix64 output multiplier.
pub(crate) const SPLITMIX_MIX_FIRST: u64 = 0xbf58_476d_1ce4_e5b9;

/// Second SplitMix64 output multiplier.
pub(crate) const SPLITMIX_MIX_SECOND: u64 = 0x94d0_49bb_1331_11eb;

/// The C library descriptor of the standard error stream.
pub(crate) const STDERR_FILENO: i32 = 2;

/// Header of every summary file: one row per cell, fold and arm.
pub const SUMMARY_HEADER: &str = "cell,fold,arm,trials,completed,mean_s,median_s,guest_ratio,guest_ratio_low,guest_ratio_high";

/// Header of every trial file: one row per arm run.
pub const TRIAL_HEADER: &str = "cell,block,fold,rotation,position,arm,warmup,stream_bytes,status,elapsed_ns";

/// The C library name of the page size system value.
pub const _SC_PAGESIZE: i32 = cfg_select! {
    target_os = "macos" => 29,
    _ => 30,
};

const _: () = const {
    assert!(F_GETFL == ::libc::F_GETFL);
    assert!(F_SETFD == ::libc::F_SETFD);
    assert!(
        unsafe {
            ::core::mem::transmute::<*mut ::libc::c_void, usize>(MAP_FAILED)
        } == unsafe {
            ::core::mem::transmute::<*mut ::libc::c_void, usize>(
                ::libc::MAP_FAILED,
            )
        }
    );
    assert!(MAP_PRIVATE == ::libc::MAP_PRIVATE);
    assert!(MAP_SHARED == ::libc::MAP_SHARED);
    assert!(O_ACCMODE == ::libc::O_ACCMODE);
    assert!(O_WRONLY == ::libc::O_WRONLY);
    assert!(PROT_READ == ::libc::PROT_READ);
    assert!(PROT_WRITE == ::libc::PROT_WRITE);
    assert!(SIGKILL == ::libc::SIGKILL);
    assert!(SOL_SOCKET == ::libc::SOL_SOCKET);
    assert!(SO_RCVBUF == ::libc::SO_RCVBUF);
    assert!(SO_SNDBUF == ::libc::SO_SNDBUF);
    assert!(STDERR_FILENO == ::libc::STDERR_FILENO);
    assert!(_SC_PAGESIZE == ::libc::_SC_PAGESIZE);
};

#[cfg(target_os = "linux")]
const _: () = const {
    assert!(F_GETPIPE_SZ == ::libc::F_GETPIPE_SZ);
    assert!(F_SETPIPE_SZ == ::libc::F_SETPIPE_SZ);
};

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
