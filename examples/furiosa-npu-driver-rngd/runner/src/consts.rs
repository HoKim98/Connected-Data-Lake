//! Every constant this crate defines.

/// The repository this example sits in, as the build recorded it.
pub(crate) const REPOSITORY: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../../..");

pub(crate) mod experiment {
    /// The accelerator class polylogy keeps on file for the cards.
    pub(crate) const CLASS: &str = "furiosa.ai/rngd";

    /// The class description on the node that a run's lease writes to
    /// polylogy's state when polylogy keeps no class of that name (its state
    /// starts empty on every node boot).
    pub(crate) const CLASS_FILE: &str = "/data/npu-runner/rngd-class.json";

    /// The rustup toolchain of the current PolyASM lane, which builds the
    /// wasm-direct-fs works image a gateway run stages its root with.
    pub(crate) const FS_WORKS_LANE: &str = "polyasm-stage1-llvm";

    /// The codegen backend of the current PolyASM lane, which the works
    /// image's target compiles through.
    pub(crate) const FS_WORKS_BACKEND: &str = "llvm";

    /// The PolyASM target of the works image.
    pub(crate) const FS_WORKS_TARGET: &str = "polyasm64-unknown-unknown";

    /// The gateway's cargo features: `tracing` writes the gateway's events
    /// to its log, where the plan subcommand, the stage profile slots and
    /// the per-stage timing read them.
    pub(crate) const GATEWAY_FEATURES: &str =
        "npu,bench-http,runtime-jit,tracing";

    /// The lags of the Bartlett floor on the variance of a mean of serial
    /// times.
    pub(crate) const LAGS: usize = 5;

    /// The milliseconds a polylogy lease lives between renewals.
    pub(crate) const LEASE_TTL_MS: u64 = 600_000;

    /// The node's hardware lock: a directory whose `owner` file names its
    /// holder. A run over the cards `--available` names holds the lock of
    /// that card set, this path with `.` and the card numbers joined by `-`.
    pub(crate) const LOCK: &str = "/mnt/build/npu-hw.lock";

    /// The two-sided 95% quantile of the standard normal distribution, the
    /// leading term of the t quantile expansion.
    pub(crate) const NORMAL_95: f64 = 1.959_963_984_540_054;

    /// The holder name the hardware lock and the lease carry.
    pub(crate) const OWNER: &str = "npu-runner";

    /// The seconds between two looks at a lock or a running VM.
    pub(crate) const POLL_SECONDS: u64 = 10;

    /// The polylogy runtime (`wasm-direct-npu`) and control image
    /// (`polylogy_control.poly`) on the node.
    pub(crate) const POLYLOGY: &str = "/data/npu-runner/polylogy-r2";

    /// The port every arm's server listens on inside the VM.
    pub(crate) const PORT: u16 = 8000;

    /// Nanoseconds per tick of the PE counter the profile slots sum
    /// (25 MHz).
    pub(crate) const TICK_NS: u64 = 40;

    /// The VM memory in GiB a serve takes beyond the bytes it holds
    /// resident.
    pub(crate) const VM_BASE_GIB: u64 = 32;

    /// The node memory in GiB the host keeps beside its VMs (the runner,
    /// QEMU and the 9p servers): the node's VM share is its available memory
    /// less this reserve, about 112 GiB, four VMs of 28 GiB side by side.
    pub(crate) const VM_HOST_RESERVE_GIB: u64 = 6;

    /// The VM memory in GiB the gateway (goal 3) takes beyond the bytes it
    /// holds resident: the GPT-OSS-20B gateway peaks at 16.9 GB in its
    /// 28 GiB VM, one card's share of the node.
    pub(crate) const GATEWAY_BASE_GIB: u64 = 15;
}

pub(crate) mod inspect {
    /// The characters of one value the tree prints.
    pub(crate) const SHOWN_CHARACTERS: usize = 120;

    /// The leading elements of an array the tree prints.
    pub(crate) const SHOWN_ELEMENTS: usize = 5;
}

pub(crate) mod kbuild {
    /// The module name kbuild builds and the guest loads.
    pub(crate) const MODULE: &str = "furiosa_rngd";
}

pub(crate) mod shim {
    /// The archive cargo writes for the freestanding half.
    pub(crate) const ARCHIVE: &str =
        "libwasm_direct_example_furiosa_npu_driver_rngd_guest.a";

    /// The package of the freestanding half.
    pub(crate) const PACKAGE: &str =
        "wasm-direct-example-furiosa-npu-driver-rngd-guest";

    /// The target the freestanding half builds for.
    pub(crate) const TARGET: &str = "x86_64-unknown-none";
}

pub(crate) mod toolchain {
    /// The packages that carry the kernel Rust tree and the kernel's
    /// compiler.
    pub(crate) const PACKAGES: [&str; 3] =
        ["rustc-1.91", "libstd-rust-1.91", "libstd-rust-1.91-dev"];
}

pub(crate) mod vm {
    /// The marker that opens one command's output.
    pub(crate) const COMMAND_BEGIN: &str = "GUEST_COMMAND_BEGIN";

    /// The marker that closes one command's output and carries its status.
    pub(crate) const COMMAND_END: &str = "GUEST_COMMAND_END";

    /// The marker the guest prints once its work is finished.
    pub(crate) const COMPLETE: &str = "GUEST_RUN_COMPLETE";

    /// The marker the guest prints when the module loads.
    pub(crate) const LOADED: &str = "MODULE_LOADED";

    /// The file the token travels in, which `init` reads and then removes.
    pub(crate) const TOKEN_FILE: &str = "run.token";

    /// The seconds the guest watches the module list after it asks for the
    /// unload.
    pub(crate) const UNLOAD_SECONDS: u64 = 20;

    /// The marker the guest prints when the module unloads.
    pub(crate) const UNLOADED: &str = "MODULE_UNLOADED";
}
