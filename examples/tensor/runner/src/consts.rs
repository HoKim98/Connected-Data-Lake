//! Every constant this crate defines.

use crate::place::Machine;

/// The directory receiving the guest artifact by default.
pub(crate) const DEFAULT_ARTIFACTS: &str = "target/tensor/artifacts";

/// The machine crates a deployment makes available by default: every one
/// this runner links, the accelerators first and the host lane last, so the
/// host takes the records no other machine fits.
pub(crate) const DEFAULT_AVAILABLE: [Machine; 13] = [
    Machine::Npu,
    Machine::Cuda,
    Machine::Gpu,
    Machine::Dpu,
    Machine::Linux,
    Machine::Ebpf,
    Machine::Ubpf,
    Machine::Verilog,
    Machine::Shader,
    Machine::Wasm,
    Machine::Polyasm,
    Machine::Qemu,
    Machine::Host,
];

/// The Cargo program every build runs by default.
pub(crate) const DEFAULT_CARGO: &str = "cargo";

/// The Cargo target directory of the guest build by default.
pub(crate) const DEFAULT_GUEST_BUILD: &str = "target/tensor/guest";

/// How long criterion measures one work for by default.
pub(crate) const DEFAULT_MEASUREMENT_TIME: &str = "1s";

/// The PEs each RNGD device stage spans by default.
pub(crate) const DEFAULT_NPU_PES: u32 = 1;

/// The wasm-direct-fs root the RNGD stage files go to by default.
pub(crate) const DEFAULT_NPU_STORE: &str = "target/tensor/npu";

/// The file receiving the benchmarker's report by default.
pub(crate) const DEFAULT_OUTPUT: &str = "/dev/stdout";

/// The directory receiving the criterion records by default.
pub(crate) const DEFAULT_RECORDS: &str = "target/tensor/criterion";

/// Samples criterion collects for every work by default.
pub(crate) const DEFAULT_SAMPLE_SIZE: usize = 10;

/// The Cargo target directory of `wasm-direct` by default.
pub(crate) const DEFAULT_TARGET_DIR: &str = "target";

/// The toolchain providing the PolyASM targets by default.
pub(crate) const DEFAULT_TOOLCHAIN: &str = "polyasm-stage1-llvm";

/// How long criterion warms one work up for by default.
pub(crate) const DEFAULT_WARMUP_TIME: &str = "1s";

/// The most entries of one record the RNGD warm-up hands the card's machine
/// per stepped work by default.
pub(crate) const DEFAULT_WARM_ENTRIES: usize = 4;

/// The eDMA kind `wasm-direct` runs the guest's host operations on.
pub(crate) const EDMA_KIND: &str = "blocking";

/// The guest package.
pub(crate) const GUEST_PACKAGE: &str = "wasm-direct-example-tensor-guest";

/// The file stem of the guest artifact.
pub(crate) const GUEST_STEM: &str = "wasm_direct_example_tensor_guest";

/// The guest features of a native build.
pub(crate) const HOST_FEATURES: &str = "works,unwind";

/// The guest features of a PolyASM build.
pub(crate) const POLYASM_FEATURES: &str = "works";

/// The directory of the stage sets under the RNGD store, one subdirectory
/// per record.
pub(crate) const NPU_DIRECTORY: &str = "tensor";

/// The file extension of a PolyASM container.
pub(crate) const POLYASM_EXTENSION: &str = "poly";

/// The Cargo profile of the guest build.
pub(crate) const PROFILE: &str = "release";

/// The `wasm-direct` features of the measurement: the benchmarker and the
/// PolyASM lanes.
pub(crate) const WASM_DIRECT_FEATURES: &str =
    "bench,dylib-polytime,runtime-jit";

/// The manifest of `wasm-direct`, from the repository root.
pub(crate) const WASM_DIRECT_MANIFEST: &str = "crates/wasm-direct/Cargo.toml";
