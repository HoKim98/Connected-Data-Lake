//! Every constant this crate defines.

use std::time::Duration;

use crate::lane::Lane;

/// The guest package every lane measures.
pub(crate) const PACKAGE: &str = "wasm-direct-example-polyasm-bench-guest";

/// Where every build tree, artifact and record of a run stands.
pub(crate) const BUILD_ROOT: &str = "target/polyasm-bench";

/// The scenario lists a run measures, comma-separated.
pub(crate) const SCENARIOS: &str = "examples/polyasm-bench/scenarios/original.txt,\
                                    examples/polyasm-bench/scenarios/academic.txt";

/// The lanes a run measures by default.
pub(crate) const LANES: [Lane; 3] =
    [Lane::Native, Lane::Wasmtime, Lane::PolytimeAot];

/// The lanes a PolyASM lane's means are divided by in a report.
pub(crate) const BASELINES: [Lane; 2] = [Lane::Native, Lane::Wasmtime];

/// The cargo profile the benchmarker and the guest are built under.
pub(crate) const PROFILE: &str = "release";

/// The cargo every build runs: the toolchain proxy, which takes
/// `+TOOLCHAIN`.
pub(crate) const CARGO: &str = "cargo";

/// The benchmarker package and binary.
pub(crate) const BENCHMARKER: &str = "wasm-direct";

/// The benchmarker features a run is taken with.
pub(crate) const BENCHMARKER_FEATURES: &str = "bench,dylib-polytime,\
                                               dylib-wasm-wasmtime,\
                                               runtime-interpreter,runtime-jit";

/// The eDMA kind every measured process runs its host operations on.
pub(crate) const EDMA_KIND: &str = "blocking";

/// The package that holds the PolyASM LLVM emitter.
pub(crate) const EMITTER_PACKAGE: &str = "polytime-frontend-llvm";

/// The PolyASM LLVM emitter binary.
pub(crate) const EMITTER: &str = "polyasm-llvm-emit";

/// The features the emitter binary is built with.
pub(crate) const EMITTER_FEATURES: &str = "std,tracing";

/// The cargo configuration key the toolchain's rustc reads the emitter from.
pub(crate) const EMITTER_KEY: &str = "env.POLYASM_LLVM_EMITTER";

/// The target the Wasmtime lane's guest is built for.
pub(crate) const WASM_TARGET: &str = "wasm32-unknown-unknown";

/// The guest features the native lane builds with.
pub(crate) const NATIVE_FEATURES: &str = "unwind";

/// The target the PolyASM lanes' guest is built for.
pub(crate) const POLYASM_TARGET: &str = "polyasm32-unknown-unknown";

/// The toolchain that carries the PolyASM target.
pub(crate) const POLYASM_TOOLCHAIN: &str = "polyasm-stage1-llvm";

/// The codegen backend the PolyASM guest is lowered by.
pub(crate) const POLYASM_BACKEND: &str = "llvm";

/// The bytes of one payload block.
pub(crate) const BLOCK: u64 = 4_096;

/// The payload blocks a run writes.
pub(crate) const BLOCKS: u64 = 64;

/// The file a payload is read from by default.
pub(crate) const RANDOM: &str = "/dev/urandom";

/// The samples criterion collects for every work.
pub(crate) const SAMPLE_SIZE: usize = 10;

/// How long criterion warms one work up for.
pub(crate) const WARMUP_TIME: &str = "1s";

/// How long criterion measures one work for.
pub(crate) const MEASUREMENT_TIME: &str = "1s";

/// The confidence level of every reported interval.
pub(crate) const CONFIDENCE_LEVEL: &str = "0.95";

/// How long one build is given, in seconds.
pub(crate) const BUILD_TIMEOUT: u64 = 1_800;

/// How long one measured lane is given, in seconds.
pub(crate) const BENCH_TIMEOUT: u64 = 3_600;

/// How often a running child is asked whether it has finished.
pub(crate) const POLL: Duration = Duration::from_millis(50);

/// How long a child is given to leave after it is asked to.
pub(crate) const GRACE: Duration = Duration::from_secs(30);

/// The exit status a child stopped by a signal reports, before the signal
/// number.
pub(crate) const SIGNALED: i32 = 128;

/// The build tree of the benchmarker and the emitter, under the build root.
pub(crate) const HOST_DIR: &str = "host";

/// The build trees of the guest, one per artifact kind, under the build root.
pub(crate) const GUEST_DIR: &str = "guest";

/// The artifacts every lane reads, under the build root.
pub(crate) const ARTIFACTS_DIR: &str = "artifacts";

/// The benchmarker's working directory, which holds the payload.
pub(crate) const RUN_DIR: &str = "run";

/// The criterion records of a run, under the build root.
pub(crate) const CRITERION_DIR: &str = "criterion";

/// The criterion directory that holds one benchmark's records.
pub(crate) const NEW: &str = "new";

/// The criterion file holding one benchmark's identity.
pub(crate) const BENCHMARK_JSON: &str = "benchmark.json";

/// The criterion file holding one benchmark's estimates.
pub(crate) const ESTIMATES_JSON: &str = "estimates.json";

/// The criterion file holding one benchmark's samples.
pub(crate) const SAMPLE_JSON: &str = "sample.json";

/// The separator of a benchmark identity's parts.
pub(crate) const ID_SEPARATOR: &str = "::";

/// The unit every criterion estimate is reported in.
pub(crate) const UNIT: &str = "ns";

/// The file receiving a command's results by default.
pub(crate) const OUTPUT: &str = "/dev/stdout";

/// Where the kernel inputs are written by default.
pub(crate) const KERNEL_DATA: &str = "target/polyasm-bench/kernel-data";

/// The file of the short CRC-32 input.
pub(crate) const CRC_SHORT_FILE: &str = "crc32-256.bin";

/// The file of the whole CRC-32 input.
pub(crate) const CRC_FILE: &str = "crc32-65536.bin";

/// The file of the dot product's left operand, little-endian binary64.
pub(crate) const DOT_LEFT_FILE: &str = "dot-left-f64le.bin";

/// The file of the dot product's right operand, little-endian binary64.
pub(crate) const DOT_RIGHT_FILE: &str = "dot-right-f64le.bin";

/// The file of the gather values, little-endian `u32`.
pub(crate) const GATHER_VALUES_FILE: &str = "gather-values-u32le.bin";

/// The file of the gather indices, little-endian `u32`.
pub(crate) const GATHER_INDICES_FILE: &str = "gather-indices-u32le.bin";
