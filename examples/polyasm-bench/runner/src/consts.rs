//! Every constant this crate defines.

use crate::lane::Lane;

/// The artifacts every lane reads, under the build root.
pub(crate) const ARTIFACTS_DIR: &str = "artifacts";

/// The lanes a PolyASM lane's means are divided by in a report.
pub(crate) const BASELINES: [Lane; 2] = [Lane::Native, Lane::Wasmtime];

/// The criterion file holding one benchmark's identity.
pub(crate) const BENCHMARK_JSON: &str = "benchmark.json";

/// The benchmarker package and binary.
pub(crate) const BENCHMARKER: &str = "wasm-direct";

/// The benchmarker features a run takes by default.
pub(crate) const BENCHMARKER_FEATURES: &str =
    "bench,dylib-polytime,dylib-wasm-wasmtime,runtime-interpreter,runtime-jit";

/// Where every build tree, artifact and record of a run stands by default.
pub(crate) const BUILD_ROOT: &str = "target/polyasm-bench";

/// The directory of the composition, under the build root.
pub(crate) const COMPOSE_DIR: &str = "compose";

/// The facts of a composition under the build root by default.
pub(crate) const COMPOSE_FACTS_FILE: &str = "compose.tsv";

/// The name of the bitcode clang writes from the C unit, as the C frontend
/// of the composition keeps it and the LLVM frontend reads it.
pub(crate) const COMPOSE_BITCODE: &str = "kernels.bc";

/// The name of the container the C frontend writes, as the PolyASM frontend
/// of the composition reads it.
pub(crate) const COMPOSE_WRITTEN: &str = "kernels.poly";

/// The C unit the C frontend of the composition reads by default.
pub(crate) const C_UNIT: &str = "examples/polyasm-bench/sources/kernels.c";

/// The Cargo program every build runs by default: the toolchain proxy,
/// which takes `+TOOLCHAIN`.
pub(crate) const CARGO: &str = "cargo";

/// The confidence level of every reported interval by default.
pub(crate) const CONFIDENCE_LEVEL: &str = "0.95";

/// The file of the whole CRC-32 input.
pub(crate) const CRC_FILE: &str = "crc32-65536.bin";

/// The file of the short CRC-32 input.
pub(crate) const CRC_SHORT_FILE: &str = "crc32-256.bin";

/// The criterion records of a run, under the build root.
pub(crate) const CRITERION_DIR: &str = "criterion";

/// The file of the dot product's left operand, little-endian binary64.
pub(crate) const DOT_LEFT_FILE: &str = "dot-left-f64le.bin";

/// The file of the dot product's right operand, little-endian binary64.
pub(crate) const DOT_RIGHT_FILE: &str = "dot-right-f64le.bin";

/// The eDMA kind every measured process runs its host operations on.
pub(crate) const EDMA_KIND: &str = "blocking";

/// The criterion file holding one benchmark's estimates.
pub(crate) const ESTIMATES_JSON: &str = "estimates.json";

/// The key prefix of a lane's exit status among the facts.
pub(crate) const EXIT_PREFIX: &str = "bench_";

/// The key suffix of a lane's exit status among the facts.
pub(crate) const EXIT_SUFFIX: &str = "_exit";

/// The facts of a run under the build root by default.
pub(crate) const FACTS_FILE: &str = "facts.tsv";

/// The file of the gather indices, little-endian `u32`.
pub(crate) const GATHER_INDICES_FILE: &str = "gather-indices-u32le.bin";

/// The file of the gather values, little-endian `u32`.
pub(crate) const GATHER_VALUES_FILE: &str = "gather-values-u32le.bin";

/// The build trees of the guest, one per artifact kind, under the build
/// root.
pub(crate) const GUEST_DIR: &str = "guest";

/// The build tree of the benchmarker, under the build root.
pub(crate) const HOST_DIR: &str = "host";

/// The separator of a benchmark identity's parts.
pub(crate) const ID_SEPARATOR: &str = "::";

/// Where the kernel inputs are written by default.
pub(crate) const KERNEL_DATA: &str = "target/polyasm-bench/kernel-data";

/// The lanes a run measures by default.
pub(crate) const LANES: [Lane; 3] =
    [Lane::Native, Lane::Wasmtime, Lane::PolytimeAot];

/// How long criterion measures one work for by default.
pub(crate) const MEASUREMENT_TIME: &str = "1s";

/// The guest features the native lane builds with.
pub(crate) const NATIVE_FEATURES: &str = "unwind";

/// The criterion directory that holds one benchmark's records.
pub(crate) const NEW: &str = "new";

/// The file receiving a command's results by default.
pub(crate) const OUTPUT: &str = "/dev/stdout";

/// The guest package every lane measures by default.
pub(crate) const PACKAGE: &str = "wasm-direct-example-polyasm-bench-guest";

/// One hundred percent.
pub(crate) const PERCENT: f64 = 100.0;

/// The code generator the PolyASM guest lowers through by default.
pub(crate) const POLYASM_BACKEND: &str = "llvm";

/// The target the PolyASM lanes' guest builds for by default.
pub(crate) const POLYASM_TARGET: &str = "polyasm32-unknown-unknown";

/// The toolchain that carries the PolyASM target by default.
pub(crate) const POLYASM_TOOLCHAIN: &str = "polyasm-stage1-llvm";

/// Every polysrc unit the composition translates, each under its name.
///
/// Each one is named for the shape it exercises (a copy of one word, a copy
/// inside a loop, an allocation, a host call whose result is returned, two
/// chained host calls, a load the mid-end forwards or hoists), because what a
/// translation of it shows is how the Cranelift frontend handles that shape.
/// Each unit's entry is its first record.
pub(crate) const POLYSRC_UNITS: &[(&str, &str)] = &[
    (
        "constant-return",
        "\
record constant-return
  const status 0
  ret status
end
",
    ),
    (
        "host-call-zero-immediate",
        "\
host host-op

record host-call-zero-immediate
  const zero 0
  call status host-op zero
  ret status
end
",
    ),
    (
        "host-call-nonzero-immediate",
        "\
host host-timed-op

record host-call-nonzero-immediate
  const nanoseconds 1
  call status host-timed-op nanoseconds
  ret status
end
",
    ),
    (
        "copy-one-word",
        "\
record copy-one-word
  copy base 4096 base 0 8
  const status 0
  ret status
end
",
    ),
    (
        "copy-one-word-in-loop",
        "\
record copy-one-word-in-loop
  repeat 1000
    copy base 4096 base 0 8
  end
  const status 0
  ret status
end
",
    ),
    (
        "copy-one-cache-line",
        "\
record copy-one-cache-line
  copy base 4096 base 0 64
  const status 0
  ret status
end
",
    ),
    (
        "copy-one-cache-line-in-loop",
        "\
record copy-one-cache-line-in-loop
  repeat 1000
    copy base 4096 base 0 64
  end
  const status 0
  ret status
end
",
    ),
    (
        "copy-one-page",
        "\
record copy-one-page
  copy base 8192 base 0 4096
  const status 0
  ret status
end
",
    ),
    (
        "copy-one-page-in-loop",
        "\
record copy-one-page-in-loop
  repeat 1000
    copy base 8192 base 0 4096
  end
  const status 0
  ret status
end
",
    ),
    (
        "allocate-zero-bytes-uninitialized",
        "\
host host-allocate

record allocate-zero-bytes-uninitialized
  const bytes 0
  call block host-allocate bytes
  ret block
end
",
    ),
    (
        "allocate-zero-bytes-uninitialized-in-loop",
        "\
host host-allocate

record allocate-zero-bytes-uninitialized-in-loop
  const bytes 0
  repeat 1000
    call block host-allocate bytes
  end
  ret block
end
",
    ),
    (
        "allocate-zero-bytes-zeroed",
        "\
host host-allocate-zeroed

record allocate-zero-bytes-zeroed
  const bytes 0
  call block host-allocate-zeroed bytes
  ret block
end
",
    ),
    (
        "allocate-zero-bytes-zeroed-in-loop",
        "\
host host-allocate-zeroed

record allocate-zero-bytes-zeroed-in-loop
  const bytes 0
  repeat 1000
    call block host-allocate-zeroed bytes
  end
  ret block
end
",
    ),
    (
        "allocate-one-word-uninitialized",
        "\
host host-allocate

record allocate-one-word-uninitialized
  const bytes 8
  call block host-allocate bytes
  ret block
end
",
    ),
    (
        "allocate-one-word-uninitialized-in-loop",
        "\
host host-allocate

record allocate-one-word-uninitialized-in-loop
  const bytes 8
  repeat 1000
    call block host-allocate bytes
  end
  ret block
end
",
    ),
    (
        "allocate-one-word-zeroed",
        "\
host host-allocate-zeroed

record allocate-one-word-zeroed
  const bytes 8
  call block host-allocate-zeroed bytes
  ret block
end
",
    ),
    (
        "allocate-one-word-zeroed-in-loop",
        "\
host host-allocate-zeroed

record allocate-one-word-zeroed-in-loop
  const bytes 8
  repeat 1000
    call block host-allocate-zeroed bytes
  end
  ret block
end
",
    ),
    (
        "allocate-one-cache-line-uninitialized",
        "\
host host-allocate

record allocate-one-cache-line-uninitialized
  const bytes 64
  call block host-allocate bytes
  ret block
end
",
    ),
    (
        "allocate-one-cache-line-uninitialized-in-loop",
        "\
host host-allocate

record allocate-one-cache-line-uninitialized-in-loop
  const bytes 64
  repeat 1000
    call block host-allocate bytes
  end
  ret block
end
",
    ),
    (
        "allocate-one-cache-line-zeroed",
        "\
host host-allocate-zeroed

record allocate-one-cache-line-zeroed
  const bytes 64
  call block host-allocate-zeroed bytes
  ret block
end
",
    ),
    (
        "allocate-one-cache-line-zeroed-in-loop",
        "\
host host-allocate-zeroed

record allocate-one-cache-line-zeroed-in-loop
  const bytes 64
  repeat 1000
    call block host-allocate-zeroed bytes
  end
  ret block
end
",
    ),
    (
        "allocate-one-page-uninitialized",
        "\
host host-allocate

record allocate-one-page-uninitialized
  const bytes 4096
  call block host-allocate bytes
  ret block
end
",
    ),
    (
        "allocate-one-page-uninitialized-in-loop",
        "\
host host-allocate

record allocate-one-page-uninitialized-in-loop
  const bytes 4096
  repeat 1000
    call block host-allocate bytes
  end
  ret block
end
",
    ),
    (
        "allocate-one-page-zeroed",
        "\
host host-allocate-zeroed

record allocate-one-page-zeroed
  const bytes 4096
  call block host-allocate-zeroed bytes
  ret block
end
",
    ),
    (
        "allocate-one-page-zeroed-in-loop",
        "\
host host-allocate-zeroed

record allocate-one-page-zeroed-in-loop
  const bytes 4096
  repeat 1000
    call block host-allocate-zeroed bytes
  end
  ret block
end
",
    ),
    (
        "host-call-result-returned",
        "\
host host-producer

record host-call-result-returned
  const pattern 0
  call program host-producer pattern
  ret program
end
",
    ),
    (
        "host-call-then-scan",
        "\
host host-producer

record host-call-then-scan
  const pattern 0
  call program host-producer pattern
  scan hits base 0 4096 112
  ret hits
end
",
    ),
    (
        "host-call-handle-returned",
        "\
host host-open

record host-call-handle-returned
  const zero 0
  call command host-open zero
  ret command
end
",
    ),
    (
        "chained-host-calls",
        "\
host host-consume
host host-open

record chained-host-calls
  const zero 0
  call command host-open zero
  call status host-consume command
  ret status
end
",
    ),
    (
        "forwarded-load",
        "\
; A store the load beneath it reaches: the mid-end forwards the stored value.
record forwarded-load
  const written 42
  store base 0 written
  load read base 0
  ret read
end
",
    ),
    (
        "invariant-load",
        "\
; A read that stays fixed inside a repeat: the mid-end hoists it out.
record invariant-load
  repeat 1000
    load word base 0
    store base 4096 word
  end
  const status 0
  ret status
end
",
    ),
];

/// The Cargo profile the benchmarker and the guest build under by default.
pub(crate) const PROFILE: &str = "release";

/// The target the compose command carries the polysrc units to through the
/// Cranelift frontend: Pulley bytecode of a 64-bit host.
pub(crate) const PULLEY_TARGET: &str = "pulley64";

/// The benchmarker's working directory, under the build root.
pub(crate) const RUN_DIR: &str = "run";

/// The criterion file holding one benchmark's samples.
pub(crate) const SAMPLE_JSON: &str = "sample.json";

/// The samples criterion collects for every work by default.
pub(crate) const SAMPLE_SIZE: usize = 10;

/// The scenario lists a run measures by default, comma-separated.
pub(crate) const SCENARIOS: &str = "examples/polyasm-bench/scenarios/original.txt,\
                                    examples/polyasm-bench/scenarios/academic.txt";

/// The exit status a child stopped by a signal reports, before the signal
/// number.
pub(crate) const SIGNALED: i32 = 128;

/// The unit every criterion estimate is reported in.
pub(crate) const UNIT: &str = "ns";

/// How long criterion warms one work up for by default.
pub(crate) const WARMUP_TIME: &str = "1s";

/// The target the Wasmtime lane's guest builds for.
pub(crate) const WASM_TARGET: &str = "wasm32-unknown-unknown";
