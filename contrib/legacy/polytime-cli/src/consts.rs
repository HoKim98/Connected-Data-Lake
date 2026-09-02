//! Every constant this crate defines.
//!
//! The command-line surface's fixed text and identifiers: the help screen, the
//! usage line one malformed flag answers with, the file extension a bytecode
//! module is recognised by, the capability names a report prints, and the two
//! identifiers the work-budget authority is published under. None of them is a
//! tuning choice -- everything a caller might reasonably want different is a
//! flag on the options struct, not a constant here.

use ::polytime_compiler::capability::Capability;

/// The canonical PolyASM bytecode extension.
///
/// Without a leading dot, because every caller joins it to a stem rather than
/// appending it to a name. It is what an output path is given when none is
/// named and what an input is recognised by, so the writer and the reader share
/// one declaration.
pub const BYTECODE_EXTENSION: &str = "poly";

/// Bytes transferred by the canonical eDMA/ePipe hello-world module.
///
/// The trailing newline is part of it: the module writes these bytes verbatim to
/// its output and nothing appends a terminator afterwards. It is bytes rather
/// than a string because what the module transfers is a byte count, and a test
/// asserting on the transfer compares lengths.
pub const HELLO_MESSAGE: &[u8] = b"Hello, PolyASM!\n";

/// The whole help screen, exactly as it is printed.
///
/// It is one string rather than a screen assembled from per-command fragments,
/// because what a reader is shown has to be readable here as the same block they
/// will see; a generated screen can drift into the wrong order or the wrong
/// wrapping without any test noticing. The width is kept inside eighty columns
/// so it does not wrap on a default terminal.
pub const HELP: &str = "\
PolyASM bytecode compiler and runtime

Usage:
  polytime <module.poly> [--cost <equation>] [--engine <engine>] [placement options] [-- <args>...]
  polytime run <module.poly> [--cost <equation>] [--engine <engine>] [--show-placement] [placement options] [-- <args>...]
  polytime compile-c <input.c> [-o <output.poly>] [-I <dir>]... [--release]
  polytime compile-cpp <input.cpp> [-o <output.poly>] [-I <dir>]... [--release]
  polytime compile-rust <input.rs> [-o <output.poly>] [--release]
  polytime compile-wasm <input.wasm>  (always rejected: conversion is one-way)
  polytime hello [-o <output.poly>]
  polytime validate <module.poly>
  polytime disassemble <module.poly>
  polytime inspect <module.poly>
  polytime recover-source <module.poly> [-o <output>]
      (-o also restores every `#include`d unit beside it)
  polytime recover-rust <module.poly> [-o <output.rs>]
  polytime plan <module.poly> [--cost <equation>] [placement options]
  polytime emit <module.poly> --target <target> [-o <output>]

Cost equations:
  paper-indis-2026 (default reference equation)
  steady-state (the same equation without one-time activation setup)

Execution engines:
  auto (default), ebpf (user-space), interpreter
  wasm (PolyASM internal runtime; no Wasmtime)
  --interpreter remains an alias for --engine interpreter

Automatic placement inputs:
  --queries <count>                   expected positive query count for Cost
  --input-bytes-per-query <bytes>     input bytes transferred by each query
  --output-bytes-per-query <bytes>    output bytes transferred by each query
  --prometheus <file>                 Prometheus/OpenMetrics snapshot from above
  --kprobe <file>                     kprobe ring-buffer records from below;
                                      both reach one unified telemetry access
  --dra-device <class>:<id>@<runtime-name>:<target>
                                      claimed, versioned Kubernetes DRA device;
                                      run fails closed unless its runtime is linked
                                      (wasm/native and the reserved emulator ID
                                      are rejected as external devices)
  --work <id>                         numeric work identity, decimal or 0x hex
  --work-budget <polls>:<allocs>:<deallocs>
                                      execution-enforced per-query lifecycle
                                      call bounds; an artifact carrying a
                                      work-lifecycle table is planned and run
                                      as work, never as a module entry, and run
                                      needs one `() -> ()` work future

Exact regional optimization telemetry:
  paper-indis-2026 remains the default/reference equation; its published
  complete-path constants are never reused as ordinary regional measurements.
  Every eligible demanded regional candidate needs all three positive metrics:
  polyasm_execution_setup_ns          once per activation+host startup
  polyasm_region_preparation_ns       once per exact code region preparation
  polyasm_region_execution_ns_per_visit
                                      all repeated time for one region visit;
                                      device lanes include link+dispatch+device
  Activation labels: target, optional device, lane, runtime_generation,
  transport, host, sequence. Linux-kernel and external-device lanes also
  require runtime_fingerprint. Region metrics additionally require artifact,
  function, block, queries, input_bytes_per_query, output_bytes_per_query.
  Exact identity means host/artifact are declared names, never digests: one
  nonempty NUL-padded ASCII value of at most 128 printable bytes, carried
  verbatim so that two processes agree by naming one thing. The unique
  greatest sequence in every series must be positive. Missing, partial,
  duplicate, zero, or mismatched data selects portable bootstrap and reports
  proof=PortableBootstrap optimal=false. Only complete exact telemetry can
  report proof=ExhaustiveFixedCharge optimal=true. This proves only the
  exhaustive minimum of the supplied identity-bound metric snapshot; samples
  have no implicit expiry and do not claim future wall-clock performance.

Emission targets:
  wasm, rust, ebpf, xdp, cxl, cuda, dpa, ptx, p4, llvm-bridge
  verilog:<board>, native:x86_64, native:aarch64, native:riscv64
FPGA boards:
  xilinx-zynq-7000-100mhz, xilinx-alveo-u250-250mhz, intel-agilex-300mhz

Rust input:
  cargo build --target polyasm-unknown-unknown
";

/// The versioned authority published for every `--work-budget` bound.
///
/// A bound is only meaningful against the equation that priced it, so the
/// equation's name travels with the bound. It is spelled once here so the writer
/// and any consumer of a published budget cannot disagree about which authority
/// issued it.
pub(crate) const BUDGET_EQUATION: &str = "polytime-work-service-budget";

/// The version of the work-budget bound's own encoding.
///
/// Published beside [`BUDGET_EQUATION`] so a reader can tell a bound this build
/// wrote from one an earlier scheme wrote. Still 1 because the triple of polls,
/// allocations and deallocations has not changed shape since it was introduced.
pub(crate) const BUDGET_VERSION: u32 = 1;

/// The capability names a placement report prints, in report order.
///
/// The order is the order the report lists them in and not alphabetical, so
/// two reports of different modules line up column by column when read side
/// by side. The strings are the report's own spelling of each capability
/// rather than the `Debug` of the enum, because the report is a stable output
/// a reader parses and the enum's spelling is not.
pub(crate) const CAPABILITIES: &[(Capability, &str)] = &[
    (Capability::Wasm, "Wasm"),
    (Capability::Rust, "Rust"),
    (Capability::Ebpf, "EBPF"),
    (Capability::Xdp, "XDP"),
    (Capability::Verilog, "Verilog"),
    (Capability::StaticMemory, "StaticMemory"),
    (Capability::StaticMemoryUpper, "StaticMemoryUpper"),
    (Capability::LinuxSafe, "LinuxSafe"),
    (Capability::StaticClock, "StaticClock"),
    (Capability::Accelerator, "Accelerator"),
    (Capability::Native, "Native"),
    (Capability::Cuda, "CUDA"),
    (Capability::Dpa, "DPA"),
    (Capability::Ptx, "PTX"),
    (Capability::P4, "P4"),
    (Capability::LlvmBridge, "LLVMBridge"),
];

/// The driver name every synthesised DRA resource slice is published under.
///
/// Kubernetes matches a resource claim to a driver by this exact name, so it is
/// the identity of this runtime as far as a cluster is concerned. The
/// `polyasm.local` prefix marks it as a driver this project owns rather than one
/// a vendor registered, which is what keeps it from colliding with a real
/// vendor's name.
pub(crate) const DRA_DRIVER: &str = "polyasm.local/dra";

/// The generation identifier stamped on every synthesised DRA resource slice.
///
/// A cloud reader has to be able to tell a slice this build produced from one
/// an earlier build left behind, and the name is what it compares. It is a
/// fingerprint of what generated the slice, not of the slice's contents, so
/// it changes only when the generation scheme does.
pub(crate) const FINGERPRINT: &str = "dra-heterogeneous-runtime-generation";

/// The message a malformed `--work-budget` value is refused with.
///
/// It names the three fields and their order rather than only saying the value
/// was invalid, because a caller who mistyped one field otherwise has nothing to
/// correct against. Held here so the parser and any test that asserts on the
/// refusal share one spelling.
pub(crate) const WORK_BUDGET_USAGE: &str =
    "--work-budget requires <polls>:<allocs>:<deallocs> u64 bounds";
