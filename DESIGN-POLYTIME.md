# PolyASM polytime design

Scope: `contrib/polyasm-cli/src/**` and `build.rs`. What is not here is removed.

## 1. Shape and rules

- One artifact, the `polytime` binary: **no `lib.rs`**, every module private.
- `#![no_std]` with `alloc` and `#![no_main]` outside `cfg(test)`; the binary
  requires `jit`, `pinned-memory`, `hosted` = `polyasm-runtime/linux-kernel`.
- `build.rs` links Linux `-nostartfiles`, `entry/architecture/` owns one `_start` child per
  architecture, argv reaching `__polyasm_cli_start`. With no libc and
  `wasm-direct-core` under `foreign-lang-items`, `lang` owns the core's Linux
  `GlobalAlloc`, a stderr `panic_handler` exiting 101, and the `eh_personality`
  item and `_Unwind_Resume` an unwinding target demands but no frame reaches;
  `mem` owns `bcmp` from slice equality and `strlen` from the argv iterator.
- No library, shell script, libc, foreign runtime, emulator, loader, converter.
- No native byte order: every emitted or recovered access names its order.
- No temporary path: every path here is production; `src` tests live in `src`.

## 2. Subcommands

- `args::parse` reads `argv[1]`: a `.poly` path is `run`, nothing is `help`.
- `help` and `version`, also `-h`/`--help` and `-V`/`--version`.
- `compile-c`, `compile-cpp` and `compile-rust` run `polyasm_frontend` under
  `--release` or an `-O` level, then `always::derive_and_preserve`, restating
  each proof in bytecode coordinates, and `polyasm::encode`; a whole crate
  arrives from `cargo build --target polyasm-unknown-unknown`. `compile-wasm`
  is rejected: Wasm carries no fixed-memory, source or `Always` contract.
  `compile-c`/`compile-cpp` also take repeatable `-I <dir>`: `source::Includes`
  is the frontend's only filesystem `IncludeResolver`, searching the input's own
  directory first for a quoted spelling, then each `-I` in order for either
  spelling, recording the spelling as the retained unit's path and reading it
  through `polyasm_runtime::linux`. An unresolved header stays trivia.
- `hello` writes `example::hello()` — fixed memory, eDMA endpoint 1, ePipe 1
  — through `always::derive_and_preserve`, so its root and statement proofs exist.
- `validate`, `disassemble`, `inspect` decode and print `valid`, the
  disassembly, or version, pages, entry, signatures, counts, source records.
- `recover-source` returns the stored source bytes exactly; with more than one
  retained unit it needs `-o`, writing the primary there and every other unit at
  its recorded path under that file's directory, refusing an absolute or
  `..`-bearing spelling and creating no directory. `recover-rust`
  emits exact debug Rust given debug data and one Rust source, structural
  Rust otherwise, plus canonical `.poly` bytes and a typed re-executing entry.
- `emit` lowers the module once: `wasm` and `cxl` through `WasmEmitter` and
  `llvm-bridge`/`rust` as whole-graph text; every per-entry-function target
  proves its own property first — `cuda`, `dpa`, `p4` and `ptx` as text under
  `arch::Cuda|Dpa|P4|Ptx`, `native:<arch>` under that architecture over the
  module's pages, `ebpf`/`xdp` with `Always<LinuxSafe>` after specializing
  closed calls, `verilog:<board>` at its clock. A miss is `error[E0277]`.

## 3. Engines and cost

- `--engine auto|ebpf|interpreter|wasm`, `--interpreter` aliasing the third;
  naming two engines is an error. `ebpf` is the internal user-space eBPF
  machine, `interpreter` is `Interpreter`, the reference semantics, `wasm` is
  the internal engine and never Wasmtime, and `auto` is the default, section 4.
- All share one guest process: `PinnedMemory` for the module's page count on
  the pinned Linux targets the binary requires (`LinearMemory` elsewhere) and
  one `LoopbackHost`. Arguments are parsed against the entry's declared
  parameter types; the output is the ePipe bytes then the one returned scalar.
  Placement, work and `--show-placement` options require `--engine auto`.
- `Cost` is `polyasm-compiler`'s replaceable equation — `evaluate`, plus
  `additive` for fixed-charge optimization and `equation` for identity, both
  defaulting to `None` so an opaque equation fails closed; `HybridExecutor`
  accepts any implementation. The CLI writes none: `--cost`/`--cost-equation`
  resolves a name through `BuiltinCost::from_name`, `paper-indis-2026` is the
  default, `steady-state` drops setup, and `plan`/`run` take it before `--`.

## 4. One `.poly` across every lane in one run

- **One process.** `cloud::placement` builds one `AutoPlacement`; `runner`
  gives it, the module, the one memory, host and `Tier1RegionExecutor` to one
  `HybridExecutor`, and `work` gives the same environment to a work lifecycle.
- **Inputs.** `--queries` and the `--*-bytes-per-query` pair give the workload;
  `--prometheus` above and `--kprobe` below are two transports one
  `collect_metrics` access drains as `External` and `KernelProbe` over all
  three sample boundaries; `--dra-device` claims a versioned Kubernetes device
  as class, id, runtime digest and target; a reserved emulator id, `wasm`,
  `native:`, an inexecutable target or an unbound fingerprint is rejected. Host
  identity binds architecture, machine, kernel, CPU, executable, loader.
- **Work artifacts.** A work-lifecycle table makes the artifact a work, never
  a module entry: `plan` and `run` give that one environment to
  `PolyasmWorkModule::with_placement_environment`, so host identity and region
  samples reach the graph-unit solve and its regions are costed onto
  `EbpfKernel`, `EbpfUser`, `VerilogEmulator` and `Wasm`, not the
  reference-only Wasm candidate. `--work-budget` is the enforced
  poll/alloc/dealloc demand a work cannot be planned without, `--work` selects
  one numeric identity, roles run over one `LoopbackHost`, and `run` executes
  only a `() -> ()` future: the format publishes no parameter ABI for `--`.
- **Measurement.** `run --engine auto` first executes one throwaway guest — its
  own fixed memory, `LoopbackHost` and lane set — that trials every demanded
  region on every available lane through `linux::monotonic_ns`. Runtime samples
  fill missing exact series; actual `Available = 0` still replaces stale input.
- **One solve.** Every function's regions are planned together, so one `.poly`
  is placed inside one process and one fixed memory: each region retains a
  candidate per tier-1 lane — `EbpfKernel`, `EbpfUser`, `VerilogEmulator`,
  `VerilogDevice` and `Wasm` — with availability and reason, and the selection
  is one all-or-nothing transaction. Positive-demand selections are prepared
  before the guest runs, zero-demand ones stay deferred plan identity, and an
  internal Wasm region is compiled for every offloadable block.
- **Evidence.** `placement_text` writes every placement, candidate, prepared,
  executed and routed record as duplicate-free `key=value` fields; demand and root provenance use canonical whitespace-free encodings, engines are invocation-authoritative, identities indivisible, and names derive fail-closed from decoded numeric indices.
  `plan` adds per-function proofs, statement scopes with source-located
  rejections and the region table without running a module guest, while a work
  runs `Alloc` because the lifecycle state is the guest's own allocation.
  `run --show-placement` adds executed and routed records, plus module stats.
  Only complete exact telemetry proves the exhaustive fixed-charge optimum;
  partial, duplicate, zero, absent or mismatched data is portable bootstrap; semantic Wasm blocks name internal Wasm, graph fallback names the PolyASM machine.
