# BLAME.md

Complete current ledger; always at most 100 lines/8 KiB. Protected `crates/`, `scenarios/`, or
`services/` edits require a prior reason. Direct `3rd/` stays read-only; patches live only in
metadata-free `3rd/contrib/`. Reverted experiments are omitted.

## 2026-08-16: no-std UUID v7 randomness (applied; integration pending)

- Paths: `crates/cdl/{Cargo.toml,src/lib.rs,src/bucket_uuid.rs}` and
  `crates/wasm-direct-core/src/{builtins/clock.rs,edma/{blocking,io_uring,tokio}/clock.rs}`.
- Reason: unchanged S3 guests otherwise select a `std` RNG shim and then reach a trapping getrandom stub.
  WDC now owns bounded random fill; CDL retains RFC 9562 v7 timestamp/variant and 74 random bits.
- Boundary: no service/scenario/script edit; errors propagate; native/io_uring/tokio semantics and UUID order
  require focused tests, 11 immutable builds, signed lifecycle, and same-host no-regression before acceptance.

## 2026-08-16: no-std HTTP codecs, URL, and SigV4 (applied; boundary tested)

- Paths: `crates/wasm-direct-http/{Cargo.toml,src/{lib.rs,server.rs,url.rs,codec.rs,codec/form.rs,codec/xml.rs}}`,
  `crates/wasm-direct-s3v4/{Cargo.toml,src/lib.rs}`, and CDL codec feature forwarding in `crates/cdl/Cargo.toml`.
- Reason: remove target `std`/ICU/url/quick-xml/serde-urlencoded production closures while preserving the former
  form/XML public semantics and AWS canonical path/query/signature bytes for all unchanged S3 guests.
- Boundary: authoritative differentials, malformed/depth/resource tests, fixed signatures, strict no-std trees,
  11 Wasm validates, and pinned A/B passed; actual PolyASM gateway lifecycle/performance remains unproven.

## 2026-08-16: scoped guest-memory ABI and child lease (applied; product wiring pending)

- Protected paths: `crates/wasm-direct-core/src/dylib/abi.rs` and
  `crates/wasm-direct-core/src/runtime/{local_runtime.rs,mod.rs}`.
- Associated contrib: `contrib/polyasm-host/{Cargo.toml,src/{lib.rs,core_host.rs,linked_core_abi.rs}}`,
  `contrib/polyasm-runtime/src/{error.rs,syscall.rs,portable/work/{engine.rs,lifecycle.rs,tests.rs}}`, root `Cargo.toml`.
- Reason: invoke authoritative generated WDC builtins on checked fixed guest memory and finalize async children before
  Dealloc; reimplementing syscalls/Return layouts or letting references escape would change semantics or be unsound.
- Lease paths: `crates/wasm-direct-core/{Cargo.toml,src/{dylib/abi.rs,lib.rs,edma/blocking/pipe.rs,runtime/{work.rs,work_tree.rs,local_runtime.rs,mod.rs,waker.rs}}}`.
- Reason/boundary: abort+busy-join misses descendant teardown; leases close reusable IDs/Waker races before Dealloc,
  and cancellation-owned pipes close before later work. Q6/ePipe runners install it; fixed-memory IDs 112/114 execute.

## 2026-08-16: PolyASM compiler correctness in `3rd/contrib/rust` (applied; rebuilt)

- Paths: PolyASM Cranelift driver data layout, endian/provenance diagnostics, and private domain/POBJ codec files
  under `3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/`; direct `3rd/rust` is untouched.
- Reason: share the nonempty null prefix between Pulley/Domain; accept proven local raw pointers while rejecting
  implicit/native endian; preserve zero-capture Closure capability without exposing its erased environment ABI.
- Boundary: private POBJ metadata is consumed before public `.poly`; arguments, captures, forged reads/signatures fail
  closed. UI 52/52 and fresh selector/mixed gates pass; actual devices and performance remain separate requirements.

## 2026-08-16: Cranelift-native CLI entry (applied; build pending)

- Paths: `contrib/polyasm-cli/src/entry.rs` and `src/entry/{x86_64,aarch64,riscv64}.rs`.
- Reason: host Cranelift rejects `global_asm!` `sym`, blocking the real linked toolchain before tests. `_start` now
  directly calls one hidden stable Rust symbol with identical stack/register/status/trap behavior and no wrapper.
- Boundary: literal assembly compiled in isolation; stage1/ordinary CLI builds, ELF inspection, tests, execution, and
  cross-architecture validation remain required; any indirect call or measurable regression rejects it.

## 2026-08-16: diagnostics, scope identity, clocks, and mixed artifact (partly applied)

- Paths: `contrib/polyasm{,-compiler,-cargo-example,-cli}/**` and compiler-owned matching logic in
  `3rd/contrib/rust`; tutorials are `contrib/polyasm/docs/ebpf-{eligible,ineligible,eligibility}.md` plus README links.
- Reason: dedicated Send/Sync-like Always errors; automatic fn/closure/statement positive/negative proof; one cfg-free
  mixed lib; static/runtime tick APIs; one-run kernel/user/Verilog/Wasm placement with source-linked receipts.
- Status: diagnostics, raw pointers, clocks including Current ordering, closure identity, and mixed compiler gate
  pass; physical devices, scenario closure, and performance are still pending.

## 2026-08-16: truthful privileged/mixed tests (applied)

- Paths: `contrib/polyasm-runtime/{Cargo.toml,tests/ebpf/conformance.rs,tests/mixed_function_offload.rs}` and
  `hack/polyasm/validate.sh` only.
- Reason: prior commands silently filtered ignored/root-only tests or omitted `linux-kernel`; self-reexec and exact
  required features now make a reported PASS execute the real kernel and four-lane test instead of zero tests.

## 2026-08-16: no-Git third-party materialization (applied; build integration pending)

- Paths: `3rd/contrib/{rust,aws-sign-v4,wasmtime,wamr-rust-sdk,string-combiner,rust-bio,memchr,num-traits,regex-syntax,regex-automata,zmij}/**`, root `{Cargo.toml,Cargo.lock}`
  source paths, and `contrib/epipe-wamr-runner/Cargo.toml` WAMR path. No direct `3rd/` byte is modified.
- Reason: preserve pinned patches and remove reachable Git sources while retaining APIs and algorithms; PolyASM uses
  explicit-endian search/state/float formatting and omits num-traits native-only API; no contribution has active `.git`.
- Boundary: source inventories/path-only reversibility were checked; local build/target outputs are non-authoritative;
  final root lock/metadata/build and workload gates are pending. Materialization alone is not a runtime result.

## 2026-08-16: libc-free native user eBPF (allocator applied; JIT pending)
- Paths: protected `crates/wasm-direct-core/{Cargo.toml,src/{alloc/{mod.rs,linux.rs},panic/imp_abort.rs}}`; associated
  `contrib/polyasm-{compiler,runtime,cli}/**`.
- Reason: Linux now uses the tested in-tree raw-syscall allocator; user eBPF remains interpreted, so the exact
  emitted-eBPF-to-Cranelift executor and cross-arch/A-B gates still precede acceptance.

## 2026-08-16: self-authored Verilog emulator hardening (applied; device pending)
- Paths: `contrib/polyasm-runtime/src/verilog/**`, `contrib/polyasm-compiler/src/emit/verilog.rs`, and their tests only.
- Reason: atomic structure, boundary/reset/reentry/mutation, and Icarus differentials now pass; external simulators
  stay test-only. Physical FPGA receipts and performance remain separate.

## Current immutable and failure boundary

- Independent diff against the preserved pre-edit tree shows zero `scenarios/` and `services/` changes and no sacred
  ePipe macro/guest change. All 28 S3 source/manifest files and the campaign script remain unchanged.
- There is no production PolyASM S3 gateway, executable Q6 lock closure, or paper-wide ePipe/CDL equal-or-better
  benchmark. Requirements 4, 5, 16, 18, and 19 therefore remain FAIL/pending.
- No final PASS may be recorded until fresh independent correctness, actual-device receipt, source-hash, dependency,
  forward/reverse same-host performance, and full 21-requirement audits all pass without fallback or hidden fixtures.
