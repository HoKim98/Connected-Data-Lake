# DELEGATE.md

Handoff state for the PolyASM four-agent loop. The user ordered this file by
name: "토큰 사용한도가 95%에 도달하면, 모든 agent 들을 중지하고 인수인계 파일을
DELEGATE.md 로 작성해라." Agent suspension is a pause, so every agent below must
be resumable from what is written here.

## 1. Standing orders

- Agent 1 runs `hack/polyasm/validate.sh` forever and fixes only what it
  reports; owns PROGRESS.md (<=100 lines / 8 KiB, exactly five h2 sections).
- Agent 2 deletes agent-written code no LANG.md requirement calls for, naming
  the requirement ID and proving no consumer, `3rd/` included.
- Agent 3 verifies the other agents adversarially and reports violations with
  profanity, proving every charge with a file:line it actually read.
- Agent 4 (main) reports only LANG.md implementation results, only on
  improvement: >=1 newly implemented requirement and zero regression.
- `git` is permanently forbidden to every agent, read-only included.
- `crates/` is edited only when unavoidable, minimally, and named in BLAME.md.
- `scenarios/**` and `services/**` changes are recorded in BLAME.md.
- No sidecars: hash, digest, sha256, temporary code, verification code outside
  validate.sh, test code that no requirement calls for.
- Non-benchmark validation never uses `--release`. validate.sh takes no
  arguments, discards prior outputs first, and draws every value from an
  environment variable with a literal default.
- External crate paths outside `use` carry a leading `::`.

## 2. State

PROGRESS.md carries the per-requirement status and is the authority; do not
duplicate or summarise it here. Reporting a requirement complete on one target's
result is an M4 violation: C13 was reported complete on `--test polytime` being
5 / 0 and had to be withdrawn once `--bin polytime` showed 58 / 3, two of them
`cloud::tests` on the same DRA telemetry subject. Run every target of a crate
before calling anything done.

## 3. Blockers

- The gate stops in `hello-world-runner` on the second `WORK_KINDS` entry
  (`foo`): `crates/wasm-direct-core/src/dylib/handle.rs:232` panics
  `guest work has been trapped`. `--work bench-empty` passes and is measured
  first, so the trap is work-kind specific. This is C24's symptom, and it is
  now the gate's stop point -- the Q6 guest, every other guest and the whole
  W3 step run before it.
- `epipe_guest_replacement` (`contrib/polyasm-host/Cargo.toml:65`) compiles in
  the gate but has no executor anywhere: it needs the campaign's
  `POLYASM_EPIPE_{RUNNER,INPUT,GUEST_MODULE,REGION}` and dynstat environment,
  and `epipe_exact_campaign.py` supplies that only to `epipe_exact_adapter`.
- `cargo check --locked --workspace` cannot pass here: `contrib/fio-sys`'s build
  script panics at `build.rs:27` because `/usr/src/fio` is absent and `FIO_SRC`
  is unset. `crates/wasm-direct-fio -> fio-ioengine -> fio-sys` drags it in, so
  `--exclude` cannot dodge it.
- `contrib/jit` is the one M2 gap left. `--features std` checks at 0, but the
  default (`unwind`, std off) is blocked inside `3rd/contrib/wasmtime/cranelift/
  frontend/src/{frontend.rs:245,1110, ssa.rs:158, switch.rs:78}`, which name
  `std::` and `vec!` with no `extern crate alloc` under their `core` feature.
  `3rd/` is untouchable, so jit is only checkable as `--features std`.
- `contrib/fio-sys` needs `CLANG_PATH` beside `FIO_SRC`: clang-sys probes the
  `clang` binary (v18) and injects its include dir ahead of libclang-21's, so
  llvm-18's `stdatomic.h` `#include_next`s into llvm-21's and C11 atomics stay
  undeclared for `3rd/fio/arch/arch.h:70`. `-std=gnu11` does not fix it.

## 4. Traps already paid for

- The two log-filter scenarios build only through
  `AnonymousNodeInstance::call::<builtins::Grep>` with
  `<builtins::Grep as StaticElement>::Template { .. }`; the template is never
  exported. Their `stream::unfold` step future must stay boxed or rustc ICEs on
  the `Freeze` obligation.
- Guests build one per Cargo invocation. One shared invocation unifies features
  and collides `object-put` with `object-post` on `guest::rpc::http`.
- A module-scoped `extern crate std;` does not put `std` in the crate root, so
  `::std::` fails with E0433 inside a `#![no_std]` crate.
- `contrib/polyasm-format/src/pulley/**` is required by
  `3rd/contrib/rust/compiler/rustc_codegen_cranelift/Cargo.toml:20`.
- Anything under `hack/` or `contrib/` born on or before 2026-08-05 predates
  LANG.md and is user work.

## 5. Authority

PROMPTS.md is not the only source of user orders. Instructions given in
conversation bind exactly as hard, and this file exists because of one.
