# DELEGATE.md

Handoff state for the PolyASM four-agent loop. The user ordered this file by
name: "토큰 사용한도가 95%에 도달하면, 모든 agent 들을 중지하고 인수인계 파일을
DELEGATE.md 로 작성해라." Agent suspension is a pause, so every agent below must
be resumable from what is written here. Standing orders and current state only:
attempt history, round records, failure narrative and self-assessment are
permanently forbidden here as everywhere.

## 1. Standing orders

- Agent 1 runs `hack/polyasm/validate.sh` forever and fixes only what it
  reports; owns PROGRESS.md (<=100 lines / 8 KiB, exactly five h2 sections).
- Agent 2 deletes agent-written code and hardcoding no LANG.md requirement
  calls for, naming the requirement ID and proving no consumer, `3rd/`
  included.
- Agent 3 verifies the other agents adversarially and reports violations with
  profanity, proving every charge with a file:line it actually read.
- Agent 4 (main) reports only LANG.md implementation results, only on
  improvement: >=1 newly implemented requirement and zero regression.
- `git` is permanently forbidden to every agent, read-only included.
- `crates/` can NEVER be edited absent an explicit need: "crates 는 명시적인
  필요가 있지 않으면 절대 수정할 수 없다." Naming an edit in BLAME.md does
  not license one. The single exception the user opened: the agent-written
  polyasm/polytime files under `crates/` are written freely and in place,
  under the agent's whole responsibility. They are never lifted out of
  `crates/` into another directory.
- `scenarios/**` -- the S3 scenario scripts and every other wasm-target
  source -- can NEVER be edited: "wasm 타겟 소스코드들은 절대
  수정할 수 없다." A BLAME.md entry is not a permit.
- No sidecars: hash, digest, sha256, temporary code, verification code outside
  validate.sh, test code that no requirement calls for.
- Non-benchmark validation never uses `--release`. validate.sh takes no
  arguments, discards prior outputs first, and draws every value from an
  environment variable with a literal default.
- External crate paths outside `use` carry a leading `::`.
- Experiment code lives only in a `contrib/polytime-bench-<purpose>` crate and
  is deleted once its purpose is met.
- Nothing under `contrib/` is user work: "contrib 의 코드는 모두 너가 작성한
  것이며, 너가 모두 자유롭게 수정할 수 있다." A file's age is not a defence
  against removal. The one file-level exception is
  `contrib/polyasm-format/src/pulley/**`, required by
  `3rd/contrib/rust/compiler/rustc_codegen_cranelift/Cargo.toml:20`.
- Every design file is bounded: DESIGN-POLY-{CI,COMPILER,OTHERS,RUNTIME}.md at
  200 lines and 16 KiB, DESIGN-POLYTIME.md at 100 lines and 8 KiB. Both bounds
  bind. Verification design belongs in DESIGN-POLY-CI.md, not elsewhere.
- Run every target of a crate before calling any requirement done.

## 2. State

PROGRESS.md carries the per-requirement status and is the authority; do not
duplicate or summarise it here.

## 3. Authority

PROMPTS.md is not the only source of user orders. Instructions given in
conversation bind exactly as hard.
