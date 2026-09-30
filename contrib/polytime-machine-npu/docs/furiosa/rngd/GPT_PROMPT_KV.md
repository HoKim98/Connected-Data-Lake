# GPT decode allocation and prompt evaluation

`examples/ai-inference/gpt-oss-120b/guest/src/stage_model.rs` retains one idle
`Decode` allocation inside its `Model`. It owns every layer's key/value arrays,
tensor workspaces, and current logits. The ordinary Rust computation supplies
the same allocation behavior on each target.

At request entry, an atomic swap transfers the idle allocation to that request.
A concurrent request creates its own state. A state with sufficient capacity
serves the new request; a larger request creates a state with the required size.
Each request sets position0 and evaluates its complete prompt. The final prompt
logits supply the first generated token. Each following token runs the ordinary
decoder. The reported reused prompt-token count is0.

This schedule preserves the full-prefill arithmetic of the supplied object.
The earlier one-row continuation selected T4 while SDK3 Extend selects T256.
[GPT_PREFILL_SCHEDULE.md](GPT_PREFILL_SCHEDULE.md) records that selection;
[GPT_PREFIX_NUMERICS.md](GPT_PREFIX_NUMERICS.md) records the first differing
intermediate arrays.

At successful exit, compare/exchange returns the owned allocation to the model.
An occupied idle slot keeps the earlier returned state. Model destruction
releases its idle state. Generation and sampling run for every request.

Compile the guest with the current LLVM emitter:

```sh
env CARGO_TARGET_DIR=/mnt/build/polytime-goal3-gpt/poly-target \
 RUSTFLAGS=-Zcodegen-backend=llvm \
 POLYASM_LLVM_EMITTER=/mnt/build/connected-data-lake/target/debug/polyasm-llvm-emit \
 cargo +polyasm-stage1-current build -p gpt-oss-120b-guest \
 --no-default-features --features export --profile nostd \
 --target polyasm64-unknown-unknown -Zbuild-std=core,alloc,panic_abort
```

The product is `polyasm64-unknown-unknown/nostd/gpt_oss_120b_guest.poly` below
that target directory. The ordinary source library follows the same compiler
settings in [SOURCE_OBJECT_CONTRACT.md](SOURCE_OBJECT_CONTRACT.md).
