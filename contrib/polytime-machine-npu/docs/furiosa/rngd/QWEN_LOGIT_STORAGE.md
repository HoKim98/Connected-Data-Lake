# Qwen vocabulary output storage

`examples/ai-inference/qwen2.5-0.5b/guest/src/stage_model.rs` owns the
full vocabulary projection buffer in `Tensors` and the selected row in
`StageState`. A prefill call needs `tokens * VOCAB` output elements.
Each following decode call needs one row from the same allocation.

The full output uses `Vec<MaybeUninit<u16>>`. Growing it reserves element
storage; the final model stage supplies the BF16 values. Its length retains
the largest requested extent while the explicit token count selects active rows.
Input tensors, KV caches and attention workspaces retain their existing types.

`serving.rs::last_tokenwise_separate` forwards its arguments to
`last_tokenwise`, which writes the computed vocabulary rows through
`matmul_bf16` and copies any identical trailing rows from the last computed row.
The caller attaches the NPU hint to this ordinary function call. The resident
path completes its output transfer before returning to `StageState::run`.

After that call, `run` reads the initialized final row at
`(tokens - 1) * VOCAB` and copies exactly `VOCAB` values into `StageState.logits`.
Token selection and probability reporting read that initialized row.
The allocation and pointer representation keep the same ordinary CPU meaning.

Product: `/mnt/build/polytime-goal3-qwen/qwen-http-written-logits.poly`.
It contains1524 emitted records; the linked native image retains1517 bodies.
The gateway watches its copy at `serve/qwen-http.poly` in the same directory.
