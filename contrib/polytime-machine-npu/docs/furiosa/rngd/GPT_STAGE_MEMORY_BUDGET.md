# GPT stage-model memory admission

`guest/src/checkpoint.rs::load_and_hold` compares `/proc/meminfo`'s
MemAvailable with the encoded payload plus its transient loading allowance.
It publishes `stage_model::Model` when the available budget covers that amount.
The guest uses the same choice for ordinary CPU execution and NPU-marked calls.

The checkpoint index declares 65,248,815,744 bytes of tensor payload.
The previous allowance added 12.5% plus 1 GiB, yielding 74,478,659,536 bytes.
The four-card gateway reported 70,650,272 KiB available, selected streaming,
and returned a decoder-step error before resident model calls started.
That response is `gpt-gateway-current-runtime.json` under
`experiments/rngd-gateway-20260929T090842/`.

The stage loader reads one complete embedding or head table, then converts
its bytes to BF16 storage. The largest concurrent table buffer is
`VOCAB * WIDTH * 2 = 201088 * 2880 * 2 = 1,158,266,880` bytes.
Expert tensors arrive one expert at a time and use smaller temporary buffers.
The revised allowance adds that table buffer plus 1 GiB to the payload,
yielding 67,480,824,448 bytes. The extra GiB covers tokenizer and working storage.
`Model::load` retains the encoded tensors after this budget decision.
The 64-bit allocation path is described in [LLVM_DATA_POINTERS.md](LLVM_DATA_POINTERS.md).

Source: `examples/ai-inference/gpt-oss-120b/guest/src/checkpoint.rs` and
`stage_model.rs`; dimensions come from the guest's ordinary model configuration.
The serving VM retains its 64 vCPU / 104 GiB configuration.

The rebuilt image is `/mnt/build/polytime-goal3-gpt/gpt-http-resident-entry.poly`,
12,827,188 B with 1,860 emitted records. Its guest build uses:

```sh
env CARGO_TARGET_DIR=/mnt/build/polytime-goal3-gpt/poly-target CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=llvm POLYASM_LLVM_EMITTER=/mnt/build/connected-data-lake/target/debug/polyasm-llvm-emit cargo +polyasm-stage1-current rustc -Zbuild-std=core,alloc --locked -p gpt-oss-120b-guest --target polyasm64-unknown-unknown --profile nostd --no-default-features --features export -- -Csave-temps
```

The emitter selects entry `18gpt_oss_120b_guest13polyasm_entry`, links the current
16 CGU objects, root object and `gpt_oss_120b_guest.polyasm-bitcode/*.bc`,
and uses `--llvm-merge-functions=false`.
