# GPT source FXB serving

2026-09-29. Qwen output and top5 equality precede this GPT placement.
Products reside in `/mnt/build/polytime-goal2-resume-gpt/`.
`gpt-source.poly` contains12,768,199B of ordinary Rust-derived PolyASM.
`layout.json` selects4 model functions and297 legacy EDF contracts.
The compiler emits `model.fxb` (947,343,264B) from687 checkpoint tensors.
The linked Apache-2.0 objects supply the declared physical PE bodies.

```sh
/mnt/build/connected-data-lake/target/release/polytime-fxb compile \
 --polyasm /mnt/build/polytime-goal2-resume-gpt/gpt-source.poly \
 --model /mnt/build/models/furiosa-ai/gpt-oss-120b \
 --layout /mnt/build/polytime-goal2-resume-gpt/layout.json \
 --loader-identity /mnt/build/polytime-goal2-resume-gpt/loader.json \
 --output /mnt/build/polytime-goal2-resume-gpt/model.fxb
```

The supplied baseline is `gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb`
in `/mnt/build/models/furiosa-ai/gpt-oss-120b/`. Its size is946,838,734B.
Both placements use the same64-vCPU104-GiB VM, authored module and SDK2026.3.0.

```sh
/mnt/build/venvs/furiosa-llm-2026.3.0/bin/furiosa-llm serve \
 /mnt/build/models/furiosa-ai/gpt-oss-120b \
 --fxb /mnt/build/polytime-goal2-resume-gpt/model.fxb \
 --served-model-name furiosa-ai/gpt-oss-120b \
 --host 0.0.0.0 --port 8000 --no-enable-jit-compilation
```
