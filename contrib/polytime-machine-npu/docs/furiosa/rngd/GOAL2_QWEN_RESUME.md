# Qwen source FXB serving

2026-09-29. The active sequence is goal2 Qwen, goal2 GPT, goal3 Qwen, goal3 GPT.
The current Qwen source is the ordinary Rust model used by the HTTP product.
Compilation selects its five marked functions and their ordinary call closures.

Products reside in `/mnt/build/polytime-goal2-resume-qwen/`.
`qwen-source.poly` contains10,356,936B; `layout.json` binds23 EDF contracts.
The compiler emits `model.fxb` (10,906,877B) and exports its EDF members
as `model/binary_bundle.zip` for the supplied kernelwise serving interface.
`model/model.safetensors` contains the exported checkpoint and serving tensors.
Apache-2.0 PE object linkage preserves the supplied instruction arenas and Copy maps.

```sh
/mnt/build/connected-data-lake/target/release/polytime-fxb compile \
 --polyasm /mnt/build/polytime-goal2-resume-qwen/qwen-source.poly \
 --model /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct \
 --layout /mnt/build/polytime-goal2-resume-qwen/layout.json \
 --loader-identity /mnt/build/polytime-goal2-resume-qwen/loader.json \
 --output /mnt/build/polytime-goal2-resume-qwen/model.fxb \
 --export-model /mnt/build/polytime-goal2-resume-qwen/model
```
