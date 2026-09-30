# Kernelwise artifact serving

Primary installation: `/mnt/build/claude-npu/b7/furiosa_llm/`.
`api.py:339` selects the artifact engine through `fxb is None` plus `artifact.json`.
`api.py:510..575` reads pipeline metadata and calls NativeLLMEngine with the artifact directory.
`api.py:461..481` passes `fxb_path` to the v3 engine; `cli/serve.py:435` exposes `--fxb`.
The artifact route retains the original kernelwise public ports and per-layer tensor bindings.
The explicit FXB route uses the v3 fused tokenwise ABI.

The original `artifact.json` has `composition_type=kernelwise`, schema 3.0 and pipeline v0.2.0.
Its TP4 pipeline device is `npu:0:0-3`; the template owns this topology.
`artifact/builder.py:459` names each EDF ZIP member `<data_blob>.edf`.
The original bundle has 23 EDF members and the artifact pipeline references their IDs.
`artifact_export.rs` pairs source-linked compiled stages with `stage.artifact_blob` IDs.
`model_binary::write_edf_bundle_file_streaming` writes the same generated EDF payloads into `binary_bundle.zip`.
The compiler also writes `compiled.fxb` with generated EDF member paths and its own manifest.
The export preserves artifact scheduler bindings, public port order and dense parameter names.
`param_files` points to exported `model.safetensors`; metadata identifies the own compiler.

Deployment options: `pe_object_link.license_file`, `artifact.template`, and each stage's `artifact_blob`.
`pe_object_link` preserves checkpoint operands; `artifact.template` selects kernelwise export, while the WTL path applies transforms.
The original checkpoint provides `lm_head.weight` and BF16 RoPE cache `[32768,32,2,2]` alongside weights and biases.

Current Qwen compilation command:
```sh
/mnt/build/connected-data-lake/target/release/polytime-fxb compile --polyasm /mnt/build/polytime-goal2-qwen/qwen-final-bf16-whole-dpe.poly --model /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct --layout /mnt/build/polytime-goal2-qwen/layout-pe-object.json --loader-identity /mnt/build/polytime-goal2-qwen/loader-canonical.json --output /mnt/build/polytime-goal2-qwen/qwen-pe-linked.fxb --export-model /mnt/build/polytime-goal2-qwen/qwen-pe-model
```
Serving consumes the exported artifact directory:
```sh
furiosa-llm serve /mnt/build/polytime-goal2-qwen/qwen-pe-model --devices npu:0:0-3 --no-enable-jit-compilation
```
The goal2 VM launcher selects this route with `RNGD_STAGE2_ENGINE_MODE=artifact` and the exported directory argument.
Compiler build: release exit 0, 7.36 s. Actual export: exit 0, 0.22 s, 23 EDFs, 289 dense parameters, 996486552B checkpoint.
