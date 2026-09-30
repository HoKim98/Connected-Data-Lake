# GPT legacy FXB with SDK2026.3

Installed NPU-host SDK root: `/mnt/build/venvs/furiosa-llm-2026.3.0/`.
Python source root: `lib/python3.12/site-packages/furiosa_llm/` under that directory.
Entry point `bin/furiosa-llm` uses the SDK's Python and `furiosa_llm.cli.main:main`.
`cli/serve.py:418` declares `--fxb`; `:357` uses BooleanOptionalAction for JIT, defaultfalse.
`server/models.py:41..57` passes FXB/devices/DP/PP/scheduler/I/O pool/JIT to `LLM`.
Its LLM call has0 tensor-parallel-size arguments; the selected FXB supplies TP32/PP1.

Exact guest-chroot server command:
```sh
/mnt/build/venvs/furiosa-llm-2026.3.0/bin/furiosa-llm serve /mnt/build/models/furiosa-ai/gpt-oss-120b --fxb /mnt/build/polytime-stage2-own-gpt-fxb-vm/model.fxb --served-model-name furiosa-ai/gpt-oss-120b --host 0.0.0.0 --port 8000 --no-enable-jit-compilation
```
Current runner selects this executable with `RNGD_SERVER_EXECUTABLE=/mnt/build/venvs/furiosa-llm-2026.3.0/bin/furiosa-llm`.
Its environment supplies offline HF/Transformers reads and `TIKTOKEN_RS_CACHE_DIR=/tmp/tiktoken-rs-cache`.
Original stock legacy FXB: `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb`,946838734B.
Root selects the original or compiled legacy bundle as the runner's `model.fxb`.

SDK2026.3 `api.py:337..364` routes explicit FXB to the v3 engine.
`:400..415` loads HF config/tokenizer and derives max_position_embeddings.
`:430..447` calls NativeLLMEngine with17 positional arguments, ending in served_model_name and fxb_path.
The stock config uses model_type gpt_oss, MXFP4, hidden2880,36layers,128experts,vocab201088,max_position_embeddings131072.
Public defaults: auto devices, DP/PP inference, max_io_memory_mb2048, JITfalse.
`server/serving_chat.py:134` selects Harmony from model_type gpt_oss.
The same config, tokenizer,15 MXFP4 shards and legacy297 kernel roles remain the serving inputs.

B7 `api.py:464..484` retains these17 arguments and adds draft_fxb_path plus serialized KV-transfer config.
B7 also infers generation/pooling task metadata; SDK3's v3 path sets task generate directly.
The current GPT legacy command selects generation in both paths.
Use one SDK/model/FXB/VM configuration for the original-module and own-module pair; root collects actual responses and timing.

Ready SDK resources read on2026-09-28: the NPU-host `/mnt/build/venvs` contains2026.3.0 and2026.4.0b7.
Each root supplies `bin/furiosa-llm`, `lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so` and its distribution METADATA.
B7 METADATA pins native-llm-common, llm-native and torch-ext to2026.4.0b7; SDK3 uses2026.3.0 for the same family.
Both select torch2.10.0, transformers5.1.0 and openai-harmony0.0.8.
`find /mnt/build/venvs -maxdepth 7 -type f -name 'llm_native*.so'` reproduces the two native paths.
The NPU-host `/mnt/build` wheel search through depth7 returns0 `*furiosa*llm*.whl` files.
The highest ready runtime in this resource scope is2026.4.0b7; current legacy297 serving uses the prepared SDK3 or B7 executable.
