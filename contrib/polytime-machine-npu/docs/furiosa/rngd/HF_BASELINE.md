# Official Serving Baselines on RNGD

The measurements in sections 1–6 are archived host runs from an earlier
workflow. They carry no independent Linux VM serving receipt and therefore
do not count toward the current VM-only acceptance or the final 0% result.
The current four-card VM workflow is
[`run-official-gpt-oss-vm.sh`](../../../../../hack/polytime/furiosa-npu/run-official-gpt-oss-vm.sh);
its boot and model-load transcript is
`/mnt/build/official-gpt-oss-vm/serve.log` on `furiosa-npu-sandbox`.
An HTTP result from that VM, with cURL raw rows, is the acceptance source for
the official serving comparison.

## Two-card publication and available FXBs (checked 2026-09-24)

The [FuriosaAI announcement](https://furiosa.ai/blog/serving-gpt-oss-120b-at-5-8-ms-tpot-with-two-rngd-cards-compiler-optimizations-in-practice)
reports 5.8 ms per output token on **two RNGD cards** for a latency-focused,
single-user demo with a small, unspecified batch. It says the model needs at
least 60 GB and that the demo used tensor parallelism across the two cards.
It does not give an exact batch size, prompt/output lengths, TPOT timing
boundary, SDK version, checkpoint revision, or executable bundle. These
missing conditions prevent a same-configuration reproduction from the post
alone. The post is dated 2025-10-15, before either local FXB was built.

The [released Furiosa model card](https://huggingface.co/furiosa-ai/gpt-oss-120b)
instead specifies **TP32 PEs across four RNGD cards** (eight PEs per card).
The local `v2026.3` and September `main` card copies agree. Read-only ZIP
inspection of their sole local FXBs found `parallel_config` equal to
`{"tensor_parallel_size":32,"pipeline_parallel_size":1}` in both:

| Local source | SHA-256 of file | FXB manifest SHA-256 and SDK version |
| --- | --- | --- |
| `gpt-oss-120b-v2026.3/README.md` | `32c689e3b856cb402a3d3c4e0067c458699c3b53b3ab0f085a66b467dc1736c6` | TP32/four-card model card |
| `gpt-oss-120b/README.md` | `dfd76e289705ec63800ba4c2852c0795a532f2a563a3daf0f44eb887ede6b072` | TP32/four-card model card |
| `gpt-oss-120b-v2026.3/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb` | `0f049cfa22c3648e6c582427009c2f6ceb295f5e8e0bd5761a4cb6ee9ebe0f3a` | `922da6b7cd4bd4f9953d0a4535578a7354c84400db229e23a3f00e8034085de4`; `furiosa_llm=2026.3.0-rc.5` |
| `gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb` | `954543e540cbecf9dec2be251e7d3d9e5184650dbc690952e67ca7d152a84b97` | `e0ce170fcf9b00405ccf29d9ed0b9bb8e06ea40666d7c93f7ae5ff4b776a9b4f`; `furiosa_llm=2026.4.0-rc.0` |

The FXB manifests record creation on 2026-06-29 and 2026-09-10,
respectively. Both were built after the 2025 demonstration.

These pinned FXBs provide no evidenced TP16/two-card configuration. A
two-card reproduction requires a separately compiled and SDK-compatible
two-card bundle or a verified JIT route; selecting two devices cannot change
the TP32 declared by these bundles. The stable FXB served successfully with
`furiosa-llm==2026.3.0` in the four-card VM. The staged public
`2026.4.0b7` loader rejected the September FXB manifest before HTTP
readiness, as recorded below.

The latest [four-card VM token-ID report](../../../tests/reference/hf-baseline/gpt-oss-120b-2026-09-24-token-ids-vm.json)
(SHA-256 `566b1434d190ac0d68bcc3220486ede2d7a9cfbf02711b9505bde814cad0e9f8`)
establishes official serving: 20/20 HTTP 200, median 4,505.137 ms whole
request, 256 server-counted completion tokens and 249 streamed token IDs.
Its 17.6825 ms observed-ID interval is diagnostic; the strict TPOT is
unverified because seven counted tokens have no streamed ID. Card count,
bundle vintage and unpublished demo conditions also differ from the 5.8 ms
announcement. The Polytime endpoint supplied no HTTP responses, so neither
the two-card target nor a cross-server speed ratio has a measured verdict.

## Independent four-card Linux VM receipt (2026-09-24)

The current workflow boots guest kernel `6.8.0-136-generic` with all four
physical RNGD PCI functions passed through by VFIO. In that guest,
`furiosa_rngd` reports `rngd is ready` for `npu0` through `npu3`. The
`furiosa-llm==2026.3.0` server loads the 15-shard GPT-OSS-120B checkpoint
using the pinned TP32 FXB, reports 60.8 GiB of parameters, and opens
`0.0.0.0:8000`. Host-forwarded `/health` answered HTTP 200.

The first independent cURL POST to `/v1/chat/completions` used the exact JSON
in `/mnt/build/first-chat-request.json` on `furiosa-npu-sandbox`. The VM
answered HTTP 200 with assistant content `Paris`, reasoning text, and
`prompt_tokens=84`, `completion_tokens=15`. cURL reported response-head
arrival at 0.669629 s and whole transfer at 0.669686 s. The request,
response and timing-file SHA-256 values are respectively
`fbc11a79026fd5e9ee67cf133189982ae76089a19195ed179d1da78926b70b44`,
`f234659e0db10a87d8dee83e9f68615552766ce90f16259001fc81e872b3c1a6`
and `b34a3269e4fed60123328d8f6aaf8ca22bed780a07edf14a2c4a117253368a77`.
The VM serial transcript is
`/mnt/build/official-gpt-oss-vm/serve.log` on the same host. Repeated
streaming cURL rows are a separate gate; this first request establishes
serving and model output only.

The independent streaming loop then sent twenty sequential requests with a
256-token output limit to the official VM. All twenty answered HTTP 200. The
raw SSE bodies, cURL timings, request body and server transcript are copied
to `/mnt/build/polytime-npu-work/official-gpt-oss-baseline-2026-09-24/` in
the local workspace. The [measurement JSON](../../../tests/reference/hf-baseline/gpt-oss-120b-2026-09-24-vm.json)
has SHA-256
`0b5862b8393113acf3b7a6fdb3901047a38c21d4200fedc8a99d5e8f129b55ed`.
The copied VM `serve.log` SHA-256 is
`f83cd811ab9908d8588d0b880a9a1aff22434b5c122bdb4d81a8b2e5e85371d6`.
Local and remote SHA-256 manifests for all fifteen checkpoint shards and the
two prebuilt FXB files match byte for byte. Their common manifest SHA-256 is
`1362039082794bb50d678aff8db2abff111ab9fc72a2c7b08711d1f7c2df4658`;
both manifests are in that local evidence directory.

| VM official run, 20 requests | Median |
| --- | ---: |
| Whole cURL request | 4437.18 ms |
| First generated SSE content or reasoning delta | 134.45 ms |
| Span from first to last generated delta | 4302.10 ms |
| Server-reported completion tokens | 256 |
| Nonempty SSE content or reasoning deltas | 247 |

The server's token total includes nine tokens beyond the observed SSE delta
count. The strict TPOT verifier therefore leaves the official TPOT field
empty. `(request_ms - response_head_ms) / (completion_tokens - 1)` is 17.39 ms
at the median, but it includes prefill and is retained only as a diagnostic
arithmetic column. The published 5.8 ms target used two cards and conditions
different from this four-card VM run. The Polytime gateway endpoint did not
answer in this loop, so the cross-server performance comparison and whole
final acceptance remain **0%**.

## September revision compatibility check (2026-09-24)

A second four-card Linux VM selected the checkpoint's September prebuilt FXB,
`gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`, with the public
`furiosa-llm==2026.4.0b7` prerelease and compiler JIT disabled. All four guest
drivers reached ready state. The ZIP holds 373 entries and an 89,824-byte
`manifest.json` with `format_version=2`, `model.architecture=GptOssForCausalLM`,
and `versions.furiosa_llm.version=2026.4.0-rc.0`. The SDK loader returned
`failed to read architecture from FXB manifest` before HTTP readiness, with
server exit code 1. The VM serial receipt at
`/mnt/build/polytime-npu-work/official-gpt-oss-baseline-2026-09-24/serve-latest.log`
has SHA-256
`a3c380337c8ab1e23066f13cb891a8beba474578abc3a05562dfd03f7ae9269d`.
All four host PCI functions returned to `furiosa_rngd` with clear overrides.
This run establishes the public prerelease loader's compatibility boundary;
the stable 2026.3.0 VM HTTP receipts above remain the completed serving
baseline.

## Token-ID cURL series and PE recovery (2026-09-24)

The September FXB compatibility run left the earlier official server's PE
state observable on a later 2026.3.0 VM attempt. That attempt reported
PE_ATU firmware code `-16` and `EBUSY` during model load. The
[recovery procedure](../../../REVERSE_ENGINEERING.md#recovery-of-all-pe-groups-after-an-interrupted-four-card-server)
used a separate four-card VFIO Linux VM to send source-derived management
ID103 with masks `0x0f` and `0xf0` on each card. Eight command completions,
guest poweroff and all four restored host `furiosa_rngd` bindings are recorded
in the local `recover.log` (SHA-256
`c7042990dd629e25c22c9a09d52b74ebd0645a042395ddbf6ffa5fec4c8d65f9`).
The subsequent 2026.3.0 official VM loaded the whole checkpoint and served
HTTP again.

The follow-up measurement sent the fixed request, “List the integers from 1
through 100 separated by commas,” with `max_tokens=256`,
`reasoning_effort=low`, `temperature=0`, `stream=true`,
`stream_options.include_usage=true` and `return_token_ids=true`. One warm-up
and twenty recorded cURL processes ran sequentially through QEMU's host
port forward to `/v1/chat/completions` inside the four-card KVM guest. The
[pinned report](../../../tests/reference/hf-baseline/gpt-oss-120b-2026-09-24-token-ids-vm.json)
has SHA-256
`566b1434d190ac0d68bcc3220486ede2d7a9cfbf02711b9505bde814cad0e9f8`.
Raw SSE bodies, request JSON, cURL error files and the report are under
`/mnt/build/polytime-npu-work/official-gpt-oss-baseline-2026-09-24/official-baseline-tokenid-loop/`.

| Official VM, twenty recorded requests | Median |
| --- | ---: |
| HTTP success | 20/20 |
| Whole cURL request | 4505.137 ms |
| First emitted token ID | 118.029 ms |
| Span between first and last emitted token IDs | 4385.256 ms |
| Server-reported completion tokens | 256 |
| SSE token IDs | 249 |
| Nonempty SSE text deltas | 247 |
| Strict full-token TPOT | Unverified |
| Observed-ID span ÷ 248, diagnostic | 17.6825 ms |

Every row reported 256 completion tokens and emitted 249 token IDs. The
first independent SSE body contains 252 JSON events, 249 token IDs and 247
nonempty text deltas; the server's usage also identifies four reasoning
tokens. Its cURL result was HTTP 200, 4.613971 s total and 0.008027 s to
the response head. The copied first SSE body SHA-256 is
`c839e775f362540e06760f9d6bd5c9c3fba40645cffc7796133fac7aecee8ad8`.
The 17.6825 ms value divides the observed span by the 248 intervals between
visible IDs. Seven server-counted tokens have no streamed ID, so the strict
full-token TPOT field remains null and the published 5.8 ms comparison has
no verdict from this series. The Polytime gateway endpoint supplied zero
HTTP responses in the same measurement invocation, preserving the complete
final acceptance at **0%**.

The guest SSH command bridge reported `systemd-detect-virt --vm=kvm` before
the measurement shutdown. After the rows were copied, the server received
TERM inside the guest; its log shows `Scheduler exits normally`,
`Application shutdown complete`, `OFFICIAL_VM_SERVER_EXITED rc=143`, and guest
poweroff. The host wrapper restored all four PCI functions to
`furiosa_rngd` with clear overrides. The copied final VM log SHA-256 is
`3db87d13ab6517bff6c301f19ad0f83cc413e8180ba8e76ede827101ef9af7c7`.
That wrapper version returned 1 for every server exit, including this
operator-requested shutdown; the current script has an explicit guest stop
marker for subsequent runs. The source-derived PE recovery VM itself
returned zero and restored all four host drivers.

The [2026.4 quick start](https://developer.furiosa.ai/v2026.4.0/en/get_started/furiosa_llm.html)
names SDK `2026.4.0b15`. The [public PyPI release index](https://pypi.org/pypi/furiosa-llm/json)
on 2026-09-24 exposed `2026.4.0b7` as its latest 2026.4 prerelease; direct
lookups for b15 and 2026.4.0 returned HTTP 404. The b7 `fxb show` command
reproduced the September manifest parse error without an NPU. The VM
controller now checks that parser before binding the four cards in
`serve-latest` mode. The 2026.3.0 FXB and SDK pair supplies the verified
whole-model HTTP baseline above.

This document fixes the references the polytime path is compared against: the
official Furiosa-LLM serving of `furiosa-ai/gpt-oss-120b`, measured with the
same cURL loop that measures `wasm-direct gateway`.

## 1. Conditions

| Item | Value |
|---|---|
| Host | furiosa-npu-sandbox, Ubuntu 24.04.4, kernel 6.8.0-136 |
| Cards | four RNGD, firmware 2026.2.2 c96cc0d |
| Driver | furiosa-driver-rngd 2026.3.1 e28c5c0 |
| SDK | furiosa-llm 2026.3.0 (rev a13b5a4), the stable release used in this archived run |
| Model revision | `v2026.3`, commit 293b9a87fe31441d0f8fefd6b6db153eb3165104 |
| Placement | tensor parallel 32 PEs, one DP entry over npu0..npu3 pe0-7 |
| Command | `HF_HUB_OFFLINE=1 furiosa-llm serve furiosa-ai/gpt-oss-120b` |

The SDK asks the Hub for revision `v2026.3`. That revision and `main`
(`v2026.4`, commit b32e01e6662893deb640582ae8712b9a47e2f737) carry byte-equal
LFS weights and tokenizer: all sixteen shared LFS files match by sha256. They
differ in the compiled artifact, `gpt-oss-120b-6317c7f93b-6f1dded303-
2606290751.fxb` for `v2026.3` and `gpt-oss-120b-fc43f6a779-c03e584974-
2609100217.fxb` for `main`, and in README.md. `main` targets the newer
2026.4.0 prerelease SDK, so `v2026.3` is the revision the stable 2026.3.0
command serves. Every file the server read was verified against the revision's LFS
sha256 before launch, and the cache was laid out so the Hub is never
contacted.

The server loaded 60.8 GiB of parameters in 15.2 s and answered the model
card's example request, "What is the capital of France?", with Paris.

## 2. The loop

```sh
hack/polytime/furiosa-npu/measure-chat-completions.sh \
    URL LABEL OUT_DIR 20 2 256
```

- Twenty requests, each an independent cURL process on a fresh connection,
  one after another, after two warm-up requests that stay out of the rows.
- One fixed body: the prompt "Explain in three sentences how a systolic array
  multiplies two matrices.", `max_tokens` 256, `temperature` 0,
  `reasoning_effort` low, streaming with usage included.
- TTFT is the arrival of the first chunk that carries reasoning or content.
- TPOT is the span from that chunk to the last text-carrying chunk, divided
  by `completion_tokens - 1`.
- The loop ran on the accelerator host against `localhost:8000`, so network
  time is absent from every figure.

## 3. Result

Raw rows: `tests/reference/hf-baseline/gpt-oss-120b-official.csv`, sha256
af543e8ea4613d31ba262f36042771ddda1d6b1bbd4d29af9cc6e9b591745510.

| Figure | Median | p90 | Min | Max |
|---|---|---|---|---|
| TTFT | 125.8 ms | 131.9 ms | 125.1 ms | 142.4 ms |
| TPOT | 15.32 ms | 15.90 ms | 14.37 ms | 16.08 ms |
| Total | 3.184 s | 3.290 s | 2.985 s | 3.329 s |
| Completion tokens | 199 | 199 | 199 | 199 |
| Tokens per second | 62.5 | 66.6 | 59.8 | 66.7 |

Twenty of twenty requests answered HTTP 200. An earlier run of the same loop,
which timed the first byte instead of the first token, gave a TPOT median of
15.10 ms; the two agree within 1.5 percent.

## 4. Relation to the published figure

FuriosaAI published 5.8 ms per output token for gpt-oss-120b on two RNGD
cards, in the post recorded in
`tests/reference/rngd-published-performance.json`. This archived host run
served four cards at batch one and calculated 15.32 ms with its own SSE
delta rule. It has different card count and incomplete published conditions;
the independent VM run above also leaves strict full-token TPOT unverified.
Thus 15.32 ms is an archived four-card host result, while 5.8 ms remains a
published two-card target without a same-configuration local reproduction.

## 5. What the gateway comparison uses

The polytime measurement runs the same script, with the same body, against
`wasm-direct gateway` serving `examples/ai-inference/gpt-oss-120b` on the same
host, and its rows sit beside these under the same column names.

## 6. qwen3:32b at batch 32

FuriosaAI published that qwen3:32b on four RNGD cards at batch 32 "improved
from approximately 750 TPS to 1,100 TPS". The official path reproduces and
exceeds that figure on this host.

| Item | Value |
|---|---|
| Model | `furiosa-ai/Qwen3-32B-FP8`, revision `v2026.3` |
| Commit | 625ea5aad727bfa49d53e05b211eb43d682bf70f |
| Verification | ten LFS files matched by sha256 on the accelerator host |
| Command | `HF_HUB_OFFLINE=1 furiosa-llm serve furiosa-ai/Qwen3-32B-FP8` |
| Placement | tensor parallel 32 PEs over npu0..npu3, 32.0 GiB loaded in 4.1 s |

The loop:

```sh
hack/polytime/furiosa-npu/measure-batch-throughput.sh \
    URL MODEL LABEL OUT_DIR 32 5 512
```

Each round opens 32 streams at once, every one asking for 512 tokens with
`ignore_eos`, after one warm-up round. Decode TPS is the sum of
`completion_tokens - 1` over the streams divided by the window in which all
32 decode at once, from the latest first token to the earliest last token.
Wall TPS is every completion token over the round's whole wall time.

Raw rounds: `tests/reference/hf-baseline/qwen3-32b-fp8-b32-official.json`,
sha256 a75f45a3ca5316db5555f0f86b5d4e1df1a3ecd2d5859896582ac9710bdbc80e.

| Round | Streams | Wall | Decode TPS | Wall TPS |
|---|---|---|---|---|
| 1 | 32/32 | 14.07 s | 1240.4 | 1164.4 |
| 2 | 32/32 | 13.99 s | 1246.3 | 1171.0 |
| 3 | 32/32 | 14.00 s | 1243.4 | 1170.4 |
| 4 | 32/32 | 13.98 s | 1248.8 | 1172.1 |
| 5 | 32/32 | 13.99 s | 1246.2 | 1171.2 |

Median decode throughput is 1246.2 TPS and median wall throughput 1171.0
TPS. Every one of the 160 streams produced exactly 512 tokens. Both figures
stand above the published 1,100 TPS, so this host's four cards deliver the
published qwen3:32b figure through the official stack, and 1,100 TPS is the
bar the polytime path meets on the same hardware.
