# GPT-OSS gateway 배치

`wasm-direct gateway`는 GPT guest `wasm_direct_service_ai_inference_gpt_oss_120b.poly`(`services/ai-inference/gpt-oss-120b`)와 그것이 읽는 checkpoint만으로 stage·카드 배치를 만든다. 칩 수·카드 위치·port는 warm-up 관측과 polylogy 조사에서 나온다.

## Guest 구조

guest는 `transformers`의 `GptOssForCausalLM`과 같은 구조다: 참조 연산자마다 `wasm_direct_core::math::op` 호출 하나(operator row 하나), 참조 순서·dtype 그대로다.

- `Attention::forward`: q·k·v·o `Linear`(BF16 Gemm + bias), RoPE, cache scatter, QKᵀ·scale·mask, sink cat, max·sub·softmax, PV
- `Mlp::forward`: router `Linear`, `topk`, softmax, `one_hot`·`sum`·`nonzero`, hit expert마다 `index_select`, `mm_scaled`(E2M1 × E8M0) 둘, `apply_gate`, `index_add`
- `DecoderLayer::forward`, `Model::forward`: RMSNorm, residual add, layer 36개, 마지막 행 LM head

hit expert 순회 횟수와 expert 번호는 row 출력(`nonzero` 개수·값)에서 나온다. decode(T = 1)는 hit 4개·expert당 행 1개라 traced trip과 guard로 돈다. prefill의 순회는 [LOOP_PASSES](LOOP_PASSES.md)의 pass 하나다: pass 수 상한은 `get(..hit)`가 남기는 expert 수, expert마다 행 수의 capacity는 `found`가 담는 top_k·T, expert 번호(`expert_hit[k]`)는 pass 위에서 복사한 자리에서 읽는다.

## 후보 admission

`offload/discover.rs`는 직접 호출이 들어가는 record를 root로 삼고 `trace::candidates`(`source.rs::admissions`)가 root closure의 이식성을 본다. `source.rs::direct_call`은 직접 호출만 closure edge로 센다: operator row는 장치의 일이고 그 portable 본문은 CPU의 답이다.

- discovery (2층 checkpoint, 16 token prompt): 후보 3119개, CPU 본문 root 1070개; `GptOssForCausalLM::forward`·`DecoderLayer::forward`·`Attention::forward`·`Mlp::forward`·`Linear::forward`·`RmsNorm::forward_wide`·`Embedding::forward`·`RotaryEmbedding::forward`·`apply_gate`가 모두 port 후보다
- warm-up profile 순위 (operator row가 row 0개 closure의 열린 call을 닫는다): `GptOssForCausalLM::forward` 5.35 s, `DecoderLayer::forward` 4.92 s, `Mlp::forward` 4.84 s, `mm_scaled` 186 call 4.77 s, `Linear::forward` 44 call 0.47 s (candidate 시간 22.97 s 중)
- 관측의 trace·capture 시간은 열린 call의 시간에서 빠진다(`profile::exclude`): warm-up 끝에 다시 저장하는 profile도 CPU 시간 순위를 지키고, 다음 process가 같은 후보를 고른다
- CPU 경로 (release, 2층, 16+4 token): 요청당 5.4–6.9 s
- CPU 경로 (release, 36층, 128+16 token, 카드 4장 VM 92 GiB, `--max-local-threads 1`): TTFT 37.2 s, ITL 3.08 s, 요청당 83.5 s (`benchmarks/rngd-gpt-gateway-*`)

## Trace·compile

warm-up trace는 routing 판정(`x ≠ 0 && y ≥ 0`과 그런 And의 Or, `Derived::Ranges`)까지 걷는다. 2층 checkpoint·16 token prompt·4 token 생성, runner의 prompt id 식(`1000 + (k·7919 + n·104729) mod span`)에서 관측은 3 work로 끝나고 9 device stage(callee 4개)가 9.6 s에 compile된다:

| callee (record)                     | 관측                                                                                                                    |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `Generation::new` (4244)            | 첫 호출을 안쪽 호출에 넘기고, 둘째 work의 trace(5 min)에서 DPE `Gemm` 입력 행이 32 byte 경계를 벗어나 CPU 본문을 지킨다 |
| `GptOssForCausalLM::forward` (7992) | decode bucket의 key가 token id·위치 value word 3개에서 달라 CPU 본문으로 물러난다                                       |
| `DecoderLayer::forward` (4646)      | bucket 4개: prefill `end` 16(T 16), decode `end` 17·18·19(T 1); 입력 32, value word 19개; 위치마다 exact stage          |
| `Mlp::forward` (4484)               | bucket 2개(T 16, T 1)                                                                                                   |
| `Linear::forward` (4237)            | bucket `[0, 3]`·`[0, 2]`                                                                                                |
| `Generation::step` (4245)           | 둘째 호출의 bucket(value word 58개)이 다음 호출과 value word 4개에서 달라 CPU 본문으로 물러난다                         |
| `Continued::collect` (510)          | record 510 pc 36496의 load가 row-written 정수로 주소를 만든다                                                           |

관측은 초당 약 1.1×10⁷ step을 걷고 trace 하나는 `TRACE_STATEMENTS`(2³⁰) statement까지 걷는다: 36층 128 token prefill의 `Generation::new`·`forward`·`DecoderLayer::forward` trace는 그 한계에 닿는다.

prefill stage의 step 구성(cluster 0): vector chain 1925, barrier 814, DMA `Convert` 586, `MapBinary` 325, DMA `Fill` 322, DPE `Gemm` 307, vector `Convert` 241, guard 230, DMA `Scatter` 126, `Scan` 118, DMA `Gather` 103, `Reduce` 71, `TopK`·`Softmax`·DPE `Attend` 6씩.

## Device callable

`descriptor.rs`의 baseline callable(`raw::aarch64_with_replacements`)은 operator row record, allocator entry, root의 source closure(`MarkedRoot::reachable_records`) 밖 record를 모두 trap으로 바꾼다. machine-host `raw.rs::closure`는 `Xpcadd`·`FunctionAddress`도 따라가고 `CallIndirect`를 만나면 address-taken record 전체를 더하므로, closure 밖 실패 출구(`panic_bounds_check` → `<usize as Display>::fmt` → `Formatter::pad_integral`의 `CallIndirect` → `LOCAL_TASK_VTABLE::wake_by_ref`의 `RuntimeWorkWakeCurrent`)가 trap에서 끝난다.

- `mm_scaled` (E2M1 × E8M0, `[2, 2880]·[2880, 2880]`): cluster 2개, cluster마다 DPE `Gemm` 1 step, 5 batch, 125 command, text 21624 B
- `Linear::forward` (BF16 `[16, 2880]·[2880, 4096]` + bias, N을 cluster 2개가 2048씩): cluster 0은 DMA `Convert`·store·DPE `Gemm`·store 4 step, 83 command; cluster 1은 DPE `Gemm` 1 step, 77 command

## 로컬 실행

2층 checkpoint는 `num_hidden_layers` 2, `layer_types` 앞 2개, embedding·norm·LM head·layer 0·1 tensor 41개를 담은 `model.safetensors` 하나(5.8 GB)다. guest의 checkpoint 경로에 mount namespace bind(`sudo -n unshare -m`, `setpriv`로 사용자 권한 복귀)로 놓고 `--features npu,bench-http,runtime-jit,tracing` gateway가 `/v1/completions` 요청을 받으면 discovery·profile·trace·planning·compile이 CPU 호스트 하나에서 돌고 `deploying`에서 polylogy claim이 멈춘다.

## 관측 순서

| 규칙        | 내용                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 안쪽 먼저   | `offload.rs::defers`: 선택된 row 후보를 감싸는 후보는 첫 호출을 안쪽 호출의 관측에 넘기고, 안쪽에서 들어온 후보가 bucket이나 판정을 얻을 때까지 CPU 본문으로 돈다                                                                                                                                                                                                                                                     |
| 카드 메모리 | 안쪽 관측 호출이 이름 붙인 파일 상수는 열린 바깥 후보마다 host 구간 합집합으로 쌓인다(`note_enclosed`); 합이 카드 한 장의 `device_bytes`(50465865728 B, `runtime::backend::classes`)를 넘는 후보와, trace한 plan의 상수가 그 값을 넘는 bucket은 CPU 본문을 지키고, 그 callee의 모든 bucket이 같은 상수를 이름 붙이므로 이후 호출도 trace 없이 CPU 본문을 지킨다                                                       |
| call data   | key가 같은 variant의 모든 bucket과 서로 다른 이동량 `CALL_DATA_WORDS`(2)개 이상의 value word에서 다른 callee는 CPU 본문으로 물러난다: 한 위치가 정하는 word(끝, mask extent·stride)는 같은 양으로 움직여 하나로 센다; trace 전에 known variant의 key로 먼저 본다; class는 runtime word 하나(위치)를 읽으므로 위치 word만 다른 bucket이 class로 묶이고, 위치와 token id가 함께 다른 callee는 안쪽 호출에 관측을 넘긴다 |
| 상수 목록   | warm-up 상수는 서로 떨어진 host 구간으로 쌓인다(`note_constants`); 물러난 callee가 이름 붙인 구간은 목록에서 빠지고 안쪽 호출이 task로 다시 이름 붙인다; group home도 구간이고 `groups.rs::place`는 겹친 byte로 카드를 고른다                                                                                                                                                                                         |
| 덮기        | capture한 bucket의 이후 호출은 안쪽 호출을 각자의 관측에 남긴다: guard가 trap하는 호출에서 CPU 본문의 안쪽 호출이 자기 stage로 돈다                                                                                                                                                                                                                                                                                   |
| guard 서빙  | replay에 guard·again이 있는 stage는 호출마다 출력을 바로 내려받아 queue를 끝내고, trap이 그 호출의 CPU 본문으로 이어진다(`Deployed::guarded`); 같은 callee가 `ANSWERED_CALLS`(4)번 연속 CPU 본문으로 답하면 이후 호출은 CPU 본문으로 바로 돈다                                                                                                                                                                        |

## 관측 종료

`offload.rs::answered`는 관측한 work가 `OBSERVE_WORKS`(8)에 이르면 bucket 0개에서도 관측을 끝낸다: deployment가 "traced no bucket"으로 `cpu` 단계에 들어간다.

## VM 메모리

GPT VM(92 GiB)은 카드 NUMA node 한 개(64 GiB)보다 크다. `polylogy-control/src/vm.rs::memory`는 node의 `MemFree`+`FilePages`가 guest 메모리를 담는 VM에 `policy=bind`를, 그보다 큰 VM에 `policy=preferred`와 cpuset `mems` = online node 전체를 쓴다. bind 배치의 92 GiB VM은 `CONSTRAINT_MEMORY_POLICY` OOM으로 qemu가 끝난다. runner `--polylogy`는 이 정책을 담은 `polylogy_control.poly`가 있는 디렉터리를 가리킨다.

## Decode stage 분해

runner goal 2(`benchmarks/rngd-compiler-*`)는 stage마다 cluster 0의 종류별 PE 시간을 profile slot으로 읽는다(앞선 step을 기다리는 시간 포함).

| 종류                                        | GPT-OSS-20B-v2026.3 (prompt 1, 카드 1) | Llama-3.1-8B-v2026.3 (prompt 8, 카드 2) |
| ------------------------------------------- | -------------------------------------- | --------------------------------------- |
| stage 한 호출                               | 10.06 ms                               | 21.46 ms                                |
| dpe gemm                                    | 4.93 ms                                | 17.97 ms                                |
| vector-maps Convert                         | 0.96 ms                                | 0.16 ms                                 |
| dma Fill                                    | 0.42 ms                                | 0.04 ms                                 |
| vector chain (Convert, MapBinary, MapUnary) | 0.85 ms                                | 0.76 ms                                 |
| dpe attend                                  | 0.34 ms                                | 1.87 ms                                 |
| vector-normalize                            | 0.25 ms                                | 0.42 ms                                 |
| 공식 serve ITL(같은 VM)                     | 8.69 ms                                | 14.46 ms                                |

Llama dpe gemm은 cluster 0의 weight 절반 8 GB를 445 GB/s(PE당 111 GB/s)로 읽는다. 공식 Llama는 token마다 16 GB를 1.1 TB/s 넘게 읽는다.

## 16 key 이상의 decode Attend

GPT-OSS DecoderLayer stage(64 head, 8 KV head, 깊이 64, sink)의 decode Attend는 16 key 미만에서 KV head마다 PE 하나의 꼬리 flit 형태로 장치에서 돈다. 16 key부터는 온 flit과 꼬리 flit의 형태가 되고, 그 softmax pass는 확률 행을 slice SRAM `KEPT`(0x3_0000)에 두고 `P·V`로 넘긴다. Attend 행이 다음 `Gemm`(o_proj)의 첫 panel을 자기 명령 뒤에 upper weight buffer(`RING_HIGH` = 0x3_0000)로 post하면 그 전송이 확률 Main(route 10, commit)의 행과 겹쳐 PE queue가 선다(`os error 37`, TUC timeout). Attend 행은 panel을 post하지 않는다(`rows.rs`): GPT-OSS-120B의 DecoderLayer bucket이 8-23 key 모두 장치에서 돈다(호출당 0.5-0.6 ms). 서빙의 두 번째 prefill 호출은 첫 fused MXFP4 곱의 pair table·span·row를 앞 step이 post할 때 첫 Normalize에서 섰다; 각 fused 곱이 자기 것을 옮기면(`FIRST_STEPS`·`TABLE_STEPS` 0) GPT-OSS-120B가 네 카드 VM에서 서빙된다: prompt 8, 16 token에서 ITL 20.60 ms(공식 17.35), TTFT 220.8 ms(공식 86.5), id 4행 중 3행이 공식과 같다(`benchmarks/rngd-compiler-20261026T061500`).

카드 배치는 [GATEWAY_CARDS](GATEWAY_CARDS.md)에 있다.
