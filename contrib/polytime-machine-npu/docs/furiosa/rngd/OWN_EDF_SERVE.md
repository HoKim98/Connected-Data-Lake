# 자체 EDF Qwen 서빙

native layout 컴파일은 자체 EDF 25개와 `artifact.json`을 만든다. `furiosa-llm serve <artifact> --devices npu:0:0-3 --no-enable-jit-compilation`이 자체 모듈 위에서 이를 적재하고 HTTP 200으로 응답한다. prefill 첫 토큰은 공식 Qwen과 같은 id 16(`1`)이고 top-5 후보 순서도 같다. logprob은 `1` −0.5547(공식 −0.7453), `Here` −1.4302(공식 −1.3708)이다.

| 항목 | 계약 |
|---|---|
| tied embedding | export checkpoint가 `lm_head.weight`와 `model.embed_tokens.weight`를 함께 싣는다 |
| PE 실행 제한 | 모듈 인자 `ipc_timeout_ms` → IPC `Inst::Init` leaf 끝 u64 초 |
| `--fxb` 경로 | `npu_module.rs:129`가 9입력 first EDF의 포트 10을 요구한다 |
| profile | layout `profile: true` → stage·body·bulk copy CNTVCT 합이 lead PE IPC queue `0x408000..0x410000`에 쌓이고, 모듈 인자 `pe_profile`이 BAR2로 읽는다. probe pair 16은 MIDR·ISAR1이다 |
| dense prefill | prefill word 17 = dense workspace byte, layout `contraction_widths` = K·V 행 수([DENSE_PREFILL.md](DENSE_PREFILL.md)) |
| logits 기록 | 출력 port의 HBM 내용은 VM·모듈 재적재를 거쳐 유지된다. LM head 앞에 logits 무늬를 쓰는 실행이 stage 출력의 기록 여부를 가른다 |

prefill 한 요청(48 token, 고유 row 49, 고정 VM, profile layout, 118 ms):

| stage | 호출당 지연 |
|---|---|
| first | 0.93 ms |
| mid ×23 | 2.92 ms: matmul_f32 6회 0.80(down split-K fold 0.32), up 0.12, SiLU×up 곱 0.58, `rms_norm_rows` 0.40, residual·bias 합 0.25, RoPE 0.17, bulk copy 0.29 |
| attention ×24 | 1.12 ms: QK 0.08, softmax 0.54, PV 0.12 |
| last | 4.5 ms: LM head 1.6 |

행렬 leaf는 [STATIONARY_MATMUL.md](STATIONARY_MATMUL.md), 코어 본문은 [NATIVE_CORE.md](NATIVE_CORE.md), SiLU는 [NATIVE_STREAM.md](NATIVE_STREAM.md)를 따른다.

PE 코어 접근: HBM load ≤32 B당 300 ns, store 70-80 ns, SCM load 2 ns. row-wise glue는 stage마다 하나인 staging window 셋(row-wise 50 KiB, attention 32.5 KiB)으로 row 묶음을 옮겨 계산하고, `MemoryCopy` ≥256 B는 lead PE tensor DMA(`native_copy.rs`)가 옮긴다. native stack은 SCM task window `0x314000..0x360000`에 놓인다: mid 271 KB, attention 291 KB.

row-wise stage는 끝 row와 같은 뒤쪽 row 묶음을 한 번 계산하고 나머지 출력은 복사한다(`serving.rs::leading_rows`, `replicate_rows`). O·down residual 합은 다음 RMSNorm과 같은 row 묶음에서 끝난다(`residual_norm_rows`).

source 좌표: `polytime-fxb-compiler/src/{descriptor,native_core,native_copy,native_matmul,native_softmax,native_stream,native_task,device_separate_attention}.rs`, `examples/furiosa-npu-driver-rngd/guest/src/kmod/pe.rs::{pe_profile,pe_trace}`.
