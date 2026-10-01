# 자체 EDF Qwen 서빙

native layout 컴파일은 자체 EDF 33개와 `artifact.json`을 만든다. `furiosa-llm serve <artifact> --devices npu:0:0-3 --no-enable-jit-compilation`이 자체 모듈 위에서 이를 적재한다. 48 token prompt → 16 token 생성의 token id는 공식 Qwen과 같다(`1, 2, 3, 4, 5, 6`). 고정 VM 요청 지연은 자체 281.4 ms, 공식 166.7 ms, 비 1.689 [1.641, 1.739]다. PE trace로 prefill 66 ms(공식 20.4), decode step 13.4 ms(공식 8.3)이고 step 사이 host 간격은 두 arm 모두 0.7 ms다.

| 항목 | 계약 |
|---|---|
| tied embedding | export checkpoint가 `lm_head.weight`와 `model.embed_tokens.weight`를 함께 싣는다 |
| decode bucket | layout T에 1을 두어 sequence 하나의 decode step이 B=1 attention·T=1 stage로 돈다([KERNELWISE_SERVE.md](KERNELWISE_SERVE.md)) |
| PE 실행 제한 | 모듈 인자 `ipc_timeout_ms` → IPC `Inst::Init` leaf 끝 u64 초 |
| `--fxb` 경로 | [FXB_SERVE_PORTS.md](FXB_SERVE_PORTS.md)의 11+2 operand 템플릿 |
| profile | layout `profile: true` → stage·body·bulk copy CNTVCT 합이 lead PE IPC queue `0x408000..0x40e000`(EDF당 512 B)에 쌓이고 모듈 인자 `pe_profile`이 BAR2로 읽는다 |
| 출력 기록 | 출력 port의 HBM 내용은 VM·모듈 재적재를 거쳐 유지된다. 비교 실행은 다른 prompt 요청을 먼저 보내 직전 결과를 덮는다 |

decode step 호출당 지연(B=1, T=1, A=128, profile build):

| stage | 지연 | 구성 |
|---|---|---|
| first | 116 µs | Q·K·V matmul 16 µs씩 |
| mid ×23 | 339 µs | matmul 231(down split-K 5 part 포함), RMSNorm 28, bulk copy 16, SiLU·곱·합 18 |
| decode attention ×24 | 98 µs | 본문 79(QK 27, PV 18, exp 7, staging 16) |
| last | 1135 µs | LM head 약 880(weight DMA 272 MB) |

prefill(48 token) 호출당: first 0.72, mid 1.78(matmul 0.88, RoPE 0.17, RMSNorm 0.23, 합 0.06), attention 0.84(softmax 0.38), last 2.83 ms.

row-wise stage는 끝 row와 같은 뒤쪽 row 묶음을 한 번 계산하고 출력 row를 복제한다(`serving.rs::leading_rows`, `replicate_rows`). window 하나를 넘는 row의 residual·bias 합은 HBM row 전체에 vector stream 한 번으로 돌고, RMSNorm은 row group을 SCM window로 옮겨 계산한다.

PE 코어 접근: HBM load ≤32 B당 300 ns, store 70-80 ns, SCM load 2 ns. `MemoryCopy` ≥256 B는 lead PE tensor DMA(`native_copy.rs`)가 옮긴다. native stack은 SCM task window `0x314000..0x360000`에 놓인다.

source 좌표: `polytime-fxb-compiler/src/{manifest,descriptor,edf,native_copy,native_matmul,native_stream,native_task,device_separate_attention}.rs`, `polytime-machine-host/src/arch/aarch64/emitter.rs::emit_MemoryCompare`, `examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs`, `examples/furiosa-npu-driver-rngd/guest/src/kmod/pe.rs::{pe_profile,pe_trace}`.
