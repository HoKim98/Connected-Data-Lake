# --fxb 경로의 gpt_oss operand layout과 stage word

`furiosa-llm serve <dir> --fxb model.fxb`는 gpt_oss 아키텍처 정의로 역할별 operand
layout을 만들고 EDF 입출력을 ordinal 순서로 결선한다([Qwen2 경로](FXB_SERVE_PORTS.md)와 같은
`npu_module.rs:60/:129` 검사). 공급 legacy FXB의 EDF 공개 포트 순서([GPT FXB §5](GPT_OSS_120B_FXB.md))가
이 layout이고, `llm_native.so`(2026.3.0, a13b5a4ca)의 gpt_oss weight 목록이 Weight 항목 순서를 정한다.

| 생성 위치 | weight 순서 |
|---|---|
| mid `0x2606ab6..0x2608714` | o weight·bias, post_attention_layernorm, router weight·bias, gate_up blocks·scales·bias, down blocks·scales·bias, 다음 층 q·k·v weight·bias, input_layernorm |
| last `0x26091a4..0x260a82d` | mid 앞 11개, model.norm, lm_head |
| first `0x260b1de..0x260b630` | embed_tokens, q·k·v weight·bias, input_layernorm |
| attention `0x263e702..0x263e792` | query(rotary_cache), weighted_v, self_attn.sinks |

checkpoint의 gate_up 텐서 하나가 up(입력 7..9)과 gate(10..12) 포트를 공급한다. 행 배치는 짝수 gate,
홀수 up이다. `examples/ai-inference/gpt-oss-120b/guest/src/serving.rs`의 stage는 같은 ordinal을
word 0부터 읽고, 그 뒤 word에 workspace·extent·f32 bit를 둔다.

| stage | 포트 word | 이후 word |
|---|---|---|
| first_tokenwise | 입력 0..13, 출력 14 query_flat, 15 hidden | 16 workspace, 17 T, 18 H, 19 Qh, 20 KVh, 21 D, 22 eps |
| mid_tokenwise_moe | 입력 0..27, 출력 28, 29 | 30 workspace, 31..42 T·H·I·Qh·KVh·D·E·active·eps·alpha·limit·pitch |
| last_tokenwise_moe_with_lm_head | 입력 0..17, 출력 18 logits | 19 workspace, 20..31 mid 31..42, 32 V |
| full / sliding_window_attention | 입력 0..5, 출력 6 | 7 FP32 workspace[M], 8 B, 9 q, 10 G, 11 M, 12 Qh, 13 KVh, 14 D, 15 scale, 16 W |
| random_sample (RC0) | 입력 0..9, 출력 10 result, 11 log_probs | 12·13 workspace, 14 N, 15 V, 16 EOS |
| greedy_sample | 0 logits, 1 logit_indices, 2 structured_mask, 3 result | 4 N, 5 V |

- pitch: up·gate 출력 행 r은 물리 행 r·pitch를 읽는다. --fxb 포트는 pitch 1, guest는 checkpoint의
  interleave 텐서를 pitch 2와 한 행 offset으로 넘긴다(gateway에서 두 주소 word가 한 파일 port를 공유).
- sliding mask: M = G 또는 W = 0이면 열 j = gather j. M < G이면 열 j = gather origin(i)+j,
  origin(i) = clamp(G − q + ⌊i/W⌋·W − W, 0, G − M). 공급 EDF 모양 gather [B, q+128]·mask [B, q, 256]에서 정한
  규칙이고 하드웨어 대조 대상이다.
- 반올림: 저장 activation BF16, 축약은 열 오름차순 FP32 합 뒤 bias와 함께 한 번, RMS는 `(x·inv)·γ`,
  attention은 `bf16(q·k·scale)`, sink logit을 분모에 포함, 확률 BF16. expert 결합은 route 가중치(BF16)를 곱한 행마다
  BF16으로 반올림한 뒤 FP32로 더한다. MXFP4 값 표는 `wasm_direct_core::math::quantized::Mxfp4`로 만든다.
- 호출 순서(`stage_model.rs::Decode::run`): first → 층마다 attention(짝수 층 sliding, 홀수 층 full) → mid,
  마지막 층 뒤 last, 선택은 Harmony mask를 structured_mask로 받는 greedy_sample. 모든 호출에 marker.
