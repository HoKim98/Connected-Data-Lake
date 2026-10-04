# Qwen MLP의 weight·BF16 경계

Qwen mid-tokenwise EDF member `b0377e65585f5c0f9658b0978b5ddf50.edf`의 PE image는 EDF byte 2672에서 시작하며 크기는 87040 B다. 이 문서의 SPM offset은 그 PE image를 기준으로 한다. 일반 함수는 `examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs::post_attention`이다. RF module과 Main image 필드는 [QWEN_MLP_RF.md](QWEN_MLP_RF.md)에 있다.

## 일반 함수의 값

```text
residual  = BF16(O_dot_FP32 + hidden_BF16)
norm      = RMSNorm(residual)
up        = BF16(UP_dot_FP32)
gate      = GATE_dot_FP32
silu      = BF16(gate / (1 + exp(-gate)))
activated = BF16(silu_BF16 * up_BF16)
output    = BF16(DOWN_dot_FP32 + residual_BF16)
```

`post_attention`는 O·GATE·DOWN의 projection에 FP32 공간을, UP·SiLU·activated에 BF16 공간을 사용한다. O와 DOWN의 residual 합은 FP32 덧셈과 BF16 저장을 하나의 경계로 묶는다.

## Weight 포트와 panel

공개 mid 입력 5의 UP weight는 private I/O block4와 X0+64, 입력 4의 GATE weight는 block10과 X0+112, 입력 6의 DOWN weight는 block15와 X0+152에 연결된다. Hidden 폭 896과 intermediate 4864의 BF16 weight 행렬 하나는 8,716,288 B다. UP panel은 SRAM physical `0x10000000`, GATE panel은 `0x10020000`을 사용한다. FC Main SPM `0xab10`은 limits [14,76], byte strides [32,448]의 입력을 virtual SRAM `0x10000`의 DPE panel로 재배치한다. UP DPE Main은 SPM `0xef00/0xf4e8`다.

```sh
rg -n 'fn post_attention|fn matmul_bf16|fn matmul_f32|fn silu_f32_to_bf16|fn mul_bf16' examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs
```
