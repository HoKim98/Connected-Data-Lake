# BF16 확률 계산의 저장 경계

2026-09-29. 공통 Rust 구현은 `services/ai-inference/protocol/src/sampling.rs`다.
원형은 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
아래 주소는 ELF VA이며 text 파일 위치는 VA−0x1000이다.

## 연속 BF16 벡터

`273daf0`은 stride1에서 `273e2c5`로 분기한다.
CPU feature bit0x80000은 AVX512 경로 `2733270`을 선택한다.
`2733983..2733c03`은 FP32 누산16개를0으로 초기화한다.
`2733c14..2733c26`은 BF16 logits를 FP32로 펼쳐 최대값을 빼고 exp를 계산한다.
`2733bab..2733bd3`은 exp를 nearest-even BF16으로 저장한다.
`2733be5`는 exp의 FP32 결과를16개 누산에 더한다.
`2733d42..2733dd1`은 lane0부터15까지 FP32 순서로 더한다.
`2733dd5`는 남은 원소들의 scalar 합을 마지막에 더한다.
`2733dff..2733e3a`는 저장한 BF16 exp를 펼쳐 합으로 나누고 BF16을 저장한다.
Qwen vocabulary151936과 GPT201088은 모두16의 배수다.

```text
x[i] = FP32(BF16_logit[i]) − maximum
lane[i % 16] += exp_FP32(x[i])
sum = FP32 순서의 lane0 + lane1 + ... + lane15 + tail
p[i] = BF16_nearest_even(FP32(BF16_nearest_even(exp_FP32(x[i]))) / sum)
reported[i] = ln_FP32(FP32(p[i]))
```

exp 입력 차이는 FP32를 유지한다. 분모는 exp의 FP32 결과를 누산한다.
분자는 exp의 BF16 저장값을 사용한다.
Rust는 같은16-lane 순서를 보통 배열과 산술로 표현한다.
CPU 기능과 관계없이 PolyASM의 함수 본문이 이 계산 순서를 소유한다.
상위 확률 목록의 동점 정렬은 별도 규약으로 연결한다.

## 원형 명령 읽기

```sh
objdump -d --start-address=0x2733ba0 --stop-address=0x2733e50 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x273e2c5 --stop-address=0x273e390 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```
