# BF16 선택·확률·top-k 계약

`services/ai-inference/protocol/src/sampling.rs`는 BF16 logits 한 행과 유효 vocabulary 범위로 토큰 번호를 계산한다. `greedy_bf16`은 선택 인덱스를 반환하고, `bf16_with_maximum`은 BF16 확률을 만들며, `sift_min`은 응답의 top-k 순서를 만든다. 요청별 행 선택과 엔진 진입점은 [NATIVE_SAMPLER_CONTRACT.md](NATIVE_SAMPLER_CONTRACT.md)에 있다.

## 순서키와 동률

BF16 bit열 `b:u16`의 순서키는 `sign=((b as i16)>>15) as u16`, `key=(((b&0x7fff)^sign)−sign)+0x8000`을 u16 순환 연산으로 계산한다. 양의 유한값은 크기와 같은 방향으로, 음의 유한값은 0을 향하는 방향으로 정렬된다. 두 부호의 0은 키 `0x8000`을 공유한다. `greedy_bf16`은 최대키보다 큰 값에서만 winner를 교체하므로 같은 키의 가장 작은 vocabulary 인덱스를 반환한다. 비유한 BF16 인코딩은 지수·가수 비트로 분류한다.

b7 native ELF의 BF16 행은 요소당 2B다. `0x2cefa70→0x26f1840→0x2f99070`은 행을 순회하고 strict greater 비교로 선택 인덱스를 만든다. 순서키와 token ordinal은 정수이며 PE의 packet lane 배치와 분리된다.

## 지수와 확률의 저장 경계

`bf16_with_maximum`은 BF16 인코딩별 `u32` 지수 표 65536칸을 사용한다. 같은 인코딩의 logits는 같은 FP32 지수와 BF16 확률을 공유한다. 분모는 토큰 순서에 따라 FP32 lane 16개에 지수를 더하고 lane 0..15의 값을 오름차순으로 접는다. 지수의 BF16 저장값과 최종 확률의 BF16 저장값은 각각 round-to-nearest-even으로 만든다.

```text
e[b]       = exp_FP32(FP32(b) − maximum)
lane[r]    = FP32_sum(e[logit[i]] for i mod 16 = r)
S          = FP32_fold_ascending(lane[0], …, lane[15], scalar_tail)
prob[b]    = BF16_RNE(FP32(BF16_RNE(e[b])) / S)
logprob[b] = ln_FP32(FP32(prob[b]))
```

지수 표는 FP32 지수 0도 값 0으로 보관한다. 분모 누적은 원래 토큰 인덱스 순서를 사용한다. b7 native 경로 `0x273daf0→0x273e2c5→0x2733270`의 `0x2733983..3c03`은 lane 16개를 초기화하고, `0x2733c14..3c26`은 BF16 값을 FP32로 펼쳐 지수를 만든다. `0x2733bab..bd3`은 지수를 BF16으로 저장하고 `0x2733be5`는 FP32 지수를 분모에 더한다. `0x2733d42..dd1`은 lane을 접고 `0x2733dff..e3a`은 BF16 지수를 분모로 나눠 BF16 확률로 저장한다. SDK 2026.3 ELF의 대응 주소와 요청 행 형상은 [NATIVE_SAMPLER_CONTRACT.md](NATIVE_SAMPLER_CONTRACT.md)에 있다.

## top-k heap의 토큰 순서

`sift_min`은 `(token ordinal,BF16 probability bits)`를 최소 heap에 놓는다. 비음수 BF16 확률은 u16 bit 순서로 크기를 비교한다. 초기 heap은 ordinal `0..k`를 담고 두 자식의 확률이 같으면 왼쪽 자식을 택한다. 새로운 ordinal은 확률이 root보다 클 때 root를 교체한다. heap의 정렬 출력은 선택 토큰을 한 번 실은 순위 배열을 만든다. `k=0`이면 배열 길이는 0이다. 확률 BF16 저장 경계가 동률을 결정한다.

b7 native ELF `0x2b06354→0x2882350`의 `0x28823e0`은 확률·ordinal 쌍을 만들고, `0x28823ef..2426`은 heap을 구성한다. `0x2882480..24e3`은 root 교체, `0x2882540..2593`은 동률 자식 선택, `0x2882640..266c`는 정렬 출력이다. 응답 구성 `0x2b06454..646e/0x2b06541..65a2`는 선택 토큰과 나머지 순위를 채운다.

## 원형 명령 좌표

```sh
ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x2733ba0 --stop-address=0x2733e50 "$ELF"
objdump -d --start-address=0x2882350 --stop-address=0x2882683 "$ELF"
objdump -d --start-address=0x2b0632b --stop-address=0x2b065b2 "$ELF"
```
