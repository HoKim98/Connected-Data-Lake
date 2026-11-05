# BF16 선택·확률 규칙

모델 crate `models/ai-inference`(`cdl-model-ai-inference`)의 `src/sampling.rs`는 BF16 logits 한 행과 선택 토큰으로 BF16 확률을 계산한다. 선택 인덱스는 같은 crate의 생성 loop `src/generate.rs::Generation::step`이 `op::argmax`로 만들고, `Bf16Table`(`report`·`greedy`)은 BF16 확률을 만든다. 각 `services/ai-inference/<model>` crate는 자기 모델의 logits 행만 내고, 선택과 확률 보고는 모델 crate가 맡는다. top-k 순서는 [BF16_TOPK_ORDER.md](BF16_TOPK_ORDER.md), 요청별 행 선택과 엔진 진입점은 [NATIVE_SAMPLER.md](NATIVE_SAMPLER.md)에 있다.

## 순서키와 동률

BF16 bit열 `b:u16`의 순서키는 `sign=((b as i16)>>15) as u16`, `key=(((b&0x7fff)^sign)−sign)+0x8000`을 u16 순환 연산으로 계산한다. 키는 양의 유한값에서 크기와 함께 커지고, 음의 유한값에서 0에 가까울수록 커진다. 두 부호의 0은 키 `0x8000`을 공유한다. `ordered_bf16`이 이 키를 계산하고, `maximum_bf16`은 행 한 순회로 최대키의 BF16 값을 구하며 크기 bit `b&0x7fff`가 `0x7f80`을 넘는 NaN에서 순회를 멈춘다. `Bf16Table::greedy`는 선택 토큰의 logit과 선택 범위 밖 logits의 최대키를 softmax 최대값으로 쓴다.

b7 native ELF의 BF16 행은 요소당 2B다. `0x2cefa70→0x26f1840→0x2f99070`은 행을 순회하고 strict greater 비교로 선택 인덱스를 만든다. 순서키와 token ordinal은 정수이며 PE의 packet lane 배치와 분리된다.

## 지수와 확률의 저장 경계

`Bf16Table`은 BF16 인코딩별 `u32` 지수 표와 표시 byte 표(각 65536칸), 사용 인코딩 목록, top-k heap 버퍼를 토큰 사이에 유지한다(`src/generate.rs::Generation`의 `report`). 표시 순회가 logit마다 표시 byte를 쓰고, 64칸 block 순회가 표시된 인코딩을 모으며 표시를 0으로 되돌린다. 보고 끝에서 지수 표의 사용 칸만 0으로 되돌린다. 같은 인코딩의 logits는 같은 FP32 지수와 BF16 확률을 공유한다. 분모는 토큰 인덱스 순서로 FP32 lane 16개에 지수를 더하고 lane 0..15를 오름차순으로 접는다. 지수와 최종 확률의 BF16 저장값은 각각 round-to-nearest-even으로 만든다.

```text
e[b]       = exp_FP32(FP32(b) − maximum)
lane[r]    = FP32_sum(e[logit[i]] for i mod 16 = r)
S          = FP32_fold_ascending(lane[0], …, lane[15], scalar_tail)
prob[b]    = BF16_RNE(FP32(BF16_RNE(e[b])) / S)
logprob[b] = ln_FP32(FP32(prob[b]))
```

지수 표는 FP32 지수 0도 값 0으로 보관한다. b7 native 경로 `0x273daf0→0x273e2c5→0x2733270`의 `0x2733983..3c03`은 lane 16개를 초기화하고, `0x2733c14..3c26`은 BF16 값을 FP32로 펼쳐 지수를 만든다. `0x2733bab..bd3`은 지수를 BF16으로 저장하고 `0x2733be5`는 FP32 지수를 분모에 더한다. `0x2733d42..dd1`은 lane을 접고 `0x2733dff..e3a`은 BF16 지수를 분모로 나눠 BF16 확률로 저장한다. SDK3 ELF의 대응 주소와 요청 행 형상은 [NATIVE_SAMPLER.md](NATIVE_SAMPLER.md)에 있다.

```sh
ELF=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x2733ba0 --stop-address=0x2733e50 "$ELF"
```
