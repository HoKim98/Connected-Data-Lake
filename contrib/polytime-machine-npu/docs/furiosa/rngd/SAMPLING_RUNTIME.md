# Qwen·GPT 요청별 logits 행·sampling 계약

2026-09-28. 원형 Qwen artifact·GPT legacy EDF·b7 ELF를 직접 읽은 주소와 수식을 기록한다.
원형 모델은 `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct`다.
ELF는 `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`다.
ELF `.text`의 file offset은 VA−0x1000,rodata의 file offset은 VA다.
`.rela.dyn`은 file0x9818,size0x50fa00,24B `<QQq>` entry이며 RELATIVE type8의 addend가 목표 VA다.

## 공개 출력과 요청별 분할

artifact `model.pipelines[0].outputs`의 원형 배열은 다음과 같다.

| tensor | dtype | shape |
|---|---|---|
| task_tensor_2561 | bf16 | [128,151936] |
| task_tensor_1388 | bf16 | [1024,151936] |
| task_tensor_925 | bf16 | [2048,151936] |
| task_tensor_462 | bf16 | [3072,151936] |
| task_tensor_1851 | bf16 | [4096,151936] |

EDF last T128의 공개 Host56도 Bfloat16[128,151936]이다.
PE head SPM0x117c0/0x11d28의 BF16 저장 연결은 `QWEN_MATMUL.md`를 따른다.
caller `0x29d8000..8039`는 출력 Tensor를 `[1,produced_rows,vocab_size]`로 reshape한다.
vocab_size는 context+0xda8에서 읽는다. `0x29d807f`가 `split_logits_per_request` 0x29ef100을 호출한다.

0x29ef100의 request-group record stride는0x68이다.
`0x29ef1a0..1ee`는 각 group의 `group+0x18 × (group+0x20−group+0x28)`를 더한다.
`0x29ef643..64e`는 이 합과 출력 row수를 연결한다.
request별 row-count map은 group kind0에서 `0x26c3450→0x2775580`으로 읽는다.
`0x2775681`이 request+0x290의 request ID를 읽고 `0x2775654..565f`가 map의 rowcount를 tuple로 만든다.
`0x29ef4a2..4bd`는 tuple의 ID·rowcount를 꺼내 row축1을 선택한다.
`0x29ef4bd→0x278ef60`의 length는 해당 request의 실제 rowcount다.
다음 호출은 남은 rows를 분할한다. 결과 record128B는 request ID와 Tensor를 함께 보존한다.
`0x29d80d3→0x2d23360`은 이 결과를 request ID→Tensor map으로 전달한다.
따라서 bucket의 T128과 한 request의 실제 T는 각자의 차원으로 유지된다.

## 마지막 유효행 selector

sampling entry는 `0x2c37c90`이다.
source location RELATIVE `0xa583ba8→0x55fa4c`는
`furiosa-generator/src/frontend/sampling/mod.rs`,line103,column33을 가리킨다.
`0x2c37cb9..cdd`는 row index descriptor `{kind2,index−1}`와 vocabulary All descriptor를 구성한다.
`0x2c37cfd`는 이 descriptor를 `0x26e9390`에 전달한다.

`0x26e93e1..940a`는 현재 row 길이와 signed index로 다음 주소를 만든다.

```text
row = rows + (−1)
selected_pointer = logits_pointer + row × row_stride_elements × 2
selected_rows = 1
```

각 vocabulary element의 폭은2B다. `0x26e93fa`는 선택한 row축 길이를1로 바꾼다.
sampling caller `0x2aae9de→0x278e880`은 원형 Tensor의 typed view를 얻는다.
`0x2aaea07..ea27`은 leading batch축을 제외한 row/vocabulary shape·stride를 sampling entry에 전달한다.
`0x2aaea7b→0x2c37c90`에서 이 rank2 view를 소비한다.
추가 sampling entry `0x2c5b7c0`는 batch Single0,row Single−1,vocabulary All을 구성한다.
`0x2c5b85e→0x26e95e0`이 같은 마지막 유효행을 rank3 view에서 직접 선택한다.
두 entry의 식은 request 실제 T−1이다.

## BF16 dtype와 greedy token ID

`0x2c5b9cd→0x273daf0`은 선택한2B vector에 softmax를 수행한다.
`0x273dc97`의 NaN 경계0x7f80과 `0x273dd26..dd46`의 FP32→BF16 저장이 이 view의 BF16 dtype를 고정한다.
공개 BF16 logits와 CPU sampling의 BF16 view는 같은2B element 경계를 따른다.
temperature는 sampling params+0x1f4의 FP32 값이다.
rodata0x5d74f4의 bytes `ac c5 27 37`은 FP32 1e−5다.
`0x2c37d7d..d85`는 temperature<1e−5에서 greedy 분기를 선택한다.
`0x2c37da3→0x2cefa70→0x26f1840`은 selected vocabulary vector의 argmax를 계산한다.
`0x26f18d1`의 GOT0xa8dbb18은 RELATIVE addend0x2f99070이다.

greedy backend0x2f99070은2B 비트를 sign-aware key로 비교한다.
scalar fallback의 `0x2f99129..159`는 아래 식과 strict greater 갱신을 쓴다.

```text
key = bits XOR ((signed16(bits) >> 15) & 0x7fff)
winner = 첫 vocabulary index; 더 큰 signed16(key)가 나오면 index 갱신
```

이 순서는 finite Qwen BF16 logits의 수치 순서를 유지한다.
backend raw NaN skip 경계는0x7c00이며 softmax의 BF16 경계0x7f80과 별도로 기록한다.
두 raw 경계와 BF16 softmax의 실제 저장 경로를 함께 읽는다.
`0x26f1954`는 vocabulary index를 u32로 쓰고 `0x2cefa70`은 이 값을 반환한다.
`0x2c37ecc`는 최종 result+8에 u32 token ID를 저장한다.
`0x2c37e40..ead`는 stop token ID와 비교하고 `0x2c37eb6..ec3`은 max_tokens를 적용한다.
result+0xc는 success1,result+0xd는 종료 flag다.
temperature0 요청은 이 greedy 경로를 사용한다.
현재 동일 VM 원형 요청의 content=`1`,token16은 이 전체 경로의 실제 출력이다.

## GPT legacy297의 active serving 경계

현재 원형 FXB는 `/mnt/build/models/furiosa-ai/gpt-oss-120b-v2026.3/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb`다.
원형 manifest의 `kernels` map은 first7/mid_moe7/last_moe7/full138/sliding138, 총297 EDF를 가진다.
자체 `/mnt/build/polytime-goal2-gpt/compiled-gpt-legacy.fxb`도 같은297 stage를 source-bound PE 객체로 연결한다.
선택 source records는 first3058×7,mid3060×7,last3059×7,attention3057×276이다.
source `serving/src/model.rs`의 sampler3061과 `lib.rs::invoke` stage4 marker는 Poly의 별도 공개 callable이다.
현재 legacy link schedule은 위 네 source entry를 사용한다. `gpt-source.poly`의 marked callable 수는5다.

공통 rank3 CPU sampler의 호출은0x2d21685→0x288a9b0→0x288aa60→0x2a0f220→0x2a0f42c→0x2c5b7c0이다.
0x2c5b85e가 batch0/row−1/vocabulary All view를 선택하고0x2c5ba5a는 params+0x1f4 온도를 비교한다.
0x2c5ba66에서 temperature<1e−5일 때0x2c5ba6e→0x2cefa70의 CPU argmax로 간다.
rank2 분기는0x2c37d7d/0x2c37d85→0x2c37da3→동일0x2cefa70이다.
두 branch의 backend는0x26f1840→GOT0xa8dbb18/RELATIVE0x2f99070이며 BF16 u16 vector를 읽고 u32 token index를 반환한다.
rank3 source location0xa585808→RO0x55fa4c는 `frontend/sampling/mod.rs:36:10`이다.
rank2 source location0xa583ba8→같은 RO는 `frontend/sampling/mod.rs:103:33`이다.
GPT legacy의 현재 호출 경계는 NPU 모델층→BF16 host logits→위 temperature0 CPU token 선택이다.
source stage·공개 port·private PE argv의 연결은 [GPT_RUNTIME.md](GPT_RUNTIME.md)의 별도 표를 따른다.

## 재현 명령

```sh
jq -c '.model.pipelines[0] as $p | $p.outputs[] as $id | {id:$id,tensor:$p.tensors[$id]}' /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/artifact.json
od -Ax -tx1 -j80250 -N240 /mnt/build/polytime-goal2-qwen/target-contracts/last128.edf
objdump -d --start-address=0x29ef100 --stop-address=0x29ef670 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x2c37c90 --stop-address=0x2c37ee0 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x26e9390 --stop-address=0x26e956c /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x2c5b7c0 --stop-address=0x2c5ba9d /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x273dc62 --stop-address=0x273dd48 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x2f99070 --stop-address=0x2f991d3 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
od -Ax -tx1 -j $((0x5d74f4)) -N4 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
python3 examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py /mnt/build/models/furiosa-ai/gpt-oss-120b-v2026.3/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb --entry edfs/last_tokenwise_moe_with_lm_head_tw4.edf --depth 7
objdump -d --start-address=0x288aa40 --stop-address=0x288aa81 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x2a0f220 --stop-address=0x2a0f431 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x2c5ba4c --stop-address=0x2c5ba88 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```
