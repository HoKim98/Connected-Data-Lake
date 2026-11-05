# Qwen Rust stage 호출과 EDF 공개 포트

Stage model은 일반 Rust 함수인 stage 5종을 호출한다. 각 함수는 하나의 `*const u64` word 배열을 받고 CPU 본문을 실행한다. PolyASM call-site marker는 호출 위치에 놓이며 함수 본문은 BF16 tensor 계산만 사용한다. 모델 차원은 hidden 896, MLP 4864, query head 14, KV head 2, head width 64, vocabulary 151936이다.

| 함수                       | word 수 | scalar word                                                                            | 공개 결과        |
| -------------------------- | ------- | -------------------------------------------------------------------------------------- | ---------------- |
| `first_tokenwise_separate` | 23      | 17..22: rows, width, Q heads, KV heads, head width, epsilon bits                       | Query/K/V/hidden |
| `mid_tokenwise_separate`   | 31      | 24..30: rows, width, MLP width, Q heads, KV heads, head width, epsilon bits            | Query/K/V/hidden |
| `last_tokenwise_separate`  | 20      | 14..19: rows, width, MLP width, width, vocab, epsilon bits                             | BF16 logits      |
| `prefill_attention`        | 17      | 10..16: batch, rows, Q heads, KV heads, head width, scale bits, cache block            | BF16 attended    |
| `decode_attention`         | 19      | 12..18: rows, attention extent, Q heads, KV heads, head width, scale bits, cache block | BF16 attended    |

First call word 0/1은 embedding/IDs, 2는 input gamma, 3/4는 Q weight/bias, 5/6은 K/V weight, 7/8은 RoPE/positions, 9..12는 Query/K/V/hidden 결과, 13/14는 K/V bias, 15/16은 normalized/projection workspace다. Middle word 0..6은 attended/O weight/hidden/postnorm/gate/up/down; 7..14는 이웃 layer의 input norm·Q/K/V·bias·RoPE; 15는 positions; 16..19는 Query/K/V/hidden 결과; 20..23은 residual/normalized/activated/projection workspace다. Last word 0..8은 attended/O weight/hidden/postnorm/gate/up/down/final norm/head, 9는 logits 결과다.

Prefill attention은 Query/K/V 0..2, scatter index 3/5, mutable K/V cache 4/6, Bool mask 7, attended 8, workspace 9를 받는다. Decode attention은 gather 3/5, mutable cache 4/6, scatter 7/8, mask 9, attended 10, workspace 11을 받는다. `StageState::run`은 ID·position·scatter를 활성 token과 cache position에서 채우고, last stage의 `(rows−1)*VOCAB` logits row를 선택 버퍼로 복사한다. `select_token`은 tokenizer의 유효 vocabulary 범위에서 greedy ID를, `sample`은 같은 row의 요청 probability를 만든다.

## Bucket과 공개 축

공급 `artifact.json`의 `model.pipeline_metadata_list[0]`은 tokenwise `input_size={128,1024,2048,3072,4096}`을 선언한다. `model.pipelines[0].stages.stage_0`, middle stages, `stage_48`의 `tasks["T"].data_blob`은 `binary_bundle.zip`의 `<data_blob>.edf`를 선택한다. Source의 logical row 수는 first word17, middle word24, last word14다. 배포 call ABI의 최소 EDF 수용량은 `bucket_words` 식으로 표현한다.

```json
{"bucket_words":{"17":{"if_greater":[{"word":17},1,1024,128]}}}
```

`offload.rs::extent`의 `if_greater` 배열은 `[lhs,rhs,true_extent,false_extent]`다. `scalar_compatible`은 compiled EDF scalar 용량과 이 식을 비교한다. `ports`는 동일 word 배열에서 각 input/output logical 축을 계산하고 EDF 공개 형상으로 제한한다. Source의 logical row와 EDF bucket의 여백은 resident port mapping에 들어간다. 공급 last role의 T128 첫 AArch64 word는 `0x140011e5`, T1024는 `0x140034aa`다. EDF 프레임과 PE byte-string 주소는 [FXB 형식](FXB_FORMAT.md)에 있다.

`offload.rs::CallAbi`는 `word_count`, `dynamic_words`, `bucket_words`, port별 `inputs/outputs` extent, `device_writable_inputs`, cache index map, padding, leading rows, mask input을 읽는다. Adapter는 `word_count*8` guest byte를 읽고 source pointer의 logical byte 범위를 공개 Copy fragment에 맞춰 업로드한다. Mutable K/V port는 장치 identity를 유지한다. PE entry X0는 weight slot0, 예약 slot1, DRAM stack slots2/3, I/O block `i`의 slot `4+i`를 가리킨다. `task_data.io_block_map`은 block offset/크기를 제공하며 I/O 주소의 X0 byte offset은 `32+8*i`다.

## Prefix owner와 cache byte

Guest feature `repeat-prefix-cache`는 `lib.rs::REPEATED_PREFIX`의 atomic pointer 4개를 사용한다. `RepeatedPrefix`는 전체 token vector와 `model::Decode`를 소유한다. `held_prefix`는 전체 token vector를 비교하고 `publish_prefix`는 빈 slot에 소유 pointer를 compare-exchange로 게시한다. `prepared_decode`는 일치 owner의 `Decode::copy_prefix(capacity)` 또는 `Decode::new(capacity)`·`prefill` 경로를 선택한다. 복사된 decoder는 독립 K/V 배열과 logits를 가진다; 모델 weight는 `Model`이 공유한다.

`StageState::copy_prefix`는 각 layer의 key/value plane에 `capacity*(K_HEADS*HEAD)`개 BF16 cell을 할당하고, 채워진 `position*(K_HEADS*HEAD)` cell을 복사한다. `position`, `prepared`, vocabulary logits도 복사한다. `model::Decode::copy_prefix`는 decoder cache를 복사한다. Resident allocation은 `InputPort.identity`와 content generation으로 연결되고, mutable prefix 길이 뒤의 byte는 resident zero buffer가 0으로 채운다. 캐시 포트의 writable 속성은 배포 call metadata가 전달한다.

소스 좌표: `guest/src/{lib.rs,model.rs}`, `crates/wasm-direct-dylib-polytime/src/offload.rs::{CallAbi,extent,scalar_compatible,ports}`, 공급 Qwen `artifact.json`과 `binary_bundle.zip`.
