# Attention 포트의 논리 행과 EDF 행

`crates/wasm-direct-dylib-polytime/src/offload.rs::ports`는 일반 Rust 함수의 논리 텐서 형상을 EDF bucket 형상에 결합한다. 실제 형상은 `CallContract::actual_ports`가 호출 word의 `T`·`B`·`A`로 만든 `KernelwisePlan` stage에서, bucket 형상은 `PreparedStage` 포트에서 온다. 각 실제 차원은 대응 bucket 차원 이하다.

| `PortContract` 필드 | byte·index 의미 |
|---|---|
| `residency: Mutable` | PE가 갱신하는 KV cache 입력(`kv_caches` 원천) |
| `written_rows` | cache 입력 → 같은 index의 `write_block_mapping` 입력 ordinal |
| `fill: Index` | block mapping I32의 bucket 빈 칸 −1 |
| `fill: RepeatFinalRow` | 활성값·`input_ids`·`position_ids`의 bucket 빈 행이 끝 실제 행을 반복 |
| `split_last_axis` | mask 끝 축 `[cached | current]` 중 current 열이 bucket cached 길이에서 시작 |

Qwen attention의 K/V cache 입력 ordinal은 4·6이다. Decode bucket의 공개 BF16 형상은 `[B·A+100,1,2,64]`, 실제 형상은 `[B_act·A_act,1,2,64]`이고 guest cache 행 `j`는 device 행 `j`다. Prefill의 쓰기 집합은 `{4:3, 6:5}`, decode는 `{4:7, 6:8}`이다. Decode mask 입력 9의 실제 끝 열(현재 token)은 bucket 끝 열에 놓인다.

Scatter −1은 쓰기 없음, gather −1과 mask 0은 빈 위치다. 끝 행 반복은 `serving.rs::leading_rows`가 반복 행을 한 번 계산하게 한다. Mutable cache는 실제 prefix만 올리고 bucket 나머지를 0으로 둔다(`zero_padded_prefix`); D2H는 scatter가 가리킨 행만 읽는다.

`ports`는 dtype으로 byte 폭을 계산한다. `mutable_prefix`는 꼬리 차원 일치, 채움 0, 열 배치 해제, 행 반복 해제를 결합한다. 물리 allocation은 [RESIDENT_MEMORY.md](RESIDENT_MEMORY.md), byte 교집합은 [RESIDENT_TRANSFERS.md](RESIDENT_TRANSFERS.md), 계약 파생은 [HINTED_DEPLOYMENT.md](HINTED_DEPLOYMENT.md)를 따른다.

```sh
rg -n 'fn ports|fn copy_tensor|written_rows|split' crates/wasm-direct-dylib-polytime/src/offload.rs
```
