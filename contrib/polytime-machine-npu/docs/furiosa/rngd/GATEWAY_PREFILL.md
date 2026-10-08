# Gateway prefill PE 시간

Gateway prefill attention은 attention leaf의 tensor unit 경로([ATTENTION_TENSOR_UNIT.md](ATTENTION_TENSOR_UNIT.md))에서 실행된다. prefix 0으로 attention leaf에 들어간 stage의 stage description이 key `dense_attention`을 둔다. 경로의 workspace 16 MiB는 leaf lowering의 linear memory 상수다. RoPE row group은 vector unit에서 회전한다([NATIVE_STREAM.md](NATIVE_STREAM.md)). Q·K·V 합본 행과 마지막 행 stage는 [GATEWAY_STAGE_ROWS.md](GATEWAY_STAGE_ROWS.md)에 있다.

| 항목 (`benchmarks/rngd-qwen-gateway-*`) | gateway                                                            | own-fxb | 공식                        |
| --------------------------------------- | ------------------------------------------------------------------ | ------- | --------------------------- |
| 입력 48 / 80 / 110·출력 16 token 요청   | 123.62 / 138.73 / 150.93 ms                                        |         | 158.73 / 160.14 / 159.51 ms |
| gateway/공식 48 / 80 / 110              | 0.779 [0.766, 0.794] / 0.867 [0.851, 0.883] / 0.947 [0.932, 0.963] |         |                             |
| 공식과 같은 token id, 길이마다          | 92/92                                                              |         |                             |
| prefill stage 85 token: mid / attention | 1246 / 223 µs                                                      |         |                             |
| decode attention A 49..64 / 86..101     | 72.0 / 105.1 µs                                                    |         |                             |

Gateway의 PE 밖 시간은 요청당 5.1–5.4 ms다. core lane row 경로의 prefill PE는 48 token 55.78 ms, 61 token 76.18 ms다.

## 요청 간 결정성

64 token을 넘는 prefill의 log probability는 두 장치 본문 규칙으로 요청마다 같다.

- QK 곱(M = 14·T row, N 256, K 64) row copy의 WAIT는 lead slot transfer에 걸린다. 마지막 pass는 사본당 row 1개를 lead PE부터 두어 모든 transfer의 lead slot을 채운다([STATIONARY_PANEL.md](STATIONARY_PANEL.md) row copy).
- key stage는 위치 A..A'에 +0 row를 둔다. 잔여 byte의 무한·NaN score는 그 token 확률 전체를 가져간다([ATTENTION_TENSOR_UNIT.md](ATTENTION_TENSOR_UNIT.md)).

9개 길이(48–123 token)는 요청 5회마다 같은 log probability를 내고, 85 token 첫 token은 own-fxb·공식과 같다(`benchmarks/rngd-qwen-gateway-lengths-*`).

## model dense 경로와 class stage

model `dense_prefill`(word 17)은 class stage 하나에 두 법칙을 낳는다: `key_rows % 64` 조건이 사본 호출의 v마다 경로를 바꿔 작업 영역 범위가 두 갈래가 되고, 콜리는 exact bucket 하나로 줄어든다([RUNTIME_WORDS.md](RUNTIME_WORDS.md)). leaf 경로는 그 조건과 작업 영역을 본문 안에 두어 guest의 port와 word를 그대로 둔다.

## runtime word 후보

T=64 prompt는 head 폭 64와 같은 값이라 후보가 둘이다. `classes.rs::runtime_words`가 word 순서로 class 법칙이 서는 첫 후보를 고른다. 48 token warm-up은 후보 하나로 같은 class를 낸다.

```sh
rg -n 'fn runtime_words|fn derive' crates/wasm-direct-dylib-polytime/src/offload/classes.rs
rg -n 'dense_attention' contrib/polytime-machine-npu/src/compiler/device/source_attention/separate.rs
```
