# Gateway prefill PE 시간

Gateway prefill attention은 attention leaf의 tensor unit 경로([ATTENTION_TENSOR_UNIT.md](ATTENTION_TENSOR_UNIT.md))에서 실행된다. trace가 prefix 0으로 attention leaf에 들어간 stage에 key `dense_attention`을 둔다(`hinted.rs`). 경로의 workspace 16 MiB는 leaf lowering의 linear memory 상수다. RoPE row group은 vector unit에서 회전한다([NATIVE_STREAM.md](NATIVE_STREAM.md)).

Q·K·V 합본 행과 마지막 행 stage는 [GATEWAY_STAGE_ROWS.md](GATEWAY_STAGE_ROWS.md)에 있다.

| 항목 (`benchmarks/rngd-qwen-gateway-20261003T082257`) | gateway | own-fxb | 공식 |
|---|---|---|---|
| 48 → 16 요청 | 134.68 ms | 182.49 ms | 161.39 ms |
| gateway/공식, gateway/own-fxb | 0.835 [0.820, 0.850] | 0.738 [0.727, 0.750] | |
| 85 → 16 요청(warm-up 밖 길이) | 159.33 ms | 212.60 ms | 160.60 ms |
| gateway/공식, gateway/own-fxb | 0.993 [0.965, 1.021] | 0.750 [0.724, 0.777] | |
| token id 공식과 같음 48 / 85 | 40/40, 20/20 | 40/40, 20/20 | |
| prefill stage 85 token: mid / attention | 1246 / 223 µs | | |
| decode attention A 49..64 / 86..101 | 72.0 / 105.1 µs | | |

## 요청마다 다른 결과의 원인

64 token을 넘는 gateway prefill은 요청마다 log probability가 달랐다(81·83·85·94 token, `benchmarks/rngd-qwen-gateway-lengths-20261003T061726`). 원인은 두 장치 본문이다.

- QK 곱(M = 14·T row, N 256, K 64)의 row copy 마지막 pass가 짧은 사본 하나를 PE 3에만 두었다. lead slot이 빈 transfer의 WAIT는 그 row가 도착하기 전에 끝나 마지막 row(마지막 token의 마지막 head)가 launch마다 달랐다([STATIONARY_MATMUL.md](STATIONARY_MATMUL.md) row copy).
- key stage의 위치 A..A' row가 앞 호출의 byte를 지녔다. 무한·NaN score가 되는 byte이면 그 token의 확률 전체를 가져간다([ATTENTION_TENSOR_UNIT.md](ATTENTION_TENSOR_UNIT.md)).

두 본문을 고친 뒤 9개 길이(48–123 token)가 5 요청마다 같은 log probability를 내고, 85 token 첫 token은 own-fxb·공식과 같다(`benchmarks/rngd-qwen-gateway-lengths-20261003T072954`). Gateway의 PE 밖 시간은 요청당 5.1–5.4 ms다.

core lane row 경로의 prefill PE는 48 token 55.78 ms, 61 token 76.18 ms다(`benchmarks/rngd-qwen-gateway-20261002T222128`).

## model dense 경로와 class stage

model `dense_prefill`(word 17)은 class stage 하나에 두 법칙을 낳는다: `key_rows % 64` 판정이 사본 호출의 v마다 경로를 바꿔 작업 영역 범위가 두 갈래가 되고, 콜리는 exact bucket 하나로 줄어든다([RUNTIME_WORDS.md](RUNTIME_WORDS.md)). leaf 경로는 판정과 작업 영역을 본문 안에 두어 guest의 port와 word를 그대로 둔다.

## runtime word 후보

T=64 prompt는 head 폭 64와 같은 값이라 후보가 둘이다. `classes.rs::runtime_words`가 word 순서로 class 법칙이 서는 첫 후보를 고른다(48 token warm-up은 후보 하나로 같은 class를 낸다).

```sh
rg -n 'fn runtime_words|fn derive' crates/wasm-direct-dylib-polytime/src/offload/classes.rs
rg -n 'dense_attention' contrib/polytime-fxb-compiler/src/hinted.rs
```
