# Gateway stage 행 배치

Gateway guest(`examples/ai-inference/qwen2.5-0.5b/guest`)의 `*_separate` stage는 Q·K·V를 곱 하나로, 마지막 stage를 마지막 token 행 하나로 계산한다.

## Q·K·V 합본 행

- `model.rs::join_projections`가 layer마다 checkpoint의 `q_proj`·`k_proj`·`v_proj` weight를 pread 세 번으로 한 allocation에 이어 읽는다(Q 896행, K 128행, V 128행).
- `first_tokenwise_separate` word 3과 `mid_tokenwise_separate` word 8이 합본 행 주소 하나이고, `joined_projections`가 K·V 주소를 그 주소에서 계산한다. trace의 lane 주소 하나가 세 행렬을 덮으므로 `project_and_rotate`가 합본 경로(N 1152 곱 하나, bias 합 하나)로 기록된다.
- `compiler/trace.rs::file_backing`은 연이은 pread 영역이 각각 파일 tensor 하나 전체이고 dtype이 같으면 그 영역들의 합을 file-backed 범위로 답한다(`joined_backing`). 합본 행은 BF16 `Constant` port 하나(2,064,384 B)로 장치에 한 번 올라간다.

## 마지막 stage

logits는 step의 마지막 token 행 하나만 읽힌다. Stage model이 여러 행 step의 마지막 stage에 attended·hidden의 마지막 행 주소, token 수 1, word 20 = 0을 준다. `last_tokenwise_separate`는 word 20 = 0에서 `last_tokenwise_rows`의 여러 행 산술(RMSNorm 구간 (4, 0), down projection 한 범위)로 그 행을 계산하고, word 20 = 1(한 행 step)에서 `last_tokenwise_row`를 쓴다. 공식 layer-23 입력의 48·85행 step에서 마지막 stage logits 151936개가 공식 마지막 행 logits와 같다. 마지막 stage 콜리는 정확 bucket 둘이고 FXB의 EDF는 35개다.

## Frontend 피연산자 register

`polytime-frontend-llvm/src/lower.rs::evict`는 선택 중인 instruction(call 제외)이 피연산자로 받은 register(`acquired`)를 축출 후보에서 뺀다. 이 규칙이 mid stage의 `if tokens == 1 { 0 } else { DOWN_RANGE }` 조건 register를 `XSelect64`까지 보존한다. 피연산자 register를 축출하면 조건이 상수 1024로 덮여 down projection이 한 범위(trace 폭 {896, 4864})로 합쳐진다. `acquired` 규칙에서 down projection trace 폭은 {768, 896, 1024}이고 CPU 본문 16 token log probability는 native build와 bit 단위로 같다.

## Stage profile

`POLYTIME_STAGE_PROFILE=stages|true`가 gateway의 stage layout에 `profile` key를 둔다(`compile.rs::prepare_stage_offloads`); 모듈 인자 `pe_profile`이 slot별 count·CNTVCT tick(25 MHz)을 출력하고 비운다. profile 측정은 FXB cache 경로를 따로 둔다.

| stage µs (`benchmarks/rngd-qwen-gateway-profile-*`) | 48 token     | 85 token           |
| --------------------------------------------------- | ------------ | ------------------ |
| prefill mid ×23                                     | 918          | 1361 (RMSNorm 332) |
| prefill attention ×24 / last                        | 123 / 1712   | 213 / 2580         |
| decode mid / attention                              | 219.5 / 77.6 | 219.5 / 115        |

```sh
rg -n 'fn joined_backing|fn join_projections|fn joined_projections|acquired' contrib/polytime-machine-npu/src/compiler/trace.rs examples/ai-inference/qwen2.5-0.5b/guest/src contrib/polytime-frontend-llvm/src/lower.rs
```
