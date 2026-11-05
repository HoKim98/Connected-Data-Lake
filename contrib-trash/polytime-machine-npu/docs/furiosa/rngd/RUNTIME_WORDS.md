# Runtime word·capacity class

EDF가 힌트 콜리의 값 word 하나를 실행 시 읽어 class 안의 모든 길이를 처리한다(`offload/classes.rs`, `trace.rs::StagePlan::derive_classes`).

## Runtime word (`classes.rs::runtime_words`)

| warm-up 관측                                         | runtime word                                                                                                       |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| bucket마다 값이 다른 값 word 하나                    | 그 word                                                                                                            |
| 변형 사이 다른 word 여럿, 변형 안에서 다른 word 하나 | 그 word                                                                                                            |
| 값 집합 하나                                         | 바로 앞 다른 콜리 호출의 runtime word 값과 같은 값 word; 여럿이면(T=64·head 폭 64) word 순서로 법칙이 서는 첫 word |

나머지 값 word는 즉시값이고 표 key다.

## 법칙 (`ExtentLaw`)

port의 이동 byte와 쓰기 시작·끝은 `(t[v mod p] + b·v + a·v²)/d`다. 주기 1·2·…·64, 차수 0·1·2 순으로 미지수보다 점이 하나 이상 많은 첫 법칙을 고른다. 점은 guest 호출과, 가장 넓은 포착 호출의 사본(`Replica`)에서 v만 바꿔 leaf 결과까지 trace하는 호출이다. 인자 word가 같고 어느 trace든 값으로 읽은 word(v 제외)가 같은 값이면 같은 경로다(`trace::same_path`). 같은 v에서 두 값이 다른 bound는 호출 data(index 배열)를 따르며 guest 호출만으로 맞춘다(`Bound::data`).

## Class·runtime port

class는 비율 4 사다리 `[1,1]`, `[2,4]`, `[5,16]` …이고 꼭대기는 warm-up 최대값의 64배 이상인 첫 칸이다. class마다 stage 하나, port 용량은 class 안 법칙 최대값과 trace 값의 최대다. 값마다 다른 port 묶음·값 word를 내는 class는 stage 0개다. runtime word의 argument `{"value": n}`은 마지막 입력 port(`RawUint64`)를 가리키고 task 진입 시 `InvocationValue::TensorValue`로 읽힌다(`descriptor.rs`). 상주 runtime은 identity `1<<62 | stage` 변경 시 올린다. 넓은 class로 가는 호출의 mutable 입력은 장치 복사 1회로 옮긴다(`relayout_mutable_input`).

## 실행

`Deployed::select`가 표 key(즉시값 + class 상한)로 class를 고르고 정확한 bucket은 표 key를 한 번 만들어 그 key로 찾고, 고른 stage가 그 key를 가져가며, 그 key는 variant가 지닌 값 word 색인(`Variant::indices`)에서 한 번의 순회로 만들며, 경로의 8 byte word는 unaligned load 한 번으로 읽으며, `StagePlan::extents`가 port byte·쓰기 범위를 법칙으로 계산한다. 법칙값이 정수이고 용량 안이면 장치가 실행한다.

## 적재 조건

포착 재실행([GATEWAY_ADMISSION.md](GATEWAY_ADMISSION.md))에 더해 class마다 low 값과 단계 예산 안의 high 값에서 reference 호출을 장치와 비교한다. reference는 사본 위 PolyASM interpreter가 행렬 곱 leaf를 source의 순차 FP32 합으로 계산하는 값이다(`TraceMode::reference`). 포착 길이의 reference가 CPU 본문과 같은 콜리만 reference를 적재 비교에 쓴다. 포착 너머 byte는 포착의 반복이다.

## 하드웨어

gateway는 CPU warm-up 1개(prompt 48·출력 16)로 포착하고 prompt 32·48·61·268·724(출력 16)·prompt 48(출력 64) 요청의 힌트 호출 전부를 NPU에서 실행해 공식과 같은 token id를 낸다(고정 VM, `benchmarks/rngd-qwen-lengths-*`). prefill 268·724 token의 PE 시간은 5.5·48 s다. 컴파일 폭 목록 밖의 P·V 곱 K축 폭 K=T는 core 경로가 계산한다.
