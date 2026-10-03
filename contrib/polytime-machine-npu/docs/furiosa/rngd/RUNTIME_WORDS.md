# Runtime word·capacity class

힌트 콜리의 값 word 하나를 EDF가 실행 시 읽어 한 EDF가 class 안의 모든 길이를 처리한다(`offload/classes.rs`, `hinted.rs::StagePlan::derive_classes`).

## Runtime word (`classes.rs::runtime_words`)

| warm-up 관측 | runtime word |
|---|---|
| bucket 사이에서 값이 다른 값 word 하나 | 그 word |
| 값 집합 하나 | 바로 앞 다른 콜리 호출의 runtime word 값과 같은 값 word; 여럿이면(T=64·head 폭 64) word 순서로 법칙이 서는 첫 word |

나머지 값 word는 즉시값이고 표 key다.

## 법칙 (`ExtentLaw`)

port의 이동 byte와 쓰기 시작·끝은 `(t[v mod p] + b·v + a·v²)/d`다. 주기 1·2·…·64, 차수 0·1·2 순으로 미지수보다 점이 하나 이상 많은 첫 법칙을 고른다. 점은 guest 호출과, 가장 넓은 포착 호출의 사본(`Replica`)에서 v만 바꿔 leaf 결과까지 trace한 호출이다. 같은 v에서 두 값이 다른 bound는 호출 data(index 배열)를 따르며 guest 호출만으로 맞춘다(`Bound::data`).

| 콜리 | 법칙 |
|---|---|
| decode attention (v=A) | KV `256v`, 쓰기 `[256v−256, 256v)`(data), mask `v`, gather `4v−4`, 작업 영역 `305v+t[v mod 32]` |
| prefill attention (v=T) | Q `1792v`, KV 출력 `256v`, mask `v²`, 작업 영역 `305v+t[v mod 32]` |
| tokenwise (v=T) | 행 `1792v`·`3584v`·`29184v`, logits `303872v` |

## Class·runtime port

class는 비율 4 사다리 `[1,1]`, `[2,4]`, `[5,16]` …이고 꼭대기는 warm-up 최대값의 64배 이상인 첫 칸이다. class마다 stage 하나, port 용량은 class 안 법칙 최대값과 trace 값 중 큰 값이다. 모든 값이 다른 port 묶음·값 word를 내는 class의 stage는 0개다. runtime word의 argument `{"value": n}`은 마지막 입력 port(`RawUint64`)를 가리키고 task 진입 시 `InvocationValue::TensorValue`로 읽힌다(`descriptor.rs`). 상주 runtime은 identity `1<<62 | stage`가 바뀔 때 올린다. 넓은 class로 넘어간 호출의 mutable 입력은 장치 복사 한 번으로 옮긴다(`relayout_mutable_input`).

## 실행

`Deployed::select`가 표 key(즉시값 + class 상한)로 class를 고르고 `StagePlan::extents`가 port byte·쓰기 범위를 법칙으로 계산한다. 법칙값이 정수이고 용량 안일 때 장치가 실행한다.

## 적재 판정

포착 재실행([GATEWAY_ADMISSION.md](GATEWAY_ADMISSION.md))에 더해 class마다 low 값과 단계 예산 안의 high 값에서 reference 호출을 장치와 비교한다. reference는 사본 위 PolyASM interpreter가 contraction leaf를 source의 순차 FP32 합으로 계산한 결과다(`TraceMode::reference`). 포착 길이의 reference가 CPU 본문과 같은 콜리만 reference를 판정에 쓴다. 포착 너머 byte는 포착의 반복이다.

## 하드웨어 결과

고정 VM에서 48→16 warm-up 하나 뒤 prompt 32·48·61·268·724 token과 48→64가 힌트 호출 전부를 NPU에서 실행하고 official과 같은 token id를 낸다(`benchmarks/rngd-qwen-lengths-*`). 268·724 token prefill의 PE 시간은 5.5·48 s다: P·V contraction 폭 K=T가 컴파일된 폭 목록 밖이라 core 경로를 탄다.
