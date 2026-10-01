# 힌트 기반 Gateway 배치

AOT lane은 PolyASM의 NPU 힌트와 모델 파일만으로 EDF·FXB를 만든다: `lane.rs::emit` → `offload.rs::open` → `compile.rs::prepare_hinted_offloads` → `hinted.rs::HintedDeployment::derive`.

| 단계 | 근거 | 코드 |
|---|---|---|
| 힌트 탐지 | 직접 호출 step의 `requested`가 Npu | `carries_npu_hint` |
| 모델 디렉터리 | image 상수 영역의 절대 경로를 디렉터리 항목 단위로 따라가 `config.json`을 찾는다 | `model_directories` |
| 역할 | 힌트 callee의 Rust 식별자 ↔ `KernelRole` 어휘(`first_tokenwise`, `mid_tokenwise`, `last_tokenwise`, `prefill_attention`, `decode_attention`) | `derive` |
| 포트·bucket | `KernelwisePlan`(config.json·checkpoint), 사다리 128·1024·2048·3072·4096 ≤ `max_position_embeddings`, decode B=128 | `bucket_options` |
| word 계약 | 입력 포트 → 출력 포트 → plan 밖 checkpoint 상수 → scratch → 차원·scalar | `role_contract` |
| index 조건 | token id < embedding 행, position < rotary 행, cache block mapping < cache 행 또는 -1 | `index_conditions` |
| 호출 위치 확인 | caller 직선 구간의 store로 word 수·상수값·주소 word를 계약과 대조한다. 다른 호출은 source 본문으로 실행된다 | `call_words`, `confirm` |

파생 layout은 FXB 옆 `model.layout.json`에 기록되고(`polytime-fxb derive --polyasm X --layout L`도 같은 layout을 쓴다) `DescriptorLowering`이 목표 2와 같은 경로로 EDF 25개를 만든다. FXB가 모든 member를 담으므로 member 파일 디렉터리는 준비 단계에서 지운다.

## 호출 계약 `CallContract`

| 필드 | 의미 |
|---|---|
| `symbol_words` | `T`·`B`·`A`를 직접 담는 word, 컴파일 값 ≥ 실제 값 |
| `bucket_words` | bucket에서 계산되는 값(prefill dense workspace) |
| `pointer_words` | 주소 word, 계획 키에서 0 |
| `actual_ports` | 실제 `T`·`B`·`A`의 `KernelwisePlan` stage 형상과 cached 길이 |
| `PortFill` | 활성값·`input_ids`·`position_ids`는 끝 행 반복, block mapping은 -1, 나머지는 0 |
| `PortResidency` | checkpoint ReadOnly, cache Mutable, 나머지 HostUpdated |
| `split_last_axis` | mask 끝 축의 현재 위치 열이 컴파일 cached 길이에서 시작한다 |
| `written_rows` | cache 입력의 변경 행을 정하는 scatter 입력 |
| `keyed_rows` | attention mask 행마다 key를 가진 위치가 켜진 호출만 장치에서 실행 |

## Guest 진입점

`examples/ai-inference/qwen2.5-0.5b/guest/src/entry.rs`가 `rpc::http`의 alloc·dealloc·start·poll·drop record와 route manifest를 내보낸다. `handle`은 일반 async 함수다.

```sh
wasm-direct gateway --polytime-mode aot --polytime-emitter llvm \
  --watcher-dir "$SERVE" --addr 0.0.0.0:8000 --max-local-threads 1
```
