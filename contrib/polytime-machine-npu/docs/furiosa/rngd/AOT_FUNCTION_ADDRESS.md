# AOT 함수 주소와 간접 호출

2026-09-29. 함수 값은 PolyASM PC를 저장하고 native 진입점은 dispatcher가 선택한다.
이 규약은 vtable의 함수 값과 실행 중 `FunctionAddress`가 만드는 값에 공통 적용한다.

## 주소 연결

1. `shape_container`의 각 body에서 `(record,pc)`를 수집한다.
2. `compile_with_offloads`가 trial·실제 native machine에 같은 배열을 전달한다.
3. `bind_functions`는 원래 record ordinal을 guest PC에 연결한다.
4. `FunctionAddress`는 `pc+target_offset`을 guest 정수 레지스터에 기록한다.
5. `CallIndirect`는 그 값을 정렬된 `(guest_pc,native_entry)` 표에서 찾는다.
6. dispatcher가 찾은 native entry로 진입하고 기존 guest 인자 규약을 유지한다.

같은 API를 x86_64, AArch64, RV64가 제공한다.
AArch64의 독립 실행 이미지도 같은 API로 자체 진입점 표를 연결한다.
데이터에 저장된 함수 값은 linker가 같은 PolyASM PC로 재배치한다.

## Qwen 모델 준비에서 관측한 경계

`Model::bind`의 `format!("model.layers.{layer}")`가 숫자 formatter를 간접 호출한다.
토크나이저와 가중치 읽기 뒤 이 경로에 도달했다.
연결 전 함수 값은 native `guest.record[refused]` 주소였다.
dispatcher의 key는 guest PC이므로 탐색이 끝까지 진행해 status1을 반환했다.
`core::fmt::write`의 status 전파 경로가 frame word를 return 주소로 소비했다.
관측한 SIGSEGV PC는0xfffffe3680이며 guest frame 주소와 같았다.
함수 ordinal→guest PC 연결로 formatter를 같은 간접 호출 표에 연결한다.

## 빌드와 진입

```sh
cargo build -p wasm-direct --release --no-default-features \
 --features npu,bench-http,tracing
```

실행 설정과 단일 PolyASM 배치는 [GATEWAY_RESIDENT.md](GATEWAY_RESIDENT.md)에 둔다.
주소 binding은 AOT 준비 단계에서 수행한다.
상주 모델 요청은 이미 생성한 dispatcher와 native 본문을 사용한다.
