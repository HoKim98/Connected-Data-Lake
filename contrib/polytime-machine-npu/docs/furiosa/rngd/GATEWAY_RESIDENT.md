# Gateway 상주 호출 연결

2026-09-29. 목표 3의 자체 실행 경로를 구성하는 소스와 배치 규약이다.
`crates/wasm-direct-dylib-polytime/src/offload.rs`가 준비·호출 인자를 소유한다.
`lane.rs`의 module/template/work가 상주 객체의 `Arc`를 각각 보관한다.
일반 함수의 호출 위치에 있는 NPU 요청이 진입점을 선택한다.

## 준비와 호출

1. `PolytimeLane::open`이 단일 HTTP PolyASM을 읽는다.
2. `prepare_offloads`가 각 요청의 직접 호출 폐쇄 영역을 읽고 EDF·FXB를 작성한다.
3. `PreparedStage`가 EDF ordinal, source record, arguments, 공개 포트를 연결한다.
4. 자체 PE 부팅 이미지와 R14 세션을 올리고 `ResidentProgram::load`로 상주시킨다.
5. AOT object는 `(caller_record, call_pc, callee_record)` 세 좌표를 연결한다.
6. 요청은 보관한 stage와 tensor 주소를 사용해 상주 PE를 호출한다.

`native::Pending.source_pc`는 원래 PolyASM 호출 위치를 담는다.
`object::Placement`의 native code 범위가 호출자의 record를 정한다.
`object::write_with_offloads`는 각 연결이 native 호출 하나를 받도록 요구한다.
x86_64 stub은 RDI/RSI의 guest register-file/linear-memory 주소를 저장한다.
RDX는 module-owned 호출 문맥, RAX는 자체 Rust 진입 함수 주소를 받는다.
세 번 push한 후 C 호출을 실행해 16B stack 정렬을 유지한다.
반환된 status를 원래 AOT 호출부가 소비하며 guest 주소 레지스터를 복구한다.

## 배포 설정

`--polytime-npu-deployment CONFIG.json`은 AOT lane에서 읽는다.
필수 키는 `model`, `layout`, `loader_identity`, `device`다.
`calls`는 source entry별 인자 규약이며 `calls_file`로 같은 맵을 가져온다.
상대 파일 경로는 CONFIG.json의 디렉터리에서 해석한다.
`device.module`은 자체 커널 모듈 경로이고 로딩은 `finit_module`을 사용한다.
`device.chips`는 `chip`, `pe_mask`, `devfs`, HBM window와 ring 설정을 담는다.
이미 로드된 장치는 같은 자체 세션 API로 연다.
Qwen 설정은 `/mnt/build/polytime-goal3-qwen/gateway.json`에 둔다.

```sh
cargo build -p wasm-direct --release --no-default-features --features npu,bench-http
/mnt/build/connected-data-lake/target/release/wasm-direct gateway \
 --polytime-mode aot --polytime-npu-deployment /mnt/build/polytime-goal3-qwen/gateway.json \
 --watcher-dir /mnt/build/polytime-goal3-qwen/serve --addr 0.0.0.0:8000 \
 --max-local-threads 1
```

컴파일/모델 설정은 호스트 배포 파일에 두고 guest 함수는 일반 Rust 본문을 유지한다.
표식 호출은 다음 형태다. 함수 본문은 `guest/src/serving.rs`에 있다.

```rust
marker::<Accelerator, arch::Npu, _>(serving::decode_attention)(words.as_ptr());
```

## 텐서와 버킷

각 호출은 첫 guest 정수 인자에 `*const u64` word-array의 선형 주소를 전달한다.
컴파일된 `arguments`가 input/output 포트와 scalar word의 위치를 정한다.
`dynamic_words`는 EDF 버킷 선택에서 실제 크기로 사용하는 scalar 위치다.
`inputs`와 `outputs`는 실제 논리 shape의 차원 표현식 배열이다.
각 표현식은 정수, `{word:N}`, 또는 `add/sub/mul/ceil_div`의 두 피연산자다.
실제 shape를 수용하는 후보 중 공개 tensor 전체 byte 수가 가장 작은 EDF를 선택한다.
고정 scalar와 f32 bit 값은 해당 source word와 일치해야 한다.
입력/출력 주소는 각 AOT thread의 guest memory 범위 안에서 해석한다.
같은 shape의 읽기 입력은 guest 메모리를 직접 빌린다.
크기가 다른 입력은 행 단위로 EDF 버킷에 채우고 출력은 실제 행만 돌려준다.
연속 prefix 형태의 mutable cache는 활성 byte 범위와 Copy fragment의 교집합을 전송한다.
따라서 큰 attention 버킷에서도 실제 KV 행만 host와 장치 사이를 오간다.

Qwen의 구체 규약은 `/mnt/build/polytime-goal3-qwen/calls.json`이다.
first/mid/last의 T는 각각 word17/24/14다.
prefill의 B/T는 word10/11, decode의 B/A는 word12/13이다.
prefill과 decode에서 K/V cache 입력 ordinal은 4/6이며 장치 갱신 결과를 돌려준다.
`index_inputs`는 source index에1을 더하고 padding0을 기록한다.
cache 입력은 leading row1을 소유한다. [캐시 규약](RESIDENT_CACHE_PADDING.md)을 따른다.
decode mask는 실제 마지막 열을 compiled 마지막 열에 연결한다.
이를 `mask_input:9`, `current_key_column:"last"`로 표현한다.
prefill은 실제 삼각 mask를 compiled pitch로 채우며 나머지 원소는 0이다.

## 상주 수명

`InputPort.identity`는 guest 선형 base와 source tensor offset의 합이다.
이 값은 임시 padding 버퍼 주소와 독립적으로 유지된다.
읽기 전용 checkpoint, host 갱신 입력, device mutable cache를 구분한다.
resident는 identity와 EDF Copy 배치를 함께 사용해 물리 메모리를 연결한다.
같은 입력/출력 주소의 stage는 입력을 보존하는 별도 output buffer를 선택한다.
가중치·프로그램·상수·최대 stack은 준비 또는 최초 사용 때 적재한다.
여러 chip은 자체 peer-group을 구성하고 compiler ordinal 순서로 virtual ID를 배치한다.
PolyASM64 AOT는 포인터 폭에서 1TiB 가상 window와 64비트 heap/stack 경계를 계산한다.
Linux는 이 window의 실제 접근한 page를 물리 메모리에 배치한다.
워밍업은 사용할 요청 크기와 EDF 버킷을 모두 통과해 상주 상태를 만든다.
요청 경로는 보관한 프로그램을 호출하며 컴파일과 파일 작성은 module 준비에 둔다.

## 실행 단계

NPU 기능, AOT 호출 연결, 조건 평가와 lead-PE 부팅 코드는 release 빌드를 마쳤다.
Qwen/GPT HTTP PolyASM 크기는 각각10,356,936B/12,768,199B다.
실제 VM gateway는 Qwen23개 EDF를 생성·적재하고5개 상주 호출 위치를 연결했다.
같은 자체 compiler가 두 HTTP PolyASM의 FXB 작성을 완료했다.
Qwen은5개 callable/23개 EDF/291개 checkpoint 입력,10,907,107B다.
GPT는4개 callable/297개 EDF/687개 checkpoint 입력,947,328,414B다.
제품은 각각 `/mnt/build/polytime-goal3-qwen/qwen-http-source.fxb`,
`/mnt/build/polytime-goal3-gpt/gpt-http-source.fxb`에 있으며 로컬·NPU host에 배치했다.
SDK3의 raw PEOS294912B 뒤 인증서·서명3589B가 부팅 admission에 연결된다.
자체 image90112B는 npu3에서 준비 상태를 게시하고 Init과 EDF 전송을 진행했다.
HTTP 등록의64비트 힙 연결은 [POLYASM64_LINK.md](POLYASM64_LINK.md)의 공통 링커가 담당한다.
HTTP 입력과 토크나이저의 비트 연산은 [LLVM_INTEGER_WIDTH.md](LLVM_INTEGER_WIDTH.md)에 둔다.
GEP 결과의 레지스터 수명은 [LLVM_GEP_REGISTERS.md](LLVM_GEP_REGISTERS.md)에 둔다.
함수 값과 간접 호출 연결은 [AOT_FUNCTION_ADDRESS.md](AOT_FUNCTION_ADDRESS.md)에 둔다.
분기 조건의 선언 폭은 [LLVM_SWITCH_WIDTH.md](LLVM_SWITCH_WIDTH.md)에 둔다.
첫 상주 호출의 HBM 기준 주소는 [RUNTIME_HBM_ADDRESS.md](RUNTIME_HBM_ADDRESS.md)에 둔다.
Qwen1토큰 HTTP 요청은 실제 NPU 상주 경로로 token39814와 `Sure`를 반환했다.
decode attention의 실행 중 완료 처리는 [TUC_FIQ.md](TUC_FIQ.md)에 둔다.
모델 응답 뒤 같은 VM에서 성능을 측정한다.
ATU 준비는 [MANAGEMENT_ATU.md](MANAGEMENT_ATU.md)의 자체 관리 ELF가 담당한다.
직접 부팅 규약은 [PE_BOOTSTRAP_RUNTIME.md](PE_BOOTSTRAP_RUNTIME.md)에 둔다.
관리 ID102·TEE·SFR 호출 순서는 [MANAGEMENT_BOOT.md](MANAGEMENT_BOOT.md)에 둔다.

## 소스 계약과 실제 인자

`layout-source-contract.json`의 `pe_object_link.source_polyasm`이 고정 일반 함수를 공급한다.
현재 호출의 typed closure·상수·ABI를 이 제품과 연결한 뒤 licensed PE 객체를 결합한다.
`PreparedStage.source_conditions`는 EDF bucket과 실제 호출에서 같은 수식을 사용한다.
`positive/nonnegative/finite/integer/equal/less_equal/multiple_of`가 scalar·shape 관계를 표현한다.
`indices`는 I32 포트 원소를 `[0,upper)`에 연결하며 `allow_negative_one`은−1을 추가한다.
실제 호출은 원래 guest bytes를 padding·upload 전에 읽고 조건을 적용한다.
`input_dim/output_dim/input_elements`는 실제 shape, `word`는 실제 u64 또는 f32 scalar를 읽는다.
연산자 `add/sub/mul/div`가 cache 행 수 같은 범위를 표현한다.
구체9개 함수의 조건과 수치 대응 범위는 [SOURCE_OBJECT_CONTRACT.md](SOURCE_OBJECT_CONTRACT.md)에 둔다.
