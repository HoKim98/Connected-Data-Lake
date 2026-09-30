# PolyASM64 데이터 주소 연결

2026-09-29. 단일 HTTP PolyASM의 AOT 등록에서 사용하는 공통 링커 규약이다.
`portable::memory::stack_base_for(Bits64)`는 1TiB window의 stack 시작을 힙 끝으로 준다.
`polytime-core/src/portable/link.rs`의 `LinkedAddress`, 데이터 배치, `Reach`는 u64다.
초기화 데이터 길이와 함수 PC는 각자 u32 범위를 유지한다.
`place_heap_boundaries`는 guest 포인터 폭으로 힙 끝의 허용 범위를 정한다.

## 코드 안의 큰 주소

원본 `DataAddress`의 operand는 목적 레지스터1B, data ordinal4B, offset4B다.
AOT는 원본의 ordinal을 유지한 채 `DataPlacement`에서 실제 u64 주소를 읽는다.
x86-64는 `Xconst64` 생성기를 통해 전체 주소를 기록한다.
AArch64와 RV64도 동일한 u64 배치 주소를 사용한다.

공통 링커의 실행 코드에서는 4GiB 이상 DataAddress를 Xconst64로 바꾼다.
두 명령의 operand 길이는9B로 같다. 명령 tag와 뒤8B를 실제 주소로 쓴다.
원래 프레임 advance, operand offset, 함수 PC와 직접 호출 위치를 유지한다.
DataAddress의 relocation 시작은 원본 instruction operand 시작+1에서 찾는다.
데이터 내부 Absolute64는8B 전체 주소를 기록한다.

## 빌드와 실행

```sh
cargo build -p wasm-direct --release --no-default-features --features npu,bench-http,tracing
/mnt/build/connected-data-lake/target/release/wasm-direct gateway \
 --polytime-mode aot --polytime-npu-deployment /mnt/build/polytime-goal3-qwen/gateway.json \
 --watcher-dir /mnt/build/polytime-goal3-qwen/serve --addr 0.0.0.0:8000 \
 --max-local-threads 1 --log-level warn
```

VM 안에서 같은 제품과 경로로 실행한다. `POLYTIME_AOT_PROGRESS=1`은 준비 단계를 출력한다.
수정 전 등록은 `place_heap_boundaries`의 u32 변환에서 InvalidModule을 반환했다.
NPU 준비는 이미 자체 PE Init과23개 EDF 전송을 마친 시점이었다.

## HTTP 핸들의 게스트 할당

AOT object는 `polytime_heap_alloc`과 `polytime_heap_dealloc`을 내보낸다.
각 진입점은 lifecycle table의 heap record를 직접 호출한다.
호스트 ABI는 `(*mut [u64;3]) -> u32`이며 반환값은 native 실행 상태다.
할당 입력은 `[size,align,0]`, 반환 주소는 첫 word에 기록한다.
해제 입력은 `[address,size,align]`이다.
진입점은 thread-local register file과 linear-memory base를 설치한다.
그 뒤 stack pointer를 설정하고 word를 R0..R2로 옮겨 원래 heap 함수를 호출한다.
x86-64·AArch64·RV64가 같은 계약을 구현한다.

`PolytimeWork::alloc_uninit`은 반환 주소·크기·정렬을 mapping과 연결한다.
반환형은 `(u64,*mut V)`다. HTTP gateway가 guest 인자 폭으로 변환한다.
HTTP 핸들을 게스트 heap에 한 번 배치하고 요청마다 같은 핸들을 갱신한다.
work가 끝나면 같은 게스트 deallocator로 할당을 반환한다.
할당 소유자는 native module과 mapping을 함께 보관한다.

## VM 결과

07:18 UTC 실행은1515개 본문을 AOT로 생성하고 상주 호출5개를 연결했다.
가상 window1,099,511,623,680B를 예약하고 초기 데이터519,563B를 복사했다.
work allocator가 반환한 뒤 HTTP 핸들용 heap 진입점을 연결하는 단계로 진행했다.
