# Linear 클래스 오프로드

32-bit guest의 힌트 콜리 가운데 정적 이식성 검사가 이슈를 내는 콜리(간접 호출, 쓰기 가능한 static, 함수 주소, 원자 접근, 중첩 힌트, 호스트 서비스)는 linear 클래스로 장치에 간다. 장치는 guest linear block 전체를 CPU와 같은 주소에 두고 콜리의 closure 전체를 그 위에서 실행한다. 이슈 0개인 콜리는 port 클래스([HINTED_DEPLOYMENT.md](HINTED_DEPLOYMENT.md))로 가고, 64-bit 주소 이미지와 packet 문맥은 port 클래스에 남는다.

경로: `lane.rs::emit` → `offload.rs::open` → `hinted::hinted_callees`(`CalleeClass::Linear`, `SourcePlan::linear_admission`) → `offload/linear.rs::open`(binding, 배치 스레드 시작) → `offload/cache.rs::prepare_linear` → `polytime_fxb_compiler::linear::compile`.

## 분류

| 조건 | 클래스 |
|---|---|
| `admissions` 이슈 0개 | port |
| 이슈 있음, 32-bit 포인터, `Packet*` 0개 | linear |
| 그 밖 | CPU 본문 |

## 컴파일 (`polytime-fxb-compiler/src/linear.rs`)

1. 컨테이너 header의 `memory_bytes`를 CPU 레인의 heap 끝 `stack_base_for(width)`로 바꿔 다시 link한다. data 배치, 함수 PC, 할당기 경계가 CPU와 같다.
2. 호스트 서비스 opcode(`CallIndirectHost`, `EpipeRunHost`, `RuntimeWork*`)를 담은 레코드는 28 B trap stub이 된다: R0 = `0xD0`, R1 = 레코드, native status 1.
3. `raw::aarch64_entries`가 모든 linear 콜리를 closure 하나로 내린다. closure는 직접 호출, 그리고 간접 호출이 있으면 이미지의 주소-취득 함수 전체를 담고, 간접 호출 표가 guest PC를 text offset으로 바꾼다.
4. 프레임은 `Aarch64GuestStack::Incoming`: 진입부가 레지스터 파일의 R30(호출자의 guest SP)을 그대로 두고, 프레임이 CPU 본문과 같은 주소에 쌓인다. 진입부는 X2가 가리키는 text offset의 레코드로 들어간다.
5. page log가 켜진 lowering은 guest store 앞마다 granule 표시를 넣는다.

캐시: `POLYTIME_FXB_CACHE/<.poly sha256>/linear-<레코드>-heap<heap 끝>-incoming-pagelog/linear.bin`, `record.json`은 런타임 실행 파일의 경로·크기·mtime이다.

## Page log

`Assembler::word`가 A64 load/store 그룹과 `DC ZVA` 가운데 메모리를 쓰는 word를 해독해 주소를 얻는다. base가 X19(레지스터 파일), X28(private 프레임), SP인 store는 native 저장소다.

```text
add|sub x24, x<base>, #offset   (offset 0이면 생략, 레지스터 offset은 add extended)
sub w24, w24, w20               (guest offset mod 2^32)
lsr w24, w24, #16
strb wzr, [x23, x24]            (log[granule] = 0)
```

| 항목 | 값 |
|---|---|
| granule | 64 KiB (`PAGE_LOG_GRANULE_SHIFT` 16) |
| log 크기 | 65,536 B, 기본값 0xff, 표시 0 |
| log base | X23 (`PAGE_LOG_REGISTER`), 본문이 보존 |
| 표시 scratch | X24 (`PAGE_LOG_SCRATCH`) |

## Launcher (`linear::LAUNCHER`, 119 word, resident task 1)

| word | 내용 | word | 내용 |
|---|---|---|---|
| 0 | linear block VA (WB alias) | 7 | 쓴 granule 목록 VA (u32) |
| 1 | text VA | 8 | call block VA |
| 2 | 레코드 text offset (X2) | 9 | flags |
| 3 | 레지스터 파일 VA | 10 | upload 목록 VA (start, bytes) |
| 4 | 레지스터 파일 bytes | 11 | upload 수 |
| 5 | native stack top VA | 12 | guest R30 |
| 6 | page log VA | 13, 14.. | argc, R0.. |

flags: bit0 `ic iallu`, bit1 upload 목록 `dc ivac`, bit2 본문 건너뜀, bit3 쓴 granule마다 `dc civac`.
본문 반환 뒤 call block = (status, R0, R1, granule 수). launcher는 log를 8 B씩 읽어 0 byte의 granule을 목록에 넣고 0xff로 되돌린 뒤 log, 목록, call block을 `dc civac`하고 `[0xfb000 + 0x4fc0]`으로 나간다.

## 장치 영역

| offset | 내용 |
|---|---|
| `[0, 4 GiB)` | guest block (CPU guest memory와 같은 주소) |
| `[4 GiB, 6 GiB)` | 간격: native 주소 store의 표시 `(주소 - linear) mod 2^32`가 guest 주소 공간 가운데(granule 0x8000 부근)에 떨어진다 |
| `6 GiB` | 레지스터 파일 + native stack 8 MiB |
| 다음 | page log 64 KiB |
| 64 KiB 정렬 | text |
| 다음 | granule 목록 256 KiB, call block 4 KiB, upload 목록 1 MiB |

내린 granule은 64 B 단위로 host와 비교해 다른 블록만 guest memory에 쓴다. 읽기 전용 page와 native 주소 표시가 가리킨 page는 그대로 남는다.

`POLYTIME_NPU=device`(기본): `runtime::linear::LinearResident`가 `DeviceClaim`(chips 1, cluster 1)으로 카드를 잡고 cluster의 가장 낮은 PE 하나로 own bootstrap을 올리고, 영역을 1 GiB 정렬로 잡고 guest block을 0으로 채운다. `POLYTIME_NPU=emulate`(기능 `npu-emulate`): `polytime-pe-emulate`의 Unicorn PE가 같은 launcher를 돌린다. 평면 메모리라 cache 유지 flag는 꺼진다.

## 일관성 (`offload/linear.rs`)

- 첫 호출과 guest base가 바뀐 호출: 장치가 만진 granule을 0으로 되돌리고, guest window 전체를 `WriteWatch::watch_range`(uffd-wp async, 미할당 page 포함)로 보호하고, `/proc/self/pagemap` bit 63·62가 선 page를 모두 올린다.
- 그 밖의 호출: `WriteWatch::take_written_runs`가 앞 동기화와 이번 동기화 사이에 guest·host·kernel이 쓴 page run을 주고 그 run만 올린다.
- 반환 뒤: 쓴 granule을 내리되 `[heap 끝, 호출자 SP)`(호출이 남긴 죽은 프레임)는 건너뛴다. 호출을 감싼 work의 host 연산이 가리킨 page(`note_host_call`)는 launch 때 사본과 비교해 장치가 바꾼 byte만 쓴다. 내린 page는 `take_written_runs`로 감시 상태를 되돌린다.
- trap이나 호스트 서비스로 끝난 호출: 쓴 granule에 host byte를 다시 올리고 `OFFLOAD_DECLINED`로 CPU 본문이 답한다.
- 호출 하나가 끝나면 장치에 남는 byte는 죽은 프레임뿐이다. `gate_host_call`의 port 기록과 겹치는 일은 0건이다.

## Admission

기준은 PolyASM 인터프리터(`linear::LinearReference`)다. 인터프리터는 `compile`과 같은 heap 끝으로 다시 link한 이미지를 돌리고, 프레임과 모든 store를 lowering처럼 guest memory에 둔다. LLVM 레인은 레코드 프레임을 `alloca`로 옮기므로, 초기화 전 프레임 byte(padding, enum payload)를 복사한 결과가 CPU 본문과 장치 사이에서 갈린다. 인터프리터와 장치는 이 byte까지 같다.

콜리마다 첫 호출:
1. launch 전에 죽은 guest 프레임 `[호출자 SP - frame_bytes, 호출자 SP)`에 host byte를 올린다.
2. 장치가 돈다.
3. 호출 전 guest memory의 사본(`MAP_NORESERVE` 4 GiB, page마다 첫 접근 때 host에서 복사)에서 인터프리터가 같은 R0..R7, R30으로 같은 레코드를 돈다. 호스트 연산에 닿은 호출은 거절된다.
4. 장치가 쓴 granule과 인터프리터가 쓴 page를 죽은 프레임 `[heap 끝, 호출자 SP)` 밖에서 byte 단위로 맞추고 R0를 맞춘다.
5. 같으면 콜리는 승인되고 이 호출의 장치 결과가 그대로 답한다. 다르면 첫 차이 주소(장치 값, 인터프리터 값)와 차이 byte 수를 출력하고, 장치 block을 host byte로 되돌리고, CPU 본문이 답한다.

`POLYTIME_NPU_DUMP=<dir>`는 거절된 admission의 장치·인터프리터 granule byte를 남긴다. host가 동기화 밖에서 쓴 영역(되돌림, 0 채움, 죽은 프레임)은 다음 launch의 upload 목록에 들어가 PE cache에서 버려진다.

## 호출 규약 (LLVM 레인 `lower.rs::call`)

linear binding(`OffloadBinding::linear`)은 콜리의 live-in 정수 레지스터(R0 포함, host 호출 폭 이내)를 `%hf`에 쓰고 `entry(%hf, %m, ctx, R30)`을 부른다. port binding의 IR은 `entry(%hf, %m, ctx)` 그대로다. 런타임은 R0..R7을 장치 레지스터 파일에 두고 R30에 호출자 SP를 둔다. 호출자 SP 아래 여유가 `frame_bytes`(closure 프레임 합)보다 작은 호출은 CPU 본문이 답한다.

## 노브

| 변수 | 값 |
|---|---|
| `POLYTIME_NPU` | `device`(기본), `emulate` |
| `POLYTIME_NPU_WAIT` | `1`이면 linear 호출이 배치를 기다린다 |
| `POLYTIME_FXB_CACHE` | 컴파일 캐시 루트 |
| `POLYTIME_NPU_DUMP` | 거절된 admission의 장치·인터프리터 byte를 남길 디렉터리 |
