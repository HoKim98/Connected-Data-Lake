# RNGD Control Architecture Specification

**목차**

- [1. Scope and Responsibility](#section-1)
- [2. Device Discovery](#section-2)
- [3. Address Domains](#section-3)
- [4. Host-to-PE IPC](#section-4)
- [5. Firmware and Image ABI](#section-5)
- [6. TUC Command Interface](#section-6)
- [7. Resource and Completion Model](#section-7)
- [8. Tensor DMA Command](#section-8)
- [9. Firmware PCIe Request](#section-9)
- [10. PCIe Controller](#section-10)
- [11. Error and Completion Rules](#section-11)
- [12. Runtime Procedure Contracts](#section-12)
- [13. Auxiliary Mapping Contracts](#section-13)


<a id="section-1"></a>

## 1. Scope and Responsibility

본 명세는 host discovery부터 task completion까지의 제어 계약을 정의한다.
공통 용어는 [README](README.md), command bit는 [ENCODINGS](ENCODINGS.md),
register bit는 [REGISTERS](REGISTERS.md)를 따른다.

| 계층 | 책임 | 필수 전제 |
| --- | --- | --- |
| Host runtime | 예약, staging, IPC, 결과 회수 | 장치 및 PE 소유권 |
| PCIe transport | host/device DMA | DMA mapping, 채널 소유권 |
| Firmware | boot, image parse, task coroutine | image identity와 ABI 일치 |
| AArch64 task | operand·SFR·descriptor 준비 | 유효 주소, 캐시 일관성 |
| TUC | DMA, Execute, Wait, Interrupt | queue·register·descriptor 예약 |
| Completion handler | 자원 회수, dependency 충족 | 작업과 완료 레코드의 대응 |

CTL-001: 주소·채널·PE 소유권이 확인된 범위에만 명령을 제출해야 한다.

<a id="section-2"></a>

## 2. Device Discovery

| 항목 | 값 / 규칙 |
| --- | --- |
| PCI vendor:device | `1ed2:0001` |
| Driver 이름 | `furiosa_rngd` |
| Management class | `rngd_mgmt` |
| Health attribute | `device_state` |
| 정상 health 값 | 0 |

RNGD의 health 규칙은 Warboy의 `alive == 1`과 다르다.
ABI의 적용 대상 source identity는 METHODS에 명시한다.

공개 runtime과 설치 driver source에는 다음 인터페이스 차이가 있다.

| 기능 | 공개 runtime 계약 | 분석 대상 driver 계약 |
| --- | --- | --- |
| PDMA capability | ioctl `N/0` | 해당 dispatch 없음 |
| BAR4 usable window | ioctl `N/2` | BAR 정보 `N/0`; 해당 `N/2` 없음 |
| PE completion mmap | completion 전용 영역 | offset 0 allocation-status 영역 |

CTL-002: ioctl 번호 수정만으로 ABI 호환성을 선언해서는 안 된다.
BAR geometry, usable window, allocation status, completion queue는 다른 자료다.
PE IPC는 `NPU_PE_URING_CMD_IPC` 경로를 사용한다.

<a id="section-3"></a>

## 3. Address Domains

| 용도 | PDMA address | PE-visible address |
| --- | --- | --- |
| Firmware staging 예 | `c020100000h` | `c010100000h` |
| FOPT staging 예 | `c020200000h` | `c010200000h` |
| Input 예 | `c020300000h` | `c010300000h` |
| Output 예 | `c020400000h` | `c010400000h` |

표는 PF window `base=c020000000h`, `size=48GiB−512MiB`의 주소 계약이다(H).
차이는 256MiB다. source는 PF의 256MiB offset과 VF의 zero offset을 구별한다.
CTL-003: 이 주소 변환을 다른 PF/VF/window 구성에 무조건 적용해서는 안 된다.

SRAM 기준 `10000000h`, TUC MMIO `0c000000h`, BAR0 bridge offset `40000000h`,
Main image offset은 별개의 주소 공간이다.

<a id="section-4"></a>

## 4. Host-to-PE IPC

### 4.1 Command Format

`URING_CMD` opcode는 0이고 inlined payload는 16 byte다.

| Bytes | 필드 | 표현 | 규칙 |
| --- | --- | --- | --- |
| 7:0 | Buffer | u64 | non-null, 8-byte aligned |
| 9:8 | Capacity | u16 | 8-byte 배수, input 이상 |
| 11:10 | Input length | u16 | nonzero, 8-byte 배수, ≤1000 |
| 15:12 | Reserved | 4 byte | 0 |

CTL-004: buffer는 CQE 수신까지 유효하고 쓰기 가능해야 한다.
firmware response 최대 길이는 capacity 계약에 포함되어야 한다.

### 4.2 Submission and Completion

submission ring은 127 slot, payload 상한은 125 u64다. driver가 request ID와
8-byte ring header를 붙인다. header의 ID는 bits 31:0, word count는 55:48,
opcode 1은 63:56이다. completion header decoder는 ID, opcode 및 3-word 길이를 검사한다.

CQE result 0은 전달 성공이다. firmware 응답의 status가 요청 결과다.
CQE result는 response byte 길이가 아니다. response 구조 밖 buffer byte를 결과로
해석해서는 안 된다.

### 4.3 PDMA Request

host PDMA segment는 source u64, destination u64, length u64의 24-byte 구조다.
길이 0과 주소 끝 overflow는 encoder 오류다.
URING command의 pageable D2H/H2D opcode는 0/1, dma-buf D2H/H2D는 3/4다.
pageable payload는 u64 segment count와 u64 descriptor pointer다.
dma-buf payload는 u32 fd, u32 count, u64 descriptor pointer다.
이 번호는 TUC 또는 firmware opcode가 아니다.

<a id="section-5"></a>

## 5. Firmware and Image ABI

### 5.1 Boot Processing

| 순서 | 동작 | 판정 |
| --- | --- | --- |
| 1 | signed bootloader를 PDMA `N/4`로 준비 | 드라이버 전달 상태 |
| 2 | 관리 `N/3`로 HBM window 구성 | 설정 응답 |
| 3 | PDMA `N/2`로 service firmware 전송 | `N/3` readback의 byte 일치 |
| 4 | `[PE address, length, token]` boot request | firmware status |
| 5 | ABI-v1 Initialize | chip/rank/member/column identity |
| 6 | FOPT Launch | image 및 task status |

CTL-005: 고정 주소에 의존하는 task는 firmware hash를 확인해야 한다.
서명된 bootloader의 인증 경로는 유지한다. 직접 코드 생성 대상은 tensor task와
command/descriptor/configuration이다.

### 5.2 FOPT Container

| 순서 | 구조 | 표현 |
| --- | --- | --- |
| 1 | Magic | `FOPT` 4 byte |
| 2 | ABI | u32, 1 |
| 3 | chip 수, PE 수 | u8, u8 |
| 4 | chunk·cluster 목록과 task 길이 | count u64, task 길이 u32 |
| 5 | optional weight | flag byte, memory tag u32, byte count u64, data |
| 6 | stack·slot 목록 | count u64; tag u32 및 크기 u64 |
| 7 | input·output slot 목록 | count u64; index u32 |
| 8 | profile depth와 chunk rows | depth u32 및 count 표현 |
| 9 | task bodies | 각각 256-byte 정렬; 마지막 padding |

memory tag는 DRAM 0, SRAM 1이다. 구현의 task 상한은 1MiB다.
cluster column 수는 `chips * ceil(pes/4)`다. PE 수의 유효 범위는 1..8이다.
container가 여러 column을 표현하는 사실은 multi-PE scheduler 적합성을 보장하지 않는다.

### 5.3 Task Exit

분석 대상 firmware의 coroutine switch는 `110c0h`다. x19..x30을 96 byte에
저장하고 `SPSel`을 전환하여 상대 coroutine의 register를 복원한다.
일반 `ret`는 task 종료 ABI가 아니다.

exit(0)의 직접 생성 bytes는 다음과 같다.

```text
00 00 80 d2 09 18 82 52 29 00 a0 72 20 01 1f d6
```

x0의 low byte는 task status다. status 0과 37의 반환 자료는 이 경로의 근거다.
`BAD_IMAGE` 응답은 image parser 오류이며 task exit status와 구별한다.
callback slot `ffff8h`의 존재만으로 task entry를 지정해서는 안 된다.

<a id="section-6"></a>

## 6. TUC Command Interface

### 6.1 Register Map

| PE address | 폭 | 접근 계약 | Reset | 의미 |
| --- | --- | --- | --- | --- |
| `0c000020h` | 원본 accessor 참조 | read | 미정 | command head |
| `0c000028h` | 64-bit publication 경로 | write | 미정 | command tail |
| `0c000100h + 4*i` | 32 | write | 미정 | command entry, i=0..63 |
| `0c000200h + 8*r` | 64 | operand access | 미정 | operand register, r=0..63 |

### 6.2 Word Format

command는 LE u32다. opcode는 `31:25`다. 일반 register-index 형식의 operand는
`24:19`, `18:13`, `12:7`, `6:1`에 있고 option은 bit 0이다.
명령별 immediate 형식은 이 일반 layout을 대체할 수 있다.

```text
Execute = (16 << 25) | (context << 24) | (main_id << 16) | subunits
Wait = (17 << 25) | (context << 24) | (selector << 16) | id
Interrupt = 18 << 25
```

context는 1 bit, main_id/selector는 8 bit, subunits/id는 16 bit다.
명령 이름, software enum tag, vector mode는 서로 다른 이름 공간이다.

### 6.3 Publication

CTL-006: operand와 descriptor를 먼저 준비하고 command를 기록한 다음,
필요한 cache 관리와 barrier를 완료한 후 tail을 게시해야 한다.

`tuc_push` fast path는 32-bit `tail-head <= 3dh`를 요구한다.
실제 entry는 `tail & 63`으로 선택한다. 64개 slot 전체를 채울 수 있다고 가정하지 않는다.
fast path의 64-bit 증가와 interrupt commit 경로의 32-bit 증가 후 zero-extension은
구별한다. 모든 counter에 동일한 overflow 규칙을 적용해서는 안 된다.

<a id="section-7"></a>

## 7. Resource and Completion Model

### 7.1 Software State

| 주소 | 역할 |
| --- | --- |
| `ff100h`, `ff108h` | command head / tail |
| `ff110h`, `ff118h` | reusable register head / allocation tail |
| `ff120h` | completion block head |
| `ff138h` | core argument head |
| `ff148h` | reusable descriptor head |
| `ff160h`, `ff168h` | pending register / descriptor release count |
| `ff170h`, `ff178h` | committed release counters |

allocation capacity 조건은 `head + 64 >= tail + requested_count`다.
할당 register는 tail의 low 6 bit다. free helper는 pending count만 증가시킨다.

CTL-007: operand와 descriptor를 completion 처리 전에 재사용해서는 안 된다.

### 7.2 Completion Record

record 주소는 `fc000h + 32*(block_head & 63)`이다.

| Byte offset | 타입 | 필드 |
| --- | --- | --- |
| 0 | u32 | interrupt index |
| 8 | u64 | register release count |
| 16 | u64 | descriptor release count |
| 24 | u8 | core command kind |

handler는 release count를 reusable head에 더한다. core argument head를 arity만큼
옮기고 command head를 u32 interrupt index+1로 설정한다.

### 7.3 Core Command Namespace

| Kind | Arguments (u64) | 처리 | Dependency |
| --- | --- | --- | --- |
| 0 | 없음 | 공통 자원 회수 | 없음 |
| 1 | request bitmap | 낮은 bit부터 PCIe 요청 처리 | 별도 DMA wait |
| 2 | 없음 | TU clock prepare callback | 별도 준비 경로 |
| 3 | timestamp | `fc808h`와 unsigned max | 저장값 ≥ 요청값 |
| 4 | pointer, timestamp | pointer에 직접 store | pointed 값 ≥ 요청값 |
| 5 | pointer 3개, timestamp | non-null 각각에 직접 store | 모든 non-null 값 ≥ 요청값 |

kind 4는 non-null, kind 5는 null slot을 허용한다. pointer 정렬은 8 byte다.
kind 4/5는 max 갱신이 아니므로 caller가 timestamp의 순서를 유지한다.
software kind와 hardware Interrupt opcode 18을 혼동해서는 안 된다.

### 7.4 Dependency Publication

batch capacity는 32, wait word capacity는 128이다.
wait 등록 함수의 반환은 completion이 아니다. head entry의 predicate가 충족되면
`new_tail & 63`을 hardware tail에 기록한다. 첫 미충족 조건에서 게시를 멈춘다.

kind 4, pointer `1000h`, 값 9의 argument bytes는 다음과 같다.

```text
00 10 00 00 00 00 00 00 09 00 00 00 00 00 00 00
```

hardware interrupt word는 별도로 `24000000h`다. encoder는 argument·record를
만들며 실제 pointer 접근·예약·handler 설치는 runtime 책임이다.

<a id="section-8"></a>

## 8. Tensor DMA Command

### 8.1 Descriptor

| Byte offset | 크기 | 필드 |
| --- | --- | --- |
| 0 | 8 | metadata; opcode bits 1:0 |
| 8 | 8 | indirect access |
| 16 | 8 | source base |
| 24 | 8 | destination base |
| 32 | 16 | source limits u16[8] |
| 48 | 32 | source strides i32[8] |
| 80 | 16 | destination limits u16[8] |
| 96 | 32 | destination strides i32[8] |
| 128 | 128 | indirect indices i32[32] |

descriptor는 256-byte aligned memory에 놓는다. direct loop opcode는 0,
source indirection은 1, destination indirection은 2다.
indirect access bits 2:0은 dimension, bit 8은 entry kind(Address 0, ListAddress 1)다.
Address mode의 의미는 COMPUTING §5.2를 따른다. ListAddress의 추가 활성화 조건은 U다.

### 8.2 Submission and Wait

DMA_W 첫 operand는 다음의 64-bit 형식이다.

| Bits | 필드 | 조건 |
| --- | --- | --- |
| 39:0 | Descriptor address | 256-byte 정렬, 40-bit 범위 |
| 44:40 | Completion tag | 0..31 |
| 46:45 | MBZ | 독립 encoder는 0 |
| 47 | Profile enable | boolean |
| 63:48 | Profile ID | u16 |


DMA_W는 opcode 22다. one-PE profile은 descriptor pointer와 `ffffffffh` sentinel
세 개를 operand에 둔다. register [0,1,2,3]의 command는 `2c002106h`이고
tag-zero WAIT는 `22010000h`다. runtime의 DMA ID 정의역은 0..31이다.

CTL-008: 성공 판정은 해당 DMA 완료와 목적 데이터의 계약을 함께 충족해야 한다.
command head 전진만으로 목적 데이터의 일치를 선언해서는 안 된다.

### 8.3 FIFO Bookkeeping

usage bitmap은 `ff180h`, head/tail은 `ff188h`/`ff190h`, byte ID[32]는 `ffea8h`다.
push는 bit를 설정하고 tail을 modulo 32로 옮긴다. wait bookkeeping은 요청 ID까지
포함해 앞선 항목을 제거하고 제거 수를 pending descriptor release에 더한다.
unique live ID, capacity 및 completion ordering은 caller의 의무다.
원본 mask 계산은 32-bit shift의 signed extension이다. ID 31은
`ffffffff80000000h`를 생성한다. 단순 u64 shift와 다르다.

<a id="section-9"></a>

## 9. Firmware PCIe Request

request 배열은 `fc880h`에 있으며 32-byte record 32개다.
`done`은 +0, `ready`는 +1, completion ID u16은 +2, size u64는 +24다.
bitmap의 set bit는 해당 record를 선택한다. ready/done record 재제출은 거부 조건이다.

nonzero size는 callback slot `fff90h`를 source/destination/size로 호출하고,
completion ID의 low byte를 보관한 뒤 ready를 설정한다. zero size는 DMA 호출을
생략하고 ready를 설정한다.

wait는 done이면 반환하고 ready가 될 때까지 queue progress를 처리한다.
nonzero size의 completion trampoline `fffc0h` 인수는 `(id | 300h,0,0)`이며
idle wait 인수는 `(200h,0,0)`이다. TU clock prepare slot `fff88h`에는 command tail을
전달한다. 이 callback을 단순 boolean clock switch로 해석해서는 안 된다.

<a id="section-10"></a>

## 10. PCIe Controller

### 10.1 Initialization Requirements

CTL-009: 직접 MMIO DMA는 memory decoding, bus mastering, coherent 47-bit DMA mask,
BAR reservation, OS DMA/IOMMU mapping 및 exclusive channel ownership을 요구한다.
PLDA address-translation table 전체 초기화는 U다(T03).

### 10.2 Register Map

PF bridge base는 BAR0 `40000000h`다. 표의 channel offset에는 `channel*40h`를 더한다.
VF channel offset은 PF 값에서 `400h`를 뺀다. channel 정의역은 0..7이다.

| Bridge offset | 폭 | 용도 | Reset |
| --- | --- | --- | --- |
| `400h` | 32 | Source parameters | 미정 |
| `404h` | 32 | Destination parameters | 미정 |
| `408h`, `40ch` | 32 각각 | Source address low/high | 미정 |
| `410h`, `414h` | 32 각각 | Destination address low/high | 미정 |
| `418h` | 32 | Length | 미정 |
| `41ch` | 32 | Control | 미정 |
| `420h` | 32 | Status | 미정 |
| `424h` | 32 | Processed length | 미정 |
| `188h` | 32 | PF host interrupt mask | 미정 |
| `18ch` | 32 | PF host interrupt status / W1C | 미정 |

VF host mask/status는 bridge `3188h`/`318ch`다.

### 10.3 Parameters and Start

| Bits | Parameter field |
| --- | --- |
| 3:0 | Interface |
| 18:16 | TLP type |
| 19 | translation request no-write |
| 22:20 | Attributes |
| 23 | ECRC forwarding |
| 26:24 | Traffic class |

Interface: PCIe 0, AXI master 3, M0..M3 4..7, S0..S3 8..11.
TLP: Memory 0, Locked 1, I/O 2, TranslationReq 3, Message 4, TranslatedMemory 5.
선언값의 존재는 플랫폼 권한·transaction 지원을 보장하지 않는다.

CTL-010: parameters, addresses, length를 기록한 뒤 CONTROL을 기록해야 한다.
표준 control은 `23a1h`, source SG는 `010023a9h`, destination SG는 `020023a9h`,
combined SG는 `030023a9h`다. reserved field는 독립 encoder 정의에 따라 0이다.

### 10.4 Scatter/Gather Descriptor

| Byte offset | 크기 | 필드 |
| --- | --- | --- |
| 0 | 4 | Status, host 초기값 0 |
| 4 | 4 | Control |
| 8 | 8 | Next link |
| 16 | 8 | Source |
| 24 | 8 | Destination |

control bit 0은 status request, 3:1은 type, 7:4는 interrupt condition,
31:8은 length다. length field 0은 정확히 16MiB다.
next link 63:5는 pointer, 4는 ready, 3:0은 stop condition이다.
next와 descriptor-list 주소는 32-byte aligned다. linear data 주소에 같은 정렬을
추가하지 않는다. 주소와 전송 끝은 47-bit 범위에 포함되어야 한다.

driver의 combined SG recipe는 같은 descriptor handle을 source와 destination에
전달한다. 다른 해석은 이 recipe의 보장이 아니다.

### 10.5 Interrupt and Stop

PLDA host status bit 7:0은 DMA end, 15:8은 DMA error, 31:16은 local request다.
W1C는 소유 channel의 관측 bit만 기록해야 한다. mask RMW는 다른 writer와 직렬화한다.
RNGD 관리 source status/clear는 BAR0 `40022000h`/`40022010h`이고 doorbell 0..15가
bits 23:8에 대응한다. PLDA와 별개의 source 공간이다.

driver는 MSI-X 1..32 vector를 요청하며 compile-time MSI 분기가 있다.
DMA ISR의 `IRQ_NONE`과 polling/status 처리 경로를 구별한다.
vector 할당만으로 DMA completion handler가 구현됐다고 판단해서는 안 된다.

`Bridge`는 PLDA 16KiB mapping이다. 관리 source는 별도 mapping이 필요하다.
CTL-011: START clear 요청과 readback은 DMA quiescence 확인을 대체하지 않는다.
전송 종료가 확인되기 전에 DMA buffer를 해제해서는 안 된다.

<a id="section-11"></a>

## 11. Error and Completion Rules

| 조건 | 처리 계약 |
| --- | --- |
| field 폭·주소 범위·정렬 오류 | encode 또는 제출 전에 거부 |
| IPC CQE 성공, firmware 오류 | firmware 실패로 분류 |
| image parser 오류 | task 계산 오류와 분리 |
| queue busy | exclusive diagnostic에서 제출 거부 |
| polling budget 소진 | 데이터 성공 판정 금지 |
| source/destination/descriptor error | DMA 실패 및 소유 자원 유지·회수 정책 적용 |
| unknown opcode의 정체 | Reserved로 단정 금지 |

[TODO](TODO.md)는 reset·recovery·IRQ·공유 scheduler 및 전체 제어 적합성의
미정 계약을 지정한다. 실제 syscall wrapper는 `wasm-direct-core`, 설치 IPC는
`io-uring::UringCmd16`, 장치별 명령 생성은 `src/arch/furiosa/rngd/`에 위치한다.

<a id="section-12"></a>

## 12. Runtime Procedure Contracts

이 절은 software producer/consumer의 address·argument·state 변환을 규정한다. static procedure 의미와 firmware interrupt 전달의 적합성은 별개다.

### 12.1. core_interrupt_dispatch

| 계약 경로 | 정의 |
| --- | --- |
| command_namespace | Firmware software block kind, distinct from the seven-bit hardware TUC opcode |
| producer | push_core_interrupt_command(kind, ...); commit_block_inner copies u64 arguments and emits Interrupt opcode 18 |
| consumer | interrupt_handler dispatches the kind recorded in the completed block |
| argument_counts | [0,1,0,1,2,4] |
| argument_count_evidence | .rodata+0x10: five little-endian u32 values for kinds 1..5; kind 0 follows the zero-argument branch |
| commands[0].kind | 0 |
| commands[0].name | none |
| commands[0].arguments | [] |
| commands[0].effect | Release the completed block resources and advance software heads |
| commands[0].example.arguments | [] |
| commands[0].example.additional_effect | none |
| commands[1].kind | 1 |
| commands[1].name | pcie_dma |
| commands[1].arguments | ["request_bitmap_u64"] |
| commands[1].effect | Visit set bits in ascending order; reject indices above 31 or requests already ready/done; for nonzero size call dma_send(src,dst,size), retain its low-byte completion ID, then publish ready=1 |
| commands[1].request_array.address | 1034368 |
| commands[1].request_array.stride | 32 |
| commands[1].request_array.count | 32 |
| commands[1].dma_send_pointer_address | 1048464 |
| commands[1].example.arguments | [5] |
| commands[1].example.visited_requests | [0,2] |
| commands[1].zero_size | Skip dma_send, preserve existing completion ID, publish ready=1 |
| commands[2].kind | 2 |
| commands[2].name | control_tu_clock |
| commands[2].arguments | [] |
| commands[2].effect | Producer calls prepare_tuc_clock_control with the command tail before publishing Interrupt; consumer performs common release |
| commands[2].prepare_function_pointer_address | 1048456 |
| commands[2].example.arguments | [] |
| commands[2].example.current_tail | 17 |
| commands[2].example.prepare_argument | 17 |
| commands[3].kind | 3 |
| commands[3].name | sync_tuc_timestamp |
| commands[3].arguments | ["timestamp_u64"] |
| commands[3].effect | Store unsigned max(current_timestamp, argument) at 0xfc808 |
| commands[3].wait_condition | Timestamp at 0xfc808 >= requested timestamp, unsigned comparison |
| commands[3].example.arguments | [9] |
| commands[3].example.before_timestamp | 12 |
| commands[3].example.after_timestamp | 12 |
| commands[4].kind | 4 |
| commands[4].name | sync_ipc_queue_timestamp |
| commands[4].arguments | ["destination_pointer","timestamp_u64"] |
| commands[4].effect | Store timestamp through the destination pointer |
| commands[4].wait_condition | *destination_pointer >= requested timestamp, unsigned comparison |
| commands[4].precondition | Live aligned writable u64 location on publication; live readable location while waiting |
| commands[4].example.arguments | ["p",9] |
| commands[4].example.before_p | 12 |
| commands[4].example.after_p | 9 |
| commands[5].kind | 5 |
| commands[5].name | sync_ipc_queue_timestamp_triple_clusters |
| commands[5].arguments | ["pointer0_or_null","pointer1_or_null","pointer2_or_null","timestamp_u64"] |
| commands[5].effect | Store the timestamp to each non-null pointer |
| commands[5].wait_condition | Every non-null pointed timestamp >= requested timestamp, unsigned comparisons |
| commands[5].precondition | Every non-null pointer addresses a live aligned u64 location with the required access |
| commands[5].example.arguments | ["p",null,"q",9] |
| commands[5].example.after_p | 9 |
| commands[5].example.after_q | 9 |
| common_release.block_address | 0xfc000 + 32*(block_head & 63) |
| common_release.block_fields.interrupt_index_u32 | 0 |
| common_release.block_fields.register_count_u64 | 8 |
| common_release.block_fields.descriptor_count_u64 | 16 |
| common_release.block_fields.kind_u8 | 24 |
| common_release.effect | Add counts to register head 0xff110 and descriptor head 0xff148; advance core-word head 0xff138 by kind arity; set command head 0xff100 to u32(interrupt_index+1); increment block head 0xff120 |
| wait_publication.effect | wait_core_interrupt_command queues a batch-tail publication behind a software timestamp predicate; it returns after enqueueing the dependency |
| wait_publication.capacity.batch_entries | 32 |
| wait_publication.capacity.wait_argument_words | 128 |
| wait_publication.wait_argument_counts_for_kinds_3_4_5 | [1,2,4] |
| wait_publication.ready_effect | Consume wait arguments, write batch new_tail&63 to TUC tail 0x0c000028, advance batch head; stop at the first unsatisfied predicate |
| evidence_ranges.producer | [1428,2768] |
| evidence_ranges.consumer | [672,1428] |
| evidence_ranges.wait_enqueue | [3108,3640] |
| evidence_ranges.wait_publish | [0,468] |

### 12.2. wait_pcie_dma

| 계약 경로 | 정의 |
| --- | --- |
| text_range | [2816,3108] |
| request_fields.done_u8 | 0 |
| request_fields.ready_u8 | 1 |
| request_fields.completion_id_u16 | 2 |
| request_fields.size_u64 | 24 |
| precondition | Live runtime request; ready is published by the interrupt handler after submitting or skipping DMA |
| effect | Return if done; otherwise service queued work until ready; for nonzero size call shared trampoline with arg0=(completion_id&#124;0x300), arg1=0, arg2=0; set done=1 |
| trampoline_pointer_address | 1048512 |
| idle_wait_arguments | [512,0,0] |
| zero_size_example.before.done | 0 |
| zero_size_example.before.ready | 1 |
| zero_size_example.before.size | 0 |
| zero_size_example.after_done | 1 |
| zero_size_example.completion_trampoline_calls | 0 |
| scope | Static runtime control flow; firmware trampoline implementation and DMA completion effects are separate contracts |

### 12.3. record_dma_push

| 계약 경로 | 정의 |
| --- | --- |
| text_range | [5856,5924] |
| precondition | Unique live completion ID in 0..31 and caller-reserved queue capacity |
| state_addresses.usage | 1044864 |
| state_addresses.tail | 1044880 |
| state_addresses.queue | 1048232 |
| effect | usage &#124;= sign_extend_i32(1_u32 << id); queue[tail]=id; tail=(tail+1)&31 |
| example.before_usage | 0 |
| example.before_tail | 31 |
| example.id | 3 |
| example.after_usage | 8 |
| example.after_tail | 0 |
| example.queue_31 | 3 |
| scope | Software bookkeeping only; submits no hardware DMA command |

### 12.4. record_dma_wait

| 계약 경로 | 정의 |
| --- | --- |
| text_range | [5924,6056] |
| precondition | Usage bitmap and FIFO agree; every live ID is unique and the requested live ID occurs before the FIFO tail |
| state_addresses.usage | 1044864 |
| state_addresses.head | 1044872 |
| state_addresses.queue | 1048232 |
| state_addresses.deferred_descriptor_release | 1044840 |
| effect | If requested usage bit is clear, return false; otherwise dequeue through the requested ID inclusive, XOR each signed-extended ID mask from usage, advance head modulo 32, add popped count to deferred descriptor release and return true |
| example.before_usage | 24 |
| example.before_head | 0 |
| example.queue | [3,4] |
| example.requested_id | 4 |
| example.after_usage | 0 |
| example.after_head | 2 |
| example.deferred_descriptor_release_increment | 2 |
| example.return | True |
| scope | Software bookkeeping only; caller supplies hardware completion ordering |

### 12.5. evidence_kind

| 계약 경로 | 정의 |
| --- | --- |
|  | Static disassembly; examples are derived state transitions, not executed tests |

### 12.6. completion_id_31

| 계약 경로 | 정의 |
| --- | --- |
|  | AArch64 LSL W followed by SXTW makes the bit-31 mask 0xffffffff80000000; preserve this observed detail when interpreting the 64-bit usage word |

### 12.7. native_execution

| 계약 경로 | 정의 |
| --- | --- |
|  | 미정 |

### 12.8. vm_execution

| 계약 경로 | 정의 |
| --- | --- |
|  | 미정 |


<a id="section-13"></a>

## 13. Auxiliary Mapping Contracts

### 13.1 SFR Memory-load Argument

`LoadFromMemory` operand의 bits 23:0은 encoded source, 31:24는 size,
63:32는 SFR destination이다. size는 8-byte word 수다. encoded source는
host pointer 또는 확정된 physical byte address와 동등하지 않다.

`configuration(byte_len, sfr_offset)`은 byte_len의 8-byte 정렬과 `7f8h` 이하를
요구한다. destination은 `sfr_offset + ff0000h`, source는 relocation 전 0이다.
직접 argument 생성은 relocation·Load command scheduling의 적합성을 보장하지 않는다.

### 13.2 Public Cluster Ring ABI

이 절은 공개 runtime의 BAR2/completion mapping 표현이다. §2의 설치 driver
호환성 조건이 별도로 적용된다.

| 항목 | 표현 |
| --- | --- |
| PE range | count=1,2,4; lead가 count의 배수; lead+count≤8 |
| PE mask | `((1 << count)-1) << lead` |
| BAR window offset | `lead * 512MiB + 400000h` |
| Index | `rank * 8 + lead`; rank < 8 |
| Entry offset | `1024 * index` |
| Tail offset | `400800h + 4*index` |
| Head offset | `400900h + 4*index` |
| BAR mapping 크기 | `401000h` |
| Completion mmap offset / 크기 | `10000h` / 4096 byte |

이 mapping의 software 표현만으로 다른 driver의 completion page를 대신할 수 없다.

### 13.3 Status Interpretation

PLDA Status decoder의 bit 0은 reached length, 1은 end of packet, 2는 end of chain,
6은 stopped by user다. source error는 11:8, destination error는 23:16,
descriptor error는 29:24에서 추출한다. error summary는 부가 오류 bit를 포함한다.
각 오류 코드의 의미와 복구 동작은 T03의 계약으로 정의해야 한다.
