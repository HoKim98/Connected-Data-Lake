# TUC 명령, DMA descriptor와 완료 callback

`contrib/polytime-fxb-compiler/src/isa.rs`는 32bit TUC command, 64bit operand, 256B tensor DMA descriptor를 little endian으로 작성한다. `contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs`는 같은 ring의 TUC event와 PE FIQ를 소비한다.

## Command·operand ring

| PE 주소 | 형식과 기능 |
|---|---|
| `0x0c000020/+0x28` | command head/tail u64, 6bit 순환 index |
| `0x0c000100+4*s` | u32 command cell, `s<64` |
| `0x0c000200+8*r` | u64 operand cell, `r<64` |

`opcode=command>>25`; 일반 operand index는 bits 24:19, 18:13, 12:7, 6:1이며 bit0은 옵션이다. EXEC·WAIT는 같은 bit 영역에 즉시값을 둔다.

| Opcode | 명령 | operand 수와 내용 |
|---:|---|---|
| 1 | IMM2SFR | 1개; operand0에 SFR 주소·폭, command bits18:0에 literal |
| 2 | SETSFR | 2개; 값과 `폭<<32 \| SFR주소` |
| 4 | LOADSFR | 1개; `(SFR주소<<32)\|((길이/8)<<24)\|SPM주소` |
| 16 | EXEC | 0개; bit24 context, bits23:16 main ID, bits15:0 unit mask |
| 17 | WAIT | 0개; bit24 context, bits23:16 selector, bits15:0 ID |
| 18 | INTERRUPT | 0개; callback event |
| 22 | DMA_W | 최대 4개; DMA descriptor operand |

Opcode 7은 operand 1개, 5/10/11은 2개, 8은 3개, 12/13은 4개를 소비한다. LOADSFR 예시 `0x00ff1000a50077b0`은 SPM `0x77b0`의 1320B를 SFR `0xff1000`에, `0x00ff18002c007df8`은 SPM `0x7df8`의 352B를 `0xff1800`에 싣는다. WAIT selector 0은 EXEC ID, selector 1은 DMA tag다.

`submit_tuc_batch_with_timeout`은 command 최대 63개와 operand cell 최대 64개를 사용한다. 독립 operand cell과 command를 게시하고 `DSB SY`·tail store로 묶음을 공개한다. `submit_tuc_batch_with_completion`은 묶음 게시에 이어 command head가 tail과 같아지는 지점까지 `0x0c000020`을 poll한다. 묶음 끝의 WAIT가 DMA·EXEC 완료를 head 전진에 묶는다. 순회 한도는 `0x100000`(약 3 s), 소진 상태값은 37이다.

DMA tag 하나는 in-flight transfer 하나를 추적한다. 묶음의 transfer마다 고유 tag(operand bits 40..44)와 그 tag의 WAIT를 둔다. 공급 mid image의 DMA·WAIT 순서(`D0 W0 D0 D1 W0 D0 W1 … D2 D1 D0 D3 D4 W1 W0 W3 W4`)도 tag마다 in-flight transfer를 하나로 유지한다. 한 tag에 transfer 여럿을 싣고 WAIT 하나를 두면 WAIT는 그중 하나를 묶고 나머지 transfer는 head 전진과 독립으로 진행한다. 그 구성에서 묶음 k+1은 덮어쓴 descriptor와 in-flight data를 읽는다(K-group 행렬: Y가 채움값을 유지하거나 panel 사이 row가 섞임, split-K fold: 앞 row block의 partial을 읽음, [CROSS_SLICE_MATMUL.md](CROSS_SLICE_MATMUL.md)).

## DMA_W descriptor

DMA_W operand bits 0..39는 256B 정렬 descriptor 주소, 40..44는 tag, 47은 부가 기록 enable, 48..63은 부가 기록 ID다. `0xffffffff`는 빈 slot이다. `0x200000ecc00`은 tag 2·주소 `0xecc00`을 싣고, 전역 주소 `0x80000ecd00`은 PE 창 `0x8000000000`과 offset `0xecd00`을 합친다. 공급 PE 창 식은 `((([0xfffe0]+0x80)<<3)+(PE번호&3))<<29`이다.

| Descriptor offset | 형식과 기능 |
|---|---|
| `+0x00` | u64 mode: direct 0, source indirect 1, destination indirect 2 |
| `+0x08` | u16 선택 축 bits0..2, 목록 주소 형식 bit8 |
| `+0x0c` | u32 `indirect_descriptor_access_count` |
| `+0x10/+0x18` | source/destination base u64 |
| `+0x20/+0x30` | source limits u16[8] / byte strides i32[8] |
| `+0x50/+0x60` | destination limits u16[8] / byte strides i32[8] |
| `+0x80` | i32[32] 목록 주소 또는 byte delta |

Axis 0의 stride는 fragment byte 폭이다. 공급 descriptor의 limit 0은 1이고 stride 0인 축은 같은 주소를 복제한다. 224B fragment와 limits `[1,2,8,2,1,1,1,1]`은 `224*2*8*2=7168`B를 전송한다. Indirect selector bit8=1은 tail의 각 항목을 index 목록 주소로, bit8=0은 tail 항목 자체를 byte delta로 읽는다. Metadata 1/2는 source/destination limits를 선택한다. 선택 축 `d`와 limits `L`의 접근 횟수는 `q=ceil(L[d]/64)*product(L[d+1..8])`; 목록 형식은 `L[d]≤2048`, `q<0x1000000`을 요구한다. 직접 주소 형식의 q는 1, tail의 목록 주소 용량은 32개, 항목 i의 byte 주소는 `P+256*i`다. 공급 b7 ELF `0x830ab60..0x830ac45`가 selector·축 곱·q를 구성한다.

## 전송 대역

고정 VM의 fused PE 4개가 DMA_W 하나로 PE마다 64 slice에 같은 크기의 run을 옮긴 단일 본문 계측이다(`benchmarks/rngd-qwen-dma-bodies-20261002T051354`).

| 구성 | PE당 대역 |
|---|---|
| HBM → slice SRAM, fragment 256 B·512 B·1 KiB·1792 B·2 KiB·4 KiB·7 KiB·8 KiB | 102.8 GB/s (fragment 크기와 무관) |
| HBM → slice SRAM, 모든 slice가 같은 source(slice 축 stride 0) | 102.8 GB/s |
| lead slice SRAM → 64 slice | 61 GB/s |
| HBM → HBM, lead 엔진 하나(`native_copy.rs`, 3·24 MiB) | 105·108 GB/s |

8 KiB를 넘는 fragment는 run의 앞부분만 옮긴다: slice마다 28 KiB fragment 하나로 실은 weight는 앞 4 KiB(28672 mod 8192)만 도착해 행렬 출력의 channel 3 이후가 0이 된다. 이 구성의 계측 시간(28 KiB 3.4 µs)은 옮긴 byte만 반영한다. weight·입력 전송은 8 KiB 이하 fragment를 쓴다.

`benchmarks/rngd-matmul-dma-20261003T003648`·`rngd-matmul-diag-20261003T012453`(PE당 1.75 MiB, 4 PE 동시):

| 구성 | 결과 |
|---|---|
| HBM → slice SRAM, 받는 slice 8·16·28·32·48·64개 | 102 GB/s, slice 수와 무관 |
| HBM → slice SRAM, 1792 B row마다 256 B 조각(K chunk 배치) | 102 GB/s |
| row를 slice에 번갈아 배치(slice 축 안쪽) | 109.5 GB/s |
| 한 묶음의 DMA_W 3·4개(tag 1..4, 4..7), WAIT가 두 transfer 뒤에 오는 순서 | 93-94 GB/s, 모두 완료 |
| slice SRAM → lead SCM, PE마다 8 B fragment 1280개 | 4 PE 108 µs(fragment당 21 ns, lead SCM에서 직렬), lead 하나 35 µs |
| slice SRAM → lead SCM, PE마다 160 B fragment 64개 | 4 PE 3.9 µs |
| slice SRAM → HBM Y, 64 B fragment(row당 PE 448 B) | fragment당 약 37 ns |
| HBM → HBM 256 B row 8개, source 또는 destination row stride −256 (`benchmarks/rngd-dma-reversed-rows-20261003T045248`) | 첫 row만 제자리에 온다: stride 필드는 부호 없는 값이다 |

작은 fragment는 SCM·HBM 쓰기에서 fragment 수에 비례한다. 행렬 본문은 연속 run 전체를 fragment 하나(8 KiB 이하, 32 B 단위)로 옮긴다(`native_matmul/stationary.rs::run_fragment`).

## TUC 완료·양보·FIQ

| 주소 | 게시값과 소유권 |
|---|---|
| PEC `0x800c38`, `0x800c30`, `0x800c0c` | `0x10`, `0xffffffef`, `0xf`; interrupt source 4 |
| TUC `0x0c000040` | 1, 완료 알림 enable |
| TUC `0x0c000050`, `0x0c000058` | event head/tail, 16-entry ring |
| PE `0xffff8` | task completion callback pointer |
| PE `0xfffc0` | 공급 task의 `(0x200,0,0)` 양보 호출 대상 |

`tuc_events`는 `(tail−head)&15`개의 event마다 hook(X0=0)을 호출하고 DSB·head store로 소비를 게시한다. 함수는 DAIF를 보관하고 FIQ를 잠그며 caller DAIF를 복원한다. VBAR+0x100/+0x300의 EL1 SP0/SPx FIQ는 `tuc_interrupt`를 호출한다. Handler의 800B frame은 X0..X30, ELR_EL1(+256), SPSR_EL1(+264), FPCR(+272), FPSR(+280), Q0..Q31(+288..799)를 보관하고 ERET으로 복귀한다. Task 진입은 DAIF.F를 해제하고 task 반환은 DAIF.F를 설정한다.

Task 공유 SRAM은 `0xfc800/+8` 의존 순번, `0xffe98/+0xffe9c` core operand head/tail, `0xffea0/+0xffea4` command batch head/tail, `0xffd98` 32개 command batch record, `0xff998` 128개 u64 operand, `0xff120/+0xff128` completion block head/tail을 사용한다. [SFR 필드](SFR_FIELDS.md)는 LOADSFR 본문을, [PE CQ 소유권](PE_CQE_OWNERSHIP.md)은 host IPC 경계를 정의한다.

소스 좌표: `contrib/polytime-fxb-compiler/src/isa.rs::{TucCommand,DmaWideOperand,DirectDmaDescriptor,submit_tuc_batch_with_completion}`; `contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs::{tuc_events,tuc_interrupt}`; NPU host b7 ELF `llm_native.so` `0x830ab60..0x830ac45`.
