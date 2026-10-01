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

`submit_tuc_batch_with_timeout`은 command 최대 63개와 operand cell 최대 64개를 사용한다. 독립 operand cell과 command를 게시하고 `DSB SY`·tail store로 묶음을 공개한다. `submit_tuc_batch_with_completion`은 묶음을 게시한 뒤 command head가 tail과 같아질 때까지 `0x0c000020`을 읽는다. 묶음 끝의 WAIT가 DMA·EXEC 완료를 head 전진에 묶는다. 순회 한도는 `0x100000`(약 3 s), 소진 상태값은 37이다.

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
