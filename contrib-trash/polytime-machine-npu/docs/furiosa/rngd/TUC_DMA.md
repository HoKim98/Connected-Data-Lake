# TUC 명령, DMA descriptor와 완료 callback

`contrib/polytime-machine-npu/src/compiler/isa.rs`는 32bit TUC command, 64bit operand, 256B tensor DMA descriptor를 little endian으로 작성한다. `contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs`는 같은 ring의 TUC event와 PE FIQ를 소비한다.

## Command·operand ring

| PE 주소            | 형식과 기능                            |
| ------------------ | -------------------------------------- |
| `0x0c000020/+0x28` | command head/tail u64, 6bit 순환 index |
| `0x0c000100+4*s`   | u32 command cell, `s<64`               |
| `0x0c000200+8*r`   | u64 operand cell, `r<64`               |

`opcode=command>>25`; 일반 operand index는 bits 24:19, 18:13, 12:7, 6:1이며 bit0은 옵션이다. EXEC·WAIT는 같은 bit 영역에 즉시값을 둔다.

| Opcode | 명령      | operand 수와 내용                                         |
| -----: | --------- | --------------------------------------------------------- |
| 1      | IMM2SFR   | 1개; operand0에 SFR 주소·폭, command bits18:0에 literal   |
| 2      | SETSFR    | 2개; 값과 `폭<<32 \| SFR주소`                             |
| 4      | LOADSFR   | 1개; `(SFR주소<<32)\|((길이/8)<<24)\|SPM주소`             |
| 16     | EXEC      | 0개; bit24 context, bits23:16 main ID, bits15:0 unit mask |
| 17     | WAIT      | 0개; bit24 context, bits23:16 selector, bits15:0 ID       |
| 18     | INTERRUPT | 0개; callback event                                       |
| 22     | DMA_W     | 4개; slot p는 fused PE p 엔진의 DMA descriptor operand    |

Opcode 7은 operand 1개, 5/10/11은 2개, 8은 3개, 12/13은 4개를 소비한다. LOADSFR 예시 `0x00ff1000a50077b0`은 SPM `0x77b0`의 1320B를 SFR `0xff1000`에, `0x00ff18002c007df8`은 SPM `0x7df8`의 352B를 `0xff1800`에 싣는다. WAIT selector 0은 EXEC ID, selector 1은 DMA tag다.

`submit_tuc_batch_with_timeout`은 command 최대 63개와 operand cell 최대 64개를 사용한다. 독립 operand cell과 command를 게시하고 `DSB SY`·tail store로 묶음을 공개한다. `submit_tuc_batch_with_completion`은 묶음 게시에 이어 command head가 tail과 같아지는 지점까지 `0x0c000020`을 poll한다. 묶음 끝의 WAIT가 DMA·EXEC 완료를 head 전진에 묶는다. 순회 한도는 `0x100000`(약 3 s), 소진 상태값은 37이다.

DMA tag 하나는 in-flight transfer 하나를 추적한다. 묶음은 transfer마다 고유 tag(operand bits 40..44)와 그 tag의 WAIT를 둔다. 공급 mid image의 DMA·WAIT 순서(`D0 W0 D0 D1 W0 D0 W1 … D2 D1 D0 D3 D4 W1 W0 W3 W4`)도 tag마다 in-flight transfer 하나를 유지한다. 한 tag에 transfer 여럿과 WAIT 하나를 둔 묶음에서 WAIT는 그중 transfer 하나를 head 전진에 묶고, 나머지 transfer는 head 전진과 독립으로 진행한다. 이 구성의 묶음 k+1은 덮어쓴 descriptor와 in-flight data를 읽는다(K-group 행렬의 Y 채움값 잔류와 panel 간 row 혼합, split-K fold의 앞 row block partial 읽기; [CROSS_SLICE_MATMUL.md](CROSS_SLICE_MATMUL.md)).

## DMA_W descriptor

DMA_W operand bits 0..39는 256B 정렬 descriptor 주소, 40..44는 tag, 47은 부가 기록 enable, 48..63은 부가 기록 ID다. `0xffffffff`는 빈 slot이다. `0x200000ecc00`은 tag 2·주소 `0xecc00`을 싣고, 전역 주소 `0x80000ecd00`은 PE 창 `0x8000000000`과 offset `0xecd00`을 합친다. 공급 PE 창 식은 `((([0xfffe0]+0x80)<<3)+(PE번호&3))<<29`이다.

| Descriptor offset | 형식과 기능                                                   |
| ----------------- | ------------------------------------------------------------- |
| `+0x00`           | u64 mode: direct 0, source indirect 1, destination indirect 2 |
| `+0x08`           | u16 선택 축 bits0..2, 목록 주소 형식 bit8                     |
| `+0x0c`           | u32 `indirect_descriptor_access_count`                        |
| `+0x10/+0x18`     | source/destination base u64                                   |
| `+0x20/+0x30`     | source limits u16[8] / byte strides u32[8]                    |
| `+0x50/+0x60`     | destination limits u16[8] / byte strides u32[8]               |
| `+0x80`           | i32[32] 목록 주소 또는 byte delta                             |

Axis 0의 stride는 fragment byte 폭이다. 공급 descriptor의 limit 0은 1이고 stride 0인 축은 같은 주소를 복제한다. Stride 필드는 부호 없는 값이다: row stride −256으로 256 B row 8개를 옮기는 HBM→HBM descriptor는 첫 row 하나만 목적 위치에 둔다. Fragment 폭의 상한은 8 KiB다: 28 KiB fragment는 앞 4 KiB(28672 mod 8192)를 옮기고, 그 소요 시간 3.4 µs는 옮긴 4 KiB의 값이다. Weight·입력 전송은 8 KiB 이하 fragment를 쓴다. 224B fragment와 limits `[1,2,8,2,1,1,1,1]`은 `224*2*8*2=7168`B를 전송한다. Indirect selector bit8=1은 tail의 각 항목을 index 목록 주소로, bit8=0은 tail 항목 자체를 byte delta로 읽는다. Metadata 1/2는 source/destination limits를 선택한다. 선택 축 `d`와 limits `L`의 접근 횟수는 `q=ceil(L[d]/64)*product(L[d+1..8])`; 목록 형식은 `L[d]≤2048`, `q<0x1000000`을 요구한다. 직접 주소 형식의 q는 1, tail의 목록 주소 용량은 32개, 항목 i의 byte 주소는 `P+256*i`다. 공급 b7 ELF `0x830ab60..0x830ac45`가 selector·축 곱·q를 구성한다.

Byte delta 형식(bit8=0)에서 indirect 쪽 선택 축 원소 i의 주소는 `base + i·stride[d] + delta[i]`다. 그 축 stride를 0으로 두면 tail i32 delta 32개가 row 주소를 정한다: 256 B row 8·32개의 역순 이동과 128 B fragment 2개 row(축 2)가 정확하고, transfer 하나가 1.16–1.32 µs다. 한 transfer 안에서 같은 주소에 쓰는 row들은 임의 순서로 끝난다(32 row를 한 주소에 쓰면 row 30이 남는다). `native_rows.rs`의 gather·scatter와 attention leaf의 cache row gather(`native_copy::emit_indexed_rows`)는 오름차순 run 밖의 row를 이 형식의 transfer 하나에 32개까지 싣는다(`benchmarks/rngd-dma-indirect-rows-*`). 공급 expert gather(GPT-OSS mid task DMA_W 575·670·682)와 KV scatter(1768)는 이 형식의 선택 축을 loop 축 다음 축(limit 1)에 두고 access 1, tail[0]에 정수 하나의 byte delta를 싣는다; stage lowering의 index 주소도 같은 형식을 쓴다(`rows::indirect`).

목록 형식(bit8=1)의 항목도 i32 byte delta다: tail 항목 j가 64개 항목 목록의 주소이고 선택 축 원소 i는 `base + i·stride[d] + list[i]`에 닿는다(100 row는 목록 둘). 목록 주소는 실행 엔진 PE의 자기 SPM 주소다. Inline delta는 0 이상 값으로 쓴다: 역순 축은 가장 낮은 주소를 base로 두고 delta `(last−i)·|stride|`를 싣는다. DMA_W operand slot p는 fused PE p의 엔진이 실행한다([PE_FUSED_PLACEMENT.md](PE_FUSED_PLACEMENT.md)): HBM descriptor 넷을 slot 0..3에 실은 8 MiB 복사는 23.0 µs(364 GB/s)이고, 한 tag를 여러 slot에 실으면 그 tag의 WAIT 하나가 모든 slot을 은퇴시킨다. 64 KiB 복사는 descriptor가 HBM이면 1.46 µs, PE SPM이면 1.22 µs다. 32 B 미만 fragment는 그 byte만 쓰고 HBM에서 fragment당 50–310 ns다. 같은 묶음에서 transfer가 다음 descriptor의 tail을 쓰고 WAIT 뒤의 DMA_W가 그 값으로 동작한다(1.36 µs). 한 엔진의 좁은 fragment 처리량은 tag 수와 독립이다(128 B fragment 15232개: tag 하나 83 µs, 여덟 90 µs). 행 이동 규칙은 [DMA_SCHEDULES.md](DMA_SCHEDULES.md)에 있다(`benchmarks/rngd-dma-forms-*`).

## 전송 대역

아래 값은 fused PE 4개가 각자 DMA_W 하나로 PE마다 64 slice에 같은 크기의 run을 옮기는 단일 본문의 PE당 값이다. 대역 스크립트는 `benchmarks/rngd-qwen-dma-bodies-*`, `rngd-matmul-dma-*`, `rngd-matmul-diag-*`, `rngd-dma-reversed-rows-*`에 있다.

| 구성                                                                        | PE당 대역                         |
| --------------------------------------------------------------------------- | --------------------------------- |
| HBM → slice SRAM, fragment 256 B·512 B·1 KiB·1792 B·2 KiB·4 KiB·7 KiB·8 KiB | 모든 fragment 크기에서 102.8 GB/s |
| HBM → slice SRAM, 모든 slice가 같은 source(slice 축 stride 0)               | 102.8 GB/s                        |
| HBM → slice SRAM, PE당 1.75 MiB, 받는 slice 8·16·28·32·48·64개              | 모든 slice 수에서 102 GB/s        |
| HBM → slice SRAM, 1792 B row마다 256 B 조각(K chunk 배치)                   | 102 GB/s                          |
| HBM → slice SRAM, row를 slice에 번갈아 배치(slice 축 안쪽)                  | 109.5 GB/s                        |
| 한 묶음의 DMA_W 3·4개(tag 1..4, 4..7), transfer 둘 뒤에 WAIT를 두는 순서    | 93–94 GB/s, 모든 transfer 완료    |
| lead slice SRAM → 64 slice                                                  | 61 GB/s                           |
| HBM → HBM, lead 엔진 하나(`native_copy.rs`, 3·24 MiB)                       | 105·108 GB/s                      |

| 작은 fragment 구성                                | 소요                                                              |
| ------------------------------------------------- | ----------------------------------------------------------------- |
| slice SRAM → lead SCM, PE마다 8 B fragment 1280개 | 4 PE 108 µs(fragment당 21 ns, lead SCM에서 직렬), lead 하나 35 µs |
| slice SRAM → lead SCM, PE마다 160 B fragment 64개 | 4 PE 3.9 µs                                                       |
| slice SRAM → HBM Y, 64 B fragment(row당 PE 448 B) | fragment당 약 37 ns                                               |

행렬 weight 흐름은 목적지 stride가 가장 큰 축을 fragment 축 바로 안에서 먼저 돈다(`native_matmul/schedule.rs::Transfer::spread`, 64 KiB 이상의 HBM → slice SRAM 전송): 연속 fragment가 32 MB 떨어진 slice 묶음으로 가고 256 KiB 떨어진 source에서 온다. runner goal 2의 cluster 0 dpe gemm 시간은 Llama-3.1-8B decode token에서 17.97 ms가 14.77 ms로, GPT-OSS-20B에서 4.93 ms가 4.67 ms로 줄고 token과 logprob bit는 같다(`benchmarks/rngd-compiler-*`).

SCM·HBM 쓰기의 작은 fragment 비용은 fragment 수에 비례한다. 행렬 본문은 연속 run 전체를 fragment 하나(8 KiB 이하, 32 B 단위)로 옮긴다(`native_matmul/stationary.rs::run_fragment`).

## TUC 완료·양보·FIQ

| 주소                                   | 게시값과 소유권                                 |
| -------------------------------------- | ----------------------------------------------- |
| PEC `0x800c38`, `0x800c30`, `0x800c0c` | `0x10`, `0xffffffef`, `0xf`; interrupt source 4 |
| TUC `0x0c000040`                       | 1, 완료 알림 enable                             |
| TUC `0x0c000050`, `0x0c000058`         | event head/tail, 16-entry ring                  |
| PE `0xffff8`                           | task completion callback pointer                |
| PE `0xfffc0`                           | 공급 task의 `(0x200,0,0)` 양보 호출 대상        |

`tuc_events`는 `(tail−head)&15`개의 event마다 hook(X0=0)을 호출하고 DSB·head store로 소비를 게시한다. 함수는 DAIF를 보관하고 FIQ를 잠그며 caller DAIF를 복원한다. VBAR+0x100/+0x300의 EL1 SP0/SPx FIQ는 `tuc_interrupt`를 호출한다. Handler의 800B frame은 X0..X30, ELR_EL1(+256), SPSR_EL1(+264), FPCR(+272), FPSR(+280), Q0..Q31(+288..799)를 보관하고 ERET으로 복귀한다. Task는 DAIF.F를 세운 채 실행된다. 모든 task는 TUC head polling으로 완료를 읽고 firmware 양보 cell로 양보하며, FIQ 경로를 쓰는 task는 0개다. 전원을 새로 넣은 카드에서는 PEC source 4가 빈 TUC event ring과 함께 FIQ를 계속 올리고, task 진입에서 연 FIQ는 handler를 끝없이 다시 불러 task를 진입점에 묶는다(cluster 1 lead에서 404,350,193번). 그 FIQ 진입에서 읽은 PEC `0x800c00..0x800c3c`는 `1, 7, 0, 0xf, 0x5001, 1, 0xa000, 1, 0, 0, 0xc0000f, 0, 0xffffef, 0, 0x10, 0`이고, TUC `0x0c000000..0x0c00005c`는 `+0x00` 1, `+0x0c` 2, `+0x10..+0x1c` `0xdeadc0de`, `+0x40` 1, event head/tail 0/0이다. Source 4의 pending bit(`0x800c38`의 `0x10`)는 event 0개로 서고, `0x800c30`은 게시한 `0xffffffef`의 하위 24bit `0xffffef`로 읽힌다.

Task 공유 SRAM은 `0xfc800/+8` 의존 순번, `0xffe98/+0xffe9c` core operand head/tail, `0xffea0/+0xffea4` command batch head/tail, `0xffd98` 32개 command batch record, `0xff998` 128개 u64 operand, `0xff120/+0xff128` completion block head/tail을 사용한다. [SFR 필드](SFR_FIELDS.md)는 LOADSFR 본문을, [PE CQ 소유권](PE_CQE_OWNERSHIP.md)은 host IPC 경계를 정의한다.

소스 좌표: `contrib/polytime-machine-npu/src/compiler/isa.rs::{TucCommand,DmaWideOperand,DirectDmaDescriptor,submit_tuc_batch_with_completion}`; `contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs::{tuc_events,tuc_interrupt}`; NPU host b7 ELF `llm_native.so` `0x830ab60..0x830ac45`.
