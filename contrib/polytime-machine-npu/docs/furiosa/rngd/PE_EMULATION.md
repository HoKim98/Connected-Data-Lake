# RNGD PE 태스크 바이너리 에뮬레이션

공식 EDF 의 PE 프로그램(AArch64)을 Unicorn 으로 끝까지 실행해 TUC 명령열 전체를 얻는 절차입니다.
대상은 Apache-2.0 로 배포된 `furiosa-ai/Qwen2.5-0.5B-Instruct` 의 `binary_bundle.zip` EDF 입니다.

## 1. 준비

```sh
python3 -m venv venv && venv/bin/pip install unicorn==2.1.4 capstone==5.0.7
```

EDF 에서 PE 이미지를 꺼냅니다: `Edf.nodes[].Npu.task_binaries_map.binaries` 의 앞
`binary_info.chip0_cluster0[0].actual_binary_size` 바이트. 프레임과 CBOR 는 `FXB_FORMAT.md` 를 따릅니다.

## 2. 주소 공간

| 영역 | 주소 | 내용 |
| --- | --- | --- |
| PE 로컬 | `0x0 .. 0x100000` | 이미지(오프셋 0), 기술자 풀 `0xec000..`, 런타임 상태 `0xfb000..0xff200` |
| 완료 블록 | `0xfc000 + 32*i` | i = 0..63, 인터럽트 색인·해제 수·종류 |
| 펌웨어 칸 | `0xfff00 .. 0x100000` | 아래 표 |
| TUC MMIO | `0x0c000000` | `+0x20` head, `+0x28` tail, `+0x100 + 4*s` 명령 링 64칸, `+0x200 + 8*r` 피연산자 레지스터 64개 |
| SRAM | `0x10000000 ..` | DMA 목적/원본, Fetch/Commit 대상 |
| HBM | `0xc000000000 + X0[i] + off` | EDF 슬롯 i |

펌웨어 칸:

| 주소 | 값 |
| --- | --- |
| `0xfffc0` | yield/exit 트램펄린 포인터. `(0x200,0,0)` = 대기 양보, `(id|0x300,0,0)` = PCIe 완료 대기 |
| `0xfff90` | PCIe DMA 제출 콜백 |
| `0xfff88` | TU clock 준비 콜백, 인자 = 현재 명령 tail |
| `0xffff8` | 프로그램이 설치하는 인터럽트 핸들러 주소 |
| `0xfffe0` | 칩/클러스터 번호 |
| `0xfffe8` | PE 번호 |
| `0xfffa0` | 프로파일 수준(0 이면 프로파일 명령 생략) |

## 3. 엔트리와 X0 표

엔트리는 이미지 오프셋 0 의 `b` 가 가리키는 함수입니다. `x0` 는 슬롯 표 포인터이고 슬롯 i 는 8 바이트입니다.
슬롯 순서: 0 = `weight_block`, 1 = 예약, 2.. = `dram_stack_blocks`, 그 뒤 `io_blocks` 순서.
에뮬레이션에서는 슬롯 i 에 `0x100000000 + i*0x20000000` 을 넣고, weight_block 내용을 그 HBM 주소에 적재합니다.
PE 코드가 읽는 HBM 은 weight_block 뿐이므로 나머지 슬롯은 주소만 배정합니다.

## 4. 훅

- `head`(`+0x20`) 읽기는 현재 tail 을 돌려줍니다. 모든 명령이 즉시 끝난 것으로 보입니다.
- tail(`+0x28`) 쓰기 순간에 새로 채워진 명령 링 칸을 읽고, 명령 word 의 피연산자 레지스터 번호
  (bits 24..19, 18..13, 12..7, 6..1)로 레지스터 값 넷을 붙여 기록합니다.
- op22(DMA_W): 피연산자 값의 bits 39..0 이 기술자 주소입니다. PE 로컬 주소는 `값 & 0x1fffffff` 입니다.
  PE 전역 창 기준은 프로그램이 `0xffed8` 에 두는 `((([0xfffe0]+0x80)<<3) + (pe & 3)) << 29` 입니다.
  값 `0xffffffff` 는 빈 피연산자입니다. 기술자는 256 바이트입니다.
- op4(LoadSfr): 값의 bits 47..40 = 대상, 39..32 = 대상 안 오프셋, 31..24 = 길이/8, 23..0 = 이미지 주소.
- Interrupt(op18) 뒤에는 pending 을 올리고, yield `0x200` 호출 때 핸들러(`[0xffff8]`)를 부릅니다.
  decode attention 커널은 `0xfc808` TUC 타임스탬프를 기다리므로 실행 조각 사이에도 pending 을 전달합니다.
- 종료는 `mov x0,#0` 뒤 `0xfffc0` 트램펄린 꼬리 호출입니다.

## 5. 결과 (PE 0, 프로파일 수준 0)

| 커널 | EDF | TUC 명령 | MMIO 이벤트 | Interrupt | AArch64 실행 |
| --- | --- | --- | --- | --- | --- |
| first_tokenwise 128 | `7482236e` | 283 | 945 | 18 | 22,202 |
| mid_tokenwise 128 | `b0377e65` | 571 | 1873 | 39 | 39,586 |
| last_tokenwise 128 | `3aa4aab4` | 745 | 2541 | 66 | 57,833 |
| attention 1,1024,1024 | `d881ed2c` | 460 | 1454 | 31 | 29,993 |
| attention 128,1,1024 | `3476f596` | 310 | 1156 | 21 | 2,023,492 |
| first_tokenwise 1024 | `74faff9a` | 402 | 1200 | 28 | |
| first_tokenwise 2048 | `1788d70e` | 383 | 1163 | 27 | |
| mid_tokenwise 1024 | `405bae1f` | 969 | 3019 | 69 | |
| last_tokenwise 1024 | `f12a75c4` | 4477 | 11979 | 379 | |

opcode 분포(bucket 128): op2·op4·op16·op17 이 대부분이고 DMA(op22)는 커널당 15~53 개입니다.
SFR 이미지는 커널 아홉 개에서 407 종이며 대상 0x10/0x18 은 1320B 또는 352B, 대상 0x01 은 64B, 대상 0x02 는 128B 입니다.

## 6. 네 PE 묶음

`devices: npu:0:0-3` 커널은 PE 넷이 같은 이미지를 실행합니다. PE 번호 0..3 으로 각각 돌리면
명령 word·기술자 바이트·SFR 이미지가 모두 같고, 피연산자 값 283 개 중 231 개만 PE 창 기준만큼 다릅니다.
DMA_W 하나의 기술자 넷은 PE 별 조각을 나릅니다. 예: first 128 의 Q 가중치 적재는 원본을
`0x7000` 바이트(16 행 × 1792 B) 간격으로 나눈 기술자 넷입니다.

## 7. 재현 명령

```sh
PE_ID=0 venv/bin/python emu_pe.py official/7482236ed330efa3c9df12377cc7f3a5.edf out/first128
python3 decode.py out/first128/commands.jsonl > first128.txt
```

`emu_pe.py` 는 위 2~4 절의 매핑과 훅을 구현한 약 300 줄 스크립트이고, `decode.py` 는 명령 word 를
IMM2SFR/LOADSFR/SETSFR/DMA_W/EXEC/WAIT/INTERRUPT 로 풀어 씁니다.
