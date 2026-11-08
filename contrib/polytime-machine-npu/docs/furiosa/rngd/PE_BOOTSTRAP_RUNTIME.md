# PE 부트 image와 task 진입 ABI

`contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs::emit_image`는 PE SPM에서 실행되는 AArch64 EL3/EL1 image를 만든다. `bind_image`는 image offset `0x400`의 chip, physical PE, virtual peer, SQ queue, virtual NPU ID, peer 수, fused mask를 채운다. SQ queue 식은 `virtual_peer*8+physical_pe`다. `pe_window.rs::place_image`는 관리 Image SPM record의 관리 CPU mapping에 명령 101로 image를 놓는다. [MANAGEMENT_BOOT.md](MANAGEMENT_BOOT.md)는 그 명령과 PE node 소유권을 정의한다.

## 공식 image의 고정 주소

공식 b7 ELF `/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so`의 PEOS는 file offset `0xaa03be`, 크기 `0x45200`이다. 공식 SDK3 ELF `/mnt/build/venvs/furiosa-llm-2026.3.0/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so`의 PEOS는 file offset `0x98de0c`, 크기 `0x48000`이다. SDK 3 ELF의 `0x7e118e1/0x7e1190b/0x7e11912/0x7e1191a`는 image 주소와 복사 길이를 `memcpy` 인자에 연결한다. 표의 PC는 각 image의 시작 byte를 0으로 잡는다.

| 항목           | b7 PEOS PC·값                                                                                                                                                        | SDK 3 PEOS PC·값                                                                                                       |
| -------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| EL3→EL1        | `0x000c..0x0040`: SCR `0x480`, VBAR `0x800`, CPACR `0x300000`, CNTFRQ 25MHz, SP_EL1 `0xe8000`, SPSR `0x3c5`, ELR `0x312b0`                                           | `0x000c..0x0040`: 같은 제어값, SP_EL1 `0xeb000`, ELR `0x2f7a0`                                                         |
| MMU            | `0x31340..0x3137c`: HBM L1 block `0x4000000000+1GiB*i`, descriptor `0x409`; `0x31634..0x316b4`: TTBR0/1 `0x370000`, MAIR `0xff44`, TCR `0x2b5983518`, SCTLR `0x1005` | `0x2fb0c..0x2fb6c`: TTBR0/1, MAIR, TCR, SCTLR, ISB                                                                     |
| SQ             | `0x1886c..0x188ac`: data `0x400000+1024*q`, tail `0x800800+4*q`, head `0x800900+4*q`, 깊이 127                                                                       | `0x1830..0x186c`: 같은 주소와 깊이                                                                                     |
| CQ             | `0x188c8..0x18924`: coherent VA/PA `0x5000200000`, tail/head `+0/+4`, data `+8`, 깊이 255                                                                            | `0x18a0..0x18d4`: 같은 주소와 깊이                                                                                     |
| TUC event      | `0x18990..0x189a4`, `0x1054..0x1138`: `0x0c000050`, `(tail-head)&15`회 hook(X0=0)                                                                                    | `0x1918..0x1958`, `0x1120..0x1130`: `0x0c000050/+8`, 같은 hook 개수                                                    |
| callback table | `0xfff80..0xffff8`                                                                                                                                                   | `0x1624..0x1680`: base `0xfff88`, `+0/+8/+16/+48/+56/+64/+72`에 `0x1fdc8/0x1fe50/0x1ffa0/0x2012c/0x68/0x20154/0x2019c` |

SDK 3 `0x2fb78→0xbad0`은 TUC `0x0c000008`의 u32 fused ordinal을 읽는다. ordinal 0은 `0xbb38→BL 0x12a4`로 PEC·TUC 구성과 main loop에 진입한다. ordinal 1 이상은 `0xbb30 WFE; 0xbb34 B 0xbb30`의 sibling loop를 실행한다. 자체 `emit_image`는 SCTLR/ISB, `TUC+8` load, ordinal 분기, lead의 PEC·TUC 구성과 sibling WFE를 같은 구조로 작성한다. lead PE가 SQ/CQ와 TUC event를 소유한다. callback slot별 레지스터 규칙은 [PE_CALLBACK_ABI.md](PE_CALLBACK_ABI.md)에 있다.

b7 PEOS `0x151cc..0x151f4`는 program source에 HBM 창 `0xc000000000`을 더해 `0x16178` DMA copy helper에 전달한다. b7의 `0x18ddc..0x18e68`은 TUC event ring과 별개의 `0x00c00050` generic FIFO 32개 entry를 다룬다. b7 `0x312b0..0x316c0`의 MMU는 local SPM, HBM, coherent CQ를 EL1 가상주소에 연결하며 `0x370000[0]=0x371003`, L1 index `0x140`은 CQ VA `0x5000200000`을 같은 PA로 맵한다. 관리 명령 1은 그 CQ IOVA와 PE physical ID를 등록한다.

## 공식 task 호출과 자체 호출

SDK 3 PEOS `0x24dbc..0x24de8`은 `SP_EL0=0x35ffa0`에 96B 프레임을 만들고 task entry를 `0x35fff8`의 LR 슬롯에 넣는다. `0x24df4..0x24e08`은 task object `+32`의 u64 private argv와 `+40`의 u16 operand count를 call frame에 기록한다. `0x24f0c..0x24f14`는 `X0=argv`, `X1=operand_count`, `X2=0`으로 `BL 0x68`을 실행한다. `0x68..0xa4`는 X19..X30과 SPSEL을 교체하며 LR 슬롯의 task entry로 `RET`한다. task stack pointer는 `0x360000`이다. task return의 `0xfffc0=0x68`은 같은 stack 전환으로 `0x24f18`의 `X0>>8` 분기에 진입한다. `0x3b3e8`의 분기표는 `0x200→0x25008`, `0x300→0x25048`이다.

SDK 3 task object `+40`의 u16은 `0x3584`의 stream 2B 입력에서 `0x37a4`의 record store로 전달된다. `Stream::Launch` 파서 `0x6a30`의 필드명은 `operand_count`이며 `0x6a58`은 u16을 읽는다. 자체 PTN0 Run은 `INPUT+16`의 u32 word count를 X1에 싣고, X0=`INPUT+24`, X2=0, X16=`task_base+entry_offset`으로 `enter_task`의 `BLR X16`을 실행한다. 자체 task SP도 공식 task ABI의 `0x360000`(`TASK_STACK`)이다. Native task는 SP에서 정적 stack을 뺀 값이 `0x314000` 이상이면 frame을 SCM에 두고 LOADSFR의 SPM 주소 field에 frame 주소를 싣는다(`native_task.rs::SCM_STACK_FLOOR`). SP `0xe8000` 구성은 frame을 EDF HBM stack에 두므로 LOADSFR가 HBM 주소를 받고 batch가 WAIT에서 정지해 status 37을 반환한다. Qwen first EDF task `0x48e4..0x491c`는 TUC counter `0xffea0/0xffea4` 비교, `0xfffc0` yield(X0=`0x200`, X1=X2=0), counter 비교를 반복한다. [TUC_DMA.md](TUC_DMA.md)는 event·yield 규칙을 정의한다.

정적 stack은 native frame 범위에 guest frame 범위(`PushFrameSave`·`StackAlloc32`)를 더한 값이다. `polytime-machine-host` `raw.rs::closure`는 직접 호출 graph가 DAG이고 간접 호출이 0개이면 guest frame 범위를 root에서 가장 깊은 호출 사슬의 frame 합(`deepest_chain`)으로, 그 밖에는 root에서 닿는 모든 frame의 합으로 잡는다. 두 경로를 고르는 함수가 한 경로의 window를 자기 frame에 두면 다른 경로의 window가 그 위에 쌓인다. Qwen source의 `*_tokenwise`는 1행 경로 `*_tokenwise_row`와 다행 경로 `*_tokenwise_rows`를 각자 frame을 갖는 형제 함수로 부른다. tokenwise EDF의 정적 stack은 271–273 KB이고 SCM window(311,296 B) 안에 든다.

## 자체 PE SPM 영역

관리 DTB의 PE SPM physical base는 `0x100000000+0x20000000*p`, 크기는 `0x380000`B다. 자체 `emit_image`의 local `[0,0x400000)` page table은 task cache에 `0x407` Normal write-back descriptor를, runtime image에 `0x403` Normal non-cacheable descriptor를 사용한다. global HBM/CQ block은 `0x409` device descriptor를 사용한다.

| PE 주소              | 소유 객체                                                                                                                             |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `0x000000`           | compiled task의 PE-local base                                                                                                         |
| `0x100000..0x200000` | task image cache 영역 1; slot 배정은 PE 자동 배정(`STATE+0xd0` cursor) 또는 호스트 PLACE 명령([PE_FRAME_CACHE.md](PE_FRAME_CACHE.md)) |
| `0x200000`           | 자체 PE image와 EL1 entry                                                                                                             |
| `0x200800`           | EL1 vector table                                                                                                                      |
| `0x210000..0x216000` | identity MMU table; `build_tables`가 작성하고 MMU 활성 단계가 소비                                                                    |
| `0x2a0000`           | PTN0 request·response                                                                                                                 |
| `0x2b0000`           | task·PE DMA·SQ/CQ 상태                                                                                                                |
| `0x2c0000`           | task ID별 16B `{HBM address,size,entry}`                                                                                              |
| `0x2f0000`           | runtime stack top                                                                                                                     |
| `0x314000..0x360000` | native task frame window; task SP `0x360000`                                                                                          |
| `0x360000..0x380000` | task image cache 영역 2; 배정 방식은 영역 1과 같다                                                                                    |

`emit_image`는 source image를 `BASE=0x200000`으로 옮긴다. ADR displacement는 `label_offset-instruction_offset`이므로 relocation 대상 PC의 ADR은 `BASE+label_offset`을 만든다. EL3는 그 주소를 ELR_EL3에 기록한다. FPCR/FPSR=0, MAIR=`0xff44`, TCR=`0x2b5983518`, SCTLR=`0x1005`다. `receive`는 SQ head/tail u32 값을 비교하고 wrap 경계에 127을 더하며 `publish`는 CQ tail을 255-entry ring에 기록한다. 명령 frame과 completion 소유권은 [PE_CQE_OWNERSHIP.md](PE_CQE_OWNERSHIP.md)에 있다.

## EDF task의 주소 방식

공식 Qwen ZIP `7482236ed330efa3c9df12377cc7f3a5.edf`의 task binary는 EDF file offset `1753`, 길이 `51712`B다. word0 `0x140005a9`는 entry 0에서 `0x16a4`로 분기한다. `0x16cc`는 X0를 보관하고 `0x17f0..0x17fc`는 `[X0+56]`을 읽는다. 실행 text offset `0..0x7680`의 ADRP 53개는 같은 binary의 page `0x4000..0xc000`을 가리킨다. `0x1758 ADRP X21,0x7000`과 `0x1760 ADD X19,X21,0x690`은 task base `B`에서 `B+0x7690`을 만든다. `B=0x100000/0x300000`이면 각각 `0x107690/0x307690`이다. branch·call에도 같은 `B`를 적용한다.

Qwen mid T128 `b0377e65585f5c0f9658b0978b5ddf50.edf`는 binary offset `2672`, 길이 `0x15400`, entry `0→0x4088`, text 끝 `0xa9e0`, 내부 ADRP page `0x7000..0x15000`을 사용한다. Last T128 `3aa4aab44071be8cb22388260eee3ea3.edf`는 offset `1364`, 길이 `0x12600`, entry `0→0x4794`, text 끝 `0xb7d0`, 내부 ADRP page `0x8000..0x12000`을 사용한다. task base만 page-align하면 내부 text·data 참조가 이동한다. PEOS ABI slot `0xffed0`, `0xfffa0`, `0xfff80..0xffff8`은 task base와 독립인 고정 주소다. b7 PEOS `0x76f8..0x7708`은 `[0xeb000,0xfff80)`을 0으로 채우며 `0xffed0`도 0이다. b7 PEOS `0xb3d0..0xb3e0`과 `0xead4..0xeae4`는 context byte를 `0xfffa0`에 쓴다. Qwen task `0x16d4..0x16f0`은 그 byte를 읽는다.

정적 image 조회:

```sh
ssh furiosa-npu-sandbox 'dd if=/mnt/build/venvs/furiosa-llm-2026.3.0/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so iflag=skip_bytes,count_bytes bs=1M skip=$((0x98de0c)) count=$((0x48000)) status=none' > /tmp/sdk3-peos.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x2fb0c --stop-address=0x2fb80 /tmp/sdk3-peos.bin
ssh furiosa-npu-sandbox 'dd if=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so iflag=skip_bytes,count_bytes bs=1M skip=$((0xaa03be)) count=$((0x45200)) status=none' > /tmp/b7-peos.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x151c0 --stop-address=0x15204 /tmp/b7-peos.bin
```
