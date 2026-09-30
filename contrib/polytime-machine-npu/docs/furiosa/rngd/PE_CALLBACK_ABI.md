# PE task 진입과 callback ABI

공급 PE의 slot table, AAPCS64 복귀, TUC 완료와 프로파일 tuple을 자체 `runtime/pe_bootstrap.rs`에 연결한다. 원형 명령의 주소와 자체 구현 주소를 구분한다. 장치 실행 결과는 부모 작업이 수집한다.

## 원형 입력과 직접 읽기

| 입력 | payload 시작 / 직접 PC |
| --- | --- |
| b7 ELF `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so` | 첫 PEOS file offset `0xaa03be`; 추출물 `/mnt/build/polytime-own-runtime/primary-peos-image.bin` |
| Qwen `/mnt/build/polytime-goal2-qwen/target-contracts/first128.edf` | EDF byte1753,51712B; 첫 word `140005a9`, body entry `0x16a4` |
| GPT 최신 공급 FXB `gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb` | member `edfs/first_tokenwise_tw128.edf`, EDF byte60,actual69640B; 첫 word `140016dd`, entry `0x5b74` |
| GPT legacy `/mnt/build/polytime-goal2-gpt/target-contracts-legacy/first_tokenwise_tw64.edf` | EDF byte60에 PE arena; 첫 word `14001785`, 첫 body entry `0x5e14` |

```sh
dd if=/mnt/build/polytime-goal2-qwen/target-contracts/first128.edf of=/mnt/build/polytime-own-runtime/primary-qwen-first128-pe.bin bs=1 skip=1753 count=51712 status=none
dd if=/mnt/build/polytime-goal2-gpt/target-contracts-legacy/first_tokenwise_tw64.edf of=/mnt/build/polytime-own-runtime/primary-gpt-legacy-first64-pe.bin bs=1 skip=60 count=79872 status=none
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x16a4 --stop-address=0x174c /mnt/build/polytime-own-runtime/primary-qwen-first128-pe.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x307e0 --stop-address=0x3083c /mnt/build/polytime-own-runtime/primary-peos-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x2e550 --stop-address=0x2e5b4 /mnt/build/polytime-own-runtime/primary-peos-image.bin
```

PEOS 추출물은 원형 ELF의 직접 바이트 읽기 자료다. 실행 이미지는 자체 `pe_bootstrap.rs::emit_image`가 명령과 표를 생성한다. 공급 task 객체의 사용 범위는 [PE_OBJECT_LINK.md](PE_OBJECT_LINK.md)에 연결된다.

## 진입 register와 task 복귀

X0는 loader의 u64 slot table이다. 앞부분은 weight block, reserved word, 각 DRAM stack base이며 뒤에 private IO block base가 이어진다. 원형 Qwen/GPT의 stack block2개는 앞4word를 차지한다. 공개 port와 private slot 연결은 [QWEN_CALL_ABI.md](QWEN_CALL_ABI.md),[GPT_CALL_ABI.md](GPT_CALL_ABI.md)에 정리한다.

| 직접 PC | register/SP 동작 |
| --- | --- |
| Qwen `16a4..16cc` | SP에서 `0x130`B frame, X29/X30 및 X19..X28 저장, incoming X0를 SP+216에 보관 |
| GPT 최신 `5b74..5bac` | `0x170`B frame, X19..X30 저장, X20=X0 |
| GPT legacy `5e14..5e30` | `0x190`B frame, X19..X30 저장, X20=X0 |
| GPT 최신 `7314..734c` | X19..X30 및 SP 복원, X0/X1/X2=0, `[0xfffc0]`으로 tail branch |
| Qwen `4248..4258` | `[0xfffc0]`을 읽어 task return tail branch |
| PEOS `68..a4` | X19..X30를 저장하고 SPSEL을 XOR1로 전환, 반대 stack의 X19..X30 복원 후 RET |

자체 `enter_task`는 runtime frame112B에 X19..X30와 runtime SP를 보관한다. task SP=`0xe8000`, X0는 authored Run의 slot 배열, X1은 task entry PC다. `task_exit`는 보관한 runtime frame으로 SP와 X19..X30를 복원하고 task status X0를 host reply로 전달한다. 이 frame 전환이 원형 SPSEL 기반 coroutine 복귀를 자체 stack owner로 표현한다.

자체 compiler `native_task.rs::emit_image`도112B frame에 X19..X30를 보관한다. X19=slot table, X20=saved SP, X21=FPCR이며 source arithmetic을 IEEE nearest-even으로 실행한 뒤 FPCR/SP/callee register를 복원한다. 결과 X0, X1/X2=0을 유지하고 footerC0로 복귀한다.

## footer 표와 직접 callback 동작

원형 PEOS `307e0..30838`의 base는 `0xfff88`이다. 아래 pointer는 그 initializer가 직접 쓰는 값이다.

| footer | 원형 target | 직접 계약 / 자체 연결 |
| --- | --- | --- |
| `fff80` | `num_peers` | GPT remote DRAM 주소 식의 `num_npu` 분모와 span16; peer 설정의 개수 값; initializer76f4 |
| `fff88` | `2f27c` | W0 low byte를32entry software tail queue에 기록하고 RET; 자체 continuous TU clock callback |
| `fff90` | `2f304` | X0/X1/X2 payload3word를 async request로 게시하고 W0=request ID 반환; 자체 PE DMA inbox |
| `fff98` | `2f460` | `msg_send(X0=to_npu_id,X1=to_pe_id,X2=payload)`; X1<8, payload61bit 범위 |
| `fffa0` | runtime scalar | profile level; Qwen/GPT first가 이 값을 읽어 추가 기록 경로를 선택 |
| `fffa8/fffb0` | panic data | `2f254`가 X0와 caller LR를 각각 기록 |
| `fffb8` | `2f254` | X0 panic pointer를 기록하고 X0=`ff00`, X1/X2=0으로 context 전환; 자체 task status−5 복귀 |
| `fffc0` | `68` | task yield와 return; 자체 `yield_task` |
| `fffc8` | `2e550` | hidden X8가 가리키는24B에 `[incoming X0,incoming X1,TUC timestamp]` 반환 |
| `fffd0` | `2e598` | X0의 tuple+8과 현재 TUC timestamp를 profiling path에 전달 |
| `fffd8` | `npu_id` | 원형 C header의 NPU 식별자; PEOS `7158` startup clear |
| `fffe0` | `npu_vid` | 원형 C header의 virtual NPU 식별자; peer 목록의 ordinal; initializer76d8 |
| `fffe8` | `pe_id` | 원형 C header의 PE 식별자; task 자기 주소 식에서 low2bit 사용 |
| `ffff8` | task pointer | Qwen `51d4`→hook`4524`, GPT 최신 `8504`→hook`7934` |

`2e550..594`는 X19..X22/LR를 보존하고 timestamp를 MMIO`0x0c000090`에서 읽는다. 숨은 출력 주소 X8를 X22에 보관한 뒤 tuple3word를 저장한다. `2e598..5b0`는 tuple+8과 현재 timestamp로 `2dcc4`를 호출한다. `2dcc4..2dcf0`은 global byte`3bd1c`가0이면`2dfa8` 복귀로 연결한다. tuple 구조 반환을 실제로 저장하면 profile level0에서도 호출 ABI가 유지된다.

ELF file`7a280b..7a2b40`의 embedded C `shared_field_t`는 위 이름을 직접 선언한다. `SHARED_FIELDS_ADDR=0xeb000`(file`7a0e50`), `sizeof=0x15000`, `offsetof(msg_send)=0x14f98`(file`7a2b70` 주변)을 합하면 footer 절대주소가 닫힌다. `msg_recv(npu_vid,pe_id)`는 `peer_id=npu_vid*8+pe_id`로 만들고 trampoline에 `TRAMPOLINE_RECV_MESSAGE|peer_id`를 넘긴다(file`7a3150` 주변). 자체 F98의 현재 RET 연결은 first image의 직접 load0 범위를 사용하며 메시지 사용 task는 이 공개3word 계약을 이어 구현한다.

Qwen first128/GPT 최신 first128/GPT legacy first64의 직접 footer load 범위에서 C8/D0/98 load 수는 각각0이다. 각 image는 A0와 B8/88/90/C0/E0/E8/F8를 사용한다. GPT는 F80도 읽는다. 공개 task 전체의 footer 사용은 해당 EDF의 각 physical PE image마다 같은 명령 읽기로 확장한다.

## TUC 완료 counter와 별도 generic FIFO

두 MMIO 창의 폭을 원형 MOVK 명령으로 구분한다.

| 원형 PC | 주소 / 동작 |
| --- | --- |
| `18990..1899c` | MOV W8,4; MOVK W8,`0xc00`,LSL16; LDR W10,[X8,+76]! → **`0x0c000050`** |
| `189a4` | X9=`0x0c000004`,+`0x54` → TUC tail **`0x0c000058`** |
| `1054..1070`,`1108..111c` | observed tail−cached head, mask`0xf`로 task interrupt count 산출 |
| `1120..1138` | `[ffff8]` hook을 count회 호출, 매회 W0=0 |
| `11c4..11cc` | 관측한 tail을 cached head와 MMIO head에 게시 |
| `18dd4..18de4` | MOV W8,`0x50`; MOVK W8,`0xc0`,LSL16 → 별도 generic FIFO **`0x00c00050`** / tail+8 |
| `18df0..18e68` | generic head≤31, slot callback 처리 후 `(head+1)&31` |
| `193f8..1940c` | generic FIFO head에 관측 tail 게시 |

자체 `EVENTS=TUC+0x50=0x0c000050`은 첫 counter 흐름을 사용한다. `tuc_events`는 delta&15 회수만큼 task hook(X0=0)을 호출하고 observed tail을 head에 쓴다. 원형 Qwen `4524`/GPT`7934` hook은 task의 completion record와 의존 counter를 전진시킨다.

`isa.rs::submit_tuc_batch_with_completion`은 기존 F8 callback pointer를16B state에 보관하고 자체 counter hook을 설치한다. trailing TUC Interrupt(opcode18)1개와 batch 안 Interrupt 수의 합을 기다린다. `yield_tuc_completion`은 X0..X18/LR를160B frame에 보관하고 footerC0를 X0=`0x200`,X1/X2=0으로 호출한다. batch 완료 뒤 이전 hook을 복원한다.

## async DMA와 clock

Qwen `4758..4770`은 X0/X1의 두 주소와 X2 byte count로 footer90을 호출하고 반환 W0 low8bit를 completion record의 request ID로 보관한다. GPT 최신 `75fc`와 legacy`904c`도 같은 footer를 읽는다. 자체 `peer_dma`는64B frame에서 callee X19/X20@0, X29/X30@16, payload X0/X1/X2@32/40/48를 각각 보관한다. CQ opcode80와3word payload를 게시하고 low8bit ID를 반환한다. `(ID|0x300)` yield는 해당 SQ reply를 소비한 뒤 task를 재개한다.

Qwen `4a94..4a9c`는 TU batch 제출 전 command tail로 footer88을 호출한다. 원형 `2f27c..2f2ec`의 software queue와`fc0..11cc`는 pending tail의 위치에 따라 PEC`0x800c18`에`a601`을 쓰고 TUC timestamp 진행을 기다린 뒤`a001`을 쓴다. 같은 경로가 remote PEC 창에도 값을 게시한다. raw 두 값의 차이는`0x600`이다. 별도 `2d90c..2da54`는 직접 문자열`3eae5`의`set_clock_enable` 경로이며 local/remote PEC`0x800c04`에 전달된 W0 값을 쓴다. clock bit별 하드웨어 의미는 후속 연결 경계다.

## 글로벌 주소와 남은 producer 경계

Qwen `51d8..51ec`, GPT 최신`84d8..84ec`, legacy`5e38..5e68`은 같은 주소 식을 만든다.

```text
global_base = (((footerE0 + 0x80) * 8) + (footerE8 & 3)) * 2^29
```

자체 Init과 CONFIG는 E0=`peer`(peer 목록 ordinal), E8=`leadPE`를 공급한다. 원형76d8의 X25 store가 peer 목록 ordinal을 E0로 전달하며,76e8은 incoming PE ID를 E8로 전달한다. GPT legacy`4540..4568`는 F80를 읽고 `16−F80`, `F80+128`, `((E0&~3)+1)*(16−F80)/F80`를 사용한다. 최신 first128`379c..37e8`도 같은 span16과 UDIV를 사용한다.

ELF embedded C file`79ca65..79cb00`은 remote base=`0x8000000000`, core base=`0x4000000000`, NPU entry=`0x100000000`, PE entry=`0x20000000`를 정의한다. file`79d82c..79d920`의 직접 함수는 아래 식을 사용한다.

```text
get_base_raw(npu_id,pe_id) = 0x8000000000 + 2^32*npu_id + 2^29*pe_id
get_base_raw_dram(npu_id,num_npu) = 0x8000000000 + 2^32*(num_npu + npu_id*(16-num_npu)/num_npu)
```

PEOS`714c..7164`는 F80/D8/E0/E8를0으로 초기화한다. `76c0`은 base`0xeb000`을 만들고 `76cc/76d8/76e8`이 D8/E0/E8를 기록한다. `76c8`은 incoming config byte`SP+368`을 읽고 `76f4`가 F80에 저장한다. 자체 host는 `remote_count+1`을 F80으로 공급하며, 각 virtual ID는 peer 목록 ordinal을 따른다. `objdump --start-address=0x76a0 --stop-address=0x7710`으로 이 저장열을 재현한다.

원형 첫 entry, callback 표, 두 interrupt 주소 창, tuple 반환과 callee state는 직접 명령으로 닫혔다. F80 writer와 E0/D8/E8 번역을 자체 설정에 연결했다. clock bit별 의미와 전체 EDF별 footer 확장은 해당 원형을 이어 읽는다. 자체 부팅의 실제 실행 상태는 [PE_BOOTSTRAP_RUNTIME.md](PE_BOOTSTRAP_RUNTIME.md)에 연결한다.
