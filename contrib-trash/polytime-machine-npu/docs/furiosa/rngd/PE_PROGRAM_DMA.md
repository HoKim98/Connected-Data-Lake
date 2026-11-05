# PE image·HBM 복사 경로

`runtime/pe_bootstrap.rs::copy_program(destination,source,bytes)`는 PE local DMA와 scalar load/store를 결합한다. `bytes&~255` 영역은 256B descriptor로 전송하고 `bytes&255` 영역은 두 주소의 정렬에 따라 8B 또는 1B 접근으로 기록한다. HBM page는 Device 속성 `0x409`, 상주 프로그램 cache page는 Normal write-back 속성 `0x407`, runtime 영역은 `0x403`을 사용한다.

| 주소·필드                | 값과 소비 지점                           |
| ------------------------ | ---------------------------------------- |
| `STATE+0x200`            | 256B local DMA descriptor                |
| descriptor `+0x10/+0x18` | source/destination u64                   |
| descriptor `+0x20/+0x50` | 256B flit 개수; `+0x30/+0x60` stride 256 |
| PE DMA `0x00c00000+0x48` | SQ tail; SQ entry `+0x100+8*tail`        |
| PE DMA `+0x58/+0x50`     | CQ tail/head; index modulo 32            |

`copy_descriptor_clear`는 descriptor 256B를 비우고 두 주소·limit·stride를 쓴다. SQ 게시 식은 `(tail+1)&31`이고, CQ 소비는 tail과 게시값의 일치를 기다려 head에 게시값을 기록한다. 원형 SDK PEOS `0x151dc..0x151f4`는 HBM base `0xc000000000`을 image source에 더해 helper `0x16178`로 전달한다. `0x16270..0x16284`는 descriptor의 `+0x10/+0x18/+0x20/+0x50`, `0x14be8..0x14c48`은 256B count·stride, `0x25aa0..0x25ae0`과 `0x18dd4..0x18e44`는 SQ/CQ 인덱스를 설정한다.

| host frame opcode | byte 배열                                                                      | PE 분기                           |
| ----------------- | ------------------------------------------------------------------------------ | --------------------------------- |
| COPY 4            | 16B header + 24B 레코드 배열                                                   | `copy_hbm_record`                 |
| RUN_COPIES 5      | 16B header + argv count u32 + copy count u32 + argv u64 배열 + 24B 레코드 배열 | `run_copy_record` → `run_program` |

복사 레코드는 `{source:u64,destination:u64,length:u64}`다. 두 PE 분기는 각 레코드를 최대 8MiB 구간으로 나눠 `copy_program`에 제출한다. `RngdSession::copy_hbm_many`는 opcode 4 레코드를 묶는다. `run_tasks_with_copies`는 단일 lead 작업과 1000B 이내 프레임을 opcode 5로 결합하고, 그 밖의 task 배열에는 COPY와 RUN 프레임을 발행한다. 응답 byte 16/24의 u64은 복사·작업 CNT tick을 담는다. resident cache의 활성 범위 밖 구간 복사도 같은 HBM 주소 체계와 PE ATU 창을 사용한다.

Task image는 [PE 상주 메모리](PE_LIVE_STATE.md)의 `0x100000..0x1fffff`, `0x300000..0x37ffff` 슬롯에 저장된다. `DC IVAC`, DMA·scalar copy, `program_clean`의 `DC CVAC`, `IC IALLU`, `ISB`가 instruction fetch 경계를 이룬다. PE 주소 0으로 흘려 넣은 task가 0을 답한 실행은 그 task의 첫 `PATCHED_RUNS`(8)번까지 program의 line을 `DC CVAC`로 내보내고 PE 주소 0의 byte를 task의 HBM image로 되돌려 쓴다(`PATCHED_TASKS`, LOAD가 0으로 돌린다). 다음 stream의 relocation group은 그 base를 이미 담아 field를 그대로 둔다. Stage text의 relocation group은 쪽(text, area)마다 group 뒤에 서명을 둔다: 마지막 walk가 만난 X20, X26, X27과 그 쪽의 group이 읽는 invocation word 전부다. Entry는 서명을 먼저 비교해 같으면 그 쪽의 group을 모두 그대로 두고, walk는 만난 서명을 저장하고 그 line을 `DC CVAC`로 내보낸다(`SIGNATURE_REGISTERS`). Entry의 area 쪽 indexed field는 먼저 읽어, 풀어 낸 값을 이미 담은 field는 line을 그대로 둔다(`resolve_fields`의 `steady`): area는 load 뒤 그 entry만 쓰는 linear memory다. 원형 Qwen first PE image의 `0x1758/0x1760` rodata 참조는 슬롯 base `B+0x7690`, `0x16b4..0x16d4` callback 참조는 PE 고정 주소 `0xfffa0`을 사용한다. 원형 `ADRP`·branch·call은 image-relative 주소를 유지한다. 실행 스택과 PE MMU 속성은 [PE bootstrap](PE_BOOTSTRAP_RUNTIME.md), callback slot은 [PE callback](PE_CALLBACK_ABI.md)에 있다.

소스 좌표: `contrib/polytime-machine-npu/src/runtime/{pe_bootstrap.rs,wire.rs,driver.rs}`, `pe_bootstrap.rs::{copy_program,copy_hbm_record,run_copy_record,program_clean}`, `driver.rs::{copy_hbm_many,run_tasks_with_copies}`. 원형 SDK3 PEOS image는 NPU host 설치 `llm_native.so` file offset `0x98de0c`, 길이 `0x48000`이다.
