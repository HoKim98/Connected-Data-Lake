# 관리 CPU 명령 채널과 PE ATU

`runtime/management_atu.rs`는 관리 명령 100/101로 관리 Linux mailbox를 운용해 ELF64를 실행한다. TEE function 8은 PE ATU, function 10은 PE 실행 상태를 게시한다.

## Mailbox frame

Mailbox pointer는 `2026.2.2:Image+0x834260`, `2026.3.0:Image+0x833260`이다. 관리 명령 128이 kind4 control(`≥0x62000`B)과 kind5 data(`≥0x1000`B) region을 준다.

| control offset | 메모리 형식 |
|---|---|
| `0/4` | SQ head/tail u32; index mask `1023` |
| `8/12` | CQ head/tail u32; index mask `1023` |
| `0x1000` | SQE `{opcode:u32=12,command_bytes:u32,text:[u8;256]}` |
| `0x61008` | CQE signed status |

SQ tail은 `(tail+1)&1023`, kind5 data는 magic `0xf2542022`, `+4` byte 수, `+320` UTF-8 본문이다.

## Function 8 인수

`management_atu::prepare(mask,virtual_id)`는 `ManagementBus::atu_fusion_mask(mask)`를 읽어 `pe_bootstrap::emit_management_atu(mask,virtual_id,fusion_mask)`에 전달한다. bank0은 `fusion_mask=mask`, bank1은 `fusion_mask=mask<<4`다. 원형은 `0x36aaa4..0x36aabc`의 `CSEL`이다.

자체 ELF(machine `183`, entry `0x200080`, PT_LOAD `0x200000`)는 `/dev/tee0`에서 UUID `1b291ebe-6684-11ed-9bc1-e73b06831304` session을 연다.

| ioctl | packet |
|---|---|
| `0x8010a402` | 16B descriptor가 가리키는 56B open-session |
| `0x8010a403` | 16B descriptor가 가리키는 152B invoke |
| `0x8004a405` | session ID로 close |

invoke packet의 function은 `8`, parameter count는 `4`, 각 32B VALUE parameter의 attribute는 `1`이다. 선택 PE `p`의 값은 `{p,fusion_mask,virtual_id,(popcount(mask)>1)}`이다. 자체 emitter는 mask의 set bit를 낮은 PE부터 순회하며 invoke packet `+32`의 첫 value를 `p`로 갱신한다. 원형 caller는 `0x36a9ac..0x36aac0`, invoke 작성은 `0x35d3bc..0x35d3e4`이고, function `7`은 `{physical PE,HBM address,byte length,0}` HBM window다(`0x35d224`). ELF stdout frame은 `PTATU S RRRRRRRR`로 단계 S와 반환값 R을 표현한다.

`pe_bootstrap.rs::emit_management_run(mask,enabled)`은 같은 TEE session·ioctl frame으로 function `10`을 게시한다. 네 parameter attribute는 `[1,1,1,0]`, 값은 `{physical PE,enabled,0,0}`이다. `management_atu::set_run`은 `PTRUN S RRRRRRRR` 응답을 받는다. 관리 Image 2026.2.2의 enable 호출은 `0x370848→0x3730f0→0x35d300→0x35c420`, disable 호출은 `0x370204→0x373150→0x35d300`이다. `start_pe`가 enable, `stop_pe`가 disable을 게시한다.

## ELF 적재

ELF upload는 관리 명령 12의 base64 분할 전송, 관리 Linux의 `base64 -d`, `chmod 700`, 실행, 임시파일 제거로 구성된다. CQ poll 간격은 1 ms다. 순서는 [DEVICE_CLAIM.md](DEVICE_CLAIM.md)에 있다.

정적 조회:

```sh
rg -n 'atu_fusion_mask|tensor_dma_setup|fn prepare|fn set_run|execute_image_steps' contrib/polytime-machine-npu/src/runtime/{sfr.rs,management_atu.rs}
rg -n 'emit_management_atu|emit_management_run|0x8010_a403' contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x36a9ac --stop-address=0x36aac4 /mnt/build/polytime-own-runtime/management-firmware/management-arm64-image.bin
```
