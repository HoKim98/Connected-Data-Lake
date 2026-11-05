# 관리 명령과 자체 PE 부팅

`runtime/driver.rs::upload_bootstrap`은 `management_atu::prepare`, raw ioctl 준비, `sfr::group_controls`와 관리 명령 101 SPM 적재를 연결한다. `start_pe` node open이 CQ 등록과 core release를 잇는다.

| 경계            | 요청 형상                                                           | 처리·출력                                                                            |
| --------------- | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| PE 자원 준비    | ioctl4 `{packed_ids=0xc0000000\|mask,size=32,user=&reserved[8]}`    | `native_boot::prepare`: `hold`, NEC·PEC 32bit 제어, core `+4` clear, `reserved` 반환 |
| 64bit 제어 word | mask, reserved[8], DMA bank·offset·bit                              | `sfr::group_controls` → image `CONFIG` → PE EL3 `publish_controls`                   |
| raw image 기록  | ioctl4 `{packed_ids=0x80000000\|(1<<pe),size=image_len,user=image}` | `pe.rs::stage_raw → native_boot::stage`: raw 상태와 HBM image 슬롯                   |
| PE SPM 적재     | PE, bound image                                                     | `PeWindow::place_image`: SPM record mapping에 명령 101 u32 store                     |
| PE group 실행   | fused mask 대표 node open                                           | `pe.rs::start`: CQ 등록 명령1, `native_boot::start`: core release·PEC 완료 설정      |

`native_boot::layout`은 관리 명령 113의 release bytes로 Image 구조를 선택한다. `control`은 Image의 silicon·PE state·reserved·NEC·PEC·core pointer를 읽고, 명령 120은 PE clock word를 준다. Image A의 명령 100/101 handler `Image+0x361d28/+0x361cf8`은 각각 `LDR W/STR W`다. NEC `+0x10/+0x14`는 clock/reset, `+0x2000..+0x2408`은 idle handshake, PEC `+0xc00..+0xc08/+0xd20..+0xd28`은 clock/reset·상태를 제어한다.

제어 word는 [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md), SPM 적재는 [DEVICE_CLAIM.md](DEVICE_CLAIM.md)에 있다. Image A `0x368620`은 HBM→SPM 관리 DMA다([MANAGEMENT_DMA.md](MANAGEMENT_DMA.md)). Image A·B 파일: [MANAGEMENT_PL330.md](MANAGEMENT_PL330.md).

원형 Image B `0x370698→0x36e150`은 `0x836e00+24*pe` SPM과 `0x836ec0+24*pe` IPC 자원의 physical·length를 읽고 4KiB zero page를 각 자원에 DMA로 게시한다. `0x370790→0x36e6d0`은 PE image DMA다. NPU_INIT caller `0x3703c4`는 선택 PE마다 SFR·자원 초기화·image DMA를, `0x370818/824/82c`의 PE 루프로 core release를 잇는다.

`native_boot::start`는 core `+4`의 bits0..4, `+0x58/+0x38=8`, `+0x70=0x3f`, `+0x90=0xc0`, `+0x94=0xff`, `+8`의 low8 clear를 게시한다. PEC 게시값은 `+0xc90..+0xc9c=0x0fffffff`, `+0xcb8=1`(원형 `0x370838→0x372f90`), `+0xc28`(Image B `0x00c0000f`, Image A `0x00c00007`)이다. 원형 core release는 관리 Image `0x36ae04..0x36ae14`다. PE EL·MMU·callback은 [PE_BOOTSTRAP_RUNTIME.md](PE_BOOTSTRAP_RUNTIME.md)에 있다.

원형 Image B의 `0x370848→0x3730f0→0x35d300→0x35c420`은 core release·PEC 설정에 묶인 TEE command10을 `{physical_pe,enabled=1,0,0}`으로 제출한다. 종료 caller `0x370204→0x373150→0x35d300`은 `enabled=0`을 제출한다. TEE command8의 PE 주소 설정은 `0x3704f0→0x35d224`에서 NEC·PEC와 slice 설정에 연결된다.

```sh
rg -n 'fn layout|fn control|fn prepare|fn stage|fn start|fn finish_prepare' examples/furiosa-npu-driver-rngd/guest/src/kmod/native_boot.rs
rg -n 'upload_bootstrap|publish_controls|place_image|start_pe' contrib/polytime-machine-npu/src/runtime/{driver,pe_window}.rs
```
