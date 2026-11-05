# PE 그룹의 이미지·CQ 소유권

`guest/src/kmod/node.rs::node_open`은 fused physical PE mask를 독점 점유한다. `pe.rs::Slot`은 physical PE별 `{address,size,raw}` image record를 보관한다. 채널 ioctl 4의 `packed_ids` bit31은 자체 image, bit30은 NEC·PEC 준비 요청, 하위 8bit는 PE mask다. 준비 요청은 `size=32`, `user=&reserved[8]`을 사용한다.

| 입력                         | 커널 함수                                       | 소유 결과                                   |
| ---------------------------- | ----------------------------------------------- | ------------------------------------------- |
| `0xc0000000\|mask`           | `node.rs::channel_ioctl → native_boot::prepare` | PE별 clock·reset·PEC와 `reserved[physical]` |
| `0x80000000\|(1<<pe)`, image | `pe.rs::stage_raw → native_boot::stage`         | 물리 SPM DMA 및 `{address=1,size,raw=true}` |
| 정식 image, mask             | `pe.rs::stage`                                  | HBM image address·size                      |
| fused PE node open           | `pe.rs::start`                                  | 대표 PE의 host CQ, SQ, worker, core 소유권  |

사용자 경로 `runtime/driver.rs::upload_bootstrap`은 ATU 설정, ioctl 준비, `sfr::group_controls`의 64bit 제어 word(PE가 EL3에서 게시)와 관리 명령 101의 PE별 SPM image를 결합한다([DEVICE_CLAIM.md](DEVICE_CLAIM.md)). `start_pe`는 mask의 최하위 PE를 대표 file로 연다. `pe.rs::start`는 4096B coherent host CQ를 만들고 SQ queue `virtual_npu_id*8+representative_pe`를 선택한다. 관리 명령 1 payload `{physical_PE,CQ_IOVA_lo,CQ_IOVA_hi,function_id}`가 CQ를 관리 firmware에 등록한다.

정식 image는 관리 명령 102의 `{mask,virtual_id,size,image_address_lo,image_address_hi}`를 사용한다. 자체 image는 `native_boot::start`의 core release와 PEC 완료 설정을 사용한다. `pe.rs::send`는 IPC opcode0, `send_uring_async`는 opcode1을 게시한다. PE 발 PDMA opcode0x80은 `peer_pdma`가 소유한다. `finish_pending`의 `pe_count/pe_ns`는 성공 결과의 host opcode0·1에서 enqueue→CQ 구간을 집계한다.

원형 관리 Image `management-2026.2.2-arm64-image.bin`의 PE별 core release·PEC 설정 경로는 `0x370848→0x3730f0→0x35d300→0x35c420`에서 TEE command10 `{physical_pe,enabled=1,0,0}`을 제출한다. 종료 caller `0x370204→0x373150→0x35d300`은 같은 command의 `enabled=0`을 제출한다. 이 secure PE gate의 ABI는 [MANAGEMENT_ATU.md](MANAGEMENT_ATU.md)에 있다.

`pe.rs::stop`은 PE worker·pending peer DMA·host CQ·group mask를 회수한다. 정식 image는 관리 명령 103, 자체 image는 `native_boot::stop`의 NEC·core 제어를 따른다. 관리 CQ 등록·해제 교환이 오류를 내면 `Slot::uncertain` mask가 그 PE를 담고, 확정 reset까지 CQ page를 보존하며 그 PE의 다음 start·stage를 막는다. PE callback 세부 필드는 [PE_CALLBACK_ABI.md](PE_CALLBACK_ABI.md)에 있다.

```sh
rg -n 'fn node_open|fn channel_ioctl' examples/furiosa-npu-driver-rngd/guest/src/kmod/node.rs
rg -n 'fn stage_raw|fn start|fn finish_pending|fn stop' examples/furiosa-npu-driver-rngd/guest/src/kmod/pe.rs
```
