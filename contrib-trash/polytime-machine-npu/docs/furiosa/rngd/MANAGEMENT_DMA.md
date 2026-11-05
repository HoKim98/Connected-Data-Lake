# 관리 DMAengine의 HBM→SPM 전송

관리 Image `management-2026.2.2-arm64-image.bin`의 NPU_INIT 호출 `0x370698→0x36e150`은 PE별 SPM·IPC 자원을 4KiB coherent zero 페이지로 채운다. SPM record는 `Image+0x836e00+24*p`, IPC record는 `Image+0x836ec0+24*p`이며 각 record의 u64 세 항목은 `{physical,mapped_va,length}`다. SPM physical은 `0x1_00000000+0x20000000*p`, length `0x380000`; IPC physical은 SPM+`0x400000`, length `0x10000`. `0x36e1f0..0x36e218`의 SPM 896회와 `0x36e240..0x36e26c`의 IPC 16회는 `0x36dfd0`에 destination, coherent source, length `0x1000`을 준다.

PE image 경로 `0x370790→0x36e6d0→0x36e524`는 HBM source 범위 `0xC010000000..0xC01FFFFFFF`를 적용한다. `0x35d910`의 secure command 4는 source u64와 요청 길이를 입력받아 DMA 길이 u32를 출력한다. 목적지 인자는 SPM record의 physical u64다. `0x36df54`는 `DMA_MEMCPY` cap bit 0 마스크를 `0x2d20e4` 채널 요청에 전달하며 `0x36e720→0x2d15d0`이 채널 참조를 반환한다.

`0x36dfd0..0x36e06c`의 전송 인자는 `device_prep_dma_memcpy(channel,destination,source,length,3)`이다. flags `3`은 `DMA_PREP_INTERRUPT|DMA_CTRL_ACK`이다. dma_device의 함수 포인터 offset `+224`가 prep, `+376`이 issue_pending이며 descriptor의 `+24`가 tx_submit, `+40`이 callback, `+56`이 callback_param이다. descriptor는 completion 객체를 callback_param으로 받고 `wait_for_completion_timeout(...,250 jiffies)`에 참여한다. timeout 분기 `0x36e0c8..0x36e114`는 channel terminate 메서드를 호출한다.

관리 Image `management-arm64-image.bin`의 `0x3685a4→0x2d2164`는 DMA_MEMCPY 채널을 얻는다. `0x368bb0`은 PE SPM record `{physical,mapped_va,length}`의 physical destination과 extent를 읽는다. `0x368620`은 `device_prep_dma_memcpy(channel,destination,source,length,3)`를 호출한다. `0x3687a0..0x3688f0`은 HBM image page의 DMA source mapping, descriptor 제출, issue_pending 및 completion callback을 소유한다.

자체 경로의 PE image는 SPM record mapping에 관리 명령 101로 놓인다([DEVICE_CLAIM.md](DEVICE_CLAIM.md)). PL330 controller의 register 게시는 [MANAGEMENT_PL330.md](MANAGEMENT_PL330.md)에 있다.

```sh
FW=/mnt/build/polytime-own-runtime/management-firmware
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x36dfd0 --stop-address=0x36e070 $FW/management-2026.2.2-arm64-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x368620 --stop-address=0x3686a0 $FW/management-arm64-image.bin
```
