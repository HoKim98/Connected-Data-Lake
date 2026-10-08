# PLDA byte 완료 조건

BAR0의 PLDA channel `c`는 `0x40000400+0x40*c`에 놓인다. 공식 `npu_pdma.c:679–706`은 scatter element의 길이를 `req.desc.size`로 합치고 `npu_pdma_pci.c::npu_dma_transfer_start`가 이 값을 channel `LENGTH(+0x18)`에 게시한다. 각 32B descriptor의 length field는 24bit이며 record 하나의 상한은 16MiB다.

| 관측값       | channel 상대 offset | 완료 입력                                             |
| ------------ | ------------------: | ----------------------------------------------------- |
| LENGTH       | `0x18`              | 전체 요청 byte 수                                     |
| CONTROL      | `0x1c`              | bit0 START                                            |
| STATUS       | `0x20`              | bit0 LENGTH 도달, bit2 EOC, bit3 오류, bit6 user STOP |
| PRC_LENGTH   | `0x24`              | controller 처리 byte 수                               |
| ISTATUS_HOST | PLDA `0x18c`        | bit `c` END, bit `c+8` ERROR; W1C                     |

공식 `npu_dma_completion_poll`은 HOST END/ERROR와 STATUS를 소비한다. STATUS.LENGTH=1과 CONTROL.START=1 조합은 `npu_dma_transfer_stop`의 soft STOP 입력이다. 자체 `transfer.rs::wait_sg_chain`은 동일한 HOST/STATUS와 `PRC_LENGTH==chain.total`을 함께 소비한다. 이 byte 비교는 자체 경로의 추가 진행 조건이며 공식 C의 완료 분기는 HOST/STATUS/START에 연결된다. STOP과 HOST W1C는 descriptor·user DMA mapping의 반환 경계다.

```sh
ssh furiosa-npu-sandbox 'sed -n "388,411p;493,523p;711,797p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'
ssh furiosa-npu-sandbox 'sed -n "679,706p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma.c'
rg -n 'wait_sg_chain|PRC_LENGTH|finish_sg_chain' examples/furiosa-npu-driver-rngd/guest/src/kmod/transfer.rs
```
