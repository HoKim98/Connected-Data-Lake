# SG 요청 LENGTH·PRC_LENGTH·완료 경계

원형2026.3.1은 전체 scatter byte 합계를 channel LENGTH에 게시하고 HOST event→STATUS/START로 완료한다.
PRC_LENGTH의 전체누적/마지막descriptor 값 선택은 원형 source의 추가 직접 분해 지점이다.
R10의 `PRC_LENGTH == chain.total`은 자체 추가 조건이며 원형 완료식은 아래 요청 LENGTH로 닫힌다.

A=`furiosa-npu-sandbox:/usr/src/furiosa-driver-rngd-2026.3.1`.
주소·descriptor 비트는 [PDMA_FIELDS.md](PDMA_FIELDS.md), [PDMA_DESCRIPTOR.md](PDMA_DESCRIPTOR.md)를 따른다.

| 원형 위치 | 직접 값·동작 |
|---|---|
| `src/plda_address_map.h:74,77` | DMA_LENGTH0x418, DMA_PRC_LENGTH0x424, channel stride0x40 |
| `src/plda_regs.h:24` | PLDA_REG는 register enum 값을 생성 |
| `src/npu_pdma.c:695,706` | io_size+=scatter.len, req.desc.size=io_size; 요청합<4GiB |
| `src/npu_pdma.c:410` | descriptor head를 src/dst로,req.desc.size를 xfer_size로 전달 |
| `src/npu_pdma_pci.c:506` | xfer_size→PLDA_DMA_LENGTH |
| `src/npu_pdma_pci.c:510–523` | SG BOTH,STOP_WHEN_LENGTH/ERROR,IRQ_WHEN_END/ERROR,START1 |
| `src/plda_regs.h:386–418` | STATUS bit0=DMA_LENGTH reached,bit2=EOC,bit3=error |
| `src/npu_pdma_pci.c:711–797` | 선택 HOST end→ret1→poll result0;선택error→−EIO;관측bits W1C |
| `src/npu_pdma_pci.c:388–394` | result0·START0→성공 |
| `src/npu_pdma_pci.c:397–411` | result0·STATUS1·START1→STARTclear·readback→성공 |
| `src/npu_pdma.c:355–374` | wait가req.result를저장,stop 결과false가−EIO를저장 |

원형 C의 PRC_LENGTH 이름 참조 수는0이며 register 선언1개가 주소를 제공한다.
`processed_length/get_residue/residue` accessor 이름의 검색 수는0이다.
`pdma_readl`의 완료 경로는 CONTROL/STATUS를 읽고, HOST는 별도 `plda_readl`로 읽는다.
원형의 data→dummy→head 구조도 요청 전체 LENGTH가 종료 조건을 제공한다.
따라서 SG descriptor 수와STATUS의완료bit값은각각 software 배열크기와hardware 종료상태로 구분한다.
PRC를 완료의 전체 byte 수로 소비하는 직접 계약은 원형 register 설명·별도원형hardware자료의 연결 지점으로 유지한다.

R10 `gpt-host70-v4d-cdev-async-dmabuf/module/transfer.rs:395–407`은
STATUS terminal1에서 PRC_LENGTH와chain.total을 비교한다. 이 추가식의 변경은 core 소유자가 진행한다.
현재 문서의 실행 입력은 원형 source이며, live VM 수치는 root가 별도 실행 메시지로 제공한다.

```sh
ssh furiosa-npu-sandbox 'grep -RnE "PRC_LENGTH|processed_length|get_residue|residue" /usr/src/furiosa-driver-rngd-2026.3.1/src/*.c /usr/src/furiosa-driver-rngd-2026.3.1/src/*.h'
ssh furiosa-npu-sandbox 'sed -n "378,411p;477,526p;711,797p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'
ssh furiosa-npu-sandbox 'sed -n "407,412p;690,706p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma.c'
```
