# 드라이버·PCI·PDMA 인덱스

자체 구현은 `examples/furiosa-npu-driver-rngd/guest/src/kmod`, 원형 드라이버는 NPU host의 `/usr/src/furiosa-driver-rngd-2026.3.1/src`에 있다. 문서는 채널 명령, PCI 주소와 요청 소유권을 연결한다.

| 영역        | 기술 문서                                                                                                                                                                                                                                       |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 원형·모듈   | [SDK_PRIMARY_PACKAGES](SDK_PRIMARY_PACKAGES.md) · [OWN_MODULE_KERNEL7](OWN_MODULE_KERNEL7.md) · [ELEMENT_NODES](ELEMENT_NODES.md) · [DEVICE_RECORD](DEVICE_RECORD.md)                                                                           |
| PCI·주소    | [DEVICE_CLAIM](DEVICE_CLAIM.md) · [POLYLOGY_LEASE](POLYLOGY_LEASE.md) · [BAR_PDMA_ACCESS](BAR_PDMA_ACCESS.md) · [PCI_RESET_API](PCI_RESET_API.md) · [PCI_DPC](PCI_DPC.md) · [RUNTIME_HBM_ADDRESS](RUNTIME_HBM_ADDRESS.md)                       |
| 관리 CPU    | [MANAGEMENT_ATU](MANAGEMENT_ATU.md) · [MANAGEMENT_BOOT](MANAGEMENT_BOOT.md) · [PE_CLOCK_RELEASE](PE_CLOCK_RELEASE.md) · [MANAGEMENT_SFR](MANAGEMENT_SFR.md) · [MANAGEMENT_DMA](MANAGEMENT_DMA.md) · [MANAGEMENT_PL330](MANAGEMENT_PL330.md)     |
| PLDA        | [PDMA_FIELDS](PDMA_FIELDS.md) · [PDMA_PRC_LENGTH](PDMA_PRC_LENGTH.md) · [PDMA_DESCRIPTOR](PDMA_DESCRIPTOR.md) · [SG_CHAIN_ADMISSION](SG_CHAIN_ADMISSION.md)                                                                                     |
| 채널·메모리 | [SDK_DMA_OPS](SDK_DMA_OPS.md) · [IO_URING_CMD](IO_URING_CMD.md) · [PDMA_USER_LIFETIME](PDMA_USER_LIFETIME.md) · [DMA_MEMORY_OWNER](DMA_MEMORY_OWNER.md) · [PDMA_HOST_STAGING](PDMA_HOST_STAGING.md) · [GPT_LOAD_CHANNELS](GPT_LOAD_CHANNELS.md) |
