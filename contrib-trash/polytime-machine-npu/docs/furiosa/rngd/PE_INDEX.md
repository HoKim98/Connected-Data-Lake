# PE image·TUC·산술 인덱스

자체 PE 명령은 `contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs`와 `examples/furiosa-npu-driver-rngd/guest/src/kmod/pe.rs`에 있다. 문서는 image, TUC·SFR 필드와 BF16·FP32 산술을 연결한다.

| 영역          | 기술 문서                                                                                                                                                                                                           |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| PE image·상태 | [PE_BOOTSTRAP_RUNTIME](PE_BOOTSTRAP_RUNTIME.md) · [PE_LIVE_STATE](PE_LIVE_STATE.md) · [PE_FRAME_CACHE](PE_FRAME_CACHE.md) · [PE_OWNER_START](PE_OWNER_START.md) · [PE_FUSED_PLACEMENT](PE_FUSED_PLACEMENT.md)       |
| host IPC·Copy | [PE_CALLBACK_ABI](PE_CALLBACK_ABI.md) · [PE_CQE_OWNERSHIP](PE_CQE_OWNERSHIP.md) · [PE_PROGRAM_DMA](PE_PROGRAM_DMA.md)                                                                                               |
| peer·프로그램 | [PE_PEER_HBM](PE_PEER_HBM.md)                                                                                                                                                                                       |
| TUC·SFR       | [TUC_DMA](TUC_DMA.md) · [SFR_FIELDS](SFR_FIELDS.md) · [EXEC_FIELDS](EXEC_FIELDS.md) · [FETCH_FIELDS](FETCH_FIELDS.md)                                                                                               |
| vector·연산   | [VECTOR_FIELDS](VECTOR_FIELDS.md) · [BRANCH_LOGIC](BRANCH_LOGIC.md) · [FP_DIV](FP_DIV.md) · [LTW_RUNTIME](LTW_RUNTIME.md) · [TRF_DPE_ROWS](TRF_DPE_ROWS.md) · [DPE_TILING](DPE_TILING.md) · [MAC_FP32](MAC_FP32.md) |
