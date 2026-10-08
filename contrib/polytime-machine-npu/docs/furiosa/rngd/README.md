# RNGD 기술 문서

이 디렉터리는 자체 드라이버, PE 명령, PolyASM 컴파일·상주 실행, Qwen·GPT 모델의 주소와 호출 형식을 담는다. 각 파일은 형식, 필드·레지스터 표, 알고리즘, 명령, 구현 속성을 규칙으로 기술한다.

| 경로                             | 기술 범위                                    |
| -------------------------------- | -------------------------------------------- |
| [드라이버](DRIVER_INDEX.md)      | PCI 함수, PLDA 전송, 사용자 메모리, 관리 CPU |
| [PE](PE_INDEX.md)                | image, TUC·SFR·vector, 숫자 연산             |
| [컴파일·상주](COMPILER_INDEX.md) | 함수 호출, EDF/FXB, 객체 결선, resident 포트 |
| [모델](MODEL_INDEX.md)           | Qwen, GPT, BF16 sampler, 공식 서빙 포트      |

[원형 입력 위치](SDK_PRIMARY_PACKAGES.md), [FXB 형식](FXB_FORMAT.md), [Gateway·NPU 연결](GATEWAY_RESIDENT.md)이 각 영역의 공통 좌표를 제공한다.

## 파일 크기 상한

FXB·모델 구조 파일과 지식 파일은 200줄·16KB, 그 밖의 파일은 40줄·3200B다.

- FXB·모델 구조: FXB_FORMAT, QWEN2_5_0_5B_FXB, GPT_OSS_120B_FXB
- 지식 파일: CROSS_SLICE_MATMUL, DPE_TILING, GPT_RUNTIME, LLVM_ABI, LTW_RUNTIME, NATIVE_ATTENTION, NATIVE_LEAF_SELECTION, NATIVE_SAMPLER, PE_BOOTSTRAP_RUNTIME, QWEN_CALL_ABI, QWEN_DTYPE, QWEN_GAT_FIELDS, QWEN_MATMUL, SAMPLER_EDF_ABI, SAMPLER_PREFIX, SAMPLER_THRESHOLDS, SFR_FIELDS, TRF_DPE_ROWS, TUC_DMA, VECTOR_FIELDS, VECTOR_STREAM_FIELDS
