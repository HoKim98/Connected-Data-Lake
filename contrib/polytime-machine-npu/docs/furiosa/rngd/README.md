# RNGD 기술 문서

이 디렉터리는 자체 드라이버, PE 명령, PolyASM 컴파일·상주 실행, Qwen·GPT 모델의 주소와 호출 계약을 담는다.

| 경로 | 기술 범위 |
|---|---|
| [드라이버](DRIVER_INDEX.md) | PCI 함수, PLDA 전송, 사용자 메모리, 관리 CPU |
| [PE](PE_INDEX.md) | image, TUC·SFR·vector, 숫자 연산 |
| [컴파일·상주](COMPILER_INDEX.md) | 함수 호출, EDF/FXB, 객체 결선, resident 포트 |
| [모델](MODEL_INDEX.md) | Qwen, GPT, BF16 sampler, 공식 서빙 포트 |

[원형 입력 위치](SDK_PRIMARY_PACKAGES.md), [FXB 형식](FXB_FORMAT.md), [Gateway·NPU 연결](GATEWAY_RESIDENT.md)이 각 영역의 공통 좌표를 제공한다.
