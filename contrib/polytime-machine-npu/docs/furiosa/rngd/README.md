# Furiosa RNGD Interface Specification

**목차**

- [1. 적용 범위](#section-1)
- [2. 문서 체계](#section-2)
- [3. 규범 용어](#section-3)
- [4. 수치 및 주소 규약](#section-4)
- [5. 근거 분류](#section-5)


<a id="section-1"></a>

## 1. 적용 범위

본 명세는 RNGD의 연산 데이터 경로, 제어 인터페이스, 명령 및 설정 표현을 정의한다.
규범의 적용 대상은 독립적인 encoder, compiler, optimizer, runtime 및 driver다.
제조사 인증 명세가 아니며, 근거가 부족한 장치 의미는 미정으로 표시한다.

문서의 구성은 명령 구조, 필드 정의, 처리 규칙, 완료 조건 및 오류를 분리한다.
이러한 구성은 [NVM Express Base Specification](https://nvmexpress.org/wp-content/uploads/NVM-Express-Base-Specification-Revision-2.2-2025.03.11-Ratified.pdf)의
명세 형식을 참고한다. NVMe의 명령이나 오류 코드를 RNGD에 적용하지 않는다.

<a id="section-2"></a>

## 2. 문서 체계

| 문서 | 정의 대상 |
| --- | --- |
| [COMPUTING.md](COMPUTING.md) | 메모리 계층, Fetch, DPE, Vector, Reduce, Commit, 수치 계약 |
| [CONTROL.md](CONTROL.md) | 발견, 주소 공간, firmware ABI, TUC, DMA, PCIe, 완료 처리 |
| [ENCODINGS.md](ENCODINGS.md) | 명령 형식, 피연산자 비트 배치, 코드 생성 예제 |
| [OPERATIONS.md](OPERATIONS.md) | 벡터 연산 의미, 유닛 선택, 피연산자, 수치 예제 |
| [REGISTERS.md](REGISTERS.md) | 설정 필드, 레지스터 및 소스 선언의 상세 사전 |
| [METHODS.md](METHODS.md) | 입력 식별, 역공학 방법, 증거 해석 규칙 |
| [EVIDENCE.md](EVIDENCE.md) | 기술 자료, 구현 및 분석 도구 색인 |
| [TODO.md](TODO.md) | 미정 계약, 구현 과제, 의존성 및 인수 조건 |
| [BF16_VM_CONTRACTION.md](BF16_VM_CONTRACTION.md) | 직접 생성 8×16 BF16 task의 VFIO VM 실행 계약과 검증 record |

<a id="section-3"></a>

## 3. 규범 용어

| 표기 | 의미 |
| --- | --- |
| SHALL / 해야 한다 | 독립 구현의 필수 요건 |
| SHALL NOT / 금지한다 | 독립 구현에서 허용하지 않는 처리 |
| SHOULD / 권고한다 | 명시된 사유가 있는 권장 조건 |
| MAY / 허용한다 | 선택적으로 제공할 수 있는 동작 |
| 미정 | 값 또는 의미를 결정할 근거가 부족함 |
| Reserved | 근거 자료가 예약 영역으로 정의함 |
| MBZ | 해당 독립 encoder가 0을 기록하도록 정의한 영역 |

Reserved와 미정은 다르다. encoder가 사용하지 않는 비트는 장치의 Reserved
비트로 자동 분류되지 않는다. reset 값이 미정이면 0으로 가정하지 않는다.

<a id="section-4"></a>

## 4. 수치 및 주소 규약

비트 0은 LSB다. `31:25`는 양 끝을 포함한다. `0x1234`와 `1234h`는 16진수다.
`uN`과 `iN`은 N비트 unsigned 및 signed 정수다. byte 전송은 별도 표기가 없으면
little-endian이다. signed stride는 해당 폭의 2의 보수다.

| 주소 표현 | 기준 |
| --- | --- |
| Main-relative | MainRegisterMap image의 시작 |
| Arithmetic-relative | Main image의 `230h` |
| BAR-relative | 지정 PCI BAR mapping의 시작 |
| PE-visible | PE task 주소 공간 |
| PDMA | host DMA API가 해석하는 장치 주소 공간 |
| ELF VA | 분석 대상 ELF의 virtual address |
| Object offset | 추출 object의 section 시작 |

서로 다른 주소 공간의 수치가 같아도 같은 자원을 뜻한다고 가정하지 않는다.

<a id="section-5"></a>

## 5. 근거 분류

| 기호 | 자료 | 성립하는 범위 |
| --- | --- | --- |
| S | 소스 선언 및 구현 | 식별된 소스의 표현과 처리 규칙 |
| B | binary 정적 분석 | instruction boundary가 확인된 추출·분기·저장 |
| F | 제한된 코드 조각 실행 | 명시된 코드·메모리 범위의 입출력 |
| H | 장치 결과 | 명시된 입력·배치·설정에서의 효과 |
| V | VM 결과 | 모델이 구현한 경로의 효과 |
| U | 미정 | 별도 근거가 필요한 계약 |

B는 H를 포함하지 않는다. 큐 head 전진, DMA 데이터 일치, 수치 연산 정확도,
모델 정확도 및 성능은 각각 별도의 계약이다. 각 자료의 적용 범위를 넘어선
전체 ISA 또는 전체 모델 지원 판정을 금지한다.
