# RNGD Evidence and Reconstruction Specification

**목차**

- [1. Input Identification](#section-1)
- [2. ELF Representation Recovery](#section-2)
- [3. Embedded Runtime Recovery](#section-3)
- [4. Packed Field Recovery](#section-4)
- [5. Source-level Semantic Recovery](#section-5)
- [6. Evidence Interpretation](#section-6)
- [7. Implementation Independence](#section-7)
- [8. Reference Navigation](#section-8)


<a id="section-1"></a>

## 1. Input Identification

| 입력 | 식별 |
| --- | --- |
| 공개 소스 | `furiosa-ai/furiosa-opt` |
| Source revision | `9b9cf0fdc78df00cdc430eae725a5ad9084a735e` |
| 분석 release | `v0.8.1`, x86_64 Linux artifact |
| Driver SHA256 | `32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049` |
| Bootloader SHA256 | `b415bdedd9e886f1a411e37af61471129efed2fb370bb1b2cf43cded83df8543` |
| Service firmware SHA256 | `f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486` |
| TUC object SHA256 | `f158fbbd7df7e197ed6e5d72ff5229e7cbded488616fd16497c68af67db42e2b` |
| Kernel source package | `furiosa-driver-rngd-2026.3.1` |

[고정 소스](https://github.com/furiosa-ai/furiosa-opt/tree/9b9cf0fdc78df00cdc430eae725a5ad9084a735e)의
라이선스와 설치 kernel source의 배포 제한 고지는 각각 적용된다. vendor binary와
설치 kernel source를 crate 소스로 재배포하지 않는다. 독립 구현은 인터페이스 사실과
자체 serializer를 사용한다. 별도 분석팀/구현팀 분리를 전제하는 clean-room 주장은 없다.

<a id="section-2"></a>

## 2. ELF Representation Recovery

입력 hash를 고정하고 ELF section, relocation, `.eh_frame` 함수 경계를 해석한다.
문자열 참조 후보는 instruction boundary에서 확인해야 한다. field pointer의
산술, load, mask, shift, store를 연결하여 객체 field와 packed word를 구별한다.

enum name은 문자열의 물리적 나열 순서가 아니라 formatter의 index, 길이 table,
signed-relative string pointer table로 복원한다. 서로 인접한 문자열 또는 동일한
상수만으로 enum 순서나 hardware opcode를 결정해서는 안 된다.

Execute word의 기준 serializer 범위는 ELF VA `6c80200h..6c81582h`,
dispatch table은 `15a9a10h`, Execute branch는 `6c8028eh..6c802bdh`다.
내부 tag 11과 hardware opcode 16은 다른 표현이다. context를 24 bit,
main ID를 16 bit로 shift하고 bitmap을 low 16 bit에 결합하는 코드가 형식 근거다.

<a id="section-3"></a>

## 3. Embedded Runtime Recovery

System V archive 범위는 file offset `[1382217h,138863fh)`다.
`!<arch>\n`, 60-byte member header, 짝수 byte padding, GNU long-name table을 해석한다.
추출 대상은 AArch64 relocatable `builtin.o`, `printf.o`, `tuc.o`다.
이 object의 symbol과 relocation은 함수 범위와 외부 참조를 규정한다.
원본 object를 독립 crate의 실행 코드로 링크하지 않는다.

queue·allocator·completion의 의미는 producer와 consumer를 함께 추적해야 한다.
예를 들어 free helper의 pending counter 변경은 interrupt handler의 reusable head
변경과 결합되어 자원 수명 계약을 구성한다. 한 함수만 읽어 즉시 재사용을 허용하면 안 된다.

<a id="section-4"></a>

## 4. Packed Field Recovery

formatter의 pointer offset은 software object layout의 근거다. serializer의
shift/store는 wire format의 근거다. 두 형식이 같다는 별도 근거 없이 대체하지 않는다.
source-bit 목록은 field에 기여하는 원본 bit의 집합이다. REGISTERS는 연속 bit를
MSB:LSB로, 불연속 bit를 분리하여 표시한다.

필드 이름은 단위, reset 값, legal combination 또는 수치 동작을 자동 확정하지 않는다.
software default와 hardware reset도 구별한다. 정의역 바깥 입력을 original packer가
절단하더라도 독립 encoder는 범위 오류를 반환할 수 있다.

<a id="section-5"></a>

## 5. Source-level Semantic Recovery

vector API의 operation, 수학 표현, ALU 선택, binary/ternary operand mode와
reduction identity를 대응시킨다. 공개 reference 함수와 hardware mode가 다른
결과를 만들면 둘을 별도 계약으로 기록한다.

lowering API의 signature, predicate, error reference와 private FFI 호출은 소스
계약이다. lexical predicate 수집은 완전한 path condition 분석이 아니다.
private FFI wrapper의 signature가 있어도 구현 semantics는 별도의 binary 분석 대상이다.

<a id="section-6"></a>

## 6. Evidence Interpretation

| 자료 | 증명 대상 | 포함하지 않는 대상 |
| --- | --- | --- |
| encoder byte 비교 | 표현의 일치 | 장치 data effect |
| 격리된 fragment 실행 | 제한된 상태 변화 | 전체 compiler/firmware |
| hardware queue head | 제출 조건에서의 retirement | 모든 operand 의미 |
| DMA readback | 명시된 주소·길이의 byte 이동 | 모든 SG/indirect mode |
| 수치 fixture | 명시된 input/output 대응 | NaN·rounding 전체 영역 |
| VM model | 모델 내부의 경로 | 미구현 ISA·silicon cycle timing |
| 모델 reference 비교 | 해당 checkpoint·config의 수치 결과 | 임의 모델·성능 |

7-bit opcode는 128값이다. opcode별 네 word로 구성된 자료는 opcode의 열거를
제공하며 25-bit payload 전체를 규정하지 않는다. timeout은 Reserved의 증거가 아니다.
ledger의 boolean 완료 flag는 구체적인 input/output·precondition·effect보다 강한
증거가 될 수 없다. 충돌 처리의 인수 조건은 TODO T01/T16을 따른다.

<a id="section-7"></a>

## 7. Implementation Independence

AArch64, TUC, descriptor 및 SFR byte는 독립 Rust encoder가 생성한다.
Weaver 및 vendor compiler pipeline 사용을 금지한다. 원본 signed boot/service
firmware의 사용은 별개의 장치 ABI 의존성이다.

분석 도구의 Unicorn 범위 제한, instruction budget, memory guard와 대체 helper는
각 artifact에 명시되어야 한다. C bitfield oracle과 assembler byte 비교는 독립적인
표현 확인 수단이며 silicon arithmetic oracle과 구별한다.

<a id="section-8"></a>

## 8. Reference Navigation

[EVIDENCE](EVIDENCE.md)는 입력·형식·수치·제어 자료를 파일별로 식별한다.
[REGISTERS](REGISTERS.md)는 상세 필드와 address/name 대응을,
[OPERATIONS](OPERATIONS.md)는 입력·출력 예와 불일치 조건을 제공한다.
문서의 모든 규범 주장은 근거의 주소 공간과 적용 범위를 함께 해석해야 한다.
