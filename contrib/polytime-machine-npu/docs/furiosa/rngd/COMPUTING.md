# RNGD Computing Architecture Specification

**목차**

- [1. Scope](#section-1)
- [2. Architectural Model](#section-2)
- [3. Main Register Image](#section-3)
- [4. Fetch 및 Commit](#section-4)
- [5. Tensor Memory Placement](#section-5)
- [6. DPE BF16 Profile](#section-6)
- [7. Vector Units](#section-7)
- [8. Reduction](#section-8)
- [9. Composite Graphs](#section-9)
- [10. 오류 및 적합성](#section-10)


<a id="section-1"></a>

## 1. Scope

이 명세는 PE의 메모리 구조와 tensor 계산을 정의한다. 공통 용어·표기는
[공통 규약](README.md)을 따른다. 정확한 packed field는 [REGISTERS](REGISTERS.md),
명령 word는 [ENCODINGS](ENCODINGS.md), 벡터 수식은 [OPERATIONS](OPERATIONS.md)에 정의한다.

<a id="section-2"></a>

## 2. Architectural Model

```mermaid
flowchart LR
    H[HBM] <--> D[Tensor DMA]
    D <--> S[Slice SRAM]
    S --> F[Fetch]
    F --> R[Data Path Route]
    R --> P[Dot Product Engine]
    R --> V[Vector Arithmetic / Reduce]
    P --> C[Commit]
    V --> C
    C --> S
    M[Main SFR Image] -. 구성 .-> R
    T[TUC Execute] -. 실행 .-> R
```

그림 1 — 연산의 논리적 데이터 경로. 임의의 유닛 연결을 허가하는 연결망 명세가 아니다.
AArch64 task는 제어, 주소 계산, 설정 및 피연산자 bit 전달을 수행한다.
DPE·Vector·Commit 유닛은 각각의 configuration에 따라 tensor 계산과 변환을 수행한다.

### 2.1 PE 및 Slice

표 1의 값은 binary의 내장 configuration이다(B). configuration override와
장치 변종의 탐지 결과는 별개의 입력이다.

| 필드 | 값 | 의미 |
| --- | ---: | --- |
| `num_pe` | 8 | PE 수 |
| `num_slices` | 64 | 논리 slice 수 |
| `size_actual_sram_slice` | 524288 | slice의 실제 byte 용량 |
| `size_sram_slice_address_space` | 4194304 | slice의 byte 주소 간격 |
| `num_registers` | 64 | TUC operand register 수 |
| `sram_access_width` | 8 | SRAM 접근 폭 파라미터 |
| `fetch_network_width` | 32 | Fetch network 폭 파라미터 |
| `sfr_io_width` | 8 | SFR I/O 폭 파라미터 |
| `register_file_size` | 65536 | RF 크기 원시 파라미터 |
| `ve_register_file_size` | 2048 | VE RF 크기 원시 파라미터 |

RF 원시 파라미터의 단위를 자동으로 byte로 간주하지 않는다. 공개 lowering의
`VRF_BYTES=8192`와 `ve_register_file_size=2048`의 관계는 단위 확인이 필요하다.
64×512KiB는 PE당 32MiB다. slice의 주소 간격 4MiB는 실제 SRAM 용량이 아니다.

### 2.2 물리·논리 Slice 식별

식별 레지스터 주소는 `0x0e000000 + physical_index*0x10000`이고 폭은 1 byte다.
식별 자료는 65개 물리 위치, 논리 ID 0..63, 제외 표식 `40h` 하나를 포함한다(H).

CMP-001: mapper는 물리 위치와 논리 ID를 분리해야 한다.
제외 위치의 제조·수리 목적과 모든 장치에서의 배치는 U다.

<a id="section-3"></a>

## 3. Main Register Image

### 3.1 구성 요소

MainRegisterMap의 kernel 설정 image는 `528h`(1320) byte다.
표 2의 offset은 Main-relative이며 PCI MMIO offset이 아니다.

| Offset | 요소 | 기능 |
| --- | --- | --- |
| `000h` | Fetch | 주소, 반복, packet, 입력 변환 |
| `080h` | Main route | 주요 연산 경로 |
| `084h` | Channel configuration | 경로 채널 |
| `088h` | DPE | RF, MAC, accumulator |
| `0f8h` | Transpose | 전치 관련 설정 |
| `100h` | Commit | 출력, 변환, 반복, bitmap |
| `160h` | Vector route | 벡터 연결 |
| `1c8h` | Vector reduce | 축약 |
| `230h` | Vector arithmetic | Logic, FXP, FP, Clip 등 |

Arithmetic-relative `110h`는 Main-relative `340h`다.
Main-relative Reduce `1c8h`와 Arithmetic-relative Clip `1c8h`를 혼동해서는 안 된다.

CMP-002: encoder는 활성 유닛과 함께 inactive unit, route, Fetch, Commit의
호환되는 설정을 제공해야 한다. inactive template는 silicon reset 값과 별개다.
모든 byte를 0으로 채운 image의 유효성은 일반적으로 정의되지 않는다.

### 3.2 실행 Mask

Main image의 구성으로부터 추출하는 mask 규칙은 표 3과 같다(B).

| 조건 | OR mask |
| --- | ---: |
| Fetch limit 8개가 모두 비영 | `03h` |
| DPE limit 8개가 모두 비영 | `04h` |
| Vector route mode 비영 | `08h` |
| Main `0fah` 비영 | `10h` |
| Commit limit 8개가 모두 비영 | `20h` |

vector route mode 0..5가 해당 helper의 정의역이며 6 이상은 오류다.
mask 계산은 유닛 간 형상·데이터량·route 호환성을 판정하지 않는다.

<a id="section-4"></a>

## 4. Fetch 및 Commit

### 4.1 주소 표현

| 구성 | 내부 Offset | 표현 | 필드 |
| --- | --- | --- | --- |
| Fetch | `18h` | u32 | base |
| Fetch | `1ch` | u8 | access size |
| Fetch | `20h` | u16[8] | limits |
| Fetch | `30h` | i32[8] | strides |
| Fetch | `50h` | u32 | flit count |
| Fetch | `54h` | u16 | words per packet |
| Commit | `08h` | u32 | base |
| Commit | `0ch`, `0dh` | u8, u8 | input size, output size |
| Commit | `10h` | u16[8] | limits |
| Commit | `20h` | i32[8] | strides |

base는 lowering된 지역 offset이다. host pointer가 아니다.
배열은 hardware dimension 순서다. `TensorAddressing`은 순서 변경이나 shape 추론을
수행하지 않는다. Commit input size와 output size는 형 변환 때문에 다를 수 있다.

### 4.2 전송량

```text
elements_per_flit = (fetch_width_bytes * 8 / element_bits) * channels
flit_count = selected_volume / elements_per_flit
packet_bytes = ceil(packet_elements / 2)                [4-bit]
packet_bytes = packet_elements * (element_bits / 8)     [8/16/32/64-bit]
words_per_packet = packet_bytes / access_width_bytes
```

CMP-003: volume은 정확한 flit 배수여야 한다. packet bytes는 access width의 배수이고
words는 1..65535여야 한다. 해당 encoder의 channels 정의역은 1 또는 2다.
위 수식은 selected volume을 고르는 전체 shape mapper를 정의하지 않는다.

### 4.3 부가 필드

last-dimension 설정에는 pad value, dimension, pad order, rightmost valid-count
축, left-pad size, conversion, left-pad mode 및 zero-point dimensions가 있다.
Fetch mode와 indirect-table word의 필드 표현은 REGISTERS에 수록한다.
모든 conversion·padding·lookup 조합의 data effect는 U다(T05).

<a id="section-5"></a>

## 5. Tensor Memory Placement

### 5.1 직접 전송

내부 Tensor DMA descriptor는 256 byte다. SRAM 기준 주소는 `0x10000000`,
slice 간 주소 간격은 `400000h`다. limits·strides는 broadcast와 slice별 분배를 표현한다.

표 5는 32-byte SRAM 이동의 limit=1 조건에 대한 데이터다.

| Source stride 0 | Destination stride 0 | 조건별 결과 |
| ---: | ---: | --- |
| 0 | 0 | polling budget 소진 |
| 32 | 0 | queue completion |
| 0 | 32 | polling budget 소진 |
| 32 | 32 | queue completion; 별도 왕복 byte 일치 자료 존재 |

CMP-004: 정의된 직접 kernel은 양쪽 첫 축 stride를 32로 설정해야 한다.
limit=1을 이유로 stride를 생략해서는 안 된다. zero stride의 보편적 의미는 U다.

### 5.2 간접 주소

address-entry 자료의 대응식은 다음과 같다(H).

```text
address(i) = base + i * stride + indirect_indices[i]
```

index 단위는 이 계약에서 byte다. metadata opcode 1은 source, 2는 destination
indirection이다. list-entry는 별도 표현이다. list table을 참조하도록 추가되는 조건은
U이며, address-entry 식을 list-entry의 동작으로 확장하지 않는다(T02).

<a id="section-6"></a>

## 6. DPE BF16 Profile

### 6.1 입출력 계약

profile DPE-BF16-8x16은 BF16 input 16개 및 BF16 weight 8×16을 받아 FP32 output
8개를 생성한다. profile 형상은 전체 DPE의 최대 형상을 뜻하지 않는다.

| Main offset | 값 | 의미 |
| --- | --- | --- |
| `01ch` | 32 | Fetch width |
| `080h` | 9 | Fetch→DPE→Commit |
| `088h`, `08ch` | 0, 0 | RF/accumulator indexer base |
| `090h` | `02 01 08 01 01 01 00 03` | feed·transpose·dimension·BF16 |
| `0a0h` | u16[8], 모두 1 | DPE limits |
| `0b0h` | i32 `[16,0,0,0,0,0,0,0]` | RF stride |
| `0d0h` | 16 byte 0 | accumulator stride |
| `0e0h` | `10010001h` | accumulator control |
| `0e4h` | 0 | accumulator 초기값 |
| `0e8h` | `00 04 04 08 00 00 00 00` | MAC·depth·type·row |
| `0f0h` | `03 04 00 00` | RF type·read size·mode·cache |
| `100h` | 0 | FP32 Commit |
| `108h` | `1000h` | local output base |
| `10ch` | `20 20` | input/output width 32 |
| `140h` | 32 byte `ff` | Commit bitmap |

accumulator control은 limit `15:0`, columns `21:16`, reset `24`, major `28`을 가진다.

### 6.2 가중치 배치

물리 BF16 slot p의 논리 열은 `p/2 + 8*(p%2)`다.

```text
논리 순서: w0 w1 w2 ... w15
저장 순서: w0 w8 w1 w9 w2 w10 ... w7 w15
```

row r의 weight는 논리 slice `2*r`에 대응한다. `dot::pack_weights`는 even slice에
`(slice/2)%8` row를 반복하고 odd slice에 0을 기록한다. 전체 staging은 2048 byte다.
입력과 가중치 1..16의 올바른 제곱합은 1496이다. 순차 패킹은 같은 fixture에서
1356을 만들어 이 profile과 호환되지 않는다.

### 6.3 RF 적재 및 실행

TRF load operand는 `0000000020000020h`, `0000010106040809h`,
`0001000180020000h`다. field는 Fetch base/length, BF16 형상,
row base/count·MAC rows·period를 포함한다.

| 단계 | 명령 처리 | 자원 해제 조건 |
| --- | --- | --- |
| 1 | 출력 초기화 DMA | DMA WAIT |
| 2 | 32-byte input broadcast | DMA WAIT |
| 3 | slice별 weight DMA | DMA WAIT |
| 4 | TRF 및 SFR load | load 계약 충족 |
| 5 | EXEC `20000027h` | WAIT_TU `22000000h` |
| 6 | 출력 SRAM→HBM | DMA WAIT와 readback |

CMP-005: 완료 의존성이 충족되기 전에 입력·가중치·출력 region을 재사용해서는 안 된다.

<a id="section-7"></a>

## 7. Vector Units

### 7.1 이름 공간

내부 unit 이름에는 Branch, LogicAnd/Or/Xor/Lshift/Rshift, FxpAdd/Lshift/Mul/Rshift,
FpFma/Fpu/Exp/Mul0/Mul1, ReduceFpDiv, ClipAdd/Max/Min, SplitLayer,
GReduceMul/Add/Max/Min, ReduceAccTree, WriteCache, FxpToFp, FpToFxp,
Filter, WriteVrf, ConcatLayer가 있다. 내부 enum tag는 TUC opcode와 별개다.

### 7.2 정수 Mode

| Unit | Arithmetic offset | Mode |
| --- | --- | --- |
| Logic AND / OR / XOR | `028h` / `040h` / `058h` | 1 |
| Logic LShift | `070h` | 1 |
| Logic RShift | `088h` | logical 1, arithmetic 2 |
| FXP Add | `0a8h` | wrap add 1, sat add 2, wrap sub 3, sat sub 4 |
| FXP LShift | `0c0h` | saturating 1, wrapping 2 |
| FXP Mul | `0d8h` | Q31 1, wrapping integer 2 |
| FXP RShift | `0f0h` | rounded 1, arithmetic 2, logical 3 |
| Clip Add | `1d0h` | wrapping i32 1, saturating i32 2, FP32 3 |
| Clip Max / Min | `1e8h` / `200h` | signed i32 1, FP32 3 |

operation word는 `f0000100h | mode`, immediate는 다음 4 byte다.
word task의 lane 수는 8이고 shift 입력은 0..31이다. mode의 이름·표현만으로
모든 입력의 동작을 확정하지 않는다. AbsMin/AbsMax와 shift 31의 수치 충돌은
OPERATIONS의 입력·출력 표와 T08에서 정의한다.

### 7.3 FP32 Mode

| Unit | Arithmetic offset | Main offset |
| --- | --- | --- |
| FP sources | `108h` | `338h` |
| FMA | `110h` | `340h` |
| FPU | `130h` | `360h` |
| Exp | `148h` | `378h` |
| Multiply 0 | `150h` | `380h` |
| Multiply 1 | `168h` | `398h` |

source route는 `2:0`, `6:4`, `10:8`, `14:12`, `18:16`, `22:20`의 3-bit 필드다.
1..5는 유닛, 6은 cluster input이다. 단일 유닛 profile은 입력 source를 6으로
두고 cluster I/O가 해당 유닛 결과를 선택한다. 비활성 유닛은 Hang을 사용한다.

| 연산 | 유닛 / mode | x=0.5 예 |
| --- | --- | --- |
| x+2 / x−2 | FMA 1 / 2 | 2.5 / −1.5 |
| x×2 | Mul 1 | 1.0 |
| x/2 / sqrt(x) | FPU 1 / 2 | 0.25 / 0.70710677 |
| exp(x) / exp(−x) | Exp 1 / 2 | 1.6487212 / 0.60653067 |
| tanh / sigmoid / erf | FPU 5 / 6 / 7 | 0.46211714 / 0.6224593 / 0.5204998 |
| ln / sin / cos | FPU 8 / 9 / 10 | −0.6931471 / 0.47942555 / 0.87758255 |

CMP-006: software enum을 hardware mode로 변환해야 한다. FPU 변환표는 코드 3을
건너뛰므로 enum discriminant를 직접 기록해서는 안 된다.
FP profile의 main route는 10, vector route는 `1005h`, EXEC mask는 `2bh`다.
NaN·signed zero·subnormal·모든 rounding 조합은 U다(T09).

<a id="section-8"></a>

## 8. Reduction

| 필드 | 코드 |
| --- | --- |
| Data path | Snoop 0, Blocking 1 |
| Accumulation | Nop 0, WithReset 1, WithoutReset 2, ReadRow 3, ReadBroadcast 4 |
| Rounding | Away 0, NearestEven 1, KeepSticky 2 |
| Row operation | IntAdd 0, IntMax 1, IntMin 2, FloatAdd 3, FloatMax 4, FloatMin 5 |

row_count와 depth는 2-bit raw code다. 실제 개수로의 변환은 U다.
intra-slice API는 Way4 standalone, Chip/Cluster/Slice 유지, Time/Packet 축약,
broadcast 없음이다(S). inter-slice API는 Way8, Chip/Cluster/Packet 유지,
Slice/Time 축약·허용 broadcast, 새 VE state 및 tag 0이다(S).

CMP-007: 포화 정수 또는 FP32의 재결합에는 별도의 수치 계약이 필요하다.

```text
sat_i32: (MAX + 1) + (-1) = MAX-1; MAX + (1 + (-1)) = MAX
FP32: (16777216 + 1) + (-16777216) = 0
      16777216 + (1 + (-16777216)) = 1
```

예제는 재결합의 반례다. hardware reduction tree 전체의 구조를 정의하지 않는다.

<a id="section-9"></a>

## 9. Composite Graphs

`compute::Program`은 값마다 겹치지 않는 32-byte DRAM slot을 사용한다.
동적 RHS의 ARM load는 수치 계산이 아닌 bit 전달이다. reverse-mode 미분, SGD,
radix-2 FFT/IFFT, CSR matvec, SiLU/GELU/Mish와 stable softmax는 기본 연산의 조합이다.
전용 FFT·CSR·학습 opcode를 의미하지 않는다. min/max 역미분 요청은 오류다.

Dense lowering은 8×16 BF16 tile, FP32 bias·partial sum, BF16 hidden conversion,
ReLU, task chunk와 zero-weight tile 생략을 사용한다. intermediate는 device DRAM에
남는다. streaming은 code/weight staging 용량으로 작업을 분할한다.

Qwen3 decoder 구성에는 KV cache, RoPE, stable attention, SiLU MLP 및 vocabulary
projection이 포함된다. checkpoint·shape·dtype 지원은 모델별 계약이다.
합성 모델의 정확도를 임의의 대형 checkpoint·quantization 지원으로 일반화하지 않는다.

<a id="section-10"></a>

## 10. 오류 및 적합성

| 조건 | encoder/runtime 의무 |
| --- | --- |
| 필드 폭 초과 | encode 오류 반환 |
| 불명확한 route·mode | 알려진 연산으로 치환 금지 |
| 주소 범위·형상 불일치 | 장치 제출 전 거부 |
| 비동등한 reduction 재배치 | 명시된 수치 허용 조건 없이 수행 금지 |
| VM model 밖 명령 | 모델 미지원으로 처리 |
| queue completion만 존재 | 수치 결과 적합 판정 금지 |

구현 위치는 [EVIDENCE](EVIDENCE.md)의 source inventory를 따른다.
미정의 precision·reduction·sparse·multi-PE 및 모델 계약은 [TODO](TODO.md)의
작업별 인수 조건을 충족해야 한다.
