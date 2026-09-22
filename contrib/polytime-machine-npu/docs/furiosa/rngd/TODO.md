# RNGD Unspecified Contracts and Implementation Requirements

**목차**

- [1. 인수인계 규칙](#section-1)
- [2. 공통 작업 산출물](#section-2)
- [3. 의존성 목록](#section-3)
- [4. 작업 정의](#section-4)
- [5. 자료 충돌의 해결 순서](#section-5)
- [6. 전체 인수 조건](#section-6)
- [7. 모델별 형식 식별 입력](#section-7)
- [8. 성능 비교 입력 계약](#section-8)


<a id="section-1"></a>

## 1. 인수인계 규칙

이 문서는 미정 의미와 구현 과제를 정의한다. 각 항목은 입력 자료, 코드 진입점,
해결해야 할 계약, 작업 및 인수 조건으로 구성한다. 파일 존재나 이름만으로 구현 적합성을 판정하지 않는다.

구현 root는 `src/arch/furiosa/rngd/`, 근거 root는 `tests/reference/`, 도구 root는
저장소의 `hack/polytime/furiosa-npu/`다. 표의 파일 이름은 이 root를 기준으로 한다.
각 입력의 식별값과 전체 파일 경로는 [EVIDENCE.md](EVIDENCE.md)를 따른다.
임시 디렉토리나 개인 환경을 필수 입력으로 삼지 않는다.

<a id="section-2"></a>

## 2. 공통 작업 산출물

각 항목은 다음 산출물을 제공해야 한다.

1. 명령·field·mode의 입력 정의역과 주소 단위.
2. 읽는 자원, 쓰는 자원, 데이터·상태 변화와 ordering.
3. 정상 완료, 오류, 취소·복구의 구별.
4. exact byte 또는 수치 예제와 독립적인 기대 결과.
5. encoder·lowering·scheduler·VM의 대응 구현 위치.
6. 원본 hash·source 위치·fixture의 근거 대응.
7. 미정 영역과 전체 적합성 판정 사이의 일관된 연결.

검증 설계는 통합 실행의 최종 판정을 유지해야 한다. 문서의 작업 목록은 별도
소규모 probe 실행이나 재실행의 허가를 추가하지 않는다. 장치·채널·memory 소유권과
실행 제한은 해당 작업의 명시된 제약을 따른다.

의존성은 공유되는 의미·자원 계약을 뜻한다. 상호 참조하는 항목은 동일 상태 기계와
수치 계약을 공동으로 설계하며, 표를 단순한 직렬 실행 순서로 해석하지 않는다.

<a id="section-3"></a>

## 3. 의존성 목록

| ID | 과제 | 의존성 |
| --- | --- | --- |
| T01 | [전체 TUC 의미와 opcode 분류](#t01) | T16 |
| T02 | [Tensor DMA indirect 주소와 list-entry](#t02) | T01, T03 |
| T03 | [독립 PCIe transport와 reset/recovery](#t03) | T01, T17 |
| T04 | [TRF·VRF 전체 read/write/cache mode](#t04) | T01, T05 |
| T05 | [Fetch conversion·padding·table lookup](#t05) | T01, T04, T09 |
| T06 | [DPE 정밀도와 contraction 형상](#t06) | T04, T05, T07, T09 |
| T07 | [Temporal·spatial reduction과 accumulator](#t07) | T04, T06, T08 |
| T08 | [Vector route·predicate·indexer와 수치 충돌](#t08) | T01, T04, T07, T09 |
| T09 | [FP special values와 conversion 수치 규칙](#t09) | T06, T08 |
| T10 | [하드웨어 sparse·gather/scatter](#t10) | T02, T05, T07 |
| T11 | [학습 미분과 parameter update](#t11) | T07, T08, T09, T17 |
| T12 | [FFT/IFFT의 일반 형상·정밀도](#t12) | T08, T09, T17 |
| T13 | [Multi-PE·multi-card 실행](#t13) | T03, T07, T17 |
| T14 | [모델 architecture·checkpoint 전체 계약](#t14) | T05–T09, T13, T17, T18 |
| T15 | [공개 성능 조건과 실제 측정](#t15) | T06, T13, T14, T19 |
| T16 | [Semantic ledger와 적합성 판정 정합성](#t16) | T01–T15의 계약 정의 |
| T17 | [Firmware scheduler·completion·자원 수명](#t17) | T01, T02, T03 |
| T18 | [VM 범위와 통합 실행 체계](#t18) | T01–T17의 기대 결과 정의 |
| T19 | [독립 compiler·optimizer의 일반 lowering](#t19) | T04–T09, T13, T17 |
| T20 | [아키텍처 확장·문서와 구현 대응](#t20) | T16, T19 |

<a id="section-4"></a>

## 4. 작업 정의

<a id="t01"></a>

### T01. 전체 TUC 의미와 opcode 분류

**명세 연결:** ENCODINGS §2–3; BASE의 근거 분류.

**구현 진입점:** `instruction.rs, opcode.rs, operand.rs`.

**근거 입력:** [rngd-instruction-semantics.json](../../../tests/reference/rngd-instruction-semantics.json), [rngd-opcode-universe.json](../../../tests/reference/rngd-opcode-universe.json), [rngd-instruction-set.json](../../../tests/reference/rngd-instruction-set.json).

**계약과 결손:** 7-bit 공간, 고정 serializer의 word 형식, 제한된 operand stimulus의 retirement 자료가 있다. opcode 3/6/9/20은 이름이 미정이다. 4/19/21/27/28/32/33의 data-effect 계약과 opcode별 전체 정의역은 불완전하다.

**필수 작업:** 각 opcode의 legal operand, SFR·memory precondition, register read/write, memory side effect, ordering, completion, fault를 하나의 semantic record로 정의한다. timeout 값을 Reserved로 분류한 규칙을 제거한다. source/header/serializer 이름과 silicon generation 대응을 분리한다. decode/re-encode의 canonical 제한과 silicon 수용 범위를 구별한다.

**인수 조건:** 128값 각각에 근거가 있는 유효/예약/세대별 분류 또는 명시적인 미정이 존재한다. 전체 완료 판정에는 모든 유효 명령의 data effect 및 오류 계약이 필요하다. 네 stimulus의 retirement를 전 정의역 검증으로 사용하는 판정은 거부한다.

**의존성:** T16.

<a id="t02"></a>

### T02. Tensor DMA indirect 주소와 list-entry

**명세 연결:** CONTROL §8; COMPUTING §5.

**구현 진입점:** `tuc.rs, task.rs`.

**근거 입력:** [rngd-indirect-dma.json](../../../tests/reference/rngd-indirect-dma.json), [rngd-sram-dma-task.json](../../../tests/reference/rngd-sram-dma-task.json), [rngd-runtime-analysis.json](../../../tests/reference/rngd-runtime-analysis.json).

**계약과 결손:** Address-entry fixture는 base+i*stride+index의 byte 가산 모델과 대응한다. metadata opcode 1/2, dimension bits 2:0, entry-kind bit 8, i32 index 32개의 표현이 있다. ListAddress 후보의 추가 참조 조건은 미정이다.

**필수 작업:** list 활성화 field를 descriptor consumer와 producer 양쪽에서 추적한다. list element 폭·단위·정렬·범위, dimension 적용, signed index, 반복 횟수, overlap, out-of-range, source/destination 조합을 명시한다. address-entry와 list-entry를 별도 typed 계약으로 분리한다.

**인수 조건:** 두 방향의 address 및 list mode마다 비연속 패턴, 경계 주소, 오류 조건의 기대 byte 결과를 규정한다. source와 destination의 전체 readback, completion, memory guard가 대응해야 한다. list 후보가 선형 결과를 냈다는 사실만으로 list 지원을 선언하지 않는다.

**의존성:** T01, T03.

<a id="t03"></a>

### T03. 독립 PCIe transport와 reset/recovery

**명세 연결:** CONTROL §10–11.

**구현 진입점:** `pcie.rs, pcie_mapping.rs, transport.rs, runtime.rs`.

**근거 입력:** [rngd-control-source.json](../../../tests/reference/rngd-control-source.json), [rngd-runtime-native.json](../../../tests/reference/rngd-runtime-native.json).

**계약과 결손:** PLDA register plan, SG descriptor, W1C mask, PF/VF offset, 47-bit DMA 계약이 있다. 완전한 address-translation 초기화, IOMMU·pinning 수명, IRQ 서비스 및 quiescence 증명은 미정이다.

**필수 작업:** PCI enable부터 BAR mapping, DMA map, 채널 할당, IRQ 등록, start, completion, stop, unmap까지 소유권 상태 기계를 구현한다. PF/VF와 관리 MSI-X source를 분리한다. reset·timeout·partial transfer·AER/장치 오류마다 buffer 접근 종료와 복구 조건을 명시한다. kernel-mediated 전송과 직접 MMIO 경로를 분리한다.

**인수 조건:** 실제 BAR 경로에서 양방향·SG·P2P의 지원 조합을 명시하고 byte 일치와 error/status를 판정한다. 실패·취소·reset 뒤 DMA 접근 중인 buffer의 해제가 없어야 한다. vector 할당과 handler 실행, START clear와 quiescence를 별도로 증명한다.

**의존성:** T01, T17.

<a id="t04"></a>

### T04. TRF·VRF 전체 read/write/cache mode

**명세 연결:** COMPUTING §6; REGISTERS §2.

**구현 진입점:** `register_file.rs, operand.rs, vector.rs`.

**근거 입력:** [rngd-packed-fields.json](../../../tests/reference/rngd-packed-fields.json), [rngd-register-file.json](../../../tests/reference/rngd-register-file.json), [rngd-lowering-contracts.json](../../../tests/reference/rngd-lowering-contracts.json).

**계약과 결손:** BF16 TRF 적재와 packed row·period·valid-flit 필드가 있다. arbitrary TRF/VRF geometry와 branch/write/cache 전체 mode는 미정이다.

**필수 작업:** row count/base, MAC row, period, valid flit, read size, type conversion 및 cache 선택의 조합 제약을 복원한다. software 파라미터 단위와 물리 capacity를 구별한다. indexer와 bank mapping에 따라 데이터 패킹을 정의한다.

**인수 조건:** 각 mode에 pattern-preserving write/read 예제와 경계·overflow·정렬 오류 조건이 있어야 한다. 특정 BF16 load의 성공을 모든 RF mode의 근거로 사용하는 것을 금지한다.

**의존성:** T01, T05.

<a id="t05"></a>

### T05. Fetch conversion·padding·table lookup

**명세 연결:** COMPUTING §4.

**구현 진입점:** `fetch.rs, addressing.rs, operand.rs`.

**근거 입력:** [rngd-fetch-mode.json](../../../tests/reference/rngd-fetch-mode.json), [rngd-field-catalog.json](../../../tests/reference/rngd-field-catalog.json), [rngd-packed-fields.json](../../../tests/reference/rngd-packed-fields.json), [rngd-direct-network.json](../../../tests/reference/rngd-direct-network.json).

**계약과 결손:** 직접 Fetch 경로, 명명된 conversion code, last-dimension 및 indirect-table 필드 표현이 있다. 모든 dtype·padding·zero-point·lookup 조합의 의미는 미정이다.

**필수 작업:** conversion별 input/output width, sign, scale, zero point, rounding, packing, lookup index 단위와 table 범위를 명시한다. direct와 indirect route의 채널·packet·flit 수 보존 조건을 정리한다. illegal combination을 제출 전에 거부한다.

**인수 조건:** 변환별 전체 비트 경계와 비정렬·padding·table 범위의 기대 출력 및 오류를 정의한다. shape mapper가 생성한 전송량과 Commit 수신량이 일치해야 한다.

**의존성:** T01, T04, T09.

<a id="t06"></a>

### T06. DPE 정밀도와 contraction 형상

**명세 연결:** COMPUTING §6.

**구현 진입점:** `dot.rs, register_file.rs, operand.rs, tensor.rs`.

**근거 입력:** [rngd-neural-native.json](../../../tests/reference/rngd-neural-native.json), [rngd-packed-fields.json](../../../tests/reference/rngd-packed-fields.json), [rngd-lowering-contracts.json](../../../tests/reference/rngd-lowering-contracts.json).

**계약과 결손:** BF16 8×16 profile, weight permutation, even-slice 행 대응이 정의되어 있다. FP8/INT8/INT4 전체 format 및 arbitrary tile·accumulator 조합은 미정이다.

**필수 작업:** FP8 format 종류, integer sign·scale·zero point, accumulator 폭, saturation, reduction depth와 transpose를 분리한다. 각 dtype의 TRF packing과 출력 conversion을 정의한다. 큰 행렬 타일 분할의 tail padding과 partial-sum 수치 계약을 구현한다.

**인수 조건:** 각 dtype/형상 조합에 reference 수식, packed bytes, full output, overflow·rounding·tail 조건이 대응해야 한다. raw mode code의 존재만으로 dtype 지원을 표시하지 않는다.

**의존성:** T04, T05, T07, T09.

<a id="t07"></a>

### T07. Temporal·spatial reduction과 accumulator

**명세 연결:** COMPUTING §8.

**구현 진입점:** `operand.rs, commit.rs, arithmetic.rs, vector.rs`.

**근거 입력:** [rngd-accumulator-candidates-native.json](../../../tests/reference/rngd-accumulator-candidates-native.json), [rngd-vector-semantics.json](../../../tests/reference/rngd-vector-semantics.json), [rngd-packed-fields.json](../../../tests/reference/rngd-packed-fields.json).

**계약과 결손:** reduction mode와 identity, intra/inter shape 규칙이 있다. raw row/depth code의 cardinality, 정확한 reduction tree 및 모든 reset/read/broadcast 상태 전이는 미정이다.

**필수 작업:** row/depth code를 물리 자원과 연결한다. accumulator reset·reuse·readout·broadcast의 precondition을 정의한다. Time/Packet/Slice 축의 reduction 순서, tag와 dependency를 유지하는 lowering을 구현한다.

**인수 조건:** 모든 mode에 입력 accumulator 상태와 기대 출력 상태가 정의되어야 한다. 포화 정수 및 FP32의 재결합 반례를 보존하며 지정된 tree와 일치해야 한다.

**의존성:** T04, T06, T08.

<a id="t08"></a>

### T08. Vector route·predicate·indexer와 수치 충돌

**명세 연결:** COMPUTING §7; OPERATIONS §3.

**구현 진입점:** `vector.rs, arithmetic.rs, word.rs, float.rs, operand.rs`.

**근거 입력:** [rngd-vector-semantics.json](../../../tests/reference/rngd-vector-semantics.json), [rngd-vector-units-native.json](../../../tests/reference/rngd-vector-units-native.json), [rngd-word-native.json](../../../tests/reference/rngd-word-native.json).

**계약과 결손:** Logic/FXP/FP/Clip의 부분 경로와 predicate field가 있다. AbsMin/AbsMax i32/f32의 소스 의미와 candidate mode 결과가 불일치한다. LeftShiftSat(1,31)의 공개 i32 수식은 -2147483648, 장치 자료는 2147483647이다.

**필수 작업:** predicate truth table, execution ID/mask, lane/branch indexer, operand source·constant·cache 선택을 명령별로 연결한다. AbsMin/AbsMax의 sign 보존 규칙과 candidate mode를 분리한다. widened saturation과 Q31/rounded shift의 정의역을 명시한다.

**인수 조건:** 60개 공개 operation마다 직접 mode 또는 근거가 있는 lowering을 제공하고 입력·출력·predicate effect를 명시한다. 서로 다른 의미를 이름만 같다는 이유로 묶지 않는다.

**의존성:** T01, T04, T07, T09.

<a id="t09"></a>

### T09. FP special values와 conversion 수치 규칙

**명세 연결:** COMPUTING §7.3.

**구현 진입점:** `float.rs, activation.rs, commit.rs, compute.rs`.

**근거 입력:** [rngd-float-fields.json](../../../tests/reference/rngd-float-fields.json), [rngd-activation-vm.json](../../../tests/reference/rngd-activation-vm.json), [rngd-vector-units-native.json](../../../tests/reference/rngd-vector-units-native.json).

**계약과 결손:** finite 산술·비선형 예와 BF16 변환의 제한된 경계 자료가 있다. NaN payload, signaling NaN, ±0 선택, infinity, subnormal, rounding 전체 domain은 미정이다.

**필수 작업:** 연산별 정확도 지표, 예외값 처리, FMA의 융합·rounding 지점, min/max tie, conversion overflow/underflow를 정의한다. VM과 CPU reference의 언어별 차이를 분리한다. unsupported special-value mode를 오류 또는 명시된 제한으로 표현한다.

**인수 조건:** bit-exact 대상과 tolerance 대상을 분리하고 허용오차 근거를 명시한다. special-value truth table 및 canonical payload 정책이 H/V와 일치해야 한다.

**의존성:** T06, T08.

<a id="t10"></a>

### T10. 하드웨어 sparse·gather/scatter

**명세 연결:** COMPUTING §5.2, §9.

**구현 진입점:** `addressing.rs, tuc.rs, compute.rs`.

**근거 입력:** [rngd-indirect-dma.json](../../../tests/reference/rngd-indirect-dma.json), [rngd-virtual-model.json](../../../tests/reference/rngd-virtual-model.json).

**계약과 결손:** CSR의 스칼라 그래프 조합은 정의되어 있다. 전용 sparse 실행, table/gather/scatter 하드웨어 의미는 별도 미정 계약이다.

**필수 작업:** CSR/다른 sparse format의 index 단위·row bound·중복 index·empty row와 hardware indirection을 연결한다. software-expanded schedule과 실제 sparse 기능을 구분한다. gather/scatter 충돌·쓰기 순서를 명시한다.

**인수 조건:** 비정렬 index, 중복 destination, empty row, tail과 범위 오류에 대한 출력·부작용이 명확해야 한다. dense 또는 scalar 대체 실행을 hardware sparse 증거로 사용하지 않는다.

**의존성:** T02, T05, T07.

<a id="t11"></a>

### T11. 학습 미분과 parameter update

**명세 연결:** COMPUTING §9.

**구현 진입점:** `compute.rs, model.rs, runtime.rs`.

**근거 입력:** [rngd-virtual-model.json](../../../tests/reference/rngd-virtual-model.json), [rngd-compute-vm.json](../../../tests/reference/rngd-compute-vm.json).

**계약과 결손:** 기본 그래프의 reverse-mode와 SGD가 있다. 모든 연산의 gradient, unsupported derivative, 큰 parameter 상태·정밀도 정책은 미정 또는 불완전하다.

**필수 작업:** 지원 연산별 derivative와 nondifferentiable 지점을 정의한다. gradient accumulation 순서, weight update atomicity, parameter alias, clipping, dtype 변환을 계약화한다. training 모듈 이름의 존재와 동작 구현을 구분한다.

**인수 조건:** 연결된 forward/backward/update workload에서 loss·gradient·parameter 전체를 독립 reference와 비교할 수 있어야 한다. device-resident 상태가 chunk 사이에서 유지되어야 한다.

**의존성:** T07, T08, T09, T17.

<a id="t12"></a>

### T12. FFT/IFFT의 일반 형상·정밀도

**명세 연결:** COMPUTING §9.

**구현 진입점:** `compute.rs, runtime.rs`.

**근거 입력:** [rngd-compute-vm.json](../../../tests/reference/rngd-compute-vm.json), [rngd-virtual-model.json](../../../tests/reference/rngd-virtual-model.json).

**계약과 결손:** radix-2 butterfly 합성과 제한된 길이의 자료가 있다. arbitrary transform 길이, 대규모 scheduling 및 전용 FFT hardware 계약은 없다.

**필수 작업:** 지원 길이·복소 배치·normalization·twiddle 정밀도를 명시한다. radix-2 외 입력을 거부하거나 수학적으로 정의된 lowering을 제공한다. stage 간 buffer alias와 chunk dependency를 모델링한다.

**인수 조건:** forward/inverse, impulse, 복소 sinusoid, 큰 동적 범위 및 tail 조건의 reference와 일치해야 한다. 기본 NPU 산술의 합성을 전용 FFT opcode로 기술하지 않는다.

**의존성:** T08, T09, T17.

<a id="t13"></a>

### T13. Multi-PE·multi-card 실행

**명세 연결:** CONTROL §5–7; COMPUTING §2.

**구현 진입점:** `image.rs, queue.rs, transport.rs, runtime.rs`.

**근거 입력:** [rngd-runtime-analysis.json](../../../tests/reference/rngd-runtime-analysis.json), [rngd-network-native.json](../../../tests/reference/rngd-network-native.json).

**계약과 결손:** image topology와 cluster ring 표현, timestamp dependency 구조가 있다. 여러 PE·카드의 완전한 placement·synchronization·수치 실행은 별도 과제다.

**필수 작업:** 논리 chip/rank/cluster/PE mapping, HBM/SRAM 분할, P2P·interconnect, collective reduction, failure propagation을 명시한다. timestamp store와 max 의미를 보존하는 dependency scheduler를 구현한다.

**인수 조건:** 서로 다른 PE/card에 실제 계산을 분산하고 합성 결과·memory isolation·deadlock-free completion을 증명해야 한다. 여러 column이 있는 container만으로 완료 처리하지 않는다.

**의존성:** T03, T07, T17.

<a id="t14"></a>

### T14. 모델 architecture·checkpoint 전체 계약

**명세 연결:** COMPUTING §9.

**구현 진입점:** `model.rs, tensor.rs, runtime.rs; examples/rngd-qwen.rs`.

**근거 입력:** [rngd-model-fixtures.json](../../../tests/reference/rngd-model-fixtures.json), [ollama-catalog.json](../../../tests/reference/ollama-catalog.json), [complete-acceptance-run-1/](../../../tests/reference/complete-acceptance-run-1/).

**계약과 결손:** BF16 dense decoder 계열과 sharded safetensors 경로가 있다. catalog의 전체 architecture, quantization, multimodal·MoE 및 checkpoint encoding은 같은 지원 범위가 아니다. Mistral reference에는 tokenizer dependency 오류 자료가 있다.

**필수 작업:** catalog 각 항목을 architecture, dtype, tokenizer, RoPE, attention, KV cache, weight ties, expert routing 및 비텍스트 입력 요구로 분류한다. 동등한 synthetic fixture의 조건을 정의한다. Mistral reference loader와 dependency 조합을 고정한다.

**인수 조건:** catalog 각 항목에 실행 가능한 fixture, input contract, full logits 또는 해당 출력, independent reference가 있어야 한다. 모델 이름 alias만으로 다른 architecture의 통과를 재사용하지 않는다.

**의존성:** T05–T09, T13, T17, T18.

<a id="t15"></a>

### T15. 공개 성능 조건과 실제 측정

**명세 연결:** COMPUTING §9.

**구현 진입점:** `runtime.rs; examples/rngd-qwen.rs`.

**근거 입력:** [rngd-published-performance.json](../../../tests/reference/rngd-published-performance.json), [rngd-qwen-native.json](../../../tests/reference/rngd-qwen-native.json).

**계약과 결손:** 공개 성능 자료의 모델·정밀도·카드 수·입출력 조건과 보수적 kernel 경로가 있다. 조건을 맞춘 성능 재현은 별도 과제다.

**필수 작업:** 최소 한 공개 모델의 checkpoint, quantization, card count, prompt/output length, concurrency, batch, latency SLO 및 throughput 분모를 고정한다. kernel fusion·tiling·overlap·memory reuse·multi-PE 배치를 구현한다. 실제 실행 interval과 token 수를 기록하는 측정기를 정의한다.

**인수 조건:** 정확도 통과와 같은 조건의 성능 receipt를 제공한다. 추정치·작은 synthetic fixture·다른 카드 수로 발표 수치를 대체하지 않는다. host/transfer/setup 포함 범위를 명시한다.

**의존성:** T06, T13, T14, T19.

<a id="t16"></a>

### T16. Semantic ledger와 적합성 판정 정합성

**명세 연결:** METHODS §6; ENCODINGS §1.

**구현 진입점:** `hack/polytime/furiosa-npu/assemble-rngd-instruction-contract.py, validate-rngd-end-to-end.py`.

**근거 입력:** [rngd-instruction-semantics.json](../../../tests/reference/rngd-instruction-semantics.json), [rngd-acceptance-requirements.json](../../../tests/reference/rngd-acceptance-requirements.json).

**계약과 결손:** 전체 완료 boolean과 미정 data-effect/null evidence가 동일 ledger 안에 공존한다. 일부 requirement는 retirement 또는 additive index fixture를 전체 의미의 근거로 사용한다.

**필수 작업:** 판정을 encoding, retirement, data-effect, numerical-domain, model, performance로 분리한다. 모든 참 값을 명시적 evidence predicate로 유도한다. 문서의 미정 표시와 JSON/runner의 verdict가 일치하도록 한다. 자료를 단순 삭제하거나 요구 범위를 축소해서 false positive를 해결해서는 안 된다.

**인수 조건:** 임의 필수 evidence가 없으면 전체 완료가 false가 되어야 한다. 모든 opcode 값이 목록에 있다는 사실만으로 semantic complete가 true가 되는 경로가 없어야 한다. 원본 결과와 수정된 판정의 provenance를 구별한다.

**의존성:** T01–T15의 계약 정의.

<a id="t17"></a>

### T17. Firmware scheduler·completion·자원 수명

**명세 연결:** CONTROL §6–9.

**구현 진입점:** `control.rs, runtime.rs, task.rs, tuc.rs`.

**근거 입력:** [rngd-runtime-analysis.json](../../../tests/reference/rngd-runtime-analysis.json), [rngd-batch-unblock.json](../../../tests/reference/rngd-batch-unblock.json), [rngd-completion.json](../../../tests/reference/rngd-completion.json).

**계약과 결손:** core kind 0..5, record layout, pending release 및 ordered dependency publication이 정의되어 있다. encoder만으로 공유 scheduler·handler·복구가 완성되지 않는다.

**필수 작업:** register/descriptor/batch/wait-word reservation을 통합한다. 32/64-bit rollover 차이, DMA ID31 sign extension, timestamp ordering, null pointer, callback 호출 조건을 처리한다. cancellation·timeout에서 firmware가 소유한 자원의 수명을 보존한다.

**인수 조건:** queue wrap, capacity 부족, dependency 지연, out-of-order 요청, DMA error, stop에서 자원 중복 사용·누수가 없어야 한다. dependency enqueue 반환과 실제 completion을 명확히 구분한다.

**의존성:** T01, T02, T03.

<a id="t18"></a>

### T18. VM 범위와 통합 실행 체계

**명세 연결:** README §5; COMPUTING §10.

**구현 진입점:** `hack/polytime/furiosa-npu/validate-rngd-end-to-end.py 및 VM 도구`.

**근거 입력:** [rngd-virtual-model.json](../../../tests/reference/rngd-virtual-model.json), [rngd-linux-vm.json](../../../tests/reference/rngd-linux-vm.json), [rngd-complete-acceptance-run-1.json](../../../tests/reference/rngd-complete-acceptance-run-1.json).

**계약과 결손:** encoding guest 검사, ARM/MMIO device model, 수치 fixture 및 model reference는 서로 다른 판정 계층이다. 전체 LLM·제어·PCIe를 포괄하는 모델은 별도 구현 대상이다.

**필수 작업:** 실제 생성 bytes를 decode하는 VM으로 확장한다. encoder와 같은 오해를 공유하지 않는 독립 의미 reference를 마련한다. 모델별 unsupported instruction을 명확히 거부한다. raw native output을 reference 실패와 무관하게 보존한다.

**인수 조건:** 필수 기능·모델·성능·제어 요건이 하나의 명시된 전체 판정으로 연결되어야 한다. 개별 fixture의 통과 합계나 build 성공을 전체 결과로 사용하지 않는다. 별도 probe 자동 재실행을 포함하지 않는다.

**의존성:** T01–T17의 기대 결과 정의.

<a id="t19"></a>

### T19. 독립 compiler·optimizer의 일반 lowering

**명세 연결:** COMPUTING §3–9; OPERATIONS §5.

**구현 진입점:** `machine.rs, machine_rows.rs, compute.rs, tensor.rs, pipeline.rs`.

**근거 입력:** [rngd-lowering-contracts.json](../../../tests/reference/rngd-lowering-contracts.json), [rngd-polyasm3-vm.json](../../../tests/reference/rngd-polyasm3-vm.json).

**계약과 결손:** 직접 word/SFR/kernel 생성과 제한된 PolyASM scalar record lowering이 있다. arbitrary graph import, dtype·shape legality, 최적 schedule 탐색 및 모든 unit lowering은 별개다.

**필수 작업:** IR에 address space, dtype, layout, reduction order, side effect, resource lifetime을 표현한다. 지원되지 않는 record를 거부한다. private lowering FFI를 독립 구현으로 대체하고 memory planning·tiling·fusion·DMA overlap의 legality 조건을 명시한다. vendor compiler 실행을 사용해서는 안 된다.

**인수 조건:** 모든 최적화는 수치 계약과 ordering을 보존하고 기대된 성능 조건에서 평가되어야 한다. CPU fallback으로 NPU 지원을 가장하지 않는다. 예제마다 직접 생성 bytes를 추적할 수 있어야 한다.

**의존성:** T04–T09, T13, T17.

<a id="t20"></a>

### T20. 아키텍처 확장·문서와 구현 대응

**명세 연결:** README §1–5.

**구현 진입점:** `src/arch/mod.rs, src/arch/furiosa/mod.rs, src/arch/furiosa/warboy.rs, src/arch/furiosa/rngd.rs`.

**근거 입력:** [crate README](../../../README.md), [architecture](../../../src/arch/mod.rs).

**계약과 결손:** RNGD 외 NPU/TPU용 namespace는 확장 지점이다. 다른 장치의 발견·분류는 해당 장치의 수치 실행 계약을 제공하지 않는다.

**필수 작업:** 공통 machine/transport trait와 device-specific image·ISA·addressing을 분리한다. Warboy와 다른 NPU/TPU에 RNGD health·queue·firmware 규칙이 전파되지 않도록 한다. 문서 field/API와 구현의 변경을 대응시킨다.

**인수 조건:** 지원 장치 목록은 실제 구현 및 해당 장치 근거를 가진 항목만 실행 지원으로 표시한다. 알려지지 않은 장치를 RNGD로 선택하는 fallback이 없어야 한다. 문서 링크·bit 범위·주소 단위가 구현과 일치해야 한다.

**의존성:** T16, T19.

<a id="section-5"></a>

## 5. 자료 충돌의 해결 순서

문자열 이름보다 serializer의 bit 생성, summary flag보다 fixture의 data effect,
단일 fixture보다 명시된 domain 계약을 우선한다. 강한 근거가 상충하면 입력의
binary/source identity, device configuration, 주소 공간, 수치 dtype를 분리한다.
상충하는 결과 중 유리한 값만 선택해서 지원을 선언해서는 안 된다.

<a id="section-6"></a>

## 6. 전체 인수 조건

전체 ISA의 의미, 필수 hardware 기능, 직접 compiler/optimizer/runtime/driver,
VM 수치 실행, 모델 catalog 및 공개 성능 조건이 각각의 요구 범위를 충족해야 한다.
부분 구현으로 전체 요구를 재정의하거나 unknown 값을 Reserved로 치환해 범위를
줄이는 것을 금지한다. 문서의 미정 항목과 적합성 ledger의 판정이 일치해야 한다.

<a id="section-7"></a>

## 7. 모델별 형식 식별 입력

다음 표는 registry 자료의 구조 식별값이다. 같은 family 이름은 dtype·checkpoint·수치 실행의 동등성을 보장하지 않는다. 미정 family와 cloud 항목에는 실행 가능한 입력의 확보 또는 동등한 구조 명세가 필요하다.

| 모델 | Family | Model type | Config class | 입력 조건 |
| --- | --- | --- | --- | --- |
| glm-5.3 | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| glm-5.3-flash | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| deepseek-v4-flash | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| qwen3.8-flash-next | qwen4exp | qwen3_moe | Qwen3MoeConfig | registry manifest |
| deepseek-v4.1-flash | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| qwen3.8 | qwen35 | qwen3 | Qwen3Config | registry manifest |
| qwen3.6 | qwen35moe | qwen3_moe | Qwen3MoeConfig | registry manifest |
| ornith-1.5 | qwen35 | qwen3 | Qwen3Config | registry manifest |
| glm-5.1 | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| muse-glimmer | muse-glimmer | llama | LlamaConfig | registry manifest |
| ornith | qwen35 | qwen3 | Qwen3Config | registry manifest |
| nemotron-3.5-lightning | nemotron_h_moe | nemotron_h | NemotronHConfig | registry manifest |
| minimax-m3 | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| nemotron3 | nemotron_h_omni | nemotron_h | NemotronHConfig | registry manifest |
| glm-5.2 | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| granite4.1 | granite | granite | GraniteConfig | registry manifest |
| granite4.2 | granite | granite | GraniteConfig | registry manifest |
| mistral-medium-3.5 | mistral3 | mistral | MistralConfig | registry manifest |
| deepseek-v4-pro | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| kimi-k2.6 | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| kimi-k2.7-code | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| medgemma | gemma3 | gemma3_text | Gemma3TextConfig | registry manifest |
| laguna-s-2.1 | laguna | llama | LlamaConfig | registry manifest |
| kimi-k3 | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| laguna-xs-2.1 | laguna | llama | LlamaConfig | registry manifest |
| lfm2.5 | lfm2moe | lfm2_moe | Lfm2MoeConfig | registry manifest |
| medgemma1.5 | gemma3 | gemma3_text | Gemma3TextConfig | registry manifest |
| nemotron-3-ultra | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| north-mini-code-1.0 | cohere2moe | cohere2 | Cohere2Config | registry manifest |
| minicpm-v4.6 | qwen35 | qwen3 | Qwen3Config | registry manifest |
| minicpm-v4.5 | qwen3 | qwen3 | Qwen3Config | registry manifest |
| laguna-xs.2 | laguna | llama | LlamaConfig | registry manifest |
| granite4.1-guardian | granite | granite | GraniteConfig | registry manifest |
| gemma4 | gemma4 | gemma3_text | Gemma3TextConfig | registry manifest |
| qwen3.5 | qwen35 | qwen3 | Qwen3Config | registry manifest |
| glm-ocr | glmocr | glm4v | Glm4vConfig | registry manifest |
| nemotron-3-super | nemotron_h_moe | nemotron_h | NemotronHConfig | registry manifest |
| minimax-m2.7 | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| qwen3-vl | qwen3vl | qwen3_vl | Qwen3VLConfig | registry manifest |
| translategemma | gemma3 | gemma3_text | Gemma3TextConfig | registry manifest |
| qwen3-embedding | qwen3 | qwen3 | Qwen3Config | registry manifest |
| glm-4.7-flash | glm4moelite | glm4_moe | Glm4MoeConfig | registry manifest |
| lfm2 | lfm2moe | lfm2_moe | Lfm2MoeConfig | registry manifest |
| lfm2.5-thinking | lfm2 | lfm2 | Lfm2Config | registry manifest |
| ministral-3 | mistral3 | mistral | MistralConfig | registry manifest |
| devstral-small-2 | mistral3 | mistral | MistralConfig | registry manifest |
| granite4 | granite | granite | GraniteConfig | registry manifest |
| nomic-embed-text-v2-moe | nomic-bert-moe | bert | BertConfig | registry manifest |
| nemotron-3-nano | nemotron_h_moe | nemotron_h | NemotronHConfig | registry manifest |
| rnj-1 | gemma3 | gemma3_text | Gemma3TextConfig | registry manifest |
| deepseek-ocr | deepseekocr | deepseek_v3 | DeepseekV3Config | registry manifest |
| olmo-3 | olmo3 | olmo3 | Olmo3Config | registry manifest |
| devstral-2 | mistral3 | mistral | MistralConfig | registry manifest |
| olmo-3.1 | olmo3 | olmo3 | Olmo3Config | registry manifest |
| nemotron-cascade-2 | nemotron_h_moe | nemotron_h | NemotronHConfig | registry manifest |
| cogito-2.1 | deepseek2 | deepseek_v3 | DeepseekV3Config | registry manifest |
| functiongemma | gemma3 | gemma3_text | Gemma3TextConfig | registry manifest |
| gpt-oss-safeguard | gptoss | gpt_oss | GptOssConfig | registry manifest |
| mistral-large-3 | 미정 | 미정 | 미정 | cloud 구조 명세 필요 |
| deepseek-r1 | qwen3 | qwen3 | Qwen3Config | registry manifest |
| llama3.1 | llama | llama | LlamaConfig | registry manifest |
| llama3.2 | llama | llama | LlamaConfig | registry manifest |
| qwen3 | qwen3 | qwen3 | Qwen3Config | registry manifest |
| gemma3 | gemma3 | gemma3_text | Gemma3TextConfig | registry manifest |
| nomic-embed-text | nomic-bert | bert | BertConfig | registry manifest |
| qwen2.5 | qwen2 | qwen2 | Qwen2Config | registry manifest |
| gpt-oss | gptoss | gpt_oss | GptOssConfig | registry manifest |
| gemma2 | gemma2 | gemma2 | Gemma2Config | registry manifest |
| qwen3-coder | qwen3moe | qwen3_moe | Qwen3MoeConfig | registry manifest |
| qwen2.5-coder | qwen2 | qwen2 | Qwen2Config | registry manifest |
| llama3 | llama | llama | LlamaConfig | registry manifest |
| mistral | llama | llama | LlamaConfig | registry manifest |
| phi3 | phi3 | phi3 | Phi3Config | registry manifest |
| mxbai-embed-large | bert | bert | BertConfig | registry manifest |
| phi4 | phi3 | phi3 | Phi3Config | registry manifest |
| qwen2.5vl | qwen25vl | qwen2_5_vl | Qwen2_5_VLConfig | registry manifest |
| llava | llama | llama | LlamaConfig | registry manifest |
| bge-m3 | bert | bert | BertConfig | registry manifest |
| llama3.2-vision | mllama | mllama | MllamaConfig | registry manifest |
| embeddinggemma | gemma3 | gemma3_text | Gemma3TextConfig | registry manifest |
| gemma | gemma | gemma | GemmaConfig | registry manifest |
| minicpm-v | qwen2 | qwen2 | Qwen2Config | registry manifest |
| dolphin3 | llama | llama | LlamaConfig | registry manifest |
| mistral-nemo | llama | llama | LlamaConfig | registry manifest |
| qwen2 | qwen2 | qwen2 | Qwen2Config | registry manifest |
| qwen | qwen2 | qwen2 | Qwen2Config | registry manifest |
| mistral-small3.2 | mistral3 | mistral | MistralConfig | registry manifest |
| deepseek-v3 | deepseek2 | deepseek_v3 | DeepseekV3Config | registry manifest |
| llama3.3 | llama | llama | LlamaConfig | registry manifest |
| olmo2 | olmo2 | olmo2 | Olmo2Config | registry manifest |
| gemma3n | gemma3n | gemma3n_text | Gemma3nTextConfig | registry manifest |
| smollm2 | llama | llama | LlamaConfig | registry manifest |
| llama2 | llama | llama | LlamaConfig | registry manifest |
| granite3.1-moe | granitemoe | granitemoe | GraniteMoeConfig | registry manifest |
| tinyllama | llama | llama | LlamaConfig | registry manifest |
| cogito | llama | llama | LlamaConfig | registry manifest |
| codellama | llama | llama | LlamaConfig | registry manifest |
| falcon3 | llama | llama | LlamaConfig | registry manifest |
| mistral-small | llama | llama | LlamaConfig | registry manifest |
| llama4 | llama4 | llama4 | Llama4Config | registry manifest |
| phi4-reasoning | phi3 | phi3 | Phi3Config | registry manifest |
| magistral | llama | llama | LlamaConfig | registry manifest |
| qwen3-coder-next | qwen3next | qwen3_next | Qwen3NextConfig | registry manifest |
| deepseek-coder | llama | llama | LlamaConfig | registry manifest |
| qwq | qwen2 | qwen2 | Qwen2Config | registry manifest |
| deepseek-coder-v2 | deepseek2 | deepseek_v3 | DeepseekV3Config | registry manifest |
| all-minilm | bert | bert | BertConfig | registry manifest |
| codegemma | gemma | gemma | GemmaConfig | registry manifest |
| snowflake-arctic-embed | bert | bert | BertConfig | registry manifest |
| starcoder2 | starcoder2 | starcoder2 | Starcoder2Config | registry manifest |
| phi4-mini | phi3 | phi3 | Phi3Config | registry manifest |
| smollm | llama | llama | LlamaConfig | registry manifest |
| devstral | llama | llama | LlamaConfig | registry manifest |
| llava-llama3 | llama | llama | LlamaConfig | registry manifest |
| mixtral | llama | llama | LlamaConfig | registry manifest |
| granite3.3 | granite | granite | GraniteConfig | registry manifest |
| deepscaler | qwen2 | qwen2 | Qwen2Config | registry manifest |
| deepseek-v3.1 | deepseek2 | deepseek_v3 | DeepseekV3Config | registry manifest |
| orca-mini | llama | llama | LlamaConfig | registry manifest |
| dolphin-llama3 | llama | llama | LlamaConfig | registry manifest |
| hermes3 | llama | llama | LlamaConfig | registry manifest |
| openthinker | qwen2 | qwen2 | Qwen2Config | registry manifest |
| deepcoder | qwen2 | qwen2 | Qwen2Config | registry manifest |
| moondream | phi2 | phi | PhiConfig | registry manifest |
| qwen3-next | qwen3next | qwen3_next | Qwen3NextConfig | registry manifest |
| llama2-uncensored | llama | llama | LlamaConfig | registry manifest |
| granite3.2-vision | granite | granite | GraniteConfig | registry manifest |
| granite-code | llama | llama | LlamaConfig | registry manifest |
| granite3.1-dense | granite | granite | GraniteConfig | registry manifest |
| mistral-small3.1 | mistral3 | mistral | MistralConfig | registry manifest |
| dolphin-mixtral | llama | llama | LlamaConfig | registry manifest |
| mistral-large | llama | llama | LlamaConfig | registry manifest |
| exaone-deep | exaone | exaone4 | Exaone4Config | registry manifest |
| command-r | command-r | cohere | CohereConfig | registry manifest |
| dolphin-mistral | llama | llama | LlamaConfig | registry manifest |
| aya-expanse | command-r | cohere | CohereConfig | registry manifest |
| granite3-dense | granite | granite | GraniteConfig | registry manifest |
| codestral | llama | llama | LlamaConfig | registry manifest |
| llama-guard3 | llama | llama | LlamaConfig | registry manifest |
| qwen2-math | qwen2 | qwen2 | Qwen2Config | registry manifest |
| glm4 | chatglm | glm | GlmConfig | registry manifest |
| sqlcoder | llama | llama | LlamaConfig | registry manifest |
| yi-coder | llama | llama | LlamaConfig | registry manifest |
| dolphin-phi | phi2 | phi | PhiConfig | registry manifest |
| granite3-moe | granitemoe | granitemoe | GraniteMoeConfig | registry manifest |
| phi | phi2 | phi | PhiConfig | registry manifest |
| shieldgemma | gemma2 | gemma2 | Gemma2Config | registry manifest |
| deepseek-v2 | deepseek2 | deepseek_v3 | DeepseekV3Config | registry manifest |
| phi3.5 | phi3 | phi3 | Phi3Config | registry manifest |
| reader-lm | qwen2 | qwen2 | Qwen2Config | registry manifest |
| wizardlm2 | llama | llama | LlamaConfig | registry manifest |
| internlm2 | internlm2 | llama | LlamaConfig | registry manifest |
| llama3-groq-tool-use | llama | llama | LlamaConfig | registry manifest |
| aya | command-r | cohere | CohereConfig | registry manifest |
| yi | llama | llama | LlamaConfig | registry manifest |
| paraphrase-multilingual | bert | bert | BertConfig | registry manifest |
| codeqwen | qwen2 | qwen2 | Qwen2Config | registry manifest |
| llama3-chatqa | llama | llama | LlamaConfig | registry manifest |
| openchat | llama | llama | LlamaConfig | registry manifest |
| llama3-gradient | llama | llama | LlamaConfig | registry manifest |
| openhermes | llama | llama | LlamaConfig | registry manifest |
| deepseek-llm | llama | llama | LlamaConfig | registry manifest |
| starcoder | starcoder | gpt_bigcode | GPTBigCodeConfig | registry manifest |
| zephyr | llama | llama | LlamaConfig | registry manifest |
| stablelm2 | stablelm | stablelm | StableLmConfig | registry manifest |
| dolphincoder | starcoder2 | starcoder2 | Starcoder2Config | registry manifest |
| stable-code | stablelm | stablelm | StableLmConfig | registry manifest |
| nous-hermes2 | llama | llama | LlamaConfig | registry manifest |
| opencoder | llama | llama | LlamaConfig | registry manifest |
| nemotron-mini | nemotron | nemotron | NemotronConfig | registry manifest |
| wizard-vicuna-uncensored | llama | llama | LlamaConfig | registry manifest |
| neural-chat | llama | llama | LlamaConfig | registry manifest |
| vicuna | llama | llama | LlamaConfig | registry manifest |
| nous-hermes | llama | llama | LlamaConfig | registry manifest |
| falcon | falcon | falcon | FalconConfig | registry manifest |
| athene-v2 | qwen2 | qwen2 | Qwen2Config | registry manifest |
| nemotron | llama | llama | LlamaConfig | registry manifest |
| exaone3.5 | exaone | exaone4 | Exaone4Config | registry manifest |
| wizardcoder | llama | llama | LlamaConfig | registry manifest |
| granite3.2 | granite | granite | GraniteConfig | registry manifest |
| solar | llama | llama | LlamaConfig | registry manifest |
| starling-lm | llama | llama | LlamaConfig | registry manifest |
| xwinlm | llama | llama | LlamaConfig | registry manifest |
| command-r-plus | command-r | cohere | CohereConfig | registry manifest |
| llama-pro | llama | llama | LlamaConfig | registry manifest |
| codegeex4 | chatglm | glm | GlmConfig | registry manifest |
| llama2-chinese | llama | llama | LlamaConfig | registry manifest |
| yarn-llama2 | llama | llama | LlamaConfig | registry manifest |
| reflection | llama | llama | LlamaConfig | registry manifest |
| samantha-mistral | llama | llama | LlamaConfig | registry manifest |
| orca2 | llama | llama | LlamaConfig | registry manifest |
| wizard-math | llama | llama | LlamaConfig | registry manifest |
| r1-1776 | llama | llama | LlamaConfig | registry manifest |
| bakllava | llama | llama | LlamaConfig | registry manifest |
| meditron | llama | llama | LlamaConfig | registry manifest |
| solar-pro | solar | llama | LlamaConfig | registry manifest |
| yarn-mistral | llama | llama | LlamaConfig | registry manifest |
| phind-codellama | llama | llama | LlamaConfig | registry manifest |
| stable-beluga | llama | llama | LlamaConfig | registry manifest |
| nexusraven | llama | llama | LlamaConfig | registry manifest |
| bespoke-minicheck | internlm2 | llama | LlamaConfig | registry manifest |
| snowflake-arctic-embed2 | bert | bert | BertConfig | registry manifest |
| wizardlm | llama | llama | LlamaConfig | registry manifest |
| tinydolphin | llama | llama | LlamaConfig | registry manifest |
| nuextract | phi3 | phi3 | Phi3Config | registry manifest |
| phi4-mini-reasoning | phi3 | phi3 | Phi3Config | registry manifest |
| mathstral | llama | llama | LlamaConfig | registry manifest |
| sailor2 | qwen2 | qwen2 | Qwen2Config | registry manifest |
| firefunction-v2 | llama | llama | LlamaConfig | registry manifest |
| tulu3 | llama | llama | LlamaConfig | registry manifest |
| mistral-openorca | llama | llama | LlamaConfig | registry manifest |
| falcon2 | falcon | falcon | FalconConfig | registry manifest |
| granite-embedding | bert | bert | BertConfig | registry manifest |
| medllama2 | llama | llama | LlamaConfig | registry manifest |
| nous-hermes2-mixtral | llama | llama | LlamaConfig | registry manifest |
| command-r7b | cohere2 | cohere2 | Cohere2Config | registry manifest |
| megadolphin | llama | llama | LlamaConfig | registry manifest |
| wizardlm-uncensored | llama | llama | LlamaConfig | registry manifest |
| duckdb-nsql | llama | llama | LlamaConfig | registry manifest |
| granite3-guardian | granite | granite | GraniteConfig | registry manifest |
| notus | llama | llama | LlamaConfig | registry manifest |
| magicoder | llama | llama | LlamaConfig | registry manifest |
| notux | llama | llama | LlamaConfig | registry manifest |
| stablelm-zephyr | stablelm | stablelm | StableLmConfig | registry manifest |
| codeup | llama | llama | LlamaConfig | registry manifest |
| mistrallite | llama | llama | LlamaConfig | registry manifest |
| everythinglm | llama | llama | LlamaConfig | registry manifest |
| command-a | cohere2 | cohere2 | Cohere2Config | registry manifest |
| smallthinker | qwen2 | qwen2 | Qwen2Config | registry manifest |
| codebooga | llama | llama | LlamaConfig | registry manifest |
| llava-phi3 | llama | llama | LlamaConfig | registry manifest |
| goliath | llama | llama | LlamaConfig | registry manifest |
| wizard-vicuna | llama | llama | LlamaConfig | registry manifest |
| open-orca-platypus2 | llama | llama | LlamaConfig | registry manifest |
| dbrx | dbrx | dbrx | DbrxConfig | registry manifest |
| deepseek-v2.5 | deepseek2 | deepseek_v3 | DeepseekV3Config | registry manifest |
| command-r7b-arabic | cohere2 | cohere2 | Cohere2Config | registry manifest |
| bge-large | bert | bert | BertConfig | registry manifest |
| marco-o1 | qwen2 | qwen2 | Qwen2Config | registry manifest |
| alfred | falcon | falcon | FalconConfig | registry manifest |

<a id="section-8"></a>

## 8. 성능 비교 입력 계약

T15의 참조 자료 `rngd-published-performance.json`은 Qwen/Qwen3-32B,
RNGD 4개, batch 32, decode throughput 약 1100 token/s 조건을 지정한다.
정밀도, prompt 길이, 생성 길이, checkpoint revision, 측정 구간 경계는 해당
자료에서 미정이다. 이 항목을 원문 조건과 일치시켜야 수치 비교가 유효하다.

참조 URL: [Qwen3 성능 조건](https://furiosa.ai/blog/rngd-rtx-pro-6000-real-world-efficiency-benchmark-qwen3).
명시되지 않은 조건을 임의 값으로 채운 측정은 동등 비교로 판정하지 않는다.
