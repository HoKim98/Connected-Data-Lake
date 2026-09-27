# RNGD 공개 명세와 역공학 증거 계약

기준일: 2026-09-24 UTC. 이 문서는 공개 1차 출처, 저장소의 복원 자료, 실제 Linux VM 수령증을 연결한다. 각 숫자의 적용 범위와 재현 방법을 함께 명시한다. 최종 합격률은 전체 모델·명령어·기능·성능이 **한 번의** `wasm-direct run` 또는 `wasm-direct gateway` Linux VM 실행에서 통과한 비율이며, 현재 집계 값은 **0%**다. 독립 BF16 타일의 성공은 그 타일에 적용한다.

## 1. 자료의 권위와 적용 범위

| 근거 | 확정된 계약 | 적용 범위 |
| --- | --- | --- |
| [Furiosa RNGD 공식 사양](https://developer.furiosa.ai/latest/en/overview/rngd.html), [ISCA 2024 TCP 발표 자료](https://www.iscaconf.org/isca2024/slides/Session%207%20-%20TCP.pdf) | 칩당 8 PE, 48 GB HBM3, 256 MB SRAM, 1.5 TB/s HBM, PCIe Gen5 x16, BF16 256 TFLOPS, FP8 512 TFLOPS, INT8 512 TOPS, INT4 1024 TOPS, SR-IOV 8 VF | 아키텍처와 이론 성능에 적용한다. 소프트웨어 명령 word·BAR register의 bit 배치는 아래 runtime·driver 복원 자료에서 다룬다. |
| [Furiosa 공개 runtime 설계](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/DESIGN.md), [서명 부트로더 ABI](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/abi/src/bootloader.rs), [공개 변경 기록](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/CHANGES.md) | host→부트로더→firmware→task, 제출 ring과 완료 ring, DMA의 독립 경로, 256-byte 정렬 task chunk와 최대 1 MiB chunk | 공개 runtime ABI에 적용한다. Firmware 구현과 물리 TUC ISA 전체는 별도 역공학 대상으로 둔다. |
| [Furiosa 공식 모델 카드](https://huggingface.co/furiosa-ai/gpt-oss-120b) | 현재 공개 FXB의 GPT-OSS-120B는 4장 RNGD·32 PE tensor parallelism, `furiosa-llm serve furiosa-ai/gpt-oss-120b`, OpenAI 형식의 `/v1/chat/completions` | 2026-09 공개 모델 실행 조건. |
| [Furiosa의 5.8 ms TPOT 발표](https://furiosa.ai/blog/serving-gpt-oss-120b-at-5-8-ms-tpot-with-two-rngd-cards-compiler-optimizations-in-practice) | 2025년 10월의 **2장** RNGD, 소규모 배치·단일 사용자 데모, 5.8 ms/output token. MXFP4를 lookup→FP8→FP32 cast·scale로 처리 | 공개 성능 목표. 공개 FXB의 **4장** 조건과 다른 실험이다. 동일 조건의 TPOT 판정에는 당시 bundle·SDK·입출력 길이·계측 경계가 필요하다. |
| [공식 지원 모델 목록](https://developer.furiosa.ai/latest/en/overview/supported_models.html), [Furiosa 성능 도구](https://github.com/furiosa-ai/furiosa-perf) | GPT-OSS, Qwen, Llama, EXAONE 등의 엔진 지원과 serving/benchmark 설정 | 모델 선택과 baseline 도구에 적용한다. Ollama 전체 목록은 개별 원본 checkpoint와 VM 실행 산출물로 다룬다. |

공식 사양의 150 W TDP와 2025년 성능 발표의 “카드당 180 W 미만”은 서로 다른 측정 대상이다. 이 문서는 150 W를 공식 정격으로, 발표 문구를 해당 데모의 전력 서술로 기록한다.

## 2. PCI, ring, DMA, mmap 근거 사슬

공식 [host PCI tuning 문서](https://developer.furiosa.ai/v2026.1.0-rc2/en/device_management/host_tuning.html)의 `lspci -D -d 1ed2:` 예제는 RNGD의 `1ed2:0001`을 표시한다. 저장소의 [VIRT_PCI.md](VIRT_PCI.md)와 [CONTROL.md](CONTROL.md)는 설치된 `furiosa-driver-rngd-2026.3.1` 소스 및 공개 runtime ABI에서 다음 직접 접근 후보를 복원했다. 수치는 해당 driver·firmware·PF의 조합에 고정한다.

| 층 | 복원된 값 | 독립 실행·출력 조건 |
| --- | --- | --- |
| PCI function | vendor:device `1ed2:0001`, header type 0, BAR0 bridge·MSI-X, BAR2 PE queue, BAR4 HBM aperture | VM 안에서 PCI configuration header와 BAR extent를 읽고 매핑 범위를 검사한다. |
| BAR0 관리 ring | SQ tail/head `0x100400/0x100408`, CQ tail/head `0x100164/0x100168`, SQE/CQE base `0x10016c/0x1001ec` | SQ publish→doorbell→CQ ID·status·payload와 wraparound 결과를 기록한다. |
| BAR2 PE ring | PE별 512 MiB stride, base `0x400000`, window `0x401000`, tail `0x400800`, head `0x400900` | PE별 queue 충돌, host/device head 소유권, 완료 후 재사용 결과를 기록한다. |
| HBM·DMA | inward HBM `0xc000000000`, 48 GiB window, 512 MiB firmware reserve, PF의 256 MiB PE 주소 displacement | IOVA와 실제 pinning 수명을 연결하고 왕복 payload·guard bytes를 검사한다. |
| 부트 | 공유 image 영역 조회 `GET_SHMEM_INFO` ID 128, PE address translation ID 0, 초기화 ID 102 | 서명 image DMA, 관리 CQ 성공, PE IPC ready를 차례로 기록한다. |

`wasm_direct_core::sys::bus::pci::PciDevice`와 VFIO Type-1 IOMMU를 쓰는 경로는 Linux VM에 넘긴 PCI function의 BAR와 IOVA를 소유한다. 명령 예는 [BF16_VM_CONTRACTION.md](BF16_VM_CONTRACTION.md)의 `wasm-direct run --machine rngd --machine-npu-pci "$NPU_PCI" ... /tmp/matvec.poly`다. 공식 kernel node 경로(`/dev/rngd`)와 virt-pci 직접 경로는 별도 구현이며, 직접 경로의 주장은 VFIO guest가 실제 function을 받은 경우에 적용한다. `uio_pci_generic`의 register mapping은 register 접근 자료로 분류한다.

## 3. bytecode와 ISA 경계

[ENCODINGS.md](ENCODINGS.md)의 TUC command word는 little-endian `u32`, opcode는 bit 31:25다. [ISA_128_CALLS.md](ISA_128_CALLS.md)는 `0..127` 각각에 `opcode::command_word(n, operands, option)` 호출법과 네 가지 operand stimulus의 word를 적는다. 이것은 **128값의 인코딩 목록**이다. 보관된 sweep에서는 23값이 선택된 stimulus 중 적어도 하나에서 retire했고, 105값은 그 stimulus에서 완료 판정이 없었다. 명령별 합법 operand·데이터 효과·오류·순서의 strict 증거는 **0/128**이다. 보관된 raw sweep JSONL은 현재 workspace에 없으므로 요약 JSON의 해시는 원본 실행 수령증을 대체하지 않는다.

| 호출 예 | 기대 word와 LE bytes | 증거가 뜻하는 결과 |
| --- | --- | --- |
| `opcode::command_word(0, [0,0,0,0], false)` | `0x00000000`, `00 00 00 00` | NOP 후보의 word 표현. 보관된 네 stimulus에서 retire. |
| `opcode::command_word(1, [0,0,0,0], false)` | `0x02000000`, `00 00 00 02` | ImmToSfr 후보의 word 표현. SFR의 실제 값 변화는 별도 readback 대상. |
| `opcode::command_word(22, [0,1,2,3], false)` | `0x2c002106`, `06 21 00 2c` | DmaWide 후보 word. 보관된 이 stimulus는 completion 실패 `F`를 기록하므로 DMA 동작 예제로 승격할 수 없다. |

TUC word, PE의 AArch64 명령, Tensor Unit의 SFR/vector mode, PCI bridge 명령과 firmware의 관리 ID는 별도 namespace다. 한 영역의 opcode 수로 다른 영역의 전체성을 주장할 수 없다. [TODO.md](TODO.md)의 T01–T20은 TUC 전 공간, indirect DMA, TRF/VRF, Fetch, FP8/INT8/INT4, reduction, vector, FP 특수값, sparse, 학습, FFT, multi-PE, 모델, 성능, lifecycle, lowering을 각각 요구한다. 전체 수락은 각 유효 명령의 **합법 operand + 호출법 + 기대 byte/수치 결과 + 오류 + 취소/복구 + 실제 물리 NPU VM 수령증**을 포함한다. `Pending`은 `Reserved`와 다르며, `Retired`는 데이터 효과 보증과 다르다.

## 4. 역공학 절차와 재현 기록

이 절은 이미 수행된 복원법을 [METHODS.md](METHODS.md)와 [REVERSE_ENGINEERING.md](../../../REVERSE_ENGINEERING.md)의 입력 식별값에 고정한다. 새 결과는 동일한 필드와 raw 수령증을 채워야 한다.

1. **입력을 고정한다.** 공개 `furiosa-opt` revision `9b9cf0fdc78df00cdc430eae725a5ad9084a735e`, 분석 release `v0.8.1`, 설치 kernel source `furiosa-driver-rngd-2026.3.1`을 선택한다. driver SHA-256 `32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049`, 부트로더 `b415bdedd9e886f1a411e37af61471129efed2fb370bb1b2cf43cded83df8543`, firmware `f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486`을 입력 식별값으로 사용한다. 배포 artifact와 설치 source의 라이선스 경계를 유지하며 인터페이스 사실만 독립 구현한다.
2. **ELF 표현을 복원한다.** section, relocation, `.eh_frame`의 함수 경계를 먼저 읽는다. formatter 문자열의 배열 순서는 opcode 순서의 근거가 아니다. enum formatter의 index/length/signed-relative pointer를 해석한 뒤 serializer의 mask, shift, store까지 추적한다. `Execute` serializer의 ELF VA `0x6c80200..0x6c81582`, dispatch table `0x15a9a10`, branch `0x6c8028e..0x6c802bd`는 기존 분석의 재검사 좌표다. 내부 tag `11`과 hardware opcode `16`을 별도 record로 보관한다.
3. **embedded runtime을 분리한다.** System V archive file offset `[0x1382217,0x138863f)`의 `!<arch>\n`, 60-byte member header, 짝수-byte padding 및 GNU 긴 이름 table을 해석한다. AArch64 `builtin.o`, `printf.o`, `tuc.o`의 symbol·relocation으로 producer, consumer, interrupt handler를 연결한다. queue free helper의 counter 변경을 completion handler의 재사용 head와 함께 기록한다.
4. **wire word를 소프트웨어 구조체와 구별한다.** formatter의 object offset은 메모리 구조이고 serializer의 bit shift/store는 전송 word다. [REGISTERS.md](REGISTERS.md)의 packed-field 목록을 각 source-bit와 비교한다. 필드명만으로 주소 단위, reset 값, legal 조합을 채우지 않는다.
5. **driver 제어 흐름을 역추적한다.** `npu_pdma_ioctl.c`의 PE image copy에서 관리 `GET_SHMEM_INFO` 응답, DMA 목적지, `npu_pe_ncdev.c`의 `NPU_INIT`, `npu_mgmt_ncdev.c`의 `PE_ATU`, `doorbell_device.c`의 SQ/CQ 순서를 따라간다. 출처 파일의 개별 SHA-256은 [REVERSE_ENGINEERING.md](../../../REVERSE_ENGINEERING.md)에 있고, 실제 offset과 거절 조건은 [VIRT_PCI.md](VIRT_PCI.md)에 있다.
6. **기계 효과를 일괄 수집한다.** 128 TUC 값의 각 legal operand class, SFR 전제, read/write 자원, 정상·fault·timeout, PE generation을 한 manifest에 먼저 열거한다. 하나의 Linux VFIO VM 실행에서 command word, 입력·출력 전체 byte, guard, ring head/tail, 완료 ID/status, reset 뒤 상태를 raw JSONL로 남긴다. 원본 SHA-256과 runner·모델·firmware hash를 manifest에 결합한다. 네 가지 zero-initialized stimulus만으로 명령 공간을 닫는 판정은 허용하지 않는다.
7. **독립 oracle을 대조한다.** encoder의 round trip, CPU 수치 reference, device readback을 각각 비교한다. BF16·FP32는 NaN canonicalization과 subnormal 처리까지 bit 기준을 명시한다. 해당 hardware mode의 operand 범위를 벗어나는 입력은 encoder 오류로 구분한다.

이 조사에서 보관 VM 파일을 직접 재해시했다. `bf16-audited-9e.log`의 SHA-256은 `8a8eec5f1712afc180f5cc79b2e0a2d34885d8287bd689f966324da71531b7b6`, `gptoss-tile-9e.log`는 `62181445aaef3c8ed1ffb168c30ab9cbae7f213ec126ae3d2e700f56b6e73a69`로 각 문서의 핀과 일치한다. 두 로그 모두 guest command 7/8의 종료 코드 0과 `HOST_DRIVER_RESTORED`를 포함한다. [BF16_VM_CONTRACTION.md](BF16_VM_CONTRACTION.md)의 독립 fixture는 `8×16` BF16 contraction으로 FP32 출력 `(-3,-39,42,6,15,-21,-57,24)`와 32 byte 전체 비교를 기록한다. GPT-OSS checkpoint 실험도 특정 `k_proj` 8×16 tile의 32 byte 비교다. 이 수령증의 범위는 두 타일의 출력이다.

## 5. 모델·성능 재현 계약

모델 다운로드는 현재 `/mnt/build/models/furiosa-ai/gpt-oss-120b`에 15개 safetensors shard, tokenizer/config 및 September FXB를 포함한 약 125 GiB가 있고, `/mnt/build/models/furiosa-ai/gpt-oss-120b-v2026.3`에는 약 904 MiB FXB가 있다. `/mnt/build/models/furiosa-ai/Qwen3-32B-FP8-v2026.3`은 약 34 GiB다. 이 경로의 파일을 사용해 HF 계정 없이 로컬 checkpoint를 검사할 수 있다. 각 파일의 재현 가능한 hash와 FXB 버전은 [HF_BASELINE.md](HF_BASELINE.md)에 고정돼 있다.

공식 HTTP 경로는 모델 카드의 `furiosa-llm serve furiosa-ai/gpt-oss-120b`와 `POST /v1/chat/completions`이다. 보관된 [HF_BASELINE.md](HF_BASELINE.md)의 **4장 Linux VM** 측정은 20/20 HTTP 200, request 전체 median 약 4.44 s, 출력 256 server-counted token을 기록한다. streamed token ID와 server-counted token 수가 달라 strict TPOT은 이 수령증에서 미확정이다. 2025년 2장/5.8 ms 발표를 재현하려면 2장용 동일 FXB, 동일 SDK·checkpoint, batch·prompt·output 길이, 토큰별 시각과 전력 계측 조건을 먼저 고정한다. 현재 두 로컬 FXB의 `tensor_parallel_size`는 32 PE/4장이다.

Polytime 비교는 같은 VM의 `wasm-direct gateway`에서 guest POST를 같은 JSON·동시성·warmup·출력 길이로 반복하고, cURL raw timing과 SSE token ID를 저장한다. `wasm-direct run`으로 수행한 8×16 tile은 코드 생성과 직접 PCI 실행의 증거다. 전체 120B HTTP decoder와 2026-09 Ollama 인기 목록은 [ollama-catalog.json](../../../tests/reference/ollama-catalog.json)의 관측 시각과 목록을 고정해 하나의 end-to-end runner로 판정한다. 학습, FFT, CSR sparse, 비선형, 다중 PE/card와 전체 command effect도 그 runner의 필수 gate다.

## 6. 현재 판정

| 항목 | 관측 결과 | 최종 gate에 필요한 결과 |
| --- | --- | --- |
| bytecode 생성 | TUC 128값의 호출 word 목록, BF16 8×16 task 생성 | 전 유효 opcode의 legal operand와 데이터 효과·오류·순서 |
| virt-pci | 한 물리 RNGD를 VFIO로 넘긴 Linux VM의 BF16·checkpoint tile 전체 byte 비교 | 전 BAR/DMA/IRQ/timeout/reset 및 다중 카드 실행 |
| 자체 driver | 보관된 관리·DMA·SMI VM 수령증 | 공식 full-model 실행과 동일 결과·자원 수명 |
| guest·placement | marker/PolyASM 타일 경로 | sound한 함수별 placement와 전체 GPT-OSS-120B HTTP 생성 |
| 모델·성능 | 공식 4장 VM의 반복 HTTP 수령증 | Polytime 동일 cURL 비교, 2장 5.8 ms 조건 재현, Ollama 전체 모델 |
| 최종 통합 실행 | **0%** | 위 행과 학습·FFT·sparse·비선형·모든 하드웨어 기능을 포함한 한 번의 VM 합격 |

Ultracode 도구 검색 결과: 이 실행 환경의 callable tool 목록과 `PATH`에 해당 도구가 표시되지 않는다. 이 문서의 근거는 공개 원문 조회와 로컬 파일의 직접 검색·해시 대조다.

## 7. 최종 수락 manifest 계약

`hack/polytime/furiosa-npu/run-rngd-acceptance.py`는 최종 수락에 catalog 240개 항목을 그대로 전달한다. 합성 architecture fixture 240개의 병합·업로드·`model:*` 집계는 이 경로에서 제거됐다. `validate-rngd-end-to-end.py`의 출력 `acceptance.json`은 `polytime.furiosa.rngd.final-acceptance/2` schema와 단일 `passed` 값을 갖는다. 물리 장치 VM의 PCI 식별, `wasm-direct run` 실제 출력, 각 원본 모델의 출처, `wasm-direct gateway`와 공식 서버의 HTTP raw cURL 출력을 같은 manifest에 묶는다.

| 수락 입력 | 필수 결과 |
| --- | --- |
| Accelerator VM | SSH 대상의 Linux VM 판별 값, PCI `1ed2:0001`, IOMMU group, kernel·node 식별이 `execution_boundary.vm_attestation`에 기록된다. |
| 128 TUC 명령과 15 하드웨어 기능 | `--full-vm-spec`이 각 명령의 호출법·합법 operand·효과 종류·기대 byte와 각 기능의 출력 영역을 제시한다. 이번 실행의 하나의 PolyASM image를 VM의 `wasm-direct run --machine rngd --machine-npu-pci`에 넣고 출력 memory 전체를 예상 memory와 대조한다. 정적 ledger의 `true` 값만으로 합격 판정이 생기지 않는다. |
| Ollama catalog | 각 이름이 registry manifest SHA-256, 원본 weight layer digest와 VM-local 원본 blob의 SHA-256, 변환 도구와 전체 checkpoint 파일 해시, PolyASM image·입력 memory의 SHA-256, VM native 출력 및 독립 모델 reference와 연결된다. `synthetic: false` 표기만으로 합격 판정이 생기지 않는다. |
| GPT-OSS HTTP | VM 내부의 loopback `wasm-direct gateway` endpoint와 공식 `furiosa-llm serve` endpoint를 각각 실행하고, 두 PID의 명령행과 HTTP 포트 listener 소유권을 cURL 전후에 기록한다. 같은 body·헤더·반복 횟수의 cURL raw bundle 및 strict streamed-token TPOT가 필요하다. 공개 5.8 ms의 2장 조건과 현재 FXB의 4장 조건은 각각 남는다. |
| 종료 | 누락·예외·시간 종료는 `passed: false`와 `errors`에 남는다. 종료 코드 0은 `acceptance.json`의 `passed: true`와 단일 통합 실행의 성공을 함께 요구한다. |

현재 입력의 `rngd-model-fixtures.json`은 real checkpoint 실행 사양을 catalog 240개 전부에 제공하지 않는다. `ollama-model-manifests.json`의 20개 항목은 registry 원본 manifest 대신 404 결과를 담고 있다. 현재 수락의 전체 값은 **0%**다. 이번 스크립트 변경의 실행 결과는 Python 문법 통과와 정적 ISA·하드웨어 ledger만 제시했을 때의 거절 동작이다. 물리 RNGD에서 전체 명령과 모든 모델을 묶은 VM 출력은 별도의 최종 실행 산출물로 남는다.
