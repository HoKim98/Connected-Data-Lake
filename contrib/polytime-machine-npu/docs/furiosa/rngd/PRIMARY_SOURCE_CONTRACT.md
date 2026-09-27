# RNGD 1차 근거와 직접 실행 계약

## 적용 범위

이 문서는 RNGD의 명령어, PCI 전송, firmware 부팅에 관한 **공개 1차 자료가 직접 규정하는 범위**와 이 저장소의 검증 자료가 규정하는 범위를 구별한다. 기준 공개 소스는 `furiosa-ai/furiosa-opt` revision `9b9cf0fdc78df00cdc430eae725a5ad9084a735e` 및 release `v0.8.1`이다. 장치별 결과는 PCI revision, PF/VF 구성, driver, bootloader, firmware 해시가 일치하는 구성에만 적용한다.

## 1차 자료의 계약

| 자료 | 직접 규정하는 계약 | 이 자료만으로 확정되는 범위 |
| --- | --- | --- |
| FuriosaAI [RNGD 개요](https://developer.furiosa.ai/latest/en/overview/rngd.html) | TCP, BF16/FP8/INT8/INT4 처리량, 48 GB HBM3, 256 MB SRAM, PCIe Gen5 x16, SR-IOV | 제품·마이크로아키텍처 수준 |
| FuriosaAI [TCP vISA book](https://developer.furiosa.ai/furiosa-opt/book/) | tensor 단위의 메모리 배치와 Tensor Unit 스케줄링 프로그래밍 인터페이스 | binary TUC의 0..127 opcode 표·operand·오류 계약과 구별되는 상위 추상화 |
| FuriosaAI [ISCA 2024 TCP 논문](https://furiosa.ai/download/FuriosaAI-tensor-contraction-processor-isca24), §V-A | 64-entry TU command queue, `dma`, `load`, `exec`, `waitd/e`의 사용 순서와 비동기 실행 | 개념 명령과 스케줄링; opcode bit 배치와 전체 128값의 상태 전이는 별도 계약 |
| [공개 runtime 설계](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/DESIGN.md) | signed bootloader → vendor-built service firmware → task, host/firmware ring 및 DMA 경로 | firmware source는 공개 배포 범위 밖이며 signed image의 digest binding이 부팅 조건 |
| [부트 요청 ABI](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/abi/src/bootloader.rs) | `[header, addr, len, token]`, opcode 1의 ring header, `Booted`/`BadRange`/`NoImage`/`NotBoot`/`BadDigest`, firmware 주소·길이 제한 | 부트 메시지의 wire 형식과 응답 코드 |
| [이미지 ABI](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/abi/src/image.rs) 및 [ABI 설명](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/abi/README.md) | `FOPT` 이미지, 256-byte task 정렬, 1 MiB chunk 제한, bincode little-endian header, peer DRAM aperture | task 컨테이너 형식; TU command ISA와 PCI bridge 초기화는 별도 계약 |
| [ring 구현](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/abi/src/ring.rs) 및 [MMIO 배치](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/src/device/engine/mmio.rs) | producer/consumer ordering, 빈 slot 1개, `Q_BASE=0x400000`, `DOORBELL=0x800000`, PE window 512 MiB | 해당 공개 runtime이 driver node에서 사용하는 queue 배치 |
| [host link](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/src/device/engine/link.rs), [DRAM window](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/src/device/engine/dram.rs), [PDMA channel](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/src/device/dma/channel.rs) | `/dev/rngd/*`, driver ioctl `N/2`, `N/3`, `N/4`, PDMA uring command와 24-byte segment | kernel driver를 전제하는 host ABI; 직접 `virt-pci` 소유권·BAR 초기화 경로는 별도 계약 |
| FuriosaAI [설치 지침](https://developer.furiosa.ai/latest/en/get_started/prerequisites.html) | PCI ID `1ed2:0001`, `furiosa-driver-rngd`와 `furiosa-smi` 배포 | 운영 환경의 장치 식별과 공식 driver 설치 경로 |

고정 revision의 공개 image byte를 직접 읽어 확인한 식별값:

| 공개 파일 | 크기 | SHA-256 |
| --- | ---: | --- |
| [`furiosa-opt-bootloader.signed`](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/prebuilt/furiosa-opt-bootloader.signed) | 12,797 | `b415bdedd9e886f1a411e37af61471129efed2fb370bb1b2cf43cded83df8543` |
| [`furiosa-opt-firmware.bin`](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/prebuilt/furiosa-opt-firmware.bin) | 53,248 | `f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486` |
| [v0.8.1 release archive](https://github.com/furiosa-ai/furiosa-opt/releases/download/v0.8.1/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu.tgz) | 45,152,425 | `a686eff16509750424070016f67ac1f6e54662f3f000ffc3ec9ba3571a2c6cf7` |
| 위 archive의 `furiosa-opt-driver` member | 119,846,056 | `32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049` |

archive member는 compiler driver 바이너리다. 그 안의 TUC serializer와 embedded AArch64 object를 해석한 절차는 [METHODS](METHODS.md) 및 [역공학 명세](../../../REVERSE_ENGINEERING.md)에 기록되어 있다. image 해시 검사는 공개 byte의 동일성을 확정하며 부팅 성공 또는 TU 수치 동작의 증거로 전용하지 않는다.

## 기존 ledger의 정확한 증명 범위

| 자료 | 확인한 내용 | 판정 범위 |
| --- | --- | --- |
| [`rngd-instruction-set.json`](../../../tests/reference/rngd-instruction-set.json) | `2541` serializer case 통과; `native_semantics_verified=false` | byte 인코딩 검사 |
| [`rngd-opcode-universe.json`](../../../tests/reference/rngd-opcode-universe.json) | 128 opcode × 4 word; 이름 24개; decoded 23개; 이름 없는 decoded `3,6,9,20`; 이름 있으나 decoded 응답 없는 `4,27,28,32,33` | 그 네 stimulus의 queue 응답. `Pending`은 제한된 poll budget 결과 |
| [`rngd-instruction-semantics.json`](../../../tests/reference/rngd-instruction-semantics.json) | 128행 모두 `semantic_completion=true`, 128행 모두 `whole_task_execution=null`, 111행 `data_effect_established=false` | 완료 boolean이 전체 silicon 의미 검증보다 넓다. 17행의 data-effect 표기는 각 행의 개별 근거로 심사 |
| [`rngd-control-source.json`](../../../tests/reference/rngd-control-source.json) | `hardware_execution=false`, `analysis_kind="static source inventory"`; prior `furiosa-driver-rngd-2026.3.1`의 44개 파일과 SHA-256 목록 | PCI 이름·offset·bitfield의 정적 출처 목록. 원본 package와 revision별 동작의 재현이 필요 |
| [`rngd-pcie-transport.json`](../../../tests/reference/rngd-pcie-transport.json) | 2,910개 `encoded/model/observed` record 일치, `pcie_transport_verified=true` | 해당 record의 일치. 원본 run에 BDF·firmware·driver identity와 raw MMIO readback을 결합해 재현 |
| [`rngd-linux-vm.json`](../../../tests/reference/rngd-linux-vm.json) | `passed=true`; guest의 `/dev/rngd0`, `/dev/vfio/vfio`, `/sys/class/rngd_mgmt` 등 실제 NPU node는 모두 `false` | VM의 software harness 통과. passthrough PCI 장치의 부팅·명령·수치 동작은 별도 검증 |
| [`rngd-complete-acceptance-run-7.json`](../../../tests/reference/rngd-complete-acceptance-run-7.json) | 2026-09-22 실행, 254 case 중 217 통과·37 실패, `passed=false` | 저장된 실행 중 최신 통합 수치. 물리 host 직접 실행의 여러 과제를 포함하며 사용자 지정 VM+`wasm-direct` 최종 경로의 통과율로 전용하지 않는다 |
| [`rngd-complete-acceptance-run-1.json`](../../../tests/reference/rngd-complete-acceptance-run-1.json) | 2026-09-22 첫 실행, 253 case 중 9 통과·244 실패, `passed=false` | 과거 기준점 |

이 숫자는 저장소의 이전 artifact 필드 값이다. 2026-09-24의 독립 VM
증거는 driverless PCI 경로의 BF16 8×16 contraction과 실제 GPT-OSS-120B
체크포인트 key-projection 타일에서 정확한 32-byte FP32 출력을 확인했다.
실행 기록은 각각
`/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/bf16-audited-9e.log`와
`/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/gptoss-tile-9e.log`다.
이 두 사례는 전체 ISA·전체 모델 HTTP 서빙·공식 성능을 포함하는 단일
최종 단위테스트의 완료 판정에 속하지 않는다. 전체 최종 단위테스트의
달성률은 현재 0%다. `EVIDENCE_GAPS.md`의 이전 VM `passed=false` 서술은
현재 JSON의 `passed=true`와 시점이 다르다.

## 단일 VM 실행의 선행 계약

최종 단일 실행은 아래의 사전 명세와 실행 record를 함께 소비해야 한다. 각각의 opcode와 device register에 기대 상태 전이가 정의된 뒤 한 번의 VM run으로 묶는다.

1. **장치 식별:** guest의 PCI config에서 vendor/device/revision, BDF, PF/VF, BAR size, MSI-X capability를 읽고 bootloader·firmware·driver/bridge revision 해시와 대응시킨다. 실행 record가 이 식별값을 보존한다.
2. **직접 PCI bring-up:** BAR별 접근 권한, reset 및 power 순서, PLDA/ATU window와 IOMMU translation, DMA pinning·descriptor lifetime, IRQ mask/ack/rearm, PE SRAM 주소 변환, firmware staging·boot request·completion을 순서화한다. 공개 runtime의 `ioctl`은 이 직접 경로의 대리 증거가 아니다. 원본 kernel source inventory의 offset마다 해당 PF/VF에서 read/write 효과와 reset 값을 연결한다.
3. **전체 TU ISA:** 0..127 각각에 지원·예약·세대별 상태를 근거와 함께 명시한다. 지원 값마다 유효 25-bit payload, operand/SFR/memory 전제, 읽기·쓰기 자원, ordering, 완료·fault, 실제 출력과 독립 기대 결과, 예제 byte를 정의한다. `Pending`이나 timeout은 예약 opcode 분류로 사용하지 않는다. 현재 이름 없는 decoded 네 값과 이름 있는 미응답 다섯 값의 의미를 우선 확정한다.
4. **VM의 장치 효과:** `wasm-direct run` 또는 `wasm-direct gateway`가 만든 guest에서 `virt-pci` 소유 PCI function과 실제 DMA/interrupt 경로를 증명한다. 순수 QEMU device model의 결과는 모델 검증으로 기록한다. 실리콘 명령 의미와 성능 판정은 VFIO passthrough RNGD의 readback·fault·completion record로 결정한다.
5. **한 번의 통합 수집:** opcode별 보호된 입력/출력 buffer, 부정 케이스, 독립 oracle, reset/recovery, firmware identity, exact command byte, 종료 상태를 하나의 suite에 배치한다. 여기에 수치 모델과 HTTP serving/성능 비교를 연결한다. 한 opcode의 실패는 해당 case를 실패로 남기며 다음 case의 메모리·queue 상태는 복원한다.

이 계약의 source 경계는 명확하다. 공개 논문은 architecture와 명령 흐름을, 공개 runtime은 image와 driver 경유 wire ABI를, 로컬 reverse artifact는 특정 바이너리의 관측을 제공한다. 전체 binary ISA와 driverless PCI bring-up의 완료 판정은 위 장치 효과 record가 제공한다.

## 128 opcode 일괄 추출·검증

공개 2026.3 제품 문서와 ISCA 논문은 TUC 명령의 사용 흐름을 정의한다. 고정 공개 소스의 [`furiosa-opt-lower` entrypoint](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-lower/src/lib.rs)와 [`build.rs`](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-lower/build.rs)는 prebuilt `furiosa-opt-lower-impl`을 참조한다. 고정 release 바이너리의 `tuc.h` 문자열 검색은 `TUC_COMMAND_WAIT`, `INTERRUPT`, `DMA`, `WAIT_INTERRUPT`, `DMA_W`의 다섯 명령 상수만 찾는다. 원본 ELF의 relocation·formatter를 검사하는 [`inspect-rngd-isa.py`](../../../../../hack/polytime/furiosa-npu/inspect-rngd-isa.py)는 다섯 opcode와 이름의 직접 대응을 확인한다. 별도 serializer inventory는 22개 명칭, embedded header 상수와 합쳐 24개 명칭을 제공한다. 이 수는 128개 전체 mnemonic 표가 아니다.

고정 공개 소스 전체 archive(`9b9cf0fdc78df00cdc430eae725a5ad9084a735e`)의 SHA-256은 `7dfb807d03d03ea404522512bd246fb231a50bad8aa25e48c67953fddd1a4275`다. 전체 텍스트 검색에서 128값의 `TUC_COMMAND`/`LoadSfr`/`DmaWide` 의미 표는 발견되지 않았다. 공식 [v0.8.1 lower archive](https://github.com/furiosa-ai/furiosa-opt/releases/download/v0.8.1/libfuriosa_opt_lower_impl-v0.8.1-x86_64-unknown-linux-gnu.a)의 SHA-256은 `f6e4efb913d571ed2e748ed717382ae28806db31444c54158dd1b14047550e79`이며 공식 [SHA256SUMS](https://github.com/furiosa-ai/furiosa-opt/releases/download/v0.8.1/SHA256SUMS)와 일치한다. 해당 archive의 정적 문자열 검색도 전체 opcode 의미 표를 제공하지 않는다. 따라서 128값 일괄 추출을 이 공개 자료만으로 보증할 수 없으며, `rngd-isa-batch-plan.json`의 빈 효과·오류 계약은 그대로 판정한다.

[`build-rngd-isa-batch.py`](../../../../../hack/polytime/furiosa-npu/build-rngd-isa-batch.py)는 원본 compiler를 실행하지 않고 128행·512벡터의 [batch plan](../../../tests/reference/rngd-isa-batch-plan.json)을 만든다. 각 벡터의 32-bit command word와 little-endian byte를 독립 재계산하고 기존 sweep의 네 stimulus와 대조한다. 기존 `Retired`/`Pending`/`LaunchFailed`는 `archived_queue_observation`으로만 보존한다. `expected_state_effect`와 `expected_fault`는 독립 근거가 채워질 때까지 `null`이다. 별도 `semantic_vectors`는 확인된 장치 상태 예시를 수록하며 현재 0개다. strict gate는 opcode마다 architecture status와 출처, 호출법, legal operand domain, state/fault 계약, 독립 oracle·VM receipt가 있는 수치 예를 구조적으로 요구한다. receipt의 신뢰성은 `wasm-direct` runner와 device identity 검증이 담당한다.

```sh
python3 hack/polytime/furiosa-npu/build-rngd-isa-batch.py \
  --driver /path/to/v0.8.1/furiosa-opt-driver \
  --output contrib/polytime-machine-npu/tests/reference/rngd-isa-batch-plan.json --check
python3 hack/polytime/furiosa-npu/build-rngd-isa-batch.py \
  --driver /path/to/v0.8.1/furiosa-opt-driver \
  --output /tmp/rngd-isa-strict.json --require-complete
```

현재 batch plan은 128 opcode와 512 인코딩 벡터, 0 semantic vector를 보유한다. 소프트웨어 이름 24, ELF에서 직접 추출된 이름 대응 5, 네 stimulus 중 하나 이상 retire한 값 23, 관측 결과 `Retired` 74·`Pending` 434·`LaunchFailed` 4다. 이름 없는 값은 104개, 이 네 stimulus에서 retire 응답이 없는 값은 105개다. 완전한 whole-task effect·legal operand·fault·독립 예상 결과 계약은 **0/128**이다. strict gate는 미증명 128값을 출력하고 실패한다. 이는 공개 binary가 사용한 명령의 인코딩과 모든 silicon decoder 상태를 구별하는 판정이다. 실제 단일 VM suite는 이 plan에 legal state setup과 독립 expected result를 추가한 뒤 `wasm-direct` placement를 통해 실행한다.
