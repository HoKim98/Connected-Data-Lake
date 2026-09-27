# RNGD 역공학 방법과 128개 TUC 후보 목록

기준: 2026-09-24 UTC. 이 문서는 공개 원문, 설치된 배포물, 독립 Rust encoder, Linux VFIO VM 산출물의 연결 방법을 한곳에 고정한다. 대상은 Furiosa RNGD의 PCI function `1ed2:0001`과 `furiosa-opt` v0.8.1 계열 TUC word다. TUC의 7비트 opcode 필드는 128개 값을 표현한다. 보관된 네 입력의 queue 결과는 128개 모두에 존재하며, 명령별 합법 operand·전체 task 데이터 효과·오류 복구를 함께 확정한 항목은 **0/128**이다. 최종 통합 판정은 **0%**다.

## 입력 취득과 식별

1. [RNGD 공식 사양](https://developer.furiosa.ai/latest/en/overview/rngd.html)에서 8 PE, 48 GiB HBM3, 256 MiB SRAM, PCIe Gen5 x16과 BF16/FP8/INT8/INT4 정격을 취득한다. [공개 runtime 설계](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/DESIGN.md)에서 host→bootloader→firmware→task와 submission/completion ring, DMA, 256-byte task chunk를 취득한다. [공개 bootloader ABI](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/abi/src/bootloader.rs)는 서명된 image의 주소 계약을 제공한다.
2. 공개 소스 revision `9b9cf0fdc78df00cdc430eae725a5ad9084a735e`와 v0.8.1 x86_64 Linux release artifact를 고정한다. 설치된 Debian kernel source `furiosa-driver-rngd-2026.3.1`의 위치는 `/usr/src/furiosa-driver-rngd-2026.3.1/`이다. `dpkg -S`로 package 소유권을 읽고 `sha256sum`으로 입력을 식별한다. 배포물에서 추출한 field·offset·상태 전이는 Rust 코드로 새로 작성한다.
3. 고정 SHA-256은 driver `32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049`, bootloader `b415bdedd9e886f1a411e37af61471129efed2fb370bb1b2cf43cded83df8543`, service firmware `f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486`, TUC object `f158fbbd7df7e197ed6e5d72ff5229e7cbded488616fd16497c68af67db42e2b`다. 개별 driver source의 해시는 [상위 상세 기록](../../../REVERSE_ENGINEERING.md)에 있다.

입력 경로와 모든 비교는 고정 해시를 기준으로 한다. 공개 정보와 배포물 분석으로 얻은 소프트웨어 ABI, silicon queue의 관측값, 수치 연산의 실제 데이터 효과를 각각 독립 항목으로 취급한다.

## 바이너리에서 word와 제어 경로를 복원한 순서

1. ELF section·symbol·relocation·`.eh_frame`을 읽어 함수 경계를 잡는다. `nm -C`, `readelf`, `objdump`와 [정적 inspector](../../../../../hack/polytime/furiosa-npu/inspect-rngd-isa.py)를 사용한다. formatter 문자열의 물리적 배열은 이름 후보이며, formatter의 index·length·signed-relative pointer table이 이름 순서를 정한다.
2. serializer에서 객체 field load→mask→shift→OR→little-endian store를 추적한다. `Execute` serializer ELF VA `0x6c80200..0x6c81582`, dispatch table `0x15a9a10`, 해당 branch `0x6c8028e..0x6c802bd`가 재검사 좌표다. 내부 variant tag `11`과 실제 hardware opcode `16`은 별도 값이다. C bitfield packer와 Rust encoder의 word를 서로 대조한다.
3. 배포 ELF의 file offset `[0x1382217,0x138863f)`에서 `!<arch>\n` System V archive를 추출한다. 60-byte member header, 짝수-byte padding, GNU long-name table을 따라 AArch64 `builtin.o`, `printf.o`, `tuc.o`를 분리한다. 이들의 symbol·relocation으로 queue producer, completion consumer, interrupt handler의 순서를 연결한다. queue free helper의 counter 변화와 completion handler의 reusable head를 함께 읽는다.
4. `npu_pdma_ioctl.c`의 image copy 진입점에서 `npu_mgmt.c`의 `GET_SHMEM_INFO` 호출, `npu_mgmt_ncdev.c`의 `PE_ATU`, `npu_pe_ncdev.c`의 `NPU_INIT`, `doorbell_device.c`의 SQ/CQ head·tail로 역추적한다. object field offset과 BAR register offset은 별도의 주소 체계로 기재한다. 설치 driver의 ioctl과 공개 runtime의 ioctl은 각각의 ABI로 기재한다.
5. [명령 소스](../../src/arch/furiosa/rngd/opcode.rs)는 7-bit opcode, option bit 0, 6-bit operand index 네 개의 packed word를 독립 생성한다. [task 생성기](../../src/arch/furiosa/rngd/dot.rs)는 AArch64 제어 word, TUC command word, DMA descriptor, SFR map, BF16 TRF weight pack을 독립 생성한다. 장치 부트와 PE IPC에는 고정된 공식 signed bootloader·service firmware를 사용한다. Weaver 호출은 이 생성 경로에 포함되지 않는다.

## PCI, BAR, ioctl, DMA, ring의 실제 접점

| 접점 | 고정된 표현 | 근거·적용 대상 |
| --- | --- | --- |
| PCI function | vendor:device `1ed2:0001`, header type 0 | [공식 host PCI 문서](https://developer.furiosa.ai/v2026.1.0-rc2/en/device_management/host_tuning.html), [직접 PCI 구현](../../src/arch/furiosa/rngd/virt.rs) |
| BAR0 bridge | `0x40000000` bridge window와 `0x40020000` 관리/MSI-X window | 설치 driver source, [BAR 설계](VIRT_PCI.md) |
| BAR0 관리 SQ/CQ | SQ tail/head `0x100400/0x100408`, CQ tail/head `0x100164/0x100168`, SQE/CQE `0x10016c/0x1001ec` | `doorbell_address_map.h`, `doorbell_device.c`; 관리 ring은 32 word, payload 최대 29 word |
| BAR2 PE queue | PE당 512 MiB stride, base `0x400000`, tail/head `0x400800/0x400900`, window `0x401000` | 설치 driver와 [직접 PCI 구현](../../src/arch/furiosa/rngd/virt.rs) |
| BAR4 | host-visible HBM aperture | aperture 크기·공유 조건은 PCI resource와 활성 PF 구성에서 읽는다 |
| HBM·PF window | inward base `0xc000000000`, 총 48 GiB, firmware reserve 512 MiB, PF PE-address displacement 256 MiB | `npu_address_map.h`; PE-visible 예 `0xc010300000`, PDMA 예 `0xc020300000` |
| 관리 명령 | `GET_SHMEM_INFO` ID 128/type 7 → signed image PDMA → `PE_ATU` ID 0 → `NPU_INIT` ID 102 | driver 관리 ring 및 [공개 runtime 설계](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/DESIGN.md) |
| 공식 PE IPC | `URING_CMD` opcode 0, inline payload 16 byte; PE ring 127 slot, payload 최대 125 u64 | [제어 계약](CONTROL.md), 설치 driver; completion ID·opcode·status를 결합한다 |
| 공식 PDMA ioctl | segment `{source:u64,destination:u64,length:u64}` 24 byte; pageable D2H/H2D opcode 0/1, dma-buf D2H/H2D 3/4 | `npu_pdma_ioctl.c`, [제어 계약](CONTROL.md); TUC DMA와 다른 namespace |

직접 경로의 `Session::open_virt`는 Linux guest의 PCI 주소를 받아 `wasm-direct-core` PCI/VFIO IOVA와 PLDA scatter-gather DMA, BAR mapping, 관리 SQ/CQ, PE IPC를 순서대로 설정한다. PCI function 소유권은 VFIO의 IOMMU group에 속한다. kernel node 경로의 `/dev/rngd`와 `furiosa-smi`는 공식 driver ABI를 사용한다. 두 경로의 관측값은 서로 다른 열에 보관한다. 구현 파일은 [virt.rs](../../src/arch/furiosa/rngd/virt.rs), [runtime.rs](../../src/arch/furiosa/rngd/runtime.rs), [자체 Linux driver](../../../../../examples/furiosa-npu-driver-rngd)다.

## Linux VM 격리와 실장 수령증

물리 function 한 개를 IOMMU group 단위로 `vfio-pci`에 넘기고 QEMU `q35,accel=kvm` guest에 `vfio-pci,host=<host BDF>`로 전달한다. guest의 PCI BDF, vendor/device, BAR extent, IOMMU group, kernel, firmware hash를 실행 manifest에 남긴다. host wrapper는 exclusive `flock` 아래 원래 driver를 해제하고 VFIO에 bind하며, 종료 trap에서 원래 driver를 다시 bind한다. 이 절차는 [VM 설계](VIRT_PCI.md)의 ownership 단계와 [/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/bf16-audited-9e.log](/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/bf16-audited-9e.log)의 `HOST_DRIVER_RESTORED` 행으로 연결된다.

VM 내부 명령은 `wasm-direct run --machine rngd --machine-npu-pci "$NPU_PCI" --machine-npu-bootloader /tmp/furiosa-opt-bootloader.signed --machine-npu-firmware /tmp/furiosa-opt-firmware.bin --machine-memory /tmp/matvec.memory --machine-memory-output /tmp/matvec.output /tmp/matvec.poly`다. 실제 기록에는 `r0=0`, `r1=64`, `r2=256`, `--machine-npu-guest-weights 256`도 들어간다. [8×16 BF16 fixture](BF16_VM_CONTRACTION.md)는 guest command 7의 종료 코드 0과 command 8의 32-byte output 비교 종료 코드 0을 남겼다. 출력 FP32는 `(-3,-39,42,6,15,-21,-57,24)`다. 로그 SHA-256은 `8a8eec5f1712afc180f5cc79b2e0a2d34885d8287bd689f966324da71531b7b6`다.

동일한 VM 경로에서 GPT-OSS checkpoint `model.layers.0.self_attn.k_proj.weight`의 8×16 tile을 읽은 결과는 [/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/gptoss-tile-9e.log](/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/gptoss-tile-9e.log)에 있다. 그 SHA-256은 `62181445aaef3c8ed1ffb168c30ab9cbae7f213ec126ae3d2e700f56b6e73a69`다. 이 두 산출물은 지정된 BF16 tile·주소·firmware·단일 PE의 실제 출력이다.

## 바이트코드 제작과 수치 경계

`dot::task`는 3,584-byte task를 생성한다. 처음 1,024 byte는 AArch64 제어 프로그램이며 256-byte descriptor 네 개는 offset `0x400`, `0x500`, `0xc00`, `0xd00`에 있다. main map은 `0x600`에 있고, BF16 packed weight는 2,048 byte다. AArch64 제어 프로그램이 TUC queue에 12개 word를 게시하고 DMA+WAIT, TRF load, SFR load, `Execute` unit mask `0x27`, `WAIT_TU`, output DMA+WAIT를 진행한다. `dot::scalar_task`는 장치 output의 FP32 accumulator를 다음 task의 seed로 싣는다. [runtime.rs](../../src/arch/furiosa/rngd/runtime.rs)의 `matvec_large`는 16-term fast task를 먼저 보내고, FP32 행 순서와 bit가 다른 행만 한 열당 하나의 비영 BF16 계수로 다시 DPE에 보낸다. 마지막 bit 대조를 통과한 장치 출력만 게스트 메모리에 게시한다. 이 확장 경로는 코드 생성과 `cargo check`가 완료된 상태이며, 위 VM 수령증은 8×16 경로에 적용한다.

`contrib/polytime/src/rngd.rs`의 host placement는 guest marker를 주장으로 받아들이고 linked opcode body SHA-256, ABI, read-only Xpcadd 상수, 메모리 범위와 실제 `NpuMachine` lowering을 독립 확인한다. 128×2880 BF16 head와 bound 8..128 rows/16..4096 columns의 generic matvec은 64-bit/32-bit body별로 별도 hash를 고정한다. 다른 image revision은 새 hash와 bound record를 요구한다. 이 경로의 실제 VM HTTP decoder 산출물은 최종 통합 manifest에 속한다.

## 128개 TUC word의 공통 호출법

다음 식이 `n=0..127` 각각의 word 호출법이다. `o=[a,b,c,d]`의 원소는 `0..63`, option은 `0/1`이다. little-endian 4 byte를 TUC queue entry에 쓴다. 값의 수가 128인 근거는 **인코딩 폭**이며, 물리적으로 유효한 명령 수는 각 row의 동작 근거로 결정한다.

```rust
use polytime_machine_npu::arch::furiosa::rngd::opcode;
let word = opcode::command_word(n, [0, 1, 2, 3], false)?;
let control = opcode::universe_probe(n, [0, 1, 2, 3], false, record)?;
```

`word = (n << 25) | (a << 19) | (b << 13) | (c << 7) | (d << 1) | option`이다. `record`는 소유된 DRAM의 64-byte aligned nonzero 주소다. `universe_probe`는 256-byte AArch64 task를 만들고 TUC general register 0..3을 0으로 채운 뒤 word를 publish하며 최대 `0x40_0000`번 head를 읽어 32-byte record를 쓴다. record는 `opcode`, `outcome`, 남은 poll 수, 마지막 head의 LE u64 네 개다. 아래 네 표본은 각 행에서 순서대로 `0000/0`, `0123/0`, `0000/1`, `0123/1`이다. `R`은 queue head 진행, `P`는 poll 한도까지 head 대기, `F`는 보관 runner의 IPC completion mismatch/loss다. `R`은 수치·메모리 효과를 포함한 판정과 별개다. `P`는 reserved 판정과 별개다. 표의 word는 **예상 byte 표현**, R/P/F는 **보관 요약 JSON에 기록된 결과**다. 실제 legal operand와 전체 효과는 모든 행에서 미확정이다.

보관 자료는 [opcode-universe.json](../../tests/reference/rngd-opcode-universe.json)의 512개 항목 요약이다. 이 JSON이 적은 raw sweep SHA-256은 `1fd632d5e8a832c67a7b8c1d3dbf531cd0c459546cf31bba6414f94bea57420b`다. raw JSONL 자체는 현재 workspace에 보관돼 있지 않다. [instruction-semantics.json](../../tests/reference/rngd-instruction-semantics.json)의 `data_effect_established` 17개 표기는 소프트웨어 기술 상태이며, 모든 row의 `whole_task_execution`은 `null`이다. 따라서 명령별 전체 물리 효과의 완료 수는 0이다. `serializer_name` 23개와 공개 header 이름은 source에 나타나는 명칭으로 적는다. 출처가 고정된 named variant의 별도 canonical 예는 [ISA_128_CALLS.md](ISA_128_CALLS.md)와 [ENCODINGS.md](ENCODINGS.md)에 있다.

| n | 소스 명칭과 제안된 의미 | 0000/0 word:결과 | 0123/0 word:결과 | 0000/1 word:결과 | 0123/1 word:결과 | 전체 효과 |
| ---: | --- | --- | --- | --- | --- | --- |
<!-- GENERATED_OPCODE_ROWS -->

## 근거 경계와 재수집 항목

128개 행의 word와 queue 결과는 보관 요약의 범위다. 23개 값은 네 표본 중 하나 이상에서 `R`을 기록했고 105개 값은 해당 네 표본에서 head 진행 자료가 없다. 이는 모든 25-bit payload를 소진한 분류가 아니다. 개별 명령의 합법 operand, precondition, read/write byte, 오류 결과, 큐 순서, PE reset 이후 상태와 full-task 결과를 한 Linux VM 실행의 raw record로 결합하면 각 row의 물리 의미를 확정할 수 있다. 출력 record에는 word, operand register/SFR의 입력과 출력, DRAM guard, head/tail, CQ ID/status, timeout, firmware hash, PCI BDF를 둔다. 새 raw JSONL과 SHA-256을 manifest에 넣는다.

공식 [GPT-OSS-120B 모델 카드](https://huggingface.co/furiosa-ai/gpt-oss-120b)의 공개 FXB는 4 RNGD/32 PE와 `furiosa-llm serve`의 `POST /v1/chat/completions`를 제시한다. [2025년 공식 발표](https://furiosa.ai/blog/serving-gpt-oss-120b-at-5-8-ms-tpot-with-two-rngd-cards-compiler-optimizations-in-practice)는 별도의 2장 구성에서 5.8 ms TPOT를 제시한다. 두 구성은 checkpoint·FXB·SDK·batch·요청 길이를 manifest에 각각 기록한다. 현 VM 직접 경로가 확립한 출력은 위 두 tile이며, 전체 모델·성능·학습·FFT·sparse·비선형·다중 PE와 나머지 ISA의 단일 통합 판정은 0%다.
