# RNGD encoding reverse engineering

## Implemented scope and evidence boundaries

The user-specified final verdict is **0%**: a single Linux VM run through
`wasm-direct run` or `wasm-direct gateway` has yet to complete the whole ISA,
model catalog and matched serving benchmarks. The latest archived direct
runner, `rngd-complete-acceptance-run-7.json`, reported 217/254 cases, with
37 failures; its physical-host execution path does not count toward the
specified VM/`wasm-direct` acceptance. The earlier
`rngd-complete-acceptance-run-1.json` reported 6/250 cases. Static extraction,
compilation, direct device execution and VM execution each have separate
evidence scopes.

The executable backend covers BF16 dense contraction, integer vector logic,
FP32 scalar graphs, analytic reverse-mode differentiation and SGD, radix-2
FFT, CSR matrix/vector multiplication, composed nonlinear functions, and a
bounded pretrained Qwen3 decoder. Native arithmetic is performed by RNGD
DPE/vector/commit engines. Host code constructs commands, copies tensor bits,
computes constant coefficients, and chooses the next token. It does not run a
CPU model as an execution fallback. The independent CPU model is a checker.

The implemented VM hardware contract currently covers a driverless BF16
8×16 contraction and one key-projection tile read from the downloaded
GPT-OSS-120B checkpoint. The direct PCI route uses a VFIO IOMMU mapping,
PLDA scatter-gather DMA, management SQ/CQ, PE address translation, PE IPC,
and a task body emitted from PolyASM. The exact-output receipts are
`/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/bf16-audited-9e.log` and
`/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/gptoss-tile-9e.log`. Both
receipts include a successful `wasm-direct run --machine rngd
--machine-npu-pci` inside KVM, exact 32-byte FP32 output comparison, and host
driver restoration. FP8/INT8/INT4 contraction, full-chip/multi-PE scheduling,
hardware sparse and indirect modes, arbitrary reduction geometries, and the
full special-value/rounding domain require their final VM checks. Published
peak throughput and four-card LLM performance require matched measurements.
Architectural extension points for other NPUs/TPUs provide target structure;
their device-specific backends require implementation.

Static extraction sections below describe what each individual inspection
proves. A static field decoder alone does not establish native execution;
the native and VM sections identify the schedules whose execution is checked.
All reverse-engineering methods, including rejected geometry candidates,
are consolidated here rather than separate investigation logs.

`rngd-acceptance-requirements.json` maps each of the 15 full-scope hardware
requirements to implementation paths, evidence files and the exact bounded
scope those files establish. Every full-requirement verdict remains false.
The connected spectral model supplies VM/native evidence for BF16 projection,
FFT/IFFT, nonlinear arithmetic, CSR and SGD in one workload; it supplies no
coverage for all hardware modes. The decoder receipts establish one pretrained
checkpoint and four synthetic configurations. Full hardware semantics,
independent PCIe execution, multi-PE/card execution, full catalog coverage and
matched published performance retain their separate completion obligations.

## PCI bootstrap 복원 절차와 VM 실장 근거

### 입력 고정과 획득

분석 입력은 실장 RNGD 4개가 장착된 `furiosa-npu-sandbox` 호스트의
`furiosa-driver-rngd` Debian package 2026.3.1 설치 소스다. 소스의 위치는
`/usr/src/furiosa-driver-rngd-2026.3.1/`이며 `dpkg -S`가 소유 package를
확인한다. 분석 대상 파일을 해시로 고정하고 코드를 재배포하는 대신 필요한
인터페이스 사실만 독립 Rust 타입과 검증 함수로 표현한다.

| 소스 파일 | SHA-256 | 추적 대상 |
| --- | --- | --- |
| `src/npu_pdma_ioctl.c` | `8392cac7b151a793f5f41651e230e5aff91da95d764c789c7f6c97ae1fe23fa1` | PE image의 HBM DMA 배치, lines 72–145 |
| `src/npu_pe_ncdev.c` | `aa648ba54d18d121b675fd0d14049416c22a98c9d8da25fdd09565be78dcaece` | `NPU_INIT` payload, lines 109–129 |
| `src/npu_mgmt_ncdev.c` | `dd95fe9c69b0593dcfc5d6f1831042fa200129094fd5e935f139d86fa7037cd8` | HBM ATU 검증 및 `PE_ATU` payload, lines 213–282 |
| `src/doorbell_device.c` | `372ce4e5f9de44164ca8c7dce981fb3deb28f43977ac6f72344d0090bb22a03d` | SQ/CQ head·tail과 doorbell entry, lines 22–155 |
| `src/doorbell_address_map.h` | `4f437a769b322cac9964a6b31a4a8df2f14e2fb105d77e50213a31c2b5b82dc6` | SQ/CQ ring의 register·memory 상대 주소 |
| `src/npu_fn_config.h` | `127f1e85a7687e07d85eafddbd77232cadb1773f3356a23331a8e631b2c3feba` | BAR0 doorbell memory `0x100000`, control `0x100400` |
| `src/npu_mgmt.c` | `0fd39c25e07c2aca9f147e41f75c6f9ebc6f4e3fbf9af2be198a2801321c7d48` | `GET_SHMEM_INFO` 호출·3-word CQ 응답, lines 455–493 |
| `src/npu_address_map.h` | `6737b9ac72f92eebfe08beac92807ff03513bb94411d0f9257d26fa5125ef975` | inward HBM base `0xc000000000`, 48 GiB total, 512 MiB firmware reserve, PF의 256 MiB PE 주소 displacement, lines 43–60 |
| `include/npu_mgmt_adm_uapi.h` | `cc21496cb452c9d4ca7134496aed257b90738e22c6c737dd015f0e2aad9bd83c` | command ID와 entry 구조, lines 24–123 |

분석은 ioctl 진입점에서 firmware image의 실제 이동을 거슬러 추적했다.
`npu_pdma_copy_pe_fw`는 관리 명령 `GET_SHMEM_INFO`(ID 128)에 shared-memory
종류 7을 보내고 offset·size를 받는다. 관리 응답이 유효한 경우 그 영역을
8개 PE slot으로 나눠 PE 번호를 더한다. 소스에는 fallback offset
`0x0e700000`과 길이 16 MiB도 있다. PDMA 목적지는 inward HBM base에
offset과 slot displacement를 더한 주소다. 따라서 BAR0에 image 주소를
쓰기 위한 미확인 register를 상정할 근거가 없다. 독립 구현의
`BootloaderRegion::placement`는 IOVA, PE 번호, slot 길이, DMA 목적지를
함께 검증한다.

PDMA 완료 뒤 `NPU_INIT`(ID 102)의 5개 payload word가 PE mask, virtual
device ID, image 크기, PE-visible 주소 하위 32비트와 상위 32비트를 담는다.
`PE_ATU`(ID 0)는 type, PE mask, 40-bit HBM base, 40-bit size를 packed
형식으로 담는다. `doorbell_device.c`는 command word, payload 수, payload
순으로 SQ를 채우고 tail을 올리며, CQ의 command ID·반환 코드·payload 수를
검사한다. 이 순서와 크기 계약은
`src/arch/furiosa/rngd/virt.rs`의 `AdminCommand`, `BootloaderRegion` 및
`pe_firmware_region_response`에 들어간다. `Session::open_virt`는
PCI 소유권·BAR extent·bridge identity·link·PF assignment·idle channel을
확인하고 관리 doorbell의 `GET_SHMEM_INFO` 응답으로 PE image 영역을
검증한다. 이어 signed image DMA 왕복, PE_ATU, completion queue pinning,
NPU_INIT 및 PE IPC를 실행한다. 관리 doorbell의
SQ tail/head는 BAR0 `0x100400`/`0x100408`, CQ tail/head는
`0x100164`/`0x100168`, SQE/CQE 시작점은 `0x10016c`/`0x1001ec`다.
독립 구현은 32-word ring과 최대 29 payload word를 검사하고 완료 ID와
firmware return code를 확인한다. VM 실측은 아래 §virt-pci에 기록한다.

### VM의 물리 장치 검증 절차

호스트 `0000:e4:00.0`은 `1ed2:0001`이고 IOMMU group 99에 단독으로
속한다. 실행 전 `/dev/rngd/npu3*`의 사용자를 확인하고 실행물의 SHA-256을
고정한다. `flock`을 잡은 wrapper는 해당 PCI function의
`driver_override`를 `vfio-pci`로 지정하고, `furiosa_rngd`를 unbind한 뒤
VFIO에 bind한다. QEMU `q35,accel=kvm`은 `vfio-pci,host=0000:e4:00.0`으로
그 function 하나를 Linux guest에 전달한다. guest는 자체
`examples/furiosa-npu-driver-rngd` module을 load해 PCI identity,
BAR bridge product `0x511`, 8 DMA channel, negotiated PCIe x16 speed index 5를
읽는다. wrapper의 exit trap은 VFIO unbind, override clear, 원본 driver
rebind를 수행하고 `HOST_DRIVER_RESTORED`를 확인한다.

2026-09-24 03:36 UTC의 첫 pass-through 수집은 guest PCI function 1개와
`RNGD_BOUND=1`을 확인했다. 기존 `furiosa-smi ps`는 종료 코드 0으로 빈
process 표를 냈다. `furiosa-smi info`는 `device_sn` 관리 속성을 읽는
지점에서 오류를 기록하고 장치 행을 출력하지 않았다. 이 결과는 bind와
관리 ABI의 첫 경계를 확정하며 `info` 동등성, firmware 실행, inference의
완료 판정으로 사용하지 않는다. 실행 로그는
`/mnt/build/polytime-npu-work/vfio-vm-first/`에 보관한다. `boot.log` SHA-256은
`5bae4b8edd34f4dcad1ac96ba41466e086dddce555f0f927735730aa5fcd9700`,
`command-2.log`는
`393ef263912f19371c01db20dc279235f4c88eb3b7440478c73d90795a9c07a6`,
`command-3.log`는
`45e055263ced8ace1173fd6712aba65ebd47ff3463ecdb45b60ecebec18b68d9`이다.

### 자체 Linux driver의 관리 ABI와 VM 확인

2026.3.1 driver source `npu_mgmt.c:262–288`은 관리 cdev와 sysfs
속성 그룹을 한 `rngd_mgmt` class device에 붙이고 실제 `devt`로
`cdev_device_add`를 호출한다. `npu_mgmt_ncdev.c:462–471`은 `busname`에
PCI BDF를 출력한다. 분리된 class에 문자 장치를 게시한 첫 자체 모듈
SHA-256 `7513340a371be8b7e0b6c559a18cbc6dc1739390bd32a6a90a4deef7cafebe9c`는
9e 단독 VFIO/KVM guest에서 관리 ioctl, dmar 설정, 4 KiB DMA 왕복 및
64-byte PE firmware upload를 통과했다. 설치된 `furiosa-smi info`의
장치 행은 `couldn't read device bdf`로 거절됐다. guest syscall trace는
`busname=0000:01:00.0` 13-byte 읽기 성공과 같은 관리 장치의 `dev`
접근 시도를 기록한다.

공유 class와 관리 `devt`를 구현한 모듈 SHA-256
`d5305ff6586cc76ec6d99190485cc1ab63eaae1874bdfe7a787582494e630a45`는
9e 단독 Linux VM의 8개 명령 전부 종료 코드 0을 기록했다. 관리 장치의
`dev`는 `240:16`이었고, 기존 `furiosa-smi info` 및 full 형식은
`rngd npu0`, BDF `0000:01:00.0`, serial `RNG26300100389Q`, firmware
`2026.2.2, c96cc0d` 행을 출력했다. `furiosa-smi ps`와 독립 관리·DMA
probe도 통과했다. 종료 후 wrapper의 `HOST_DRIVER_RESTORED`와 별도
호스트 검사는 원래 `furiosa_rngd`, override `(null)`, QEMU 공백과
공식 SMI 네 행을 확인했다. 근거는
`/mnt/build/polytime-npu-work/driver-agent-vm-9e-smi-layout.log`이며,
실패 trace는 `driver-agent-vm-9e-smi-trace.log`에 있다.

VM 행의 전력 `0.04 W`는 호스트 공식 표의 약 `39 W`와 차이가 있었다.
해시 `e7c576ec4f4173216ae7c8950aad8f81040241ba147d391cffb81199b383fa05`의
`npu_mgmt_hwmon.c:186–193`은 power RMS와 max 원시 단위에 1000을
곱해 hwmon microwatt로 게시한다. 최신 자체 모듈 SHA-256
`eb94ac0f71ced626f40ff3aac51a534e17f780dc819e4639a4eba96eb0856284`는
그 변환, 130개 로컬 테스트, TCG VM의 관리 `dev`·문자 장치 검사를
통과했다. 이 모듈은 PE ATU 제출 때 열린 PE가 없는지 확인하고 ID 0의
`-16`에 한해 ID 103과 ID 0을 각 한 번 더 제출한다. 9e 단독 VFIO/KVM
재시험의 guest 명령 9개는 모두 종료 코드 0을 기록했다. 설치된
`furiosa-smi info`와 full 형식은 `38.00 W`, hwmon은
`HWMON_POWER_UW=38000000`을 출력했다. 종료 뒤 별도 host 확인은
원래 `furiosa_rngd`, override `(null)`, QEMU 공백, 공식 SMI 네 행을
확인했다. 근거는
`/mnt/build/polytime-npu-work/driver-agent-vm-9e-power-atu.log`다.
동일 모듈 SHA, runner SHA
`6a0afc880b3efe78bcee3566b7d173ffadce603c7f43e97bd17b55b9973adbc5`,
8GiB KVM의 marker 통합 시험에서는 guest 명령 11개가 모두 rc0이었다.
`wasm-direct run --machine rngd --machine-record 7810 --machine-npu-chip 0`이
자체 커널 드라이버의 PE open·firmware staging·IPC를 거쳐 PolyASM을 실행했고,
32바이트 FP32 출력의 exact compare가 `CUSTOM_DRIVER_MARKER_EXACT=1`을
기록했다. 종료 뒤 호스트 드라이버·override·공식 SMI 네 행도 복원됐다.
로그 `/mnt/build/polytime-npu-work/driver-agent-vm-9e-marker-7810-8g.log`의
SHA-256은
`6c07a4b32fbe6a796b7f2e0f37239111d79c87a083849385f8ea7e8a2519b98f`다.
첫 통합 VM은 208MiB initramfs에 자동 산정 RAM 1618MiB를 배정해
부팅 시 가용 182MiB를 기록했고 SMI loader 오류와 `wasm-direct` rc139가
발생했다. 아카이브 속 `libfuriosa_smi.so`는 regular file이며 공식
라이브러리 SHA와 일치한다. 동일 아카이브의 PCI 없는 2GiB TCG에서는
SMI loader와 `wasm-direct` session 탐색이 실행됐다. 명시적 8GiB
runner 옵션의 TCG에서는 SMI ps와 `wasm-direct --help`가 rc0, 위
8GiB KVM에서는 실제 PE 추론까지 rc0을 기록했다. 이 시험 경로의
RAM 증량이 동적 로딩과 추론 실패를 해결했다.
여러 카드의 peer DMA는 별도 VM 검증 대상이다.
세부 source hash·방법·VM 판정은
[driver example의 역공학 문서](../../examples/furiosa-npu-driver-rngd/REVERSE_ENGINEERING.md)에
기록한다. 이 자체 드라이버 검사는 전체 모델·성능 최종 판정과 별개다.

이 순서는 각 전송·명령의 출처를 source line과 output log로 연결한다.
opcode 0..127 전체의 입력 전제, payload, memory effect, fault, 수치
출력은 `PRIMARY_SOURCE_CONTRACT.md`의 통합 판정에 따라 묶어서 검증한다.
현재 128개 opcode의 `whole_task_execution` 표기는 모두 비어 있고,
111개 opcode의 `data_effect_established`가 false다. 따라서 128개 전체
행의 완료 boolean을 전체 실리콘 명령어 의미로 승격하지 않는다.

### `.poly` 코드 생성과 VM 실행 경계

`examples/rngd-polyasm-fixture.rs`는 8개의 i32 lane에 대해
load → multiply by 2 → add 2 → store → return을 가진 616-byte PolyASM
컨테이너를 생성한다. `wasm-direct build --machine rngd`는 실제 loader와
RNGD selection을 통과해 2,816-byte 명령 이미지를 출력했다. 별도
`examples/rngd-polyasm.rs 1` emitter가 생성한 이미지와 `cmp`로 모든
byte가 일치했다. 입력 `.poly` SHA-256은
`eca1ae9e86fb709e71002d6e81a158fe79f5fdbe8c5c2ad1f3e77a5bd30dda6a`,
출력 `.rngd` SHA-256은
`d47405237a8a32fd7614e63ecb8919d862d2d04b0be7bdd30df9be57e460f5ca`다.
`NpuMachine::emit_label`은 진입 지점의 이름을 장치 동작 없이 받으며,
`selected`는 실제 branch/call opcode를 거절한다. 이 검증은 직접 생성된
명령 byte의 동등성을 확정한다.

동일한 `.poly`와 pinned signed images를 Linux 7.0.0-30 KVM guest로
전달하고 실제 `1ed2:0001` function을 VFIO로 할당한 뒤
`wasm-direct run --machine rngd`를 실행했다. 첫 실행은 자체 driver의
`device_state=1`에서 정지했다. 로그 SHA-256은
`boot.log=03a84c00aeee2c888dedfb4b798fa55551861a5ccf7db85e5a7683d6e360d9ed`,
`command-1.log=cddf34ff42aac4c8444784f1d60a7e204a92b1dca79ebb23184c5ef1cf51c49a`다.
이 수집은 `/mnt/build/polytime-npu-work/vfio-vm-wasm-direct/`에 있다.

PCI probe가 mapped doorbell의 오류 word와 heartbeat 두 샘플을 읽도록
한 다음, 모듈 SHA-256
`36b3a3ed8a5c099080a32cd095f7c3f44a269a143518bc8cec35375d6d1ecb0f`로
같은 VM 실행을 수행했다. 샘플은 `hardware=0x0`, heartbeat
`175676 -> 175678`을 보였고 management readiness와 occupancy check가
진행됐다. 다음 경계는 `/dev/rngd/npu0ch0`의 firmware upload ioctl에서
발생한 `ENOSYS`다. 로그는
`/mnt/build/polytime-npu-work/vfio-vm-wasm-direct-health/`에 있고 SHA-256은
`boot.log=5a2205074abcf37ffc85a4f395fde352f0c1901d47d2f3861e7a50580a6dacbc`,
`command-1.log=68b72675192a9bdecd89efb81d2defc66e2ecc68cba30c873c00a1d1bf3f7012`다.
각 실행의 wrapper는 호스트 function을 `furiosa_rngd`에 재바인딩하고
`driver_override=(null)`을 확인했다. 후속 직접 PCI VM 결과는 아래
§virt-pci의 signed-image upload, ATU, IPC와 exact output readback으로
기록한다.

### virt-pci의 Linux VM 실측

동일한 물리 function을 `q35` guest의 독립 PCIe root port에 연결했다.
`intel-iommu,intremap=on,caching-mode=on`과 KVM split IRQ chip이
게스트 IOMMU group을 구성했다. Linux 7.0.0-30 guest에서 VFIO 관련 모듈
6개가 모두 적재됐고, RNGD는 `0000:01:00.0`, IOMMU group 4로 나타났다.
동기 sysfs 쓰기로 게스트 function을 `vfio-pci`에 선결합한 후
`wasm-direct run --machine rngd --machine-npu-pci 0000:01:00.0`을 실행했다.
시스템 호출 기록은 VFIO API version·Type-1 지원 확인, group container
attach, IOMMU 설정, device fd 획득, 2 GiB BAR0 mmap을 보인다. PLDA bridge
identity, link와 8개 채널 상태 확인을 통과한 뒤 결과는
`StageBootloader`의 명시적 계약 오류였다. 이 단계에서 이미지 DMA와
추론 출력은 실행 근거를 기다린다.

원본 기록은 `/mnt/build/polytime-npu-work/vfio-vm-virt-pci/`에 있으며
`boot.log` SHA-256은
`96d31d5bed0cbd36af2dcb2073ea7a27c557e40a39d18847bb5eacb55bfe6620`,
`command-7.log`는
`0da6a3bb2b0011ba20f4108cab745f51febd8d718b2363b3d450534d00cb8324`다.
호스트 wrapper는 종료 시 `furiosa_rngd` 재바인딩을 확인했다.
첫 unbound guest 실행의 core 비동기 driver binding에서 발생한
`permission denied`를 기준으로, `virt::bind_vfio`는 일반 sysfs 쓰기로
unbound function을 선결합하고 override를 해제한다. 이후
`PciDevice::open`이 VFIO BAR와 config를 소유한다.

이 동기 결합을 포함한 생산 빌드 SHA-256
`51d3b209c90a640a9153e38b4a947aead5e726a3e86aa5d7653caecce43fc857`을
다시 동일한 VM에 전달했다. 게스트 준비 명령은 VFIO 모듈 적재만 수행했고,
RNGD function의 결합·매핑·PLDA 검사 모두 `wasm-direct run` 프로세스에서
진행됐다. `vfio-pci` reset 완료 뒤 `StageBootloader` 경계까지 도달했다.
원본 기록은 `/mnt/build/polytime-npu-work/vfio-vm-virt-pci-autobind/`이고
`boot.log` SHA-256은
`eb034a6179b7b8c12ebee25352b219b7acecf18dbd814e5b83c76aeb0d48987d`,
`command-7.log`는
`031865711d45fdeb37de63eb94bf5c255556ac4004f6909a445deed66be77655`다.

관리 SQ/CQ 전송을 추가한 생산 빌드 SHA-256은
`76cd4b84b4e7d986c0ef20aeaf370e498e320ca6bab68d05b9a9be965407d374`다.
동일한 `wasm-direct run` VM 실행은 `GET_SHMEM_INFO` ID 128을 게시하고
matching completion, 성공 반환 코드, 세 word payload 및 8개 PE slot 범위를
검증한 다음 `StageBootloader` 계약 오류에 도달했다. 이 도달 지점은 실제
관리 doorbell 왕복의 근거다. 수집물은
`/mnt/build/polytime-npu-work/vfio-vm-admin-query/`에 있으며 `boot.log`
SHA-256은
`e714c198c7eeed04dcf329d6be6a63b6ac517850f5628827a20b874cc9444d80`,
`command-7.log`는
`af8549e07b3693988ceed66733650a07e9378831cebfa6e3bb4db5ba980416b6`다.

현재 직접 경로의 독립 검증은 BAR0 function assignment 5개 word를
live readback해 PF index 0, PE0 bitmap, DMA channel 0..7 bitmap,
doorbell index 0, function ID 0을 먼저 확정한다. 이어
`GET_SHMEM_INFO`가 제시한 PE별 slot에 signed bootloader 12,797 bytes를
PLDA scatter-gather DMA로 배치하고 같은 범위를 D2H로 읽어 원본 bytes와
대조한다. PE_ATU를 NPU_INIT 앞에 제출하고, VFIO PCI reset이 남긴 PE0
점유 상태(-16)는 management ID103 NPU_DEINIT 한 차례와 PE_ATU 재시도로
복구한다. 완료 page는 47-bit IOVA에 pin하고 PE0 ring을 BAR2 VFIO
window로 map한다. 마지막으로 직접 생성한 task를 PE IPC로 제출하고
FP32 output 32 bytes를 exact compare한다. 일반 8×16 BF16 contraction은
`bf16-audited-9e.log`, 실제 GPT-OSS-120B key-projection checkpoint
타일은 `gptoss-tile-9e.log`가 각각 이 단계를 기록한다. 두 로그에는
KVM guest 명령 7/8의 종료 코드 0과 host vendor-driver restoration이
들어 있다. 이 결과가 코드 생성, 장치 실행, 수치 출력의 현재 VM
검증 범위를 규정한다.

부트로더 DMA의 소유권 계약은 NPU 전용 47-bit IOVA 할당기다.
`wasm-direct-core`의 범용 VFIO IOVA 선택과 별개로 NPU crate의
`vfio_dma::DmaBuffer`가 page-aligned 47-bit VFIO mapping과 unmapping을
한 수명 객체로 관리한다. 이 mapping을 통한 signed-image PDMA 업로드와
정확한 D2H readback은 `bf16-audited-9e.log`와
`gptoss-tile-9e.log`의 VM 실행에 포함된다.

## Integer logic, saturation, clipping and stable softmax

`word.rs` directly emits eight-lane i32 tasks. The ARM/DMA/SFR schedule is
shared with the existing integer task, while the arithmetic map starts from
verified inactive defaults. Each active operation word is
`0xf0000100 | mode`; its immediate occupies the following four bytes.

| Operation | Arithmetic cluster | Unit offset | Cluster route | Mode |
| --- | ---: | ---: | ---: | ---: |
| Bitwise AND | 0x20 | 0x28 | 0x100006 | 1 |
| Bitwise OR | 0x20 | 0x40 | 0x200060 | 1 |
| Bitwise XOR | 0x20 | 0x58 | 0x300600 | 1 |
| Wrapping left shift | 0x20 | 0x70 | 0x406000 | 1 |
| Logical / arithmetic right shift | 0x20 | 0x88 | 0x560000 | 1 / 2 |
| Saturating left shift | 0xa0 | 0xc0 | 0x20050 | 1 |
| Fixed-point wrapping left shift | 0xa0 | 0xc0 | 0x20050 | 2 |
| Fixed-point logical / arithmetic / rounded right shift | 0xa0 | 0xf0 | 0x45000 | 3 / 2 / 1 |
| Wrapping addition | 0xa0 | 0xa8 | 0x10005 | 1 |
| Saturating addition | 0xa0 | 0xa8 | 0x10005 | 2 |
| Wrapping / saturating subtraction | 0xa0 | 0xa8 | 0x10005 | 3 / 4 |
| Q31 / wrapping integer multiplication | 0xa0 | 0xd8 | 0x30500 | 1 / 2 |
| Signed integer minimum | 0x1c8 | 0x200 | 0x3400 | 1 |
| Signed integer maximum | 0x1c8 | 0x1e8 | 0x2040 | 1 |
| Clip wrapping / saturating integer addition | 0x1c8 | 0x1d0 | 0x1004 | 1 / 2 |
| Clip FP32 addition | 0x1c8 | 0x1d0 | 0x1004 | 3 |
| FP32 minimum / maximum | 0x1c8 | 0x200 / 0x1e8 | 0x3400 / 0x2040 | 3 |

The recovery method combines the named Logic/FXP/Clip ALUs in the public
`furiosa-opt-std/src/engine/vector/op/mod.rs`, the arithmetic object offsets
from static formatter tracing, and controlled single-unit native tasks.
`rngd-unit-probe` varies unit and mode with signed-boundary integer inputs and
finite float inputs. Its complete observations, including unsupported mode
candidates, are in `tests/reference/rngd-vector-units-native.json`.
Bitwise and shift results distinguish logical from arithmetic right shift;
values near INT_MIN/INT_MAX distinguish wrapping from saturation. Floating
bit patterns distinguish clip integer mode 1 from float mode 3. Observing a
mode with one immediate establishes that fixture's behavior. The typed API
also exposes source-derived Q31 multiplication and rounded shifts; their
designated whole-execution results are pending.

The typed integer emitter rejects shifts outside 0..31. `rngd-word` supplies
44 mathematical edge cases with shifts 0/2/31 and immediate values
2/-3/INT_MIN/INT_MAX. Expected results use independent Rust wrapping,
saturating and signed comparison operations. The VM decodes actual route,
mode, predicate and operand bits, rejects unknown arithmetic fields, and
executes the ARM control path with queue wraparound. Its integer comparisons
are exact rather than tolerance-based.

`float::Operation::{Minimum,Maximum}` uses clip mode 3 and conservatively
retains the four-value public FP task contract. `Program::softmax` computes a
native maximum reduction, subtracts the maximum, exponentiates and divides
by the native sum. The `[1000,999,998]` fixture yields
`[0.66524094,0.24472848,0.09003057]` on RNGD and in the VM. Dynamic max/min RHS
bits use the same integer ARM load/store mechanism as other binary tasks.
Min/max reverse-mode derivatives are explicitly unsupported; requesting one
returns an error. Finite clip fixtures do not establish NaN or signed-zero
selection rules.

## Pretrained Qwen3 execution

`examples/rngd-qwen.rs` reads BF16 safetensors directly and executes the
28-layer Qwen3-0.6B decoder using generated RNGD tasks. The pinned model is
`Qwen/Qwen3-0.6B`, revision
`c1899de289a04d12100db370d81485cdf75e47ca`; the 1,503,300,328-byte weight file
has SHA256 `f47f71177f32bcd101b7573ec9171e6a57f4f4d31148d38e382306f42996874b`.
Config and tokenizer hashes are recorded with the numerical evidence in
`tests/reference/rngd-qwen-native.json`.

The implemented path includes embedding lookup, weighted RMS normalization,
Q/K/V projections, per-head Q/K normalization, rotary position constants,
grouped-query attention with KV cache and max-subtracted softmax, output
projection, residual additions, SiLU-gated MLP, final normalization and the
tied vocabulary projection. All tensor products, sums, normalization,
nonlinear evaluation and BF16 rounding run on RNGD. The host reads weight
bytes, widens BF16 bit patterns, constructs constant rotary coefficients,
schedules tasks and chooses the maximum logit. It does not compute substitute
attention, dense, normalization or activation outputs. Intermediate tensors
cross the host between these API calls; only each compiled scalar graph and
streaming dot accumulation keep their intermediate arithmetic on device.

The revision used for this native result accepted one input token ID and
1..4 generated tokens. It checked model type, tied embedding, activation,
absence of projection bias and unsupported RoPE scaling, tensor shapes/extents,
and bounded dimensions. The complete-run coverage of the generalized loader
is described under Whole-task acceptance boundary. The numerical table below
belongs to the earlier standalone checkpoint receipt. The example
is not a tokenizer/chat frontend, arbitrary model importer, or an
unbounded-context serving engine. The checked checkpoint is a Qwen3-family
model, not a claim that every newly released LLM is supported.

For input token 9707 (`Hello`), direct decoding produces `[21806,0]`, yielding
`Hello Answer!`. The independent CPU checker uses PyTorch 2.13.0+cu132 and
Transformers 5.17.0 with CPU BF16 and eager attention. Each comparison uses
the exact native token prefix and all 151,936 logits:

| Position | Native token | CPU maximum token set | Cosine | RMS error | Maximum absolute error |
| ---: | ---: | --- | ---: | ---: | ---: |
| 0 | 21806 | {21806} | 0.999985535 | 0.0304250 | 0.1710367 |
| 1 | 0 | {0,11} | 0.999746815 | 0.0681114 | 0.3227425 |

The second CPU output has an exact BF16 tie; selecting token 0 satisfies
that reference maximum set. The comparison requires finite equal-length
vectors, cosine >= 0.999, RMS <= 0.1, maximum error <= 0.5, and native argmax
membership in the CPU maximum set. Different BF16 rounding boundaries and
SFU approximations preclude claiming bit-identical framework outputs.
`validate-rngd-qwen.py` reproduces the independent reference comparison; none
of its Python dependencies are used by the Rust native decoder.

Native elapsed times are 367.964 and 366.623 seconds per generated token,
including host weight loading, task construction and transfers. This is
approximately 0.00272 tokens/s at batch one on one PE. It demonstrates direct
pretrained-model execution, not competitive inference throughput. The
published four-card Qwen3-32B FP8 workload, batching, optimized kernels and
power measurements differ; those performance results are not reproduced.

## Native multiply-add operand layout

The FMA wrapper at `0x6c798b0` reaches `0x6c7aaa0` through relocation slot
`0x7241f38`. Its formatter labels the three-float array at unit +8 as
`mul_regs` and the array at +20 as `add_regs`. The FMA unit itself starts at
arithmetic +0x110. The public ternary definition is stream * operand0 +
operand1. Native candidates vary modes 3/4 and the second operand offset
12/16/20 while holding multiplier 2 and bias 3. Mode 3 multiplies; mode 4
uses the bias only at +20. `rngd-fma-candidates-native.json` records every
candidate, including the deliberately wrong offsets.

`float::Operation::MultiplyAdd` emits mode 4, multiplier at +8 and bias at
+20, with the existing FP route 0x100006 and predicate 0xf0000100. It rejects
nonfinite constants. The cancellation fixture
`(1 + 2^-12) * (1 - 2^-12) - 1` yields exactly `-2^-24`, distinguishing fused
arithmetic from an intermediate FP32 product rounded to one. Native and VM
fixtures compare this value exactly and also check the analytic gradient
`1 - 2^-12`. The VM uses the independent system `fmaf` operation. This finite
fixture establishes fused behavior for this case, not all special-value or
subnormal rounding semantics.

## FP32 cluster, device-resident graphs, and execution boundaries

`float.rs` emits arithmetic tasks directly. `compute.rs` lowers scalar graphs,
reverse-mode derivatives, SGD updates, radix-2 FFT butterflies, CSR sparse
matrix/vector products, and composed SiLU/GELU/Mish into these tasks. Each
value occupies a disjoint 32-byte device DRAM slot. ARM loads a dynamic RHS
bit pattern into an SFR operand and submits commands; it does not evaluate
floating-point expressions. Intermediate values and training updates remain
on RNGD across task chunks. Host FFT twiddle calculation supplies constants,
not runtime butterfly results. Numerical reference calculations occur only
in the example checker and VM model.

### Recovery method and encoding

Static ELF inspection uses the pinned driver digest
`32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049`.
The parent Debug formatter at `0x6ca4d00` associates named field strings with
pointers constructed from the arithmetic object. Its FP fields are:

| Field | Arithmetic-relative offset | Main-map offset |
| --- | ---: | ---: |
| FP cluster sources | 0x108 | 0x338 |
| FMA | 0x110 | 0x340 |
| FPU | 0x130 | 0x360 |
| Exp | 0x148 | 0x378 |
| Multiply 0 | 0x150 | 0x380 |
| Multiply 1 | 0x168 | 0x398 |

The FP routing wrapper at `0x6c797f0` resolves relocation `0x7241f18`
to formatter `0x6c79fc0`. Its six successive fields extract three bits
starting at bits 0, 4, 8, 12, 16 and 20. The names are FMA, FPU, Exp,
Multiply 0, Multiply 1 and cluster I/O. Route codes 1–5 select the respective
unit and code 6 selects cluster input. A single-unit circuit sets that
unit's source to 6 and cluster I/O's source to the unit. Other units hang.

The FP lowering routine beginning at `0x1d649d0` constructs the named slots.
Its FPU constructor `0x1d306a0` passes mode tag 14 to `0x6c8c660`.
That converter uses the byte table at `0x15aac38`:
`00 01 02 04 05 06 07 08 09 0a`. This establishes that compiler-internal
mode numbering must not be emitted directly: hardware mode 3 is skipped.
Native input/output experiments establish the following usable modes:

| Operation | Unit offset | Mode | Example, x = 0.5 |
| --- | ---: | ---: | ---: |
| Add immediate 2 | 0x110 | 1 | 2.5 |
| Subtract immediate 2 | 0x110 | 2 | -1.5 |
| Multiply immediate 2 | 0x150 | 1 | 1.0 |
| Divide by immediate 2 | 0x130 | 1 | 0.25 |
| Square root | 0x130 | 2 | 0.70710677 |
| Exponential | 0x148 | 1 | 1.6487212 |
| Exponential of negated input | 0x148 | 2 | 0.60653067 |
| Tanh | 0x130 | 5 | 0.46211714 |
| Sigmoid | 0x130 | 6 | 0.6224593 |
| Erf | 0x130 | 7 | 0.5204998 |
| Natural logarithm | 0x130 | 8 | -0.6931471 |
| Sine | 0x130 | 9 | 0.47942555 |
| Cosine | 0x130 | 10 | 0.87758255 |

The operation word is `0xf0000100 | mode`; the existing predicate decoder
establishes its other fields. Binary immediate bits occupy unit offset +8.
The Exp unit has only its eight-byte operation word. Complete tasks retain
main route 10, vector route `0x1005`, full 1320-byte SFR load and EXEC mask
`0x2b`. The generated task is 2816 bytes.

`scalar_rhs_task` branches from ARM offset `0x3c` to a stub at `0x940`, after
the SFR image and before the final DMA descriptor. Four MOVZ/MOVK words form
the RHS address. DC IVAC and DSB precede LDR W7; STR W7 copies its bits into
the stack-resident SFR immediate. The stub restores X3 to SP and branches to
`0x40`, the ordinary SFR cache-clean loop. No ARM FP instruction is emitted.
`inspect-rngd-float.py` checks field/name instruction anchors and converter
bytes without executing the vendor ELF. Its results are in
`tests/reference/rngd-float-fields.json`.

### Native and VM evidence

`rngd-fp-probe` checks sixteen primitive operations, six dynamic binary
operations and SiLU/GELU/Mish over eight inputs from -2 through 4. It includes
negative-domain square root/logarithm and log(0). Comparisons accept paired
NaNs and matching infinities, otherwise use `3e-6 * (1 + |reference|)`.
The native FP schedule produces four valid FP32 values per 32-byte transfer;
the upper sixteen output bytes are not a supported result. The scalar graph
uses only the first FP32 value. This does not establish an eight-lane FP
schedule, complete IEEE-754 edge behavior, or SFU error bounds over all inputs.

`rngd-compute` runs independent numerical fixtures twice in one native Session:

| Fixture | Native operations | Chunks | Checked result |
| --- | ---: | ---: | --- |
| 8-point complex FFT and inverse | 256 | 3 | DFT reference and original input |
| 16-point complex FFT and inverse | 672 | 8 | DFT reference and original input |
| CSR matrix/vector product | 9 | 1 | `[-3, 0, 5, 2]`, including an empty row |
| Four SGD steps, linear regression | 496 | 6 | weight 1.8381827, bias 0.91909134 |
| SiLU/GELU/Mish and SiLU gradient | 18 | 1 | independent formula values at 0.5 |

The training loss is mean squared error on inputs -1, 1, 2 with target
`2*x+1`, initial weight/bias zero and learning rate 0.1. Gradients and updates
are native graph operations. The derivative engine implements analytic
real-valued derivatives; it is not differentiation of the SFU's quantized
internal approximation. The FFT supports power-of-two lengths through 256;
8 and 16 are the recorded native fixtures. CSR keeps nonzero coefficients
as graph values and does not materialize a dense matrix. Mish currently uses
the direct softplus expression, so overflow-stable behavior is not claimed.

The recorded warm-session fixture durations are 1.1–1.3 ms for FFT-8,
2.9 ms for FFT-16, 93–100 us for CSR, 2.2 ms for training and 125–127 us for
the nonlinear graph. These are two observations including upload, launch
and readback, not latency distributions or chip peak benchmarks. Complete
native outputs are in `tests/reference/rngd-compute-native.json`.

`verify-rngd-compute-vm.py` executes the actual generated ARM bytes, decodes
DMA descriptors and SFR fields, models the native-checked FP subset, and
compares independent reference outputs. ARM tensor writes are rejected;
only device-model writes may alter tensor memory. It checks queue tails 0
and 63, rejects altered route/commit configurations, and exercises busy and
intermediate-stall aborts. The numerical model is functional, not cycle
accurate and not independent evidence for untested hardware modes.

### Variable dense layers and firmware image identity

`tensor::Plan` accepts multiple dense layers, BF16 weights, optional FP32
biases and hidden BF16 conversion. A conservative scalar schedule duplicates
one neuron's weights across the established eight DPE rows. Its ARM stub
reads the current FP32 destination value and sets main-map `+0xe4`, the DPE
initial accumulator. The DPE adds each 16-input partial product to this seed.
Hidden neuron values occupy separate 32-byte windows; subsequent layers use
one live column per scalar dot. All-zero weight tiles are omitted. This
schedule supports non-tile dimensions but substantially underuses the chip.

The seed stub occupies ARM offset `0x300`, outside the linked exit at
`0x27c..0x288`. It uses integer load/store and cache maintenance only. Native
31→19→9→5 execution matches two row-distinct weight/input fixtures, with
outputs `[-39,54,12,-88,60]` and `[-11,8,-3,3,2]`. The earlier fixed seed of
3 changes every duplicated dot result by exactly 3, independently identifying
the accumulator-init field. Persistent accumulator state across separate
EXEC commands is not assumed.

Firmware staging identity is part of the execution contract. Public source
`furiosa-opt-rt/ipc/src/message.rs`, `Staged { addr, len, token }`, states that
the token distinguishes replacement images at the same address. Reusing a
fixed token while changing task bytes caused stale task execution. `Session`
now assigns a monotonically increasing checked u64 token before each image
upload. Native multi-chunk FFT, training and dense fixtures exercise repeated
replacement of the same staging address. The failure was image identity;
instruction-cache invalidation alone did not resolve it.

`NpuMachine::with_session` binds a Session and guest linear memory. Record
entry locates the compiled integer task, uploads the bound input window,
launches it and copies the output back. The compiler-only constructor still
has no execution environment. Native two- and three-layer integer record
fixtures include signed wraparound. Host arithmetic is not used as fallback.

### Official performance claims and remaining coverage

The [official hardware specification](https://developer.furiosa.ai/docs/v2024.2.1/en/overview/rngd.html)
reports 256 TFLOPS BF16, 512 TFLOPS FP8, 512 TOPS INT8, 1024 TOPS INT4,
48 GB HBM3, 1.5 TB/s memory bandwidth, eight processing elements and PCIe 5.0
x16. The [current product page](https://furiosa.ai/rngd) lists a 180 W profile;
the older specification lists 150 W. They are different published profiles,
not measured power from these experiments.

The [Qwen3 benchmark report](https://furiosa.ai/blog/rngd-rtx-pro-6000-real-world-efficiency-benchmark-qwen3)
uses four RNGD cards and an optimized vendor software stack. Single-PE scalar
fixture timings do not reproduce those conditions. The direct backend has
not reproduced peak arithmetic throughput, HBM bandwidth, the published LLM
throughput or performance per watt. Vendor-precompiled model execution would
also not establish the requested direct-bytecode LLM implementation.

Full-chip/multi-PE scheduling, FP8/INT8/INT4 contraction, arbitrary reductions,
indirect/sparse hardware modes, complete special-value semantics, general
model loading and unbounded-context LLM execution remain outside the verified
execution subset. The bounded Qwen3 decoder is described separately. The field encoders in this document do not turn those
remaining requirements into completed hardware support.


## Streaming matrix execution and BF16 conversion

`Session::matvec_large` streams row-major BF16 matrices through the established
scalar DPE kernel. A batch contains at most 64 kernels (229,376 code bytes)
and 131,072 packed weight bytes. Input padding, packed weights and output
seeds occupy disjoint device arenas. A neuron's FP32 partial sum remains in
its device slot across batches; the ARM seed stub reads it before the next
tile. Host memory holds only the row-major weights plus one staging batch,
rather than the entire expanded weights and program. Dimensions are bounded
at 32,768 inputs and 262,144 outputs, with checked shape and finite-input
validation. This is a streaming correctness schedule, not parallel DPE
contraction over the full input dimension.

Native row-distinct fixtures 11×33, 64×128 and 256×1024 match independent
matrix/vector products. Their measured upload/execute/readback durations are
589 us, 5,762 us and 156,397 us respectively, each a single observation. The
largest case streams 16,384 scalar kernels. Extrapolation from it is not a
measurement of another matrix or an official hardware-throughput result.

`Session::to_bf16` uses commit conversion code 1, preserving signs without
ReLU. It links packets of eight FP32 values and reads eight BF16 outputs per
packet. Native tie fixtures establish round-to-nearest, ties-to-even for
`1.00390625 → 0x3f80`, `1.01171875 → 0x3f82` and their negative counterparts.
Additional fixtures include 1/3, ±100.25, zero and the FP32 value of pi.
Special-value payloads, subnormals and all overflow cases are not inferred
from these fixtures. The VM conversion model uses independent integer
rounding of the FP32 bit pattern; its results are recorded in
`rngd-bf16-rne-vm.json`.

### Additional reduction-field evidence

The arithmetic parent formatter points to `reduce_mode` at arithmetic +0x180,
`accumulation_init` at +0x188, accumulator limits at +0x190 and strides at
+0x1a0. Its wrapper `0x6c79560` resolves through slot `0x7241f10` to
`0x6c7a320`. The formatter extracts the following fields from the eight-byte
mode object:

| Byte | Bits | Meaning |
| ---: | --- | --- |
| 0 | 0 | Data path: 0 Snoop, 1 Blocking |
| 0 | 2..3 | Number of rows |
| 0 | 4..5 | Tree depth |
| 1 | 0..2 | Accumulation mode |
| 1 | 4 | Accumulator indexer proceed |
| 1 | 6..7 | Fixed-point shift rounding mode |
| 2 | 0..2 / 4..6 | Row 0 / row 1 operation |
| 3..4 | 0..15 | Accumulation limit |
| 5 | 0..7 | Accumulator indexer base |

The branch table at `0x15a8448` and names at length table `0x15a9018` /
relative-pointer table `0x15a9040` map accumulation codes 0..4 to Nop,
AccWithReset, AccWithoutReset, ReadRow and ReadBroadcast. Row operation codes
0..5 map to IntAdd, IntMax, IntMin, FloatAdd, FloatMax and FloatMin; the branch
table is `0x15a846c`, with names in tables `0x15a8f48` / `0x15a8f78`.
These are static layout observations, not a verified reduction schedule.
In particular, output cardinality, commit geometry and accumulator lifetimes
must be established before using these fields to accelerate graph reductions.

`operand::ReductionMode` provides a typed encoding interface for these
named codes while retaining raw row-count, depth, accumulation-limit and
indexer-base fields. Its enums cover Snoop/Blocking, five accumulation
modes, three rounding modes and six row operations; it delegates bit packing
to `ReduceLayerMode`. The rounding formatter at `0x6c7a670` indexes length
table `0x15a8f20` and relative-name table `0x15a8f38`: codes 0–2 name
RoundAwayFromZero, RoundToNearestEven and KeepStickyBit. The indexer
formatter at `0x6c7a9d0` names code 0 MatchedOnly and code 1 Always.
The instruction table records these addresses and pins the operand encoder.
Typed labels constrain the known encoding domain; they supply no replacement
for the missing native reduction geometry and arithmetic evidence.

### Wider contraction experiments and unsupported claims

`rngd-accumulate-probe` links two distinct-row DPE tasks in one firmware
launch and varies accumulator reset, major order, limit, base and register
read mode across 32 candidates. None produces the correct eight-row sum.
The observations are in `rngd-accumulator-candidates-native.json`; task
completion without correct output is rejected, not promoted as an optimization.

A two-tile DPE candidate was tested with separate input and weight SRAM
windows. Batches varied pop/shift dimensions, register strides 16/32,
accumulator limit 1/2, input flits 2/4, TRF row count 2/4, TRF period 1/2,
input transposition, register cache/read modes and accumulator-reset bits.
The expected duplicated scalar result was 89; none of these candidates
produced eight correct outputs. Several completed WAIT_TU with unchanged
poison or partial products. Completion status alone is therefore not proof
of numerical execution. No candidate was promoted into `dot` or `tensor`.
The successful streaming API deliberately uses the separately established
16-input tile and explicit FP32 seed instead of assigning meanings to the
unresolved iterator/accumulator combinations.

The four-value FP schedule was also checked with fetch widths 8/16/32,
packet-word fields 4/8/16 and fetch flits 1/2/4. Width/packet changes did not
establish eight valid outputs; larger flit counts timed out under the
single-packet surrounding schedule. These findings delimit the tested
configuration, not the physical FP unit's maximum throughput.


## BF16 and integer encoding foundation

The implemented RNGD path directly emits TUC, DMA, SFR and ARM control bytes
for BF16 8×16 matrix/vector multiplication, a 16×8×8 ReLU network, integer
vector arithmetic, and sequential integer layers. Native RNGD and Linux/QEMU
execution agree on the documented numerical fixtures. The Linux `Session`
API and `rngd-infer` CLI execute caller tensors without a vendor compiler or
CPU fallback. The neural specification below records the recovered fields,
weight layout, method, evidence and numerical limits. Layout-only tests in
other sections establish their stated contracts, not extra hardware support.

The verified object boundaries are summarized here. The configuration-consumer section traces
the configuration aggregate into a raw byte slice consumed by the SFR load
writer. The other wrapper layouts are not established wire layouts.

| Object | Observed extent | Arithmetic block | Evidence |
| --- | --- | --- | --- |
| VectorArithmeticUnit | 0x2f8 bytes | Entire object | Copies at 0x1d67022 and 0x1d66790 |
| Lowering result | At least 0x3e8 bytes written | +0x68, size 0x2f8 | Stores at 0x1d66735 onward |
| Configuration aggregate | 0x528 bytes | +0x230, size 0x2f8 | Copy at 0x1d51b57 |
| Aggregate with tail | 0x588 bytes | Same configuration prefix | Return copy at 0x1d52026 |

The detailed sections identify the byte provenance, decoding method,
independent checks and limits for each claim. Isolated x86 fragment execution
validates recovered transformations; it does not execute NPU inference.

## Native BF16 matrix and multilayer inference

`rngd::dot` emits an 8×16 BF16 matrix/vector kernel with eight FP32 outputs.
`rngd::model::Mlp16x8x8` links two such kernels around FP32→BF16 ReLU,
with one firmware launch and device-resident intermediate tensors. Both run
on RNGD npu2 and in the bounded ARM/TUC device model inside Linux/QEMU.
`rngd::runtime::Session` boots the pinned firmware, stages caller tensors,
launches directly generated tasks, and returns the device's output bytes.
The following describes the recovered fields and the experiments that
establish their interpretation; it is the specification for this subset.

### Recovery method and independent evidence

Static analysis used the pinned v0.8.1 `furiosa-opt-driver` ELF (SHA256
`32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049`)
and shipped stress-test ELF (SHA256
`d4ec5e851d549b4a033089a7e5f3a25c8c4a5f420a5342a7a68d5c28463c448f`).
ELF sections and CBOR data were parsed, embedded ARM task columns were
extracted, and Capstone disassembly was used to follow constants and loads.
No Weaver or vendor compiler pipeline was executed. The production emitter
contains independently authored ARM instructions and TUC/SFR encodings;
it does not embed the vendor's model or task binaries.

The x86 formatter at `0x6ca0c70..0x6ca1186` identifies the DPE structure.
RIP-relative format-string references and the associated argument addresses
locate each named field. The accumulator formatter at
`0x6ca4550..0x6ca464b` separates its packed limit, column, reset and major
fields. The TRF constructor at `0x63ab500..0x63ab9a8` identifies the fetch
base/limit and conversion geometry. The ARM helper at offsets
`0x248..0x320` in stress map1/cluster0 demonstrates opcode 12 and its three
register operands. Its call sites at `0x310c` and `0x5a64` establish the
BF16 TRF argument pattern. Map2/cluster0's configuration at `0x17ef8`
provides a direct Fetch→DPE→Commit route with BF16 input.

Native isolation first inserted TRF loading before an already-working copy
kernel, proving transport independently of dot arithmetic. DPE candidates
varied input transposition, iteration count, MAC rows and accumulator fields.
A zero accumulator-column field stalled at WAIT_TU; a column count of one
completed. Sixteen separate one-hot physical-weight experiments established
the within-row permutation. Distinct constants on all 64 logical slices
established the spatial row mapping. Two unrelated signed/unsigned matrices
then checked all eight outputs. Separating input and weight DMA reproduced
both results, enabling on-device layer chaining. The standalone Rust emitter
was compared byte-for-byte with independently assembled research control
code before the Rust-generated tasks were executed on hardware.

### Verified DPE main-map fields

Offsets below are relative to the 1320-byte main SFR map. Other bytes in the
DPE block are zero unless specified. This is one verified geometry, not a
claim that every field combination or data type is supported.

| Offset | Bytes/value | Meaning in this kernel |
| --- | --- | --- |
| `0x1c` | `32` | Fetch width in bytes |
| `0x20` | eight u16 values, all `1` | Fetch limits |
| `0x30` | i32 `[32,0,0,0,0,0,0,0]` | Fetch strides |
| `0x50`, `0x54` | u32 `1`, u16 `8` | Flits and packet words |
| `0x58` | `00 06 00 00 01 00 00 00` | Direct, 64-slice network |
| `0x80` | `9` | Fetch→DPE→Commit |
| `0x88`, `0x8c` | u32 `0`, `0` | Register/accumulator indexer bases |
| `0x90` | `02 01 08 01 01 01 00 03` | Flits, transpose, shift/pop dimensions, BF16 feed |
| `0xa0` | eight u16 values, all `1` | DPE iteration limits |
| `0xb0` | i32 `[16,0,0,0,0,0,0,0]` | Register-indexer strides |
| `0xd0` | 16 zero bytes | Accumulator-indexer strides |
| `0xe0` | u32 `0x10010001` | Limit 1, columns 1, reset 0, major 1 |
| `0xe4` | u32 `0` | Accumulator initial value |
| `0xe8` | `00 04 04 08 00 00 00 00` | MAC operation, depth, types, rows, IEEE/rounding fields |
| `0xf0` | `03 04 00 00` | Register type, read log-size, mode, cache mode |
| `0x100` | `0` | FP32 commit, no conversion |
| `0x108` | u32 `0x1000` | Local output SRAM base |
| `0x10c` | `20 20` | Commit input/output width 32 |
| `0x110`, `0x120` | limits all 1; strides `[32,0,…]` | Commit iteration |
| `0x140` | 32 bytes `ff` | Commit bitmap |

The accumulator's low 16 bits are `acc_limit`; bits 16–21 are `acc_cols`;
bit 24 is `acc_reset`; bit 28 is `acc_major`. The task uses main context 0,
`EXEC = 0x20000027` and `WAIT_TU = 0x22000000`.

### TRF and weight layout

`LoadRegisterFile` is `(12<<25)|(r0<<19)|(r1<<13)|(r2<<7)`.
Registers 9, 10 and 11 contain:

- `0x0000000020000020`: 24-bit local SRAM base 32, fetch length 32 at bit 24.
- `0x0000010106040809`: the verified BF16 conversion/slice geometry.
- `0x0001000180020000`: row base 0, row count 2, MAC rows 8, period 1, valid flits 1.

For physical BF16 slot `p`, the logical column is `p/2 + 8*(p%2)`.
Thus weights are stored `[w0,w8,w1,w9,…,w7,w15]`. Output row `r` reads the
weight block from logical slice `2*r`. `dot::pack_weights` repeats rows as
`(slice/2)%8` on even slices and writes zero to odd slices. Its output is
2048 bytes: 64 independently addressed 32-byte blocks. A per-slice constant
probe returned `136×[1,3,5,7,9,11,13,15]`, identifying the even-slice mapping.
Using unpermuted weights `1..16` gave 1356; the recovered ordering gives the
correct sum of squares, 1496.

The task has four 256-byte DMA descriptors. Input DMA broadcasts the same
32 bytes to local SRAM 0 on all 64 slices. Weight DMA reads successive
32-byte blocks into local SRAM 32, with source second stride 32 and
SRAM second stride `0x400000`. Output initialization broadcasts destination
DRAM to local SRAM `0x1000`; output DMA copies slice 0's 32-byte result back.
Source/destination limits are `[1,64,1,…]` for broadcast and `[1,…]` for
readback, with first stride 32 in every descriptor.

The 3584-byte task stores descriptors at `0x400`, `0x500`, `0xc00`, `0xd00`,
and the main map at `0x600`. Its twelve TUC commands are output initialization
DMA/WAIT, input DMA/WAIT, weights DMA/WAIT, TRF load, SFR load, EXEC, WAIT_TU,
output DMA/WAIT. ARM writes only configuration/stack and TUC registers; tensor
arithmetic is performed by DPE and commit hardware. The firmware exit branch
is at task offset `0x27c`, after restoring the 1328-byte stack reservation.

### Dense→ReLU→dense model and results

The 8960-byte model contains dense at offset 0, ReLU at 3584, and dense at
5376. Successful kernels branch to the next kernel; nonzero status immediately
returns through firmware `0x110c0`. ReLU produces eight BF16 values in a
32-byte window. Its last 16 bytes must be initialized to zero, giving the
second dense kernel 16 inputs with eight padded zeros. `Session::mlp` owns
this initialization and pads the caller's 8×8 second matrix to 8×16.
Intermediate tensors remain in device DRAM; there are no host transfers or
host arithmetic between layers.

Native matrix fixtures:

| Input/matrix | Eight FP32 outputs |
| --- | --- |
| `x[j]=j+1`, `W[r,j]=(r+1)*(j+1)` | `1496,2992,4488,5984,7480,8976,10472,11968` |
| `x[j]=j-8`, `W[r,j]=(3r+5j)%17-8` | `53,-5,-12,49,25,-84,11,21` |

The MLP uses `W1[r,j]=(3r+5j)%11-5` and `W2[r,j]=(5r+3j)%7-3` for `j<8`.
For `x[j]=j%3-1`, its first layer is `[2,10,7,-7,-10,-2,6,3]`, and its
final output is `[12,-9,5,-9,19,-37,19,12]`. For `x[j]=j%5-2`, the result is
`[27,23,-2,-76,60,7,-39,27]`. Zero input produces zero output; scaling the
first input by 0.5 produces `[6,-4.5,2.5,-4.5,9.5,-18.5,9.5,6]`.
All four inputs ran successively in one `Session` for each operation,
verifying repeated launches without rebooting between inputs. Complete input
bits, task/output hashes, readback values and CLI outcomes are recorded in
`tests/reference/rngd-neural-native.json`.

`verify-rngd-neural-vm.py` runs the generated ARM code in Unicorn with a
bounded DMA/TRF/DPE/commit model. It decodes queued descriptors and fields,
constructs TRF state from weight DMA, and computes dots from those physical
weights and the fetched input. Expected values are calculated separately
from row-major matrices. It rejects ARM writes outside stack/TUC, unsupported
encodings, and unknown numerical modes. Both kernels run four inputs at
queue tails 0, 1, 62 and 63, including wraparound; corrupted routing,
accumulator columns, transpose, width, DMA shape and TRF geometry are rejected.
Busy queues and stalled intermediate layers verify error exits and unchanged
final output. The outer Linux/QEMU runner executes this model inside its
actual guest alongside the Rust harnesses, without an NPU or SDK.

These results establish fixed-shape native and VM inference. They do not
establish a cycle-accurate simulator, an arbitrary ONNX importer, Warboy
inference, other NPU/TPU instruction sets, nonfinite values, or all rounding
and subnormal behavior. Unsupported PolyASM operations are rejected; the
PolyASM machine subset and direct neural API are distinct entry points.

### Owned Linux execution API

`runtime::Session` checks both image SHA256 values before device writes,
requires a healthy idle chip, holds its advisory `dmar` lock and PE0 file,
and retains DMA channels and the io_uring instance across launches.
DMA uses `wasm-direct-core::edma::blocking::ioctl::ioctl_unchecked`; the
2026.3.1 driver requires io_uring IPC because it lacks the older completion
mmap ABI. IPC waits have an explicit timeout. Submission/timeout/launch
errors poison the session, preventing reuse of device buffers while task
state is uncertain. An uncertain IPC completion retains its 1000-byte
request allocation for process lifetime, so the kernel cannot access freed
request storage. Normal completed requests are released.

`rngd-infer` accepts caller-provided row-major BF16 files and emits the NPU's
FP32 readback. It loads the first matrix as 8×16, the optional second matrix
as 8×8, and processes one or more 16-value input records in the same session.
The runtime does not compute expected inference results or fall back to CPU.
`validate-npu-native.py` reproduces the API/CLI experiment from the recorded
BF16 fixture bits, independently calculates row-major reference results,
builds the CLI, and compares every downloaded output byte over SSH. Its
remote temporary directory is removed after the run.

## Input and identification

### Authorization, provenance and handling

The user explicitly authorized reverse engineering and supplied the
`furiosa-npu-sandbox` SSH account for work on its RNGD devices. Hardware
experiments use that account, the installed driver interfaces and ordinary
device-node permissions. No credentials were extracted, access controls
bypassed, or firmware signature checks disabled. The signed bootloader
authenticates the original firmware image through its existing digest check.

Public inputs come from Furiosa's official `furiosa-ai/furiosa-opt` repository
and its v0.8.1 release asset, with revisions and hashes recorded below. The
pinned repository contains an
[Apache-2.0 LICENSE](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/LICENSE).
The downloaded tool archive also includes `THIRD-PARTY-LICENSES`; those
dependency notices are recorded as such, rather than treated as a separate
license grant for every embedded component. Bootstrap and service firmware
were taken from the repository's `furiosa-opt-rt/prebuilt` directory.

The installed driver source was read from the sandbox's
`/usr/src/furiosa-driver-rngd-2026.3.1` directory. Its source headers carry
Furiosa proprietary/confidential and reproduction-restriction notices.
Inspected files were copied to a temporary local analysis directory; they
are not vendored or redistributed in this repository. The implementation
records interface facts such as descriptor widths, ioctl numbers, state
values and observed responses, with independently written serializers and
probes. Vendor compiler and firmware binaries likewise remain external
inputs and are not included as crate assets.

Methods comprise source inspection, ELF/archive parsing, disassembly,
isolated instruction-fragment emulation, independent encoding checks, and
authorized hardware experiments. The same investigator analyzed the inputs
and wrote the implementation; this is not represented as a separate-team
clean-room process. Weaver and the vendor compiler pipeline were not invoked.
The public host runtime was built only for the explicitly identified
compatibility reference experiment.

### Hardware discovery ABI

The sandbox exposes four PCI devices with vendor/device `1ed2:0001`, bound to
`furiosa_rngd`, driver package `2026.3.1`, and firmware `2026.2.2` (`c96cc0d`).
Read-only inspection uses `inspect-npu-host.py`; the Rust `discover` example
independently checks management attributes and PCI configuration headers.
It successfully enumerates BDFs `0000:81:00.0`, `0000:9d:00.0`, `0000:9e:00.0`
and `0000:e4:00.0`. This validates discovery only.

The installed source file
`/usr/src/furiosa-driver-rngd-2026.3.1/src/npu_mgmt_ncdev.c`, SHA256
`dd95fe9c69b0593dcfc5d6f1831042fa200129094fd5e935f139d86fa7037cd8`,
provides the health attribute semantics. Inspection of `device_state_show`
establishes that a hardware error returns one, otherwise the successful
device-alive response is negated: zero means healthy. The hardware reports
zero. Consequently RNGD discovery must not reuse Warboy's `alive == 1` test.
The regression fixture checks both architectures and rejects nonzero or
malformed RNGD health values. No vendor source is copied into the crate.

### Installed driver and reference runtime compatibility

A standalone host program linked only the pinned public `furiosa-opt-rt` and
Tokio, then requested `Device::builder((1, 1)).among([3]).open()`. Its intended
test allocated 4096 bytes, wrote the pattern `(index * 73 + 19) & 255`, read it
back and compared all bytes. It did not load a tensor model or invoke a
compiler pipeline. The unmodified reference failed before boot with
`asking PDMA capabilities: EINVAL`. A temporary diagnostic change bypassed
only that capability check for this pageable-memory test; the next failure
was `asking for the usable window: EINVAL`. Neither attempt reached the DMA
roundtrip. Subsequent sysfs inspection reported every npu3 PE unoccupied and
`device_state` zero.

Inspection of the installed driver explains these failures and identifies a
further incompatibility:

| Interface | Pinned public runtime requirement | Installed driver 2026.3.1 |
| --- | --- | --- |
| PDMA capability query | ioctl type `N`, number 0 | Not in the PDMA ioctl dispatch table |
| BAR4 available window | ioctl type `N`, number 2 | BAR information is number 0; number 2 is absent |
| PE completion mapping | Dedicated completion-queue mapping region | `npu_pe_ncdev_mmap` permits only offset zero and maps allocation status |

Changing ioctl numbers alone is insufficient: BAR physical geometry is not
automatically the runtime's usable allocation window, and an allocation-status
page cannot serve as a completion queue. The installed PE driver instead
exposes `NPU_PE_URING_CMD_IPC`; the transport probe below verifies that path.
A general tensor execution runtime still needs integration. Existing mapped-file
ring tests establish their modeled ABI, not compatibility with this driver.

The inspected installed-source inputs have these SHA256 hashes:

- `include/npu_pdma_uapi.h`:
  `5fa4e0a9104ac7ed0ba5969811b53b7e774f5ec10550e15abd0baaba57344733`
- `include/npu_bar_uapi.h`:
  `a400cd5dd04bd420b9685d94b9f831738226c8568c4787e91242c2940353c326`
- `src/npu_pe_ncdev.c`:
  `aa648ba54d18d121b675fd0d14049416c22a98c9d8da25fdd09565be78dcaece`

### Live PE IPC, DMA and firmware bootstrap

`examples/rngd-boot.rs` implements the installed ABI without linking the
upstream host runtime. It uses `wasm-direct-core`'s blocking ioctl primitive
and `io-uring::UringCmd16` for the kernel command; the core's generic io_uring
submission functions are private. `transport::ipc_command` emits the command
descriptor directly: buffer pointer at byte 0, capacity at 8, input length at
10, and zero reserved bytes 12–15. Command opcode is zero. The driver adds
the ring header with opcode one and its own request ID. Maximum input is 1000
bytes, since the 127-slot ring reserves one slot and an eight-byte header.
CQE result zero indicates successful delivery; response bytes carry the
firmware status. The driver does not return response length in the CQE.

The probe stages the signed bootloader through PDMA ioctl `N/4`, opens PE0,
and sends three zero words. Actual npu3 returns `[1, 0, 0]` (`BadRange`),
establishing a device-produced reply without reading a candidate HBM address.
For a full bootstrap it configures the PE HBM window through management
ioctl `N/3`, transfers the firmware through PDMA ioctl `N/2`, and reads all
53,248 bytes back through PDMA ioctl `N/3`. Every byte must match before boot.

The validated sandbox address pair is PDMA address `0xc020100000` and PE
boot address `0xc010100000`, with configured HBM base `0xc020000000` and size
`48 GiB - 512 MiB`. Neither identical addresses nor subtracting 512 MiB
produced the image magic; subtracting 256 MiB produced `Booted` and a valid
firmware initialization response. This is an experimentally established
translation for this PF/driver configuration, not a universal VF address rule.
The driver source distinguishes the PF's 256 MiB DRAM offset from the VF's
zero offset; future discovery must select the appropriate mapping.

The compiler-marked GPT-OSS tile exposed a concrete address-category fault
in the direct VFIO runtime. In its first VM run, the signed bootloader replied
`[2, 0, 0]` after a byte-exact 53,248-byte firmware DMA upload/readback and
successful `NPU_INIT`. The pinned
[bootloader ABI](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/abi/src/bootloader.rs#L9-L42)
maps word 2 to `NoImage`, meaning the requested PE address did not contain
`IMAGE_MAGIC ^ token`. Inspection of `Session::write` showed it adds
`0x10000000` to every PE-visible address; the caller had supplied
`virt::FIRMWARE_STAGING=0xc020100000`, already a PDMA address. The transfer
therefore reached `0xc030100000`, and its readback observed the same wrong
location. The earlier successful 9e VM source supplied `0xc010100000` to the
same method. This comparison isolates the double translation independently
of the firmware image hash, kernel version and staged PCI function.

The corrected runtime names `FIRMWARE_PE_STAGING=0xc010100000` and derives
`FIRMWARE_STAGING=FIRMWARE_PE_STAGING+PE_WINDOW_DISPLACEMENT`. It passes the
PE address to `Session::write`, `Session::read` and the boot IPC. The next
9e VFIO Linux VM ran the compiler-emitted PolyASM record 1331 through
`wasm-direct run --machine rngd` and matched all 32 FP32 bytes of the
independent official GPT-OSS layer0 `k_proj` tile oracle. The VM transcript
SHA-256 is
`fc553c1efeb8ee6d7ccb954163ff4897fa829a4c8bbbad3cc463feb60e19715d`;
the output SHA-256 is
`8210c71fc4b849c56a87696955bc9c3c18c5948c39d06448448ad8fce9a9c5cb`.
The wrapper also confirmed the host `furiosa_rngd` driver and a cleared
`driver_override` after QEMU exit. The exact VM procedure and byte layout
are in [VIRT_PCI.md](docs/furiosa/rngd/VIRT_PCI.md).

The boot request is `[PE address, image length, token=0]`. The actual response
is `[0, 0, 0]`. To verify execution beyond the bootloader acknowledgment, the
probe directly emits an ABI-v1 `Initialize` frame for chip 3, rank 0, one
member, column 0, five-second timeout and log level zero. The returned words
are `[0x0000000200020001, 0x0000000000010003, 0]`, encoding `Initialized` for
that identity. Both CQEs return zero and their host tags match. Post-exit
management attributes show all eight PEs unoccupied and healthy state zero.

Images are the pinned source checkout's `furiosa-opt-rt/prebuilt` files:

- `furiosa-opt-bootloader.signed`, SHA256
  `b415bdedd9e886f1a411e37af61471129efed2fb370bb1b2cf43cded83df8543`
- `furiosa-opt-firmware.bin`, SHA256
  `f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486`

These are bootstrap/service firmware, not compiled tensor models. No Weaver
or vendor compiler is invoked. This verifies real hardware transport and
firmware service operation; it does not verify native tensor inference or VM
passthrough inference. Reproduce with the `rngd-boot` command in the README.

### Task entry, exit and negative controls

The optional `task-probe` argument to `rngd-boot` tests the transition from a
running firmware service to a task supplied by this crate. It uses `Image`
to encode one chunk and one PE, no weight, stacks or user slots. The task
bytes in the raw-return negative control are
`00 00 80 52 c0 03 5f d6`: AArch64 `mov w0, #0; ret`, emitted
literally, without a compiler. This is an entry/return probe, not tensor code.
The image is copied to PDMA address `0xc020200000`; its corresponding PE
address `0xc010200000` is placed in a direct ABI-v1 `Launch` frame with two
zero static arguments, token one, and profiling disabled. The command uses
64 input bytes and a 1000-byte response buffer.

On the sandbox, boot and initialization completed but this launch produced
no CQE before an external 25-second `timeout` terminated the process with
status 124. The firmware had been configured with a five-second launch
limit; that setting did not yield an observable completion for this probe.
All PE occupancy flags returned to zero, device health remained zero, and
an independent subsequent boot/initialization probe succeeded. These results
alone do not establish that the task bytes were executed. The coroutine
inspection below explains why ordinary `ret` does not constitute task exit.

The `image-probe` control changes only the image's first magic byte to zero,
using the same staging address and Launch frame. Hardware immediately returns
CQE status zero with words `[0x0000000100030001, 7, 0]`: ABI-v1 `Launched`
with `BAD_IMAGE`, as defined by the pinned `ipc/src/status.rs`. This is not
the `Failed` variant, which carries a task panic message. The successful
control establishes delivery of Launch requests and access to the staged
image parser at the chosen address. It narrows the raw-return probe's stall
to the path taken after accepting the image, without proving instruction
execution. Only the three response words are inspected; remaining buffer
bytes can still contain the original request.

The public [runtime design](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/DESIGN.md)
describes tasks yielding through firmware syscalls and then exiting, but does
not specify their encoding. Static inspection of the pinned 53,248-byte
firmware with Capstone, decoding aligned AArch64 words at load base `0x10000`,
finds an indirect callback at `0x154c0` loaded from pointer slot `0xffff8`.
Its surrounding code drains a hardware event counter and calls with `w0=0`;
there is no evidence identifying it as the task entry. It must not be used
as an inferred task ABI.

Following the image parser at `0x12d50` from its call at `0x17c98` reaches
the actual coroutine setup and dispatch:

| Firmware address | Recovered operation |
| --- | --- |
| `0x183e4`–`0x18414` | Zero 88 bytes at `0x35ffa0`, put the task entry at `0x35fff8`, select that frame with `SP_EL0` |
| `0x184cc` | Call switch routine `0x110c0` |
| `0x110c0`–`0x11100` | Save x19–x30 in 96 bytes, toggle `SPSel`, restore x19–x30 from the other stack, return through restored x30 |
| `0x184d0`–`0x18578` | Decode the task's returned x0; a value with only its low eight bits set selects exit |
| `0x18ab8`–`0x18ac4` | Extract those eight bits as the launch status |

At first entry x30 still names the task's entry, explaining why an ordinary
return re-enters the task instead of switching back. `task::exit(status)`
therefore emits `mov x0, #status; mov w9, #0x10c0; movk w9, #1, lsl #16;
br x9`. The zero-status encoding is
`00 00 80 d2 09 18 82 52 29 00 a0 72 20 01 1f d6`.
On npu2 it produces CQE status zero and response words
`[0x0000000100030001, 0, 0]`, a successful `Launched` frame. The normal
`task-probe` now uses this emitter; a supplied file can reproduce the raw-ret
negative control. This establishes direct control-code execution on RNGD,
not tensor arithmetic.
As a nonzero control, the Rust emitter's `exit(37)` returns
`[0x0000000100030001, 37, 0]` on npu2. The probe deliberately exits with an
error for that result because it accepts only successful launches; the CQE
itself is successful and carries the chosen task status. This distinguishes
the executed instruction's result from the parser's fixed `BAD_IMAGE` code.

`verify-rngd-task-exit.py` independently executes the emitted 16 bytes and
the pinned firmware slice `[0x110c0, 0x11104)` under Unicorn. Instruction and
write guards restrict execution to those two fragments and writes to the
96-byte task save area. It checks all 12 saved registers, all 12 restored
registers, the restored stack pointer, exit status and return PC. The zero
and status-37 cases each complete in 21 instructions. Rust tests bind the emitter to the
hardware-tested bytes and check the full eight-bit status field. The example
checks the firmware hash before using this version-specific switch address.

Reproduction after building the example:

```sh
timeout 25 ./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin task-probe
timeout 25 ./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin image-probe
```

### Direct TUC DMA task and hardware readback

`task::dma_copy_32` emits 192 bytes of AArch64 instructions followed by
padding and a 256-byte TensorLoop descriptor. The task uses PC-relative ADR
to locate the descriptor at offset 256. It requires the firmware's aligned
task placement, an idle TUC queue and exclusive use of TUC registers 0–3.
The embedded `run_tdma_and_wait` implementation establishes the register
operands: the local descriptor address, three `0xffffffff` inactive-PE
sentinels, DMA_W and a tag-zero WAIT. The emitted command words are
`0x2c002106` and `0x22010000`. No vendor compiler pipeline generates these
instructions or descriptors.

The task reads MMIO head/tail, rejects a nonempty queue with status 1,
writes the operands and two queue entries, performs `DSB SY`, and publishes
the wrapped tail. It polls for head equality for at most `0x100000`
iterations, returning status 2 on exhaustion and status 0 on completion.
This bounded diagnostic owns the entire queue; it is not a replacement for
the shared-runtime register allocator or interrupt completion protocol.

The `rngd-boot dma-probe` hardware check on npu2 initializes a 32-byte source
with `(index * 7 + 19) mod 256` and a separate destination with `0xa5` using
host PDMA. Device-visible source/destination addresses are `0xc010300000`
and `0xc010400000`; their installed-driver PDMA addresses are
`0xc020300000` and `0xc020400000`. The directly generated task returns a
successful Launched frame. A subsequent PDMA destination readback matches
all 32 source bytes, beginning `13 1a 21 28` and ending `d7 de e5 ec`.
The task does not perform ARM loads/stores of the payload: the TUC submits
the Tensor DMA transfer. This establishes hardware DMA execution, not
native tensor arithmetic or inference.

`verify-rngd-dma-task.py --task FILE` executes the emitted Rust task in
Unicorn with synthetic MMIO for tails 0, 1, 62 and 63. Completion, busy and
timeout cases all pass. The checker verifies the exact seven writes,
descriptor relocation, wraparound, no writes on rejection and exit status.
It does not emulate DMA; hardware readback supplies that separate evidence.
The Rust descriptor/exit tests also pass in an actual QEMU Linux guest.
`validate-npu-vm.py --test-binary FILE` supports prebuilt test harnesses and
uses a distinct selected-tests marker, never the full-suite marker. The full Cargo-driven validator builds 31 test executables across
`polytime-machine-npu --no-default-features`, `polytime-machine-npu
--all-features`, and the `wasm-direct-core` mmap integration target with
`--no-default-features --features mmap,runtime,std,edma-blocking`. All 109
test executions pass in QEMU Linux with no failures or ignored tests, and
the guest emits `POLYTIME_NPU_VM_ALL_TESTS_PASSED`. The host vector encoding harness also passes all nine tests with
`cargo test --locked -p polytime-machine-npu --all-features --test vector_encoding`.
The VM suite includes that harness in both feature configurations.

The Linux test dependency on `ring` explicitly enables `std`, supplying
its allocation support in the minimal feature build. The validator strips
only debug sections from temporary guest copies of test executables;
host build artifacts remain intact. This keeps the combined initramfs
within the 1 GiB guest's memory. An unstripped archive failed to unpack
and did not run tests. Reproduce the full suite with:

```sh
python3 hack/polytime/furiosa-npu/validate-npu-vm.py --kernel /path/to/vmlinuz
```

These are encoding, transport, mapping and runtime contract tests. The
guest does not execute an NPU tensor model, and its full-suite marker does
not establish VM inference.

Reproduction of the hardware check:

```sh
timeout 25 ./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin dma-probe
```

### Hardware error and recovery boundary

After repeated raw-return probes and a read-only BAR2 scratchpad-address
experiment, npu3 failed PE open with an administrative-command timeout and
reported `device_state=1`. The BAR2 read at offset `0x10000` returned all
ones; it did not establish access to scratchpad contents. The available
evidence does not isolate which operation caused the error.

Using the supplied account's existing Docker service, a root container read
the relevant kernel messages and reset only idle PCI function `0000:e4:00.0`.
The recovery attempts unbound that function, issued FLR, and rebound it;
then tried a secondary-bus reset after verifying it was the bridge's sole
endpoint. Both reset calls completed, but device health remained one. The
original `flr bus` method list was restored. No other PCI endpoint was reset,
and no host reboot or power cycle was performed. npu3 remains unavailable to
these probes; npu2 completed the direct coroutine-exit validation. The example
now checks the selected device's health before staging a bootloader.

### Compiler analysis input

The input is the official [v0.8.1 release archive](https://github.com/furiosa-ai/furiosa-opt/releases/download/v0.8.1/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu.tgz).
Its SHA256 is
`a686eff16509750424070016f67ac1f6e54662f3f000ffc3ec9ba3571a2c6cf7`.
The corresponding public source checkout is
`9b9cf0fdc78df00cdc430eae725a5ad9084a735e`.
The examined member is `cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu/furiosa-opt-driver`.

The archive supplies bytes for static inspection and the isolated fragment
emulation described below. Neither its compiler pipeline nor Weaver was
invoked, linked into this crate, or used to compile test models. No access controls were bypassed. The archive
and extracted vendor files are not vendored in this repository.

## Reproduction

```sh
curl -fL https://github.com/furiosa-ai/furiosa-opt/releases/download/v0.8.1/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu.tgz -o /tmp/furiosa-tools.tgz
sha256sum /tmp/furiosa-tools.tgz
tar -xzf /tmp/furiosa-tools.tgz -C /tmp
nm -C /tmp/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu/furiosa-opt-driver
strings /tmp/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu/furiosa-opt-driver > /tmp/furiosa-strings.txt
rg -n 'TUC_COMMAND_|tuc_command_t|dma_w_operand0_t|dma_desc_t' /tmp/furiosa-strings.txt
```

`nm` reports no symbols. `strings` reveals embedded C headers, including
`pe.h`, `tuc.h` and `span.h`. Ordinary `strings` drops short lines such as
braces, so it must not be used as an exact source extractor. For exact
inspection, read the original ELF as bytes, locate `#ifndef _TUC_H` at file
offset `0x137e1cf`, and stop after the matching `#endif // _TUC_H`.
`#ifndef _PE_H` starts at `0x137a7c4`. Do not stop only at the next NUL:
adjacent embedded headers and an archive header share that byte region.
These offsets apply only to the identified release member.

The recovered definitions establish the following layout under the
little-endian AArch64 C ABI used by the device runtime:

| Encoding | Fields |
| --- | --- |
| TUC command, 32 bits | option bit 0; operands 3, 2, 1, 0 at bits 1, 7, 13, 19, six bits each; opcode at bit 25, seven bits |
| DMA_W opcode | 22 |
| WAIT opcode | 17; embedded tag-zero example additionally sets bit 16 |
| DMA_W operand zero | descriptor address bits 0–39; completion tag bits 40–45; reserved bit 46; profiling bit 47; profile ID bits 48–63 |
| TensorLoop descriptor | 256-byte size and alignment; metadata at 0, indirect metadata at 8, source at 16, destination at 24 |
| Descriptor iteration arrays | eight u16 source limits at 32, eight i32 source strides at 48, destination limits at 80 and strides at 96; indirect indices at 128 |

The embedded runtime permits 32 live DMA completion IDs despite the six-bit
wire field. The encoder enforces that tighter limit. It also rejects invalid
register indices and unaligned/out-of-range descriptor addresses. It writes
zero to reserved fields. TensorLoop encoding leaves indirect metadata and
indices zero. Runtime address ownership and source/destination extents remain
transport responsibilities; this serializer does not establish them.

## Independent verification

`tests/reference/tuc-oracle.c` is a small C layout oracle, independently
expressing the recovered field declarations. It checks C structure offsets
and generates packed words using compiler bitfield layout, while Rust uses
explicit shifts and little-endian byte writes:

```sh
cc -std=c11 -Wall -Wextra -Werror contrib/polytime-machine-npu/tests/reference/tuc-oracle.c -o /tmp/tuc-oracle
/tmp/tuc-oracle
cargo test -p polytime-machine-npu --all-features --test tuc_encoding
```

Expected C output: `2c084188 abcd9f1234567800`. Both the C assertions and Rust
checks pass on the x86_64 little-endian host. This checks layout, including
negative stride representation, not DMA execution. The Rust tests also run
inside the Linux/QEMU suite. The oracle has not been run on an RNGD processor.

## Limits of runtime-header evidence

The extracted runtime headers alone do not specify complete tensor arithmetic
payloads or their integration with signed firmware. Diagnostic names alone
do not determine bit offsets or semantics. Native arithmetic tasks described
in the execution sections combine static field recovery with independent
input/output experiments. Uncovered modes still require that same evidence;
no arbitrary opcode or CPU inference substitute fills those gaps.

## Static recovery of native register-file argument fields

The extracted driver member has SHA256
`32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049`.
`hack/polytime/furiosa-npu/inspect-rngd-isa.py` verifies this fingerprint before parsing
ELF64 sections, finding RIP-relative LEA candidates for field diagnostics,
and resolving the relevant `R_X86_64_RELATIVE` relocation. It reads bytes
only. Optional disassembly invokes `objdump`, never the inspected binary:

```sh
python3 hack/polytime/furiosa-npu/inspect-rngd-isa.py /tmp/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu/furiosa-opt-driver --disassemble /tmp/rngd-isa.dis
```

The checked-in `tests/reference/rngd-static-analysis.json` records this
command's JSON output. Candidate LEAs are byte-pattern matches; only those
checked at actual instruction boundaries in disassembly are used as evidence.
ELF virtual addresses below differ conceptually from file offsets. Function
ranges were checked with `.eh_frame` FDE entries using pyelftools; disassembly
uses GNU objdump with Intel syntax. Neither pyelftools nor objdump is a crate
build dependency.

`LoadRegisterFileArg0.fetch_base` at virtual address `0x1584e77` is referenced
by `0x63ab8a5`. Its containing function is `[0x63ab500, 0x63ab9a8)`. Following
that function's successful branch identifies three argument-word stores at
`0x63ab842`, `0x63ab846` and `0x63ab84a`. The last store is the recovered
`LoadRegisterFileArg2` word encoded by `register_file::WriteRows`.

| Field | Width / low bit | Validation and assembly evidence |
| --- | --- | --- |
| row base | 12 / 0 | load into RDX at `0x63ab6ec`; compare against 0x1000 at `0x63ab6f1`; OR at `0x63ab826` |
| row count | 12 / 16 | load into R8 at `0x63ab709`; compare against 0x1000 at `0x63ab70e`; split low eight bits at `0x63ab81e` and high four at `0x63ab80f` |
| MAC rows | 4 / 28 | R9 compared against 0xf at `0x63ab758`; shifted by four at `0x63ab813` and merged into the upper row-count byte, then shifted by 24 at `0x63ab82d` |
| flits per period | 12 / 32 | R15W copied to EDI at `0x63ab763`; compare against 0x1000; shift by 32 at `0x63ab834` |
| valid flits per period | 12 / 48 | R13W copied to ESI at `0x63ab773`; compare against 0x1000; shift by 48 at `0x63ab83b` |

The error branches for these five checks reference the corresponding named
field diagnostics at `0x63ab8ef`, `0x63ab914`, `0x63ab939`, `0x63ab95e` and
`0x63ab983`. Reserved bits 12–15, 44–47 and 60–63 remain zero. The Rust
serializer reproduces these widths and offsets without using vendor code.
The C oracle independently packs the same fields using C bitfields and
asserts `0x045601235def0abc` for mixed, nonuniform inputs. Rust additionally
checks maximum widths and rejects overflow of each field. This oracle checks
the translation of recovered layout into Rust; it is not an independent
hardware execution oracle.

Two further findings narrow the remaining analysis:

- `LoadSfrArg0.fetch_base` and `fetch_limit` checks belong to
  `[0x19236b0, 0x1923ef1)`. The successful path at `0x1923a14` combines two
  24-bit fields and an upper 16-bit value. The neighboring argument and
  complete command semantics still require verification.
- `VectorUnitOpMode.op_mode` is checked against the high nibble of AL and
  masked to four bits at `0x1d14c03`–`0x1d14c0a`. The indirect call slot
  `0x72422e8` resolves to `0x6c8c660`, whose dispatch table starts at
  `0x15aa508`. The input enum discriminant is not itself the hardware mode:
  most branches return the second argument, some mask it to one bit, and
  one reads a conversion table. Assigning arithmetic opcodes from the enum
  discriminants would therefore be incorrect.

No mode-to-arithmetic mapping, complete tensor command sequence or inference
executor is established by these findings. They provide reproducible entry
points for finishing that recovery, and one directly emitted native argument
word needed by the future tensor instruction emitter.

### Vector configuration call chain

The panic location referenced at `0x6fb33a0` contains the original source
path `crates/npu-isa/src/sfr/renegade/vector_common_unit.rs`, line 104,
column 5. This is a Rust panic-location structure containing a string pointer,
length, line and column; it is not recovered source text. The corresponding
TRF location at `0x71affb8` identifies `crates/npu-isa/src/sfr/renegade/tuc.rs`,
line 404, column 9. The static inspector now decodes both structures.

The following relocation targets connect the checked vector-mode constructor
to subsequent field-setting routines:

| ELF relocation slot | Target | Observed role |
| --- | --- | --- |
| `0x72422e8` | `0x6c8c660` | Internal tagged-mode dispatch |
| `0x72422f0` | `0x6c89270` | Copies three 32-bit values into a 24-byte object |
| `0x7242300` | `0x6c891f0` | Calls the next setter and copies the resulting 24-byte object |
| `0x7242288` | `0x6c88c00` | Setter called by the preceding wrapper; remaining analysis target |
| `0x7242360` | `0x6c8d480` | Tagged routing updates in a larger configuration object |

At `0x6c89273`–`0x6c8927c`, the first two values are copied as one 64-bit
quantity to offset 8, and the third is copied to offset 16. Together with
the mode constructor this establishes an in-memory object layout, but does
not by itself establish its final serialized SFR layout. No additional wire
encoder has been introduced from that observation alone.

The dispatch has 22 entries. Tags 4, 5, 6, 7 and 21 mask the second input to
one bit; tag 14 uses a lookup with values `[0,1,2,4,5,6,7,8,9,10]`; the other
tags return the second input unchanged. The inspector records all dispatch
targets and lookup bytes. These are internal tags and must not be exposed as
hardware arithmetic opcodes. The nearby formatting tables at `0x16220c0`
and `0x15aac44` print four condition names (`False`, `True`, `Equal`,
`NotEqual`); reading adjacent data as more arithmetic names is invalid.
The semantic association of a tagged mode with a physical ALU and its final
SFR offset still needs to be established.

A comparison input was also inspected to check for unstripped symbols:
[official v0.2.0 archive](https://github.com/furiosa-ai/furiosa-opt/releases/download/v0.2.0/cargo-furiosa-opt-v0.2.0-x86_64-unknown-linux-gnu.tgz),
SHA256 `6d8e8ffc08cd4c916fadb845c1611454b92964542e36e0f10da111f68a1c2510`.
Its `furiosa-opt-driver` member has SHA256
`c009c2b9d25186f0ebc062ff3cd20e86cfa9b59afa74eb5d8cd79ca85355d265`.
`nm -C` reports no symbols for that member too. It was not executed and
its layouts are not mixed into the pinned v0.8.1 encoder.

### Vector predicate field recovery

The setter at `[0x6c88c00, 0x6c89153)` walks an internal condition map and
patches the first eight bytes of the vector-mode object. Its jump table at
`0x15aa468` maps internal targets 0–4 to `0x6c88ded`, `0x6c88e3e`,
`0x6c88d92`, `0x6c88d49` and `0x6c88e99`. Named error strings identify these
as reg0, reg1, reg2, rhs_or_rf and acc respectively. The order of the last
two targets differs from their order in the diagnostic string block.

| Target | Comparison low bit (2 bits) | ID low bit (4 bits) | Mask low bit (4 bits) |
| --- | --- | --- | --- |
| reg0 | 8 | 24 | 28 |
| reg1 | 10 | 32 | 36 |
| reg2 | 12 | 40 | 44 |
| rhs_or_rf | 16 | 48 | 52 |
| acc | 18 | 56 | 60 |

For example, the rhs_or_rf branch at `0x6c88d49` masks byte 2 with `0xfc`
and ORs the comparison, then writes the ID to the low nibble of byte 6 and
its mask to the high nibble. Its error branches at `0x6c88f6f`, `0x6c88f4d`
and `0x6c88f2b` refer to the matching rhs_or_rf field names. The acc branch
masks byte 2 with `0xf3`, shifts its comparison by two and writes byte 7.
The other branches use byte 1's three low two-bit fields and bytes 3–5.
The compiled code checks comparison <= 3, ID <= 15 and mask <= 15.

`vector::Predicate::apply` reproduces those field writes on an existing
little-endian eight-byte word. It preserves all unrelated bits, including
arithmetic mode and reserved fields, and rejects invalid values before
changing the caller's buffer. It accepts comparison codes as raw hardware
values because their semantics have not been linked conclusively to the
nearby condition-formatting enum. It does not construct a complete vector
instruction or infer its arithmetic operation.

The C oracle uses a separate bitfield layout and initializes the whole word
to ones before assigning five distinct predicates. Both it and Rust produce
`0xa987654321f3e4ff`, verifying that neighboring and reserved bits remain
unchanged. Rust additionally checks that each overflowing input leaves the
original word intact. These tests cover field construction; hardware
predicate evaluation and inference execution remain unverified.


## Isolated machine-code differential check

`hack/polytime/furiosa-npu/verify-rngd-mode-fragment.py` uses Unicorn 2.1.4 and
pyelftools 0.30 to emulate the exact 54-byte x86-64 conversion function at
`[0x6c8c660,0x6c8c696)`. This evaluates recovered machine code; it is a
different operation from the static inspector and is explicitly recorded
as such. No ELF entry point, dynamic loader, vendor runtime initialization,
model compiler or Weaver entry point runs.

The script verifies the full driver SHA256 before reading it. It maps only
the fragment, its 22-entry relative dispatch table, its ten-byte conversion
table, a private stack and a return sentinel into the emulator. Other bytes
in the code page contain trap instructions. A code hook rejects execution
outside the identified fragment, and each call has a 32-instruction budget.
Table pages are read-only; no host syscall or device bridge is provided.
The script checks that the function returns before accepting its result.

```sh
python3 -m venv /tmp/rngd-re
/tmp/rngd-re/bin/pip install unicorn==2.1.4 pyelftools==0.30
/tmp/rngd-re/bin/python hack/polytime/furiosa-npu/verify-rngd-mode-fragment.py /tmp/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu/furiosa-opt-driver
```

For every internal tag other than 14, inputs 0–15 are compared against the
statically recovered formula. Tag 14 uses inputs 0–9, the established lookup
table extent. All 346 cases pass. The complete results are stored in
`tests/reference/rngd-mode-fragment.json`. This checks the actual extracted
machine-code behavior against the independent formula, without adopting
compiler-generated NPU programs as this crate's output.

The other tags' selected test inputs characterize the machine function;
they are not a claim that every value is semantically valid for the internal
Rust enum. The function consumes already-lowered tags, and still does not
establish their correspondence to named arithmetic operations or final SFR
placement. This isolated emulation does not verify native inference. It is an
analysis tool, not a CPU fallback in the machine crate.

## Internal unit and routing names

The static inspector also recovers ten internal enum name tables from the
same pinned ELF. These are compiler data representations, not assignments
of hardware opcodes. To locate them, search `.rodata` for arithmetic names,
then look for signed 32-bit relative pointers to those strings. Validate
each candidate against the formatter's instruction boundaries and its
separate 64-bit string-length table. Reading adjacent concatenated strings
alone gives the wrong ordering: `LogicAnd` and `LogicXor`, for example, are
stored outside the main arithmetic-name string block.

The formatter at `[0x6c7ad00,0x6c7ad28)` reads the internal tag byte through
`rdi`, indexes lengths at `0x15a90b0`, indexes signed relative pointers at
`0x15a91a8`, adds that pointer table's base, and tail-calls the formatting
function through slot `0x7245818`. The exact lengths distinguish
`ReduceFpDiv` from the adjacent `ClipAdd` text. Its 31 entries are:

| Internal tags | Names in tag order |
| --- | --- |
| 0–5 | Branch, LogicAnd, LogicOr, LogicXor, LogicLshift, LogicRshift |
| 6–10 | FxpAdd, FxpLshift, FxpMul, FxpRshift, FpFma |
| 11–15 | FpFpu, FpExp, FpMul0, FpMul1, ReduceFpDiv |
| 16–20 | ClipAdd, ClipMax, ClipMin, SplitLayer, GReduceMul |
| 21–25 | GReduceAdd, GReduceMax, GReduceMin, ReduceAccTree, WriteCache |
| 26–30 | FxpToFp, FpToFxp, Filter, WriteVrf, ConcatLayer |

This 31-entry table is distinct from the 22-tag mode conversion function.
No index-wise correspondence between them has been established. Emitting
these tags as native opcodes would therefore be unsupported.

The neighboring formatters expose routing, rounding, reduction and indexer
names. The inspector records their exact table addresses and every tag/name
pair in `tests/reference/rngd-static-analysis.json`. For example,
`0x6c791a0` formats `Hang, ToAnd, ToOr, ToXor, ToLshift, ToRshift,
ToClusterIo`; `0x6c79f50` formats `Hang, ToAdd, ToLshift, ToMul, ToRshift,
ToClusterIo`; and `0x6c79f80` formats `Hang, ToFma, ToFpu, ToExp, ToMul0,
ToMul1, ToClusterIo`. These decoded names provide anchors for tracing
cluster source selection; the formatter alone does not prove their
serialized bit positions.

Reproduce this result with the static inspector command above. It requires
no Capstone or Unicorn dependency and executes no vendor code. The bounded
disassembly output includes the 31-entry formatter. The inspector's hash
check rejects other versions instead of silently applying these addresses
to a different binary. Neither name-table recovery nor the isolated mode
conversion check verifies an executable tensor arithmetic program.

## Fixed-point cluster source fields

The packed `VectorUnitFxpClusterSource` formatter at
`[0x6c79c50,0x6c79f43)` supplies a link between bit positions and the recovered
routing names. Its opening string identifies the packed type. Each field
extracts three bits, rejects values above five, and dispatches through a
six-entry relative jump table. The selected branch writes a zero result
discriminant followed by the decoded enum tag. All five tables map encoded
values 0–5 to tags 0–5. Each successful field passes the same Debug vtable at
`0x71e2300`; its method relocation at `0x71e2318` resolves to `0x6c79f50`,
the verified `Hang, ToAdd, ToLshift, ToMul, ToRshift, ToClusterIo` formatter.
This establishes the field codes independently of adjacent string order.

| Field | Low bit | Width | Decoder jump table |
| --- | --- | --- | --- |
| add_source | 0 | 3 | 0x15a8310 |
| lshift_source | 4 | 3 | 0x15a8328 |
| mul_source | 8 | 3 | 0x15a8340 |
| rshift_source | 12 | 3 | 0x15a8358 |
| cluster_io_source | 16 | 3 | 0x15a8370 |

The static inspector checks the branch instruction pattern, extracts each
result tag and records that method relocation. `FxpClusterSources::apply`
patches only these fields in a three-byte buffer. It preserves the gaps and
the final byte's upper five bits. Starting from all ones, selections
1,2,3,4,5 produce `a9 cb fd`; selecting Hang for every field subsequently
produces `88 88 f8`. A separately declared C bitfield union checks the mixed
case as `0xfffdcba9`, including the untouched fourth byte.

`hack/polytime/furiosa-npu/verify-rngd-fxp-sources.py` additionally executes five isolated
x86 decoder fragments with Unicorn 2.1.4 and pyelftools 0.30. Each fragment
has only its extracted code, read-only dispatch data, a three-byte input
and private stack. Other code-page bytes trap; an execution hook rejects
escape, and the instruction budget is 32. The high-nibble fragments receive
in R14 the original byte loaded by the preceding formatter fragment. Host
formatting callbacks, ELF initialization and compiler pipelines do not run.
Each run must reach the exact extracted join address and write the expected
result discriminant/tag pair. For each field, the check enumerates all 256
input-byte values, retaining the 192 whose selected three bits encode 0–5.
Thus all variations in the other five bits are covered. All 960 cases pass;
values 6 and 7 take separate invalid-pattern formatting paths and are not
claimed as tested here.

```sh
/tmp/rngd-re/bin/python hack/polytime/furiosa-npu/verify-rngd-fxp-sources.py /tmp/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu/furiosa-opt-driver
```

Results are recorded in `tests/reference/rngd-fxp-sources.json`. The new
Rust encoding test also passes in the Linux QEMU guest. These findings
establish packed field encoding and decoding, but do not yet locate this
object in a complete serialized SFR image, establish arithmetic scheduling,
or verify native tensor inference.

## Parent vector arithmetic object

Following the packed source formatter's references establishes its parent
object. Resolve `.rela.dyn` slot `0x7241f20` to `0x6c79c50`. The wrapper at
`0x6c79800` dereferences its first argument and tail-calls through that slot.
The Debug vtable method at `0x71e53f0` points to this wrapper. The parent
formatter references that vtable's base, `0x71e53d8`, at `0x6ca50bb`.
Its opening string at `0x15abfce` identifies `VectorArithmeticUnit`.

The parent formatter begins at `0x6ca4d00`. Its prologue constructs pointers
to fields relative to the input object, stores those pointers in stack
slots, then passes the slots with explicit field names to Debug. This
establishes the following in-memory offsets:

| Parent field | Object offset | Pointer construction | Pointer stack slot |
| --- | --- | --- | --- |
| fxp_destination | 0xa0 | 0x6ca4d71 | 0x58 |
| fxp_add | 0xa8 | 0x6ca4d7d | 0x60 |
| fxp_lshift | 0xc0 | 0x6ca4d89 | 0x68 |
| fxp_mul | 0xd8 | 0x6ca4d95 | 0x70 |
| fxp_rshift | 0xf0 | 0x6ca4da1 | 0x78 |

The source-selection packed type is thus exposed under the parent's name
`fxp_destination`. Preserve both names when tracing dataflow; neither name
alone establishes the physical direction of a data path. The four operation
objects have 24-byte spacing, consistent with the separately examined
`VectorUnitOp` object, but that consistency is not proof of serialization.

The inspector validates the exact field strings and the `lea rax,
[rdi+offset]` instruction bytes and records these offsets with the Debug
relocations in the static JSON artifact. Its optional disassembly includes
the parent pointer construction and the five named field calls. All
references use ELF virtual addresses translated through section mappings;
raw file offsets cannot be substituted for code addresses in this binary.

These are compiler object offsets. A serializer or complete byte-level
consumer still needs to establish the hardware SFR image layout. The native integer-vector experiments below subsequently validate
these fixed-point slots in a complete generated main map.

## Unit-tag dispatch into arithmetic object slots

Source-location records provide another entry point when symbols are
stripped. Search file-backed ELF sections for the exact path strings
`crates/npu-isa/src/sfr/renegade/vector_arithmetic_unit.rs` and
`crates/npu-isa/src/sfr/renegade/sfr_impl.rs`. Find records containing each
virtual string pointer, its exact 64-bit length and 32-bit line/column
numbers; then resolve RIP-relative references to those records. For example,
`0x71e24e0` identifies arithmetic-unit line 152, column 22, and its reference
at `0x6c751a8` is in the error path of `[0x6c75040,0x6c751bf)`.

That function takes an internal unit tag in SIL, subtracts one, bounds-checks
against 17 and dispatches through `0x15a81e8`. Its successful branches copy
16 bytes from RDX and another eight from RDX+16 into a selected object slot
relative to RDI. The error path explicitly uses the 31-name formatter at
`0x6c7ad00` on the original tag, linking this dispatch to the named units.

| Unit tags | Named units | Destination object offsets |
| --- | --- | --- |
| 1–5 | LogicAnd, LogicOr, LogicXor, LogicLshift, LogicRshift | 0x28, 0x40, 0x58, 0x70, 0x88 |
| 6–9 | FxpAdd, FxpLshift, FxpMul, FxpRshift | 0xa8, 0xc0, 0xd8, 0xf0 |
| 16–18 | ClipAdd, ClipMax, ClipMin | 0x1d0, 0x1e8, 0x200 |

Tags 10–15 branch to the error path, as do tags outside 1–18. This does not
mean floating-point units are unsupported by the chip: this particular
24-byte slot setter does not handle them. The four fixed-point offsets
agree with the independently named parent Debug fields. The inspector
records every table target and validates the tail-word load/store pattern
before deriving its object offset. A null offset records the error branch.

This is an object setter, not the missing serializer. Its copies preserve
the input's full 24 bytes, including bytes not yet tied to wire fields, so
using it as proof of a packed hardware instruction would be incorrect.
The new mapping narrows the remaining trace to consumers of this populated
object rather than guessing correspondence between enum orders.

## Linking fixed-point units to mode tags

The slot setter has a relative relocation at `0x7241ea8`. Scanning decoded
RIP-relative indirect calls in `.text` finds calls at `0x1d66149`,
`0x1d66d0f` and `0x1d6716f`. The last caller constructs fixed-point unit
objects through `0x1d2ff20`, then passes the returned 24-byte object and a
separate unit tag to the slot setter. This links the previously distinct
unit-name and mode-conversion tables for four units:

| Named unit | Unit tag | Mode tag | Mode-tag assignment |
| --- | --- | --- | --- |
| FxpAdd | 6 | 9 | 0x1d670bb |
| FxpLshift | 7 | 10 | 0x1d670d1 |
| FxpMul | 8 | 11 | 0x1d670e8 |
| FxpRshift | 9 | 12 | 0x1d67111 |

The caller puts the mode tag in ESI and its payload in EDX before the call
at `0x1d67125`. The constructor preserves them in R15D and EBP at
`0x1d2ff30`–`0x1d2ff32`. At `0x1d3018d` it passes their low bytes as EDI/ESI
to slot `0x72422e8`, the previously isolated converter. It rejects results
with any upper-nibble bit set, stores the low four bits in an eight-byte
word and initializes the next 16 bytes to zero. Operand and predicate
construction follows before the result reaches the parent slot setter.
The conversion function is identity for these four mode tags.

The respective caller payload expressions, with byte arithmetic, are
`1 + ((a << 1) | b)`, `2 - a`, `1 + a`, and a comparison-based map
`a=0 -> 2, a=1 -> 1, a=2 -> 3` (other byte values also select 1 in that
branch). Here `a` and `b` denote bytes read at RBP-1 and RBP in the caller;
their high-level meanings and valid domains have not yet been established.
These expressions are evidence for subsequent flag tracing, not a semantic
API for add/subtract/saturation. In particular, the identity conversion does
not imply that the unit tag itself is the hardware arithmetic mode.

The inspector pins the four immediate assignments and records their
mode/unit links. Its disassembly ranges include the caller and the
constructor's converter call and four-bit store. This resolves part of the
arithmetic-mode correspondence; this inspection alone does not verify complete serialized SFR placement or
native inference. The numerical sections provide separate execution evidence.

## Lowered fixed-point input records

The public `furiosa-opt-std/src/engine/vector/op/mod.rs` defines eleven
`FxpBinaryOp` variants and groups them into the four fixed-point ALUs. That
source mapping is insufficient to assign hardware mode values: the binary
caller examined above consumes a different, already-lowered representation.
At `0x1d66194` it multiplies the record count by `0x4c`; the input records
begin at parent input offset `0x544`. RBP points two bytes into the current
record. The byte at RBP-2 indexes the four-entry jump table at `0x136e528`:

| Record tag | Target | Unit selected downstream |
| --- | --- | --- |
| 0 | 0x1d670a3 | FxpAdd |
| 1 | 0x1d670bf | FxpLshift |
| 2 | 0x1d670d5 | FxpMul |
| 3 | 0x1d670ec | FxpRshift |

Thus the previously described payload bytes `a` and `b` are record offsets
1 and 2. The constructor receives a pointer four bytes into the record.
This fixes their location but does not identify their semantic names.
The static inspector records the four branch targets and includes the
record addressing instructions in optional disassembly. The public enum's
ordering must not be substituted for this lowered record's flags.

After population, the parent arithmetic object at stack offset `0x178`
passes to `0x1d64760` at call site `0x1d66fa1`, then as RSI to `0x1d641f0`
at `0x1d66fdc`. The latter accesses its indexer region at object offset
`0x218`; it is not yet established as the final serializer. These consumer
addresses identify the next dataflow boundary without claiming that the
remaining wire-image path has been recovered.

## Add/subtract and saturation semantics

The named-field serialization code for `FxpNode` at `0x2c18360` indexes a
variant table at `0x13f9e78`. Its Add branch at `0x2c18385` names the type
`FxpNode` and variant `Add`. It passes object offset 1 as the `mode` field
to `0x2bdc1d0` at `0x2c18408`. That helper names `FxpAddMode`: at
`0x2bdc22b` it reads the tag byte, selecting the three-byte string `Add`
at `0x13fa1dc` for zero, or `Sub` at `0x13fa581` for nonzero.
The parent names `saturated` at `0x2c18416` and reads object offset 2 at
`0x2c18497`. Its argument data begins at offset 4, matching the lowered
record consumer. The four-variant node layout and matching mode/payload
positions identify the semantics of the lowered Add record's two bytes.

Combined with the caller formula and mode-tag-9 identity conversion, valid
Add/Sub and boolean saturation inputs give native mode codes Add=1,
saturating Add=2, Subtract=3 and saturating Subtract=4. `FxpAddMode::apply`
sets these codes in the mode word's low four bits and preserves every other
bit. It is only valid for the fixed-point add unit; it does not select or
schedule that unit or construct a complete SFR image.

The isolated FXP verifier additionally maps the exact caller fragment
`[0x1d670a3,0x1d670bd)` and checks all four valid input combinations.
Each must produce the expected mode payload in AL, mode tag 9 in CL, and
unit tag 6 in its stack output, reaching the exact stop address within
32 instructions. Trap-filled code pages and an escape hook bound execution;
no compiler pipeline or host callback runs. These four results accompany
the 960 source-decoder cases in `reference/rngd-fxp-sources.json`.
The previously isolated mode converter independently covers these payloads
for tag 9. The Rust test checks all four named modes on a word containing
predicates and reserved bits. Native arithmetic evaluation remains untested.

The consumer at `0x1d64760`, previously a serializer candidate, changes the
parent's reduce-mode region at offsets `0x180` and above, including bit 0
at `0x180`. Its direct writes establish that it is another configuration
step, not evidence of the final hardware image serialization.

## Multiply mode semantics

The same named `FxpNode` serializer maps tag 2 through table `0x13f9e78`
to `0x2c184fe`, naming the variant `Mul` from `0x13fa4b2`. It passes node
offset 1 to helper `0x2bdc340` at call site `0x2c18584`. That helper reads
the byte at `0x2bdc39b`, selects `Fixedpoint` (address `0x13fa58e`, length
10) for zero and `Integer` (address `0x13fa598`, length 7) for one, and names
the enum `FxpMulMode` from `0x13fa584`. These are the same record tag and
payload position consumed by the recovered multiply lowering branch.

The branch `[0x1d670d5,0x1d670ea)` adds one to the input tag, supplies mode
tag 11 and unit tag 8. The previously checked converter is identity for
mode tag 11. Native mode codes are therefore Fixedpoint=1 and Integer=2.
`FxpMulMode::apply` writes the low four bits of the multiply unit's mode
word, preserving all other bits. It does not specify fixed-point scaling,
rounding, scheduling or a complete hardware program.

The isolated FXP verifier runs this exact multiply branch for both valid
tags with the same trap-filled code page, guarded instruction range,
private stack and read-only input arrangement used for the add branch. It
checks both tags, the output payload and the stop address, with no vendor
compiler pipeline or host callback. Both cases pass and are recorded under
`multiply_mode_cases` in `reference/rngd-fxp-sources.json`. The Rust test
checks both named codes with all unrelated predicate/reserved fields set
to a mixed pattern. The Linux QEMU suite includes that test in both feature
configurations. The native integer multiply path is verified in the numerical-kernel
section; other multiply modes are encoding-only.

## Shift flag identification

The named `FxpNode` serializer's left-shift branch at `0x2c1866a`
names variant 1 using six bytes at `0x13fa155`. It names the field
`saturated` at `0x2c186d8`, reads node byte 1 at `0x2c1875c`, and passes
arguments beginning at node offset 4. This matches lowered record tag 1
and the flag byte consumed by `[0x1d670bf,0x1d670d5)`. That lowering branch
computes `2 - saturated`, sends mode tag 10 and unit tag 7. The recovered
converter is identity for mode tag 10, establishing non-saturating left
shift mode 2 and saturating left shift mode 1. This identifies the mode
codes, not shift-count handling or arithmetic execution.

The right-shift branch starts at `0x2c185b4`. It passes node offset 1 to
`0x2bdc5f0`, which calls `0x2c192c0`. That nested serializer distinguishes
input byte 2 as `Logical`, while bytes 0 and 1 belong to `Arithmetic` with
a nested payload. At `0x2c1937a` that serializer names the eight-byte field `rounding`
from address `0x16270f8`; at `0x2c193f1` it passes the original input byte
as the field value. Thus byte 0 is Arithmetic with rounding=false, byte 1
is Arithmetic with rounding=true, and byte 2 is Logical. Combining this
with the established lowering map 0 -> 2, 1 -> 1, 2 -> 3 gives native
Arithmetic=2, ArithmeticRounded=1 and Logical=3.

`FxpLeftShiftMode` and `FxpRightShiftMode` patch only the low mode nibble
of the corresponding unit's word. Their names identify the recovered
mode selection, not the exact numerical tie-breaking behavior of rounded
arithmetic, shift-count masking, or a complete executable SFR program.

The isolated FXP verifier additionally runs `[0x1d670bf,0x1d670d3)` for
both left-shift flag values and `[0x1d670ec,0x1d67113)` for all three
right-shift tags. The same guarded, trap-filled code page and private
stack/input arrangement bounds these fragments. All five cases reach
the expected stop address and yield the expected mode payload, mode tag
and unit tag. Results are recorded under `shift_mode_cases`. The Rust
encoding test checks all five modes on a mixed predicate/reserved word;
both Linux QEMU feature configurations include it. Hardware shift
execution remains unverified.

## Arithmetic object copy boundary

The lowering function stages its completed arithmetic object from stack
`+0x178` into stack `+0x500`. It loads the first eight bytes separately at
`0x1d67005`, then copies `0x2f0` bytes starting at `+0x180` into `+0x508`
at call site `0x1d67022`. At `0x1d6677c` it selects a destination `R14+0x68`,
then copies `0x2f8` bytes from stack `+0x500` at call site `0x1d66790`.
The following output fields begin at `R14+0x360`, exactly after this copy.

Both calls use slot `0x72468a8`. Its `.rela.dyn` entry is
`R_X86_64_GLOB_DAT` (6), symbol index 945, and resolves through `.dynsym`
and its linked string table to `memcpy`. This was checked separately from
the relative relocations used for internal functions. The inspector now
validates this relocation type/name and includes the two copy ranges in
optional disassembly.

The arithmetic object's observed copy extent is therefore `0x2f8` bytes,
and it occupies `+0x68` through `+0x35f` in this particular result object.
These copies preserve internal representation, including any padding;
they do not prove a wire layout. The next trace must follow consumers of
this result rather than treating the first observed memcpy as hardware
serialization. No crate SFR image size or transport payload is derived
from this object-copy extent alone.

## Caller aggregate boundary

The lowering entry `0x1d65740` is reached through relative relocation
`0x7233458`. Its indirect caller at `0x1d51339` receives the result in
stack storage beginning at `+0x458`. The caller copies `0x358` bytes from
result offset 8 (stack `+0x460`) into stack `+0xa00`, then moves its last
`0x2f8` bytes (from `+0xa60`) to `+0xf90`. This agrees with the previously
established arithmetic block at result offset `+0x68`.

At `0x1d51b3f`–`0x1d51b57`, the caller copies those `0x2f8` bytes into
stack `+0xc30`. Relative to the new aggregate at `+0xa00`, the arithmetic
block starts at `+0x230`. The aggregate's observed copy size at
`0x1d51fd2` is `0x528`; `0x230 + 0x2f8` is exactly `0x528`.

Before that final copy, the caller dispatches through helpers at slots
`0x72424c0`, `0x72424c8`, and `0x72424d0`, resolving respectively to
`0x6c9f370`, `0x6c9f400`, and `0x6c9f4a0`. The first helper reads the
aggregate's existing fields and writes one computed byte at offset
`0x80`. It is a configuration update, not a byte-stream writer. The
inspector records this relocation chain and the caller copy ranges.

These observations identify a larger in-memory configuration aggregate
and the arithmetic block within it. Neither its size nor its apparent
packed subfields proves that the entire object is the hardware wire
image. Final consumer/serialization tracing remains necessary.

## Aggregate return extent and function boundary

The `.eh_frame` FDE containing call site `0x1d51339` covers
`[0x1d50540,0x1d525a4)`. Recovering this range from unwind metadata avoids
assuming a function starts at a nearby instruction or padding boundary.
The entry is referenced by relative relocation `0x7233448`; it is the
next call-chain target after `0x7233458`.

After copying the `0x528`-byte configuration into stack `+0x458`, this
function copies three 32-byte values from stack `+0x1a0`, `+0x1c0` and
`+0x1e0` into `+0x980`, `+0x9a0` and `+0x9c0`. Since
`0x458 + 0x528 = 0x980`, they form a contiguous `0x60`-byte tail. At
`0x1d52016` it sets the memcpy length to `0x588`, loads the original output
pointer from stack `+8` and copies this aggregate plus tail to the caller.
This distinguishes the configuration extent from its larger return value;
the additional bytes must not be mistaken for arithmetic SFR fields.
The inspector records the entry relocation and return-copy instructions.

The tail's element meanings and the final hardware serialization remain
unresolved. This return copy still transfers an internal representation;
no native-inference claim follows from its size or contiguity.

## Aggregate callers and indirect-reference reproduction

Two indirect calls through `0x7233448` occur at `0x1d4f14e` and
`0x1d50139`. The latter receives the `0x588`-byte return in stack `+0x288`,
separates the first eight bytes, and copies the remaining `0x520` bytes
of the configuration into temporary storage at `+0xa68`. It tests the
word at return offset `+0x528` against all ones before using the result.
On the examined successful branch, it writes a wrapper tag of 1 at RBX,
another zero tag at RBX+`0x530`, the configuration's first word at `+0x538`,
then its `0x520` remaining bytes at `+0x540`. The return tail begins at
wrapper offset `+0xa60`. This is another tagged internal aggregate; the
copy sequence does not establish that wrapper tags are hardware bytes.

The static inspector now emits `indirect_call_or_jump_candidates` for its
tracked relocation slots. It scans `.text` for RIP-relative `FF /2` and
`FF /4` encodings using the section's virtual address, then computes the
referenced slot. As with its LEA scan, these are candidates until checked
against instruction boundaries in disassembly. The two aggregate call
sites and the examined wrapper stores have been checked this way. This
makes the call-chain search reproducible without repeatedly searching
raw file offsets or silently treating candidate matches as decoded code.

The `.eh_frame` entry containing both aggregate caller sites identifies
`[0x1d4eed0,0x1d5053d)` as the enclosing function. Its relative relocation
is `0x72333f8`, with a RIP-relative indirect call at `0x1d317bb`.
Disassembly confirms that instruction boundary and the following stack
restoration. The inspector records this verified call range.


## Wrapper forwarding consumer

The caller at `0x1d317bb` receives the tagged object in stack `+0x1de0`.
It reads its first two words separately, tests the first against all ones,
and copies the following `0xa50` bytes from `+0x1df0` to `+0x45a0`.
It splits that copied body into `0x520` bytes at `+0x4ff8` and `0x530`
bytes at `+0x5518`, preserving the two configuration regions of the wrapper.
At `0x1d3215e`–`0x1d3219f`, those regions are copied to output offsets
`+0x10` and `+0x530`; the first two words are stored at offsets 0 and 8.
Thus the observed path forwards the wrapper representation. It does not
by itself establish a new serialized instruction format or DMA payload.

The inspector's bounded disassembly includes the confirmed indirect call,
its first body copy and the output copy sequence. Function ranges are
obtained from ELF `.eh_frame` FDE initial-location/address-range pairs;
these can be cached for the pinned binary to avoid reparsing the full
unwind table for each successive caller. Unwind ranges identify code
boundaries, not function names or hardware semantics.

## Forwarder callers and excluded adjustment helper

Direct calls to `0x1d30ad0` are confirmed at `0x1d309a5`, `0x1f92b94`
and `0x1fb73be`. Their enclosing unwind ranges are respectively
`[0x1d308f0,0x1d30ac5)`, `[0x1f925e0,0x1f930ce)` and
`[0x1fb72c0,0x1fb794c)`. The first caller extracts two `0x530`-byte
regions and returns their contiguous `0xa60` bytes through memcpy at
`0x1d30a7a`. This again preserves internal objects; it does not establish
a hardware packet boundary.

The third caller passes the reconstructed first object to `0x1fb3790`
at `0x1fb756f`. That helper checks its third argument against one, obtains
a correction value, and extracts an existing 22-bit value from object
bytes 12–14. It adds the correction, checks overflow and range, then
stores the low 16 bits at offset 12 and the next six bits at offset 14,
preserving that byte's upper two bits. The bounded disassembly at
`[0x1fb3823,0x1fb387e)` exposes this read/modify/write behavior. It is an
in-object adjustment, not an output-stream serializer. The field's
semantic name is not assigned solely from its width or position.

The inspector includes these return-copy and adjustment ranges so the
excluded serialization candidates remain reviewable. Tracing must
continue through callers consuming the preserved configuration objects.

## Configuration byte slices and memory-load argument

The consumer at `0x1fb764f` calls `0x192a770` with the reconstructed
`0x528`-byte configuration. This function copies it to stack `+0x260`,
queries the subobject at `+0x3c0`, and passes that query result to the
slice helper through relocation `0x72424a0` at `0x192a869`. That relocation
resolves to `0x6c9ed40`. Its input descriptor is `(configuration pointer,
length, chunk size)`: length is `0x160` when EDX is zero and `0x528`
otherwise, while chunk size is always `0x528`. The called collector at
`0x6ca6e00` returns pointer/length pairs; its loop at `0x6ca6f30` advances
the pointer by the minimum of remaining length and chunk size without
transforming the source bytes. Each examined case therefore produces one
slice referencing the original configuration.

At `0x192a8f8` the consumer copies each slice into an allocated buffer.
It passes that buffer to `0x18d93e0` at `0x192a95e`, with SFR offset
`0x1000 | ((flag != 0) << 11)`. The loop increments this offset by `0x528`.
This is direct evidence that this consumer uses the configuration's raw
byte representation, including its arithmetic region on the full-length
branch. It does not establish valid values for all configuration fields,
the meaning of the selector query, or a complete executable image.

The load helper rejects a byte length that is not divisible by eight
(`0x18d941d`) or exceeds `0x7f8` (`0x18d9474`). It initializes an eight-byte
argument to zero, stores `byte_len / 8` in byte 3, adds `0xff0000` to the
supplied SFR offset with overflow/range checks, and stores the resulting
32-bit address in bytes 4–7. Its formatter is reached through relocation
`0x7242198`, resolving to `0x6c7ef60`. The formatter names the object
`LoadSfrFromMemoryArg` (20 bytes at `0x15a9930`), reads bytes 0–2 as
`address`, byte 3 as `size`, and bytes 4–7 as `sfr_address`. These labels
and loads establish the field widths independently of the construction.
The source address's relocation and addressing units are not inferred
from the C-expression formatting that follows this construction.

`rngd::sfr::LoadFromMemory` implements these raw field widths and the
observed unrelocated configuration argument construction. It does not
turn a host pointer into the 24-bit address field. In particular, a zero
source field is an unrelocated argument, not a runnable DMA command.

Reproduce the bounded fragment check using the pinned ELF and the same
Unicorn/pyelftools environment described above:

```sh
python hack/polytime/furiosa-npu/verify-rngd-sfr-fragments.py /path/to/furiosa-opt-driver
```

The script checks five selector values and 30 aligned length/offset
combinations. It executes only `[0x6c9ed40,0x6c9ed70)` and
`[0x18d946b,0x18d94d0)`, stopping before the external collector call or
argument formatting. Executable pages are otherwise filled with traps;
a code hook enforces the bounds and each case has a 32-instruction limit.
The independent formula is compared against the actual stack bytes.
`tests/reference/rngd-sfr-fragments.json` records the resulting descriptors
and words. This validates the extracted fragment behavior, not the
allocator, relocation, compiler pipeline or native NPU inference.

## SFR opcode and source-expression boundary

The configuration load helper passes ESI=`0x08000000` to `0x18dc460`
at `0x18d9623`. The opcode formatter at `0x1971860` rotates that 32-bit
value left by seven, obtaining index 4, then indexes the length table at
`0x13511d0` and the relocated pointer table at `0x6f95e10`. Entry 4 is the
17-byte string `LoadSfrFromMemory` at `0x135100d`. Cross-check entries 17
and 22 are `Wait` and `DmaWide`, consistent with the previously recovered
TUC opcode positions. The inspector records these three verified names;
it does not infer all other table entries or operand register selection.

`0x18dc460` passes the opcode and the argument-expression object through
relocation `0x7233850` at `0x18dc564`, resolving to `0x1f99040`. That
function constructs a field named `opcode` and formats the supplied integer.
This is a code-generation representation, not a write to a mapped hardware
command ring. In the argument expression, the zero-source argument word
is ORed with a C pointer cast referencing a named buffer. The buffer-name
helper, relocation `0x7232940` to `0x1924350`, formats a name from its
prefix and context value before looking up or inserting the buffer via
`0x1f2f700`. Its return is a cloned string representation.

Consequently this path establishes the memory-load opcode and the raw
configuration bytes, but does not yet establish a standalone binary source
relocation. The next required boundary is the generated buffer's address
assignment and the instruction argument's consumption. No C compilation or
vendor compiler pipeline was executed to obtain these facts. The static
inspector includes the named-buffer entry, opcode formatter, constant call
site and expression-builder call as bounded disassembly ranges.

## Embedded AArch64 TUC runtime

The same pinned driver contains a System V archive at file range
`[0x1382217,0x138863f)`. Locate its `!<arch>\n` signature, parse each
60-byte member header, validate the trailing `` `\n `` marker, and advance
by the decimal member size rounded up to an even number of bytes. Resolve
GNU `/decimal` names through the `//` string-table member. This yields
three AArch64 relocatable ELF objects: `03e7a3a1f2d70988-builtin.o`,
`03e7a3a1f2d70988-printf.o` and `03e7a3a1f2d70988-tuc.o`.

Unlike the enclosing driver, these objects retain symbol tables. The TUC
object exports `tuc_push` at text offset `0x13f0`, `tuc_alloc_registers`
at `0x11b0`, `tuc_reserve_resources` at `0xf20`, `tuc_sync_tail` at
`0x1114` and `tuc_wait` at `0x1550`. These offsets are relative to the
object's `.text`, not driver virtual addresses. Relocations must be
resolved before interpreting calls outside a self-contained fragment.

The `tuc_push` fast path reads software tail from `0xff108` and head from
`0xff100`. It takes the fast path when the 32-bit tail-minus-head value
is at most `0x3d`. At text offset `0x1440`, it writes the input command
word to `0x0c000100 + 4 * (tail & 63)`. It increments the 64-bit software
tail, then writes its low six bits as a 64-bit value to `0x0c000028`.
This confirms the embedded header's queue addresses and 64-entry indexing
with actual AArch64 stores. It does not justify treating all 64 slots as
available: the fast-path threshold reserves space. After submission, a
separate difference against software state at `0xff158` exceeding 15
branches into `commit_block_inner`; queue pressure takes another slow path.
Neither slow path is modeled by this disassembly result.

Reproduce the archive identification, object digests, exported symbols and
bounded fast-path disassembly with:

```sh
python hack/polytime/furiosa-npu/inspect-rngd-runtime.py /path/to/furiosa-opt-driver --disassemble
```

The script uses pyelftools and Capstone, verifies the pinned input digest,
archive extents, member lengths and AArch64 relocatable object type, and
never loads or executes the objects. Its output is recorded in
`tests/reference/rngd-runtime-analysis.json`. No archive object is linked
into `polytime-machine-npu`; this evidence is for an independent runtime
implementation and device-model validation.

### AArch64 queue-write fragment verification

`hack/polytime/furiosa-npu/verify-rngd-tuc-push.py` accepts the extracted `tuc.o`, whose
SHA256 is `f158fbbd7df7e197ed6e5d72ff5229e7cbded488616fd16497c68af67db42e2b`.
Extract the archive range identified above and use `ar x` to obtain that
member, then run the script in the Unicorn/pyelftools environment. Only
text offsets `[0x13f0,0x1488)` are installed as executable instructions;
the rest of the code page contains AArch64 BRK instructions. A code hook
rejects escape from the fragment. The mapped software state, stack and
MMIO page belong solely to the emulator; no host device is accessed.

The 96 valid cases cover queue depths 0, 1 and 61 where consistent with the
chosen tail, wraparound at slots 63 and 127, and crossing the 32-bit tail
boundary. Four input command words include the recovered SFR, WAIT and
DMA encodings and all-one bits. A memory-write hook compares the exact
address, width, value and order of all three non-stack writes against an
independent formula. It also rejects other non-stack writes. Return address
and stack restoration are checked with a 64-instruction execution budget.
The observed tail update remains 64-bit even though the initial depth
comparison subtracts the low 32 bits.

Two additional cases deliberately stop before excluded code. Depth 62
branches to `0x1488` before any queue or tail write. A post-submit distance
of 16 from the commit state branches to `0x1510` after all three writes.
These checks establish the branch boundaries, not the slow paths' behavior.
The results are recorded in `tests/reference/rngd-tuc-push.json`; they
validate AArch64 runtime submission behavior, not NPU instruction semantics
or inference. No vendor compiler pipeline is invoked.

### TUC register allocation

`tuc_alloc_registers` uses software head at `0xff110` and tail at
`0xff118`, separate from the command queue's counters. At text offset
`0x11f4`, it compares `head + 64` with `tail + requested_count`. If space
is available and the signed count is positive, the loop at `0x1210`
loads the 64-bit tail, writes tail+1 back, then writes the old tail's low
six bits as a 32-bit register number to the caller's output array. A
nonpositive count bypasses that loop; this is observed implementation
behavior, not authorization to accept negative counts in an independent
public allocator. Overflow behavior is not generalized from ordinary
valid states.

The TUC fragment verifier also executes `[0x11b0,0x1248)` with independent
code/write guards and a 1024-instruction budget. Thirty-five valid cases
cover counts 0, 1, 4, 63 and 64, slot wraparound and the 32-bit counter
boundary. Each case checks the interleaved tail/output writes and stack
restoration. A full-pool case with head 0, tail 64 and request 1 stops at
`0x1248` before any non-stack write. Results are under `allocation` in
`rngd-tuc-push.json`; the runtime inspector includes the bounded allocator
disassembly. These facts establish allocation indices and state updates,
but not lifetime release, waiting behavior or complete SFR instruction
operand construction.

### Deferred register release through completion blocks

The exported `tuc_free_register` at `0x1390` increments the 64-bit value
at `0xff160`. `tuc_free_registers` at `0x13b0` adds its signed 32-bit input
to that same value. Neither function writes the allocatable pool head at
`0xff110`. The embedded header names this intervening field
`num_tuc_registers_to_be_freed`; its neighboring committed-head fields
match the offsets used by the following code. Thus calling a free helper
alone does not permit immediate reuse of the allocated register.

Within `commit_block_inner`, `[0x6b8,0x70c)` selects block slot
`block_tail & 63` with 32-byte stride at `0xfc000`. It stores the command
queue tail as a 32-bit completion index at block offset 0, the pending
register release count at offset 8 and the DMA descriptor release count
at offset 16. It also increments committed register and descriptor head
counters at `0xff170` and `0xff178`. At `0x800` and `0x804` the pending
counts at `0xff160` and `0xff168` are cleared. These are completion records;
they are not updates to the allocatable head.

The interrupt handler at `0x2a0` selects the block indexed by the software
block head at `0xff120`. Instructions `0x2d0`–`0x2d8` add that block's
register release count to `0xff110`. The following instructions do the
same for the descriptor head at `0xff148`. This establishes the deferred
release sequence: accumulate pending releases, record them in a committed
block, then advance the reusable head while handling that block. It does
not independently prove the interrupt delivery or completion ordering
required before entering the handler.

The runtime inspector records these four bounded code ranges under
`deferred_release_ranges`. This is static evidence from the pinned object;
the existing allocation and submission fragment tests do not execute the
commit or interrupt paths. An independent implementation must preserve
this distinction rather than releasing registers at submission time.

### Completion interrupt publication

At `commit_block_inner` offsets `0x7e4`–`0x7f0`, the runtime constructs
opcode 18 in bits 25–31 with all other command bits zero. The independent
opcode-name table at index 18 names this `Interrupt`. The crate's
`tuc::interrupt()` emits exactly this word; it does not construct the
completion block needed by the handler.

After resetting the pending release counts, the ordinary path writes the
interrupt word into the TUC queue at `0x838`. Unlike the previously tested
`tuc_push` fast path, this path computes the next software tail with a
32-bit ADD at `0x840`, then stores its zero-extended result as 64 bits.
An implementation must not infer a uniform 64-bit rollover rule from the
fast-path tests. At `0x84c`–`0x858`, the runtime compares command-batch
head and tail. With no queued batch, `[0x91c,0x930)` writes the low six
bits of the new tail to `0x0c000028`. With a queued batch, it updates the
last batch's completion index instead. The software block tail increments
at `0x898` after this publication branch.

The inspector records both publication ranges and the opcode-name entry.
The TUC encoding test checks the independent literal bytes `00 00 00 24`.
Interrupt arrival, handler invocation and the queued-batch path remain
unverified execution boundaries; this encoding alone is not an end-to-end
completion test.

### Commit-to-handler state transition check

`hack/polytime/furiosa-npu/verify-rngd-completion.py` executes the ordinary no-batch,
no-core-command commit path and then explicitly invokes the corresponding
interrupt-handler path. It uses the pinned `tuc.o` digest and copies only
the listed COMMIT/HANDLER ranges into a trap-filled executable page. A
phase-specific code hook rejects all other branches. No relocatable calls
or table references occur on these selected paths. Write hooks restrict
non-stack writes to the modeled shared-state, block and MMIO pages.
Each phase must return with its stack restored within 256 instructions.

Twelve cases combine command tails 0, 63, 64 and `0xffffffff` with block
indices 0, 63 and 64. Four pending register releases and two descriptor
releases are committed. The check confirms that block metadata precedes
MMIO publication, pending counts become zero, committed counters advance,
and reusable heads remain unchanged until handler invocation. After the
handler runs, reusable heads advance by the recorded counts, the block
head advances by one and the lazy command head becomes the completion
index plus one. The `0xffffffff` case confirms the observed 32-bit wrap
on this commit/handler path without assuming the same rule for `tuc_push`.

Reproduce with the extracted object:

```sh
python hack/polytime/furiosa-npu/verify-rngd-completion.py /path/to/03e7a3a1f2d70988-tuc.o
```

`tests/reference/rngd-completion.json` records both phases' non-stack
writes. Interrupt delivery is explicitly simulated by calling the handler
after commit returns. Thus this is evidence for software state transitions,
not hardware interrupt timing, arithmetic completion, the batch path or
native inference. No compiler pipeline or physical device is involved.

## Generated single-operand register command

An additional embedded C fragment contains `register_op_1`, before the
previously extracted PE/TUC headers. Find the exact function declaration
`static inline __attribute__((always_inline)) uint64_t register_op_1(`
and stop before the corresponding `register_op_2` declaration. This
function initializes `command.raw` from the supplied raw command, allocates
one reserved register with `tuc_alloc_and_free_reserved_registers`, assigns
that register number to `command.op.operand0`, writes the 64-bit argument
to `TUC_GENERAL_REGISTERS[regs[0]]`, and writes the resulting command word
to the queue at `tail % TUC_COMMAND_QUEUE_SIZE`. It returns tail+1 without
publishing the MMIO queue tail itself. That publication is a separate
responsibility in this generated batch path.

The static inspector checks these assignment statements and records the
helper's file range and digest under `single_operand_helper`. In combination
with the recovered one-argument SFR construction and opcode 4, this gives
`(4 << 25) | (register << 19)` for a register-based memory SFR load.
`tuc::load_sfr_from_memory` emits that word and rejects register indices
outside 0–63. The test covers indices 0, 63 and the rejected boundary 64.
This does not resolve the source address inside the argument or prove that
all configuration fields describe a valid tensor program.

### Reserved allocation precondition

The generated `register_op_1` helper uses
`tuc_alloc_and_free_reserved_registers`, text `[0x1690,0x16e0)`, rather
than the general allocator. This function performs no capacity check.
For each positive-count element it increments the 64-bit register tail
and returns the old tail modulo 64, then adds the signed requested count
to pending releases at `0xff160`. The fragment verifier checks 35 cases
under `reserved_allocation`, using a nonzero initial pending-release
count and verifying every tail, output and pending-count write. This
confirms the accounting operation; it does not make an unreserved call
safe or justify negative counts in the independent API.

The prerequisite `tuc_reserve_resources` entry at `0xf20` first calls
local text offset zero (`try_clear_command_batch_queue`). Its capacity
check at `[0xf40,0xfa4)` compares requested-plus-outstanding register and
DMA descriptor counts against 64 each, and the 32-bit requested-plus-
outstanding command count against 62. The successful branch at
`0x10c8` returns the current software command tail without incrementing
these counters. Thus reservation checks availability before generated
helpers consume resources; the helper itself does not reserve capacity.
The waiting/commit branches and interactions with queued command batches
remain separate execution requirements. The inspector includes the
reserved allocator, capacity-check and successful-return ranges.

### Generated batch tail synchronization

`tuc_sync_tail` at `0x1114` first zero-extends its 32-bit argument and
stores it as the software command tail at `0xff108`. It compares command
batch head/tail at `0xffea0`/`0xffea4`. With no batch, it writes the new
tail modulo 64 to MMIO `0x0c000028`. Otherwise it writes the 32-bit tail
to the final batch record at `0xffd98 + 8 * ((batch_tail - 1) & 31)` and
does not publish MMIO. It then tests the distance from the last interrupt
index; values above 15 enter `commit_block_inner`.

The completion verifier includes two bounded sync ranges, excluding that
commit call. Sixteen cases cover tails 0, 63, 64 and `0xffffffff`, with
batch tails 0, 1, 32 and 33. Each case checks the exact two non-stack
writes and their order, including batch record wraparound. Last interrupt
index is set equal to the new tail so these cases exercise only the sync
branches. Results appear under `tail_sync_cases` in `rngd-completion.json`.
These checks establish when publication is deferred; they do not execute
the batch-unblocking logic or demonstrate NPU inference completion.

### Batch-unblocking conditions

Local text `[0,0x1d4)` implements `try_clear_command_batch_queue`. Empty
batch head/tail returns immediately. Otherwise the function examines the
one-byte blocker at batch record offset 4, where the record starts at
`0xffd98 + 8 * (batch_head & 31)`. Wait operands come from an independent
128-entry ring at `0xff998`, indexed by the wait-register head at
`0xffe98`.

Blocker 3 consumes one operand: a target compared with the shared value
at `0xfc808`, using an unsigned comparison. Blocker 4 consumes two:
a pointer and a threshold, requiring the pointed-to value to reach that
threshold. Blocker 5 consumes four: three pointers and one threshold;
each nonzero pointer must refer to a value at least equal to the threshold.
Zero pointers are skipped only on this three-pointer branch. If a required
value has not reached the target, the function returns without publishing
that batch. These are observed numeric blocker branches, not inferred
instruction opcodes.

Once ready, the wait-register head advances by 1, 2 or 4. These increments
come from the first three u32 entries of `.rodata`; the ADRP/ADD at offsets
`0x1c`/`0x24` carry AArch64 relocations 275/277 to that section, both with
addend zero. The object bytes alone must not be executed as though those
relocations already named a valid table address. After updating wait state,
the function publishes the batch completion index modulo 64 to MMIO tail,
increments the 32-bit batch head and examines the next batch. Other blocker
values on the examined default branch consume no wait operands.

The runtime inspector records the full bounded unblocking disassembly and
the table bytes. This is static evidence; the completion verifier's simulated
interrupt boundary and tail-sync tests do not execute these dereferences or
establish the provenance and visibility of the producer values.

### Relocated batch-unblocking execution check

`hack/polytime/furiosa-npu/verify-rngd-batch-unblock.py` executes the pinned function
`[0,0x1d4)` after validating its two `.rela.text` entries against types
275 and 277, `.rodata` section symbol and zero addends. It maps `.rodata`
at emulator address `0x2000`, changes the ADRP encoding to select that
page and verifies that the ADD's zero offset already matches. All other
function bytes remain unchanged. The rest of the executable page traps;
a code hook enforces the function boundary. The table and synthetic
producer pages are read-only to emulated code. A write hook permits only
the three expected publication/state addresses.

Thirty-six cases combine blocker 3, 4 or 5; a value below or equal to the
threshold; batch heads 0, 31 or 32; and wait heads 0 or 127. This covers
both batch and operand-ring wrapping. The three-pointer case includes a
null middle pointer and a ready third pointer, while the first producer
controls readiness. Pending cases must return with no writes. Ready cases
must write the incremented wait head, MMIO tail and incremented batch head
in that order. Each invocation has a 256-instruction budget.

Run with the extracted `tuc.o` as the sole argument. The result is recorded
in `tests/reference/rngd-batch-unblock.json`. Producer values are synthetic;
passing establishes the relocated software branch and publication behavior,
not cache visibility, producer execution, hardware completion or NPU
inference. No compiler pipeline or physical device is used.

## Tensor execution command identification

Opcode-name entry 16 is `ExecuteTensorUnit`, pointing to the 17-byte
string at `0x1351063`. This identifies the execution command but does
not by itself establish its remaining 25 bits. A formatter branch at
`[0x196fa33,0x196fa9d)` names three fields: `context` (7 bytes at
`0x1351074`), `main_context_id` (15 bytes at `0x135107b`) and
`subunit_bitmap` (14 bytes at `0x135108a`). It passes object addresses
`+1`, `+2` and `+4` respectively to their formatters. These are internal
object offsets, not established TUC bit positions.

The static inspector records the opcode name and this bounded formatter
branch. An immediate-value search for `0x20000000` alone also finds lock
state code, demonstrating why a matching integer is insufficient evidence
for an execution-command constructor. The conversion evidence below establishes the command word separately
from this formatter; the formatter alone cannot establish the bit layout.

The instruction-object formatter begins at `0x196f9c0`: it loads the
first byte as an internal tag and dispatches through signed relative
entries at `0x134ef4c`. Entry 11 resolves to the verified
`ExecuteTensorUnit` field branch at `0x196fa33`. The inspector checks
that exact table entry and records `execute_tensor_unit_internal_tag: 11`.
This tag is distinct from hardware opcode 16 and must not be serialized
as though it were the opcode. Nearby constructors handling larger
code-generation objects and matches for the constant `0x20000000` include
allocation and lock code; they do not establish this tag's bit conversion.
The verified consumer below takes this eight-byte instruction representation
by value, rather than taking a pointer as the formatter does.

The inspector's `instruction_dispatch_candidates` narrows further tracing
within driver addresses `[0x1800000,0x1a00000)`. It searches for the observed
byte-load/RIP-relative-table/jump pattern, computes the table using virtual
addresses and retains candidates whose first twelve entries resolve into
`.text`. It reports entry 11 without assuming it has the same meaning in
other enums. These are explicitly unverified instruction-boundary candidates;
the known formatter at `0x196f9ce` serves as a positive check. For example,
the candidate at `0x19283f7` accesses a substantially larger object and does
not establish the small instruction object's execution conversion. Candidate
presence, valid target ranges and matching tag numbers are not sufficient
to assign a native bit layout.

### Execution field immediate widths

The execution formatter's field vtables provide type-width evidence:
relocation `0x6f959e0` resolves to `0x195b550`, which formats
`UnsignedImmediateValue1` (23 bytes at `0x1350e3f`) for `context`.
Relocation `0x6f95a00` resolves to `0x195b5b0`, naming
`UnsignedImmediateValue8` at `0x1350e6d` for `main_context_id`.
The bitmap's referenced-field formatter, relocation `0x6f95a20` to
`0x1bf66b0`, dereferences its argument and names
`UnsignedImmediateValue16` (24 bytes at `0x136207f`). These widths are
therefore 1, 8 and 16, respectively. The object offset `+4` must not be
interpreted as evidence of a 32-bit bitmap field.

The inspector verifies the three wrapper strings, resolves the vtable
relocations and includes their formatter code ranges. The sum of widths
matches 25 non-opcode bits, but that arithmetic does not establish which
field occupies the high or low bits. The conversion below provides the
required shift/store evidence.


### Verified execution-word serialization

The ELF unwind range `[0x6c80200,0x6c81582)` contains the instruction-word
serializer. It was located by searching all of `.text` for the known
six-bit-operand placement shift of 19 bits, then disassembling the enclosing
function. Restricting candidates to `[0x1800000,0x1a00000)` misses this
function. The serializer receives the eight-byte internal instruction in
RDI. It extracts bytes 1, 2, 3, 4 and 5 by shifting copies of RDI, saves the
input at stack offset `0x68`, and dispatches by its low-byte enum tag using
the signed-relative table at `0x15a9a10`. Entry 11 targets `0x6c8028e`.

The execution branch `[0x6c8028e,0x6c802bd)` masks input byte 1 to one bit
and shifts it left 24, shifts input byte 2 left 16, and combines input
bytes 4–5 into the low 16 bits. Its result is R13D and its bit width is
R14D=25. The common staging code shifts that result left `32 - width`,
writes a temporary u32, then shifts the loaded value right seven. Since
width=25, this preserves all 25 execution payload bits. The opcode loop
loads a string pointer from table `0x71e2ae8` indexed by the saved enum tag.
For tag 11, relative relocation at `0x71e2b40` resolves to `0x15a9b6b`, whose
seven bytes are `0010000`. The loop explicitly sets or clears bits 31 down
to 25 from those ASCII digits. Thus the complete word is:

```text
(16 << 25) | (context << 24) | (main_context_id << 16) | subunit_bitmap
```

`verify-rngd-execute-word.py` validates the pinned driver hash and the exact
dispatch target, relocation and opcode bytes. It executes the original
argument-extraction/dispatch and execution-packing fragments under Unicorn,
then the original opcode-insertion loop. Forty combinations cover both
contexts, IDs 0, 1, 60 and 255, and bitmaps 0, 1, 0x8000, 0xa55a and 0xffff.
All match the recovered formula. Instruction guards reject jumps outside
the identified fragments, and each stage has a finite instruction budget.
The allocation and output helpers are excluded: the script supplies the
intermediate temporary word established by the inspected shifts/stores.
It does not invoke a compiler pipeline or execute tensor operations.
Results are in `tests/reference/rngd-execute-word.json`.

`tuc::execute_tensor_unit` emits the four little-endian command bytes
without dependencies or allocation. Rust tests cover mixed-field values,
maximum fields and each bitmap bit. All four TUC integration tests pass
on the host and in a QEMU Linux guest with the new encoder. This establishes the execution command
encoding. The fixed-shape numerical sections separately establish valid SFR
configuration, subunit selection, native arithmetic and VM inference.


### Execution and DMA completion waits

The same serializer's dispatch table at `0x15a9a10` maps internal tag 12
to `0x6c8028e`, sharing the 25-bit field-packing branch with execution.
The formatter's tag-12 branch at `0x196fadf` identifies this variant as
`Wait` and names fields at offsets 1, 2 and 4 `context`, `exec_or_dma` and
`dma_id`. The strings are respectively at `0x1351074`, `0x1351098` and
`0x13510a3`; `Wait` is at `0x1625960`. The opcode-pointer relocation for
tag 12 resolves to seven ASCII bytes `0010001` at `0x15a9b72`, establishing
opcode 17 independently of the shared payload path.

The word is `(17 << 25) | (context << 24) | (exec_or_dma << 16) | dma_id`.
The embedded `run_tdma_and_wait` explicitly sets `command.raw = 1 << 16`
for DMA ID zero before setting opcode 17, confirming selector 1 for DMA.
`wait_tensor_unit(context)` sets selector 0 and the unused DMA ID to zero.
`wait_dma(tag)` uses selector 1 and rejects tags outside the runtime's
32 completion IDs; `wait_dma_zero()` retains the hardware-tested zero-tag
encoding. These APIs distinguish tensor completion from DMA completion.

The isolated serializer verifier accepts `--tag 12`. Its 40 raw-field
combinations pass and are recorded in `tests/reference/rngd-wait-word.json`.
Large selector/ID values in this fixture test the serializer's field widths;
they are not claimed to be valid device requests. The Rust API exposes only
the execution selector or a supported DMA tag. All five TUC integration
tests pass on the host and in QEMU Linux. No tensor execution or inference
is established by these completion-word checks.

### SFR pointer-expression evidence

The load-helper format record at `0x134f15d`, consumed at `0x18d95d1`,
contains the expression fragment ` | (uintptr_t)(uint8_t *)`. Its two
arguments are the previously constructed zero-source argument word and the
named buffer, as shown by stores at `0x18d9580`–`0x18d95b5`. This establishes
that this generated C path ORs a byte-pointer cast into the argument rather
than dividing the pointer by the SFR word size. It is not yet a hardware
verification of the chosen task buffer address, SFR mapping or configuration.


## Arithmetic block initialization

The lowering function calls `0x1d88310` with its arithmetic output buffer
at `0x1d65f5f` and `0x1d6600d`, before the per-operation setters. The
initializer occupies `[0x1d88310,0x1d88432)` and writes exactly `0x2f8`
bytes. Most stores clear the destination, but four eight-byte routing
words come from constant-return helpers:

| Arithmetic offset | Relocation slot | Helper | Default word |
| --- | --- | --- | --- |
| 0x20 | 0x7241ef8 | 0x6c79190 | 0x600000 |
| 0xa0 | 0x7241f40 | 0x6c79fb0 | 0x50000 |
| 0x108 | 0x7241f50 | 0x6c79190 | 0x600000 |
| 0x1c8 | 0x7241f48 | 0x6c7acf0 | 0x4000 |

Each helper consists of `mov eax, immediate; ret`. The initializer stores
the results at `0x1d88359`, `0x1d88374`, `0x1d88393` and `0x1d883ca`.
The last four-byte zero store at `0x1d88419` ends at offset `0x2f8`, agreeing
with the separately traced arithmetic copy extent. A fully zeroed buffer
therefore differs from the recovered default and must not replace it.

`verify-rngd-vector-default.py` checks the pinned driver SHA256, verifies
all four relative relocations and the exact constant-return leaf bytes,
and extracts only the initializer and its three distinct leaves. It builds
a small C test harness using the system C compiler; this compiler builds
only the x86 test harness, never NPU code or a model. The harness maps these
fragments at their original addresses, makes code read/execute and slots
read-only, and calls the initializer under `qemu-x86_64 -cpu max` with a
10-second process timeout. The vendor ELF is not loaded by a dynamic
loader, no ELF initialization executes, and no compiler pipeline runs.
Unicorn 2.1.4 rejected the initializer's 256-bit store at `0x1d88355`, so
QEMU executes the original AVX instructions without rewriting them.

The destination ends at a guard page. A protected page precedes the writable
allocation; all bytes before the destination are checked for preservation.
The harness repeats with poison bytes 0xa5 and 0x5a and requires identical
outputs, detecting unwritten destination bytes. The full 760-byte result
matches zeros plus the four words above; SHA256 is
`5d6482d0db272b37e99d5835aaf6d717901b236571739056a2d2b71097ff6e17`.
The JSON result and hexadecimal output are in
`tests/reference/rngd-vector-default.{json,hex}`. No extracted executable
bytes are stored in the repository.

`vector::arithmetic_defaults()` directly emits this default block. The
Rust test compares every byte to the independently obtained fixture.
All seven vector integration tests pass on the host and in a QEMU Linux
guest. The result initializes only the arithmetic region: addresses,
sequencing, operation selection and the remainder of the 0x528-byte SFR
configuration are supplied by the separate numerical task builders. The x86 initializer check does
not execute NPU arithmetic or establish VM inference.


## Named MainRegisterMap component layout

The formatter at `0x6ca01a0` identifies its object as `MainRegisterMap`
using the string at `0x15ab9eb`. Its named field calls establish the
following component offsets independently of the lowering function's
aggregate copies:

| Field | Offset | Field-pointer instruction |
| --- | --- | --- |
| fetch_unit | 0x000 | 0x6ca01e4 |
| data_path_route_main_context | 0x080 | 0x6ca01ea |
| data_path_route_channel_config | 0x084 | 0x6ca020d |
| dot_product_engine | 0x088 | 0x6ca0296 |
| transpose_engine | 0x0f8 | 0x6ca027c |
| commit_unit | 0x100 | 0x6ca0339 |
| vector_route_unit | 0x160 | 0x6ca0371 |
| vector_reduce_unit | 0x1c8 | 0x6ca04b8 |
| vector_arithmetic_unit | 0x230 | 0x6ca0bfc |

The arithmetic pointer agrees with the copy into aggregate offset `0x230`
and its subsequent raw SFR byte-slice consumer. The route and reduce
components preceding it are distinct from the arithmetic block; similarly
named defaults or fields must not be moved between those components.
Some formatter branches print a disabled label instead of a component;
the table uses the branches passing pointers into the actual object.

The fetch field's Debug vtable method relocation at `0x71e50d8` resolves
to `0x6ca4790`; the commit field's at `0x71e5138` resolves to `0x6c9ff00`;
the vector-route field's at `0x71e5158` resolves to `0x6ca4170`.
The fetch formatter constructs direct field pointers at offsets 0x08,
0x10, 0x18, 0x1c, 0x20, 0x30, 0x50, 0x54, 0x56, 0x58, 0x59, 0x5a,
0x5b, 0x5c and 0x5e. Its named scalar field calls identify `base` at 0x18,
`size` at 0x1c, `flit_count` at 0x50 and `words_per_packet` at 0x54.
The commit formatter identifies `base` at 0x08, `in_size` at 0x0c and
`size` at 0x0d, with further field pointers at 0x10 and 0x20.
These names locate the input/output configuration boundary; they do not
establish whether addresses count bytes, SRAM words or another unit.

`inspect-rngd-main-register-map.py` verifies the driver hash, exact name
strings, field-pointer instruction bytes and three formatter relocations.
Its result is recorded in `tests/reference/rngd-main-register-map.json`.
The script is static and invokes neither a compiler nor vendor code.
Array formatting has conditional temporary representations, so a linear
scan of its calls must not treat every temporary pointer as an object
field. The inspector checks the original prologue pointers instead.
Executable configurations for the implemented subset are specified in the
numerical-kernel sections; this inspector establishes component boundaries.


### Scalar widths in fetch and commit components

The fetch and commit formatters pass the scalar field pointers through
three shared Debug vtables. Each method dereferences the field-reference
wrapper and dispatches to a dynamically linked Rust numeric formatter.
These are `R_X86_64_GLOB_DAT` relocations (type 6), so interpreting them
as relative relocation addends would lose the type evidence.

| Debug vtable | Wrapper | Decimal Display slot | Demangled scalar type |
| --- | --- | --- | --- |
| 0x71e5020 | 0x6c82a50 | 0x72461c0 | u16 |
| 0x71e5040 | 0x6c829f0 | 0x7245fc0 | u32 |
| 0x71e5060 | 0x6c82960 | 0x7245850 | u8 |

The default-format tail branches are at `0x6c82a64`, `0x6c82a04` and
`0x6c82974`. Their RIP-relative jumps resolve to the slots above.
The linked dynamic symbol names demangle with `c++filt -s rust` to
`<u16 as core::fmt::Display>::fmt`, `<u32 as core::fmt::Display>::fmt`
and `<u8 as core::fmt::Display>::fmt` (with the pinned crate disambiguator).
The inspector checks the exact mangled names, relocation types, wrapper
bytes and jump displacements, and records them in its JSON result.

Combining these types with the named field-pointer calls establishes:

| Component | Field | Relative offset | Scalar width |
| --- | --- | --- | --- |
| fetch | base | 0x18 | u32 |
| fetch | size | 0x1c | u8 |
| fetch | flit_count | 0x50 | u32 |
| fetch | words_per_packet | 0x54 | u16 |
| fetch | zero_point_fetch_limit | 0x56 | u16 |
| fetch | outer_size_log | 0x59 | u8 |
| fetch | outer_dim0_size_log | 0x5a | u8 |
| fetch | outer_dim1_size_log | 0x5b | u8 |
| fetch | outer_dim0_chunk_size | 0x5c | u16 |
| fetch | outer_dim1_chunk_size | 0x5e | u16 |
| commit | type_conversion | 0x00 | u16 |
| commit | base | 0x08 | u32 |
| commit | in_size | 0x0c | u8 |
| commit | size | 0x0d | u8 |

These are storage widths, not validated hardware value ranges. In
particular, a u32 base does not establish byte addressing, and u8 size
fields do not establish linear versus logarithmic size encoding. The
address and size conversion paths must supply that remaining evidence.

### Embedded hardware parameters and fetch size provenance

`inspect-rngd-hardware-config.py` statically checks the pinned driver ELF
hash, relative relocations, instruction operands, parameter labels and
embedded default configuration. It neither loads the ELF nor invokes a
vendor compiler. Its reproducible result is
`tests/reference/rngd-hardware-config.json`.

The fetch aggregate constructor calls the size getter at `0x1d50675`
through slot `0x723c168` → `0x63b0c20`. One enum branch dispatches through
`0x723c440` → `0x63d1350`. That getter has three distinct outcomes:

- An explicit-value variant returns the qword at object offset `+8`.
- A conditional type-dependent branch returns `4` at `0x63d13f8`.
- The general branch calls slot `0x72425e8` → `0x6cbbfb0`, then loads
  the u32 at parameter offset `+0x58` into EDX at `0x63d1405`.

The aggregate constructor saves RDX at stack offset `+0xe8`, checks the
size against 255, and later copies its low byte to aggregate offset
`+0x1c` (`0x1d51894` and `0x1d5189c`). There is no logarithm or scaling
between this getter result and the fetch `size` field. This does not
establish the physical unit of the parameter or identify the exceptional
type solely from its numeric enum discriminant.

The hardware-parameter getter returns a lazily initialized object at
`0x724af60`. The ELF's zero-filled storage is **not** the default config.
The slow path uses vtable `0x71e5938`, whose method at `+24` resolves to
`0x6cb8580`. Its call through `0x7242568` reaches `0x6cba1e0`. That
initializer checks `NPU_GLOBAL_CONFIG_PATH` and `NVP_CONFIG_PATH`; its
fallback copies a second lazily initialized object at `0x724ad80`.
The second initializer's vtable `0x71e59b0` resolves at `+24` to
`0x6cb89a0`. This function passes a 0x451-byte embedded text slice at
`0x15ada70` to the configuration parser. The script extracts this data
without executing the parser or environment-dependent initialization.

The initializer's serialization calls associate each configuration field
pointer with its exact label. The object being serialized starts at
stack offset `+0x40`, so the pointer `stack+0x98` at `0x6cba98a` identifies
parameter offset `+0x58`. Its label is `sram_access_width` and the embedded
value is `8`. The inspector records all 54 labeled fields, including
fields absent from the embedded text; it does not invent defaults for
those absent fields.

Selected values in this embedded configuration are:

| Parameter | Embedded value |
| --- | --- |
| version | [1, 0, 3] |
| architecture_id | 1 |
| num_pe | 8 |
| num_registers | 64 |
| num_slices | 64 |
| size_actual_sram_slice | 524288 |
| size_sram_slice_address_space | 4194304 |
| sram_access_width | 8 |
| fetch_network_width | 32 |
| sfr_io_width | 8 |
| register_file_size | 65536 |
| ve_register_file_size | 2048 |

These are defaults in the inspected artifact, not a claim that every
installed device has these values. In particular, physical SRAM capacity
and slice address spacing are separately named parameters. Configuration
overrides and the fetch getter's explicit and exceptional branches prevent
using `size = 8` as a universal encoding rule. Fetch base address units,
a complete executable tensor configuration, native arithmetic and VM
inference remain unverified by this inspection.

### Element offsets and fetch base preparation

`verify-rngd-element-offset.py` executes only the offset-conversion routine
`0x6a0ae00`, its scalar-size helper `0x6a0a2d0`, and the helper's original
24-entry jump table in Unicorn. The pinned ELF hash and relocation slots
`0x723f288` and `0x723f230` identify these routines. Code is mapped RX,
tables and the input type object are read-only, and a write hook permits
only stack writes. An instruction hook rejects execution outside the
identified fragments. No vendor loader, model compilation, environment
initialization or device access is involved.

The 288 cases cover all 24 type discriminants with negative, zero,
positive, odd and even offsets, including magnitudes above 32 bits.
The reference output is `tests/reference/rngd-element-offset.json`.
For the supported whole-byte scalar types, the result is the signed
input offset multiplied by the scalar byte size (1, 2, 4 or 8). For
discriminants 5, 9 and 20, the result is
`sign(offset) * ceil(abs(offset) / 2)`. The original assertion text
`self.is_4_bits()` corroborates this sub-byte branch. Discriminants 10
and 12 reach unsupported `size_in_bytes` branches; the harness records
those branch entries and stops before error formatting. These cases
are not successful conversions. Overflow behavior is outside this test's
scope; all tested supported conversions fit i64.

The caller at `0x63d86a0` loads the base offset from its intermediate
record's `+0x18`, calls this conversion through `0x723f288` at
`0x63d86f1`, and stores the returned value back into that record.
The subsequent preparation path at `0x63d6380` adds the first selected
u32 index multiplied by `sram_access_width`:

- `0x63d66a9` loads the index; `0x63d66ac` calls slot `0x7241f98`.
- The slot resolves to `0x6c7b2d0`, which obtains the hardware-parameter
  object and returns its u32 `+0x58` (`sram_access_width`).
- `0x63d66c0` multiplies the index by that value and `0x63d66ca` adds
  the result to the converted base, with signed-overflow branches.
- If the result is negative, `0x63d66dd` obtains hardware parameters
  and adds parameter `+0x18`, named `size_sram_slice_address_space`.
  This is a single conditional addition, not a general modulo operation.

The base then reaches `0x64f8c60`, whose `0x64f8db3..0x64f8ddd`
sequence requires a nonnegative value fitting u32. It passes that u32
unchanged to `0x64df4a0`; the latter stores it at result offset `+0x18`
(`0x64df5d1`). The caller copies that value into output offset `+0x30`.
The aggregate builder's initial helper supplies this record, and the
builder transfers the low u32 through stack locations `+0xa20`, `+0x2b8`
and `+0xf4` into fetch field `+0x18` at `0x1d5188d`.

This traces a byte-scaled base through the identified preparation branch
without a final division or right shift at the fetch store. It does not
establish every source enum's address construction, tensor dimension
ordering, allowed SRAM regions, or a complete fetch/commit configuration.
The isolated conversion tests validate the scalar conversion; they do not
execute the allocating preparation functions or prove native inference.

### Fetch and commit dimension arrays

The shared array formatter wrappers at `0x6c82890` and `0x6c825e0`
dereference an array pointer and jump to `0x6c84810` and `0x6c84540`.
The first formats eight elements at offsets 0, 2, ..., 14 through the
u16 formatter vtable `0x71e46e8`. The second formats eight elements at
0, 4, ..., 28 through vtable `0x71e4688`. That vtable resolves to
`0x6c829c0`, whose decimal branch at `0x6c829d4` jumps through dynamic
slot `0x7246430`. The linked symbol is the i32 `core::fmt::Display`
implementation. Thus strides are signed i32 rather than unsigned u32.
The named field pointers place limits/strides at fetch offsets `0x20`/
`0x30` and commit offsets `0x10`/`0x20`.

The aggregate constructor also checks both fetch array lengths against
8 at `0x1d50a89` and `0x1d50ab0`. It copies 16 limit bytes and 32 stride
bytes into temporaries, then stores them unchanged at fetch offsets
`0x20` and `0x30` (`0x1d518c7` and `0x1d518d9`). The updated
`inspect-rngd-main-register-map.py` verifies the shared formatter branches,
all eight element-pointer positions, scalar symbol identity and final
fetch stores. Its JSON reference includes these array layouts.

`rngd::addressing::TensorAddressing` patches these raw fields plus the
previously established base/access-width fields into existing fetch and
commit blocks. It preserves all other bytes. Commit takes a separate
`in_size` because its input and output widths occupy distinct fields.
The API accepts already-lowered values and hardware dimension order; it
does not reorder dimensions, choose defaults or assert that the remaining
control fields form a valid operation.

The no_std crate builds directly with rustc. Both addressing integration
tests pass on the host and in the QEMU Linux guest using
`validate-npu-vm.py --test-binary`; the guest reports
`POLYTIME_NPU_VM_SELECTED_TESTS_PASSED`. Coverage includes i32 minimum and
maximum, negative strides, distinct commit widths and preservation of all
unmodified bytes. This is configuration encoding validation, not tensor
execution or VM inference.

### Calculated words per packet

The aggregate builder obtains `words_per_packet` through slot `0x723c030`
at `0x1d506c2`, checks it against 65535 at `0x1d50800`, and stores it at
fetch offset `+0x54` at `0x1d518f9`. The getter resolves to `0x63ada10`.
An explicit-record branch reads the existing u16 at record `+0x6c`;
the generic branch jumps through `0x723b238` to `0x62e8890`.

The generic calculation loads the element count at record `+0x368`
and calls the type-dependent byte-count helper through `0x723f370`
→ `0x6a0cd00`. It then divides that byte count by hardware parameter
`+0x58` (`sram_access_width`). A zero divisor or nonzero remainder reaches
error entry `0x62e88f4`. The quotient is checked using unsigned
`quotient - 1 < 65535`; values outside 1..65535 reach `0x62e8939`.
There is no subtract-one encoding in the returned successful value.
For tested whole-byte types, the byte count is elements times scalar
byte width. For the tested four-bit type (discriminant 5), it is
`ceil(elements / 2)`.

`verify-rngd-packet-words.py` executes the original getter, calculation,
byte-count helper and scalar-size helper in Unicorn, with their original
jump table and checked relative relocation targets. The global hardware
parameter getter is the sole substituted dependency: a hook returns a
read-only fixture containing an explicitly selected access width. This
avoids running the ELF's lazy initialization or environment parsing.
The two error entries are intercepted before error formatting; mapped
trap bytes prevent translation into uninitialized memory. Instruction
and write guards limit execution to the identified code and stack.

All 260 cases pass for type discriminants 0, 1, 3, 5 and 7; access widths
0, 4, 8 and 16; and element counts spanning zero, odd/even counts,
non-integral divisions and both sides of the u16 quotient boundary.
Successful paths also verify stack restoration and both parameter-getter
calls. The reproducible output is
`tests/reference/rngd-packet-words.json`. This verifies the calculated
branch's arithmetic with fixture parameters, not the explicit-record
branch, overflow behavior, hardware settings or inference.

The separate `flit_count` getter at `0x63ad7e0` divides a dimension-product
result by a product of the record's `+0x360` value and a type-dependent
conversion of parameter `+0x70` (`fetch_network_width`). Its dimension
selection and record semantics still require validation before a complete
transfer schedule can be derived from a tensor shape.

### Fetch volume group selection

The `flit_count` getter calls `0x7240dd0` → `0x6bdd6e0` with the
mapping object at fetch record `+0x178`. This wrapper supplies group tag
5 and jumps through `0x7240ab0` → `0x6bdccd0`. Its collector at
`0x67e5a80` walks 40-byte group records, compares the byte at `+0x20`
with the requested tags, and includes matching records. This is an
inclusion test, not an exclusion test. The later product loop walks the
selected groups' 128-byte dimension records and multiplies their extents.
The empty product is 1.

`verify-rngd-fetch-volume.py` runs these original routines together with
the dimension extent getters (`0x6bd86a0` and `0x6bd1730`) in Unicorn.
The fixture uses nonrecursive dimension tag 4, whose extent is read from
`+0x68`. The only substituted dependencies are the dynamically identified
Rust allocation shim, allocation and deallocation. The allocator hook
permits exactly one 64-byte, alignment-8 allocation, and the free hook
requires that same pointer. Read-only input records, RX code, instruction
range checks and stack/64-byte-heap write guards bound the execution.
No compiler pipeline or vendor ELF initialization is invoked.

All 120 cases pass: group tags 0..7, three positions amongst nonmatching
tag-9 groups, and dimension lists `[]`, `[7]`, `[2,3,5]`, `[1,1,1]` and
`[256,256]`. Nonmatching groups contain extents 11 and 13 to detect
accidental inclusion. Only tag 5 contributes to the product, independent
of its position; nonmatching-only inputs return 1. Matching cases also
verify allocation/free pairing and stack restoration. The reference is
`tests/reference/rngd-fetch-volume.json`.

This establishes the numeric group-selection rule for the tested
representation. It does not yet assign a semantic axis name to tag 5,
verify multiple matching groups and their sorting, exercise recursive
mapping records, or connect an arbitrary source tensor's shape to this
representation. These distinctions remain necessary before deriving a
complete flit schedule from a source tensor.

### Integrated flit-count calculation

The fetch-volume verifier also executes the complete calculated branch
of `0x63ad7e0`, including the original group collector and extent product,
type-dependent conversion at `0x6a0c5f0`, and scalar-size dispatch. The
hardware-parameter getter is replaced with an explicit read-only fixture
whose `fetch_network_width` is 32 bytes. The existing allocation hooks
remain bounded to a single 64-byte allocation and its deallocation.

The additional 108 cases cover 4-, 8-, 16- and 32-bit scalar types,
record `+0x360` factors 0, 1 and 2, and selected volumes ranging from
zero to `2^40`. The computed denominator is
`factor * (fetch_network_width * 8 / element_bits)`. The getter returns
the exact quotient of the selected element volume by this denominator.
Zero denominators and nonzero remainders reach error entry `0x63ad859`,
which the harness intercepts before formatting. Zero volume returns zero
when the denominator is valid. Large successful quotients remain u64 in
this getter; the aggregate builder separately requires the flit count to
fit u32. All 120 volume-selection and 108 integrated-count cases pass.

The factor also feeds topology selection: `0x63ada20` maps factors 1 and
2 to control values 0 and 1, respectively, and takes an error path for
other calculated factors. Its explicit-record branch is separate.

`rngd::addressing::FetchTransfer::from_element_counts` implements the
verified count arithmetic for 4-, 8-, 16-, 32- and 64-bit elements,
accepting hardware byte widths and an already-selected volume explicitly.
It checks the one/two-channel topology, exact division, nonzero u16
packet-word count, byte-count overflow and final u32 flit-count limit.
Four-bit packet byte counts round upward; flit volumes require exact
division. `write_fetch` patches only offsets `0x50..0x56`.

The addressing suite now has four passing tests on the host and the
QEMU Linux guest, including count reference cases, invalid geometry and
preservation of other fields. The guest reports the selected-test marker,
not a claim that all workspace or inference tests ran. Shape mapping,
complete fetch/commit controls and execution remain separate requirements.

### Last-dimension control word

The fetch `last_dim_info` Debug vtable `0x71e52e0` resolves to wrapper
`0x6c92ee0`, which dereferences the field pointer and dispatches through
`0x7242438` to `0x6c92d20`. Its named extraction operations establish:

| Field | Low bit | Width |
| --- | --- | --- |
| last_dim_pad_value | 0 | 32 |
| last_dim | 32 | 3 |
| pad_order | 35 | 1 |
| last_dim_rightmost_valid_count_dim | 36 | 4 |
| last_dim_left_pad_size | 40 | 7 |
| type_conversion | 48 | 4 |
| last_dim_left_pad_mode | 54 | 1 |
| zero_point_dims | 56 | 8 |

Bits 47, 52, 53 and 55 are not exposed by these named fields.
`verify-rngd-last-dimension.py` checks the pinned ELF, formatter relocations,
exact label slices and extraction instructions. It additionally executes
only `0x63ecd2e..0x63ecd51`, the successful no-special-dimension stores
inside the producer `0x63ecb60`, in Unicorn. With two different output
poisons, the original instructions produce the three qwords
`[0, 0x0000008000000000, 0xffffffffffffffff]`; the trailing output bytes
remain unchanged. A write guard limits stores to these 24 bytes.
The first word is the result discriminant, followed by `last_dim_info`
and the rightmost-valid-count value. This is the initial branch result:
subsequent lowering can still change conversion and zero-point fields.

`LastDimension` encodes the named fields with bit-width checks and zero
reserved bits. `without_special_dimension()` supplies the recovered
initial control word; it is not a complete fetch default. The JSON
reference is `tests/reference/rngd-last-dimension.json`. The addressing
suite now passes five tests on the host and in the QEMU Linux guest,
including the initial word, mixed fields and oversized-field rejection.
These checks establish encoding and initial stores, not legal combinations
for every operation or native inference.

### Fetch mode and indirect-table word

The `mode_indirect_table` formatter wrapper at `0x6c92f90` dereferences
its field pointer and jumps through `0x7242440` to `0x6c93300`.
`inspect-rngd-fetch-mode.py` checks its field labels and extraction
instructions against the pinned ELF and records:

| Field | Low bit | Width |
| --- | --- | --- |
| fetch_mode | 0 | 2 |
| num_zero_points | 4 | 2 |
| zero_point0 | 8 | 8 |
| zero_point1 | 16 | 8 |
| indirect_pointers_table_entry_size | 24 | 3 |
| tables | 28 | 4 |
| indirect_pointer_table_base | 32 | 22 |
| indirect_access_dim | 56 | 3 |
| table_base_mode | 59 | 1 |
| indirect_table_pointer_size | 60 | 2 |
| zero_point_tail_mode | 63 | 1 |

The mode formatter at `0x6c93540` indexes a length table and a relative
string-pointer table. Resolving both tables establishes exact labels:
0 = `TensorLoop`, 1 = `IndirectLoop`, 2 = `TableLookUp`,
3 = `TensorLoopWithZeropoints`. These names come from the formatter,
not an inference from the order of strings in the ELF.

The producer `0x63ebc50` dispatches according to a source record enum.
Its `0x63ebc88` branch initializes a zero word; its `0x63ebd46` branch
returns mode word 3. Neither is asserted to be a universal default for
all fetches. `rngd::fetch::ModeIndirectTable` therefore requires an
explicit mode, checks field widths and encodes reserved bits as zero.
The 22-bit table base remains a raw field; its physical addressing unit
is not inferred from its storage width.

The JSON reference is `tests/reference/rngd-fetch-mode.json`. Two Rust
integration tests pass on the host and in the QEMU Linux guest, covering
all four mode discriminants, a mixed-field word and overflow of every
narrow integer field. This validates the control-word encoder; complete
operation configuration and native execution are still unverified.

### Native SFR-load submission diagnostic

`task::load_fetch_mode_probe` emits a 176-byte AArch64 task directly from
instruction words. It requires an idle TUC queue and register 0 ownership,
reserves 16 stack bytes, and rejects a stack source outside the 24-bit
SFR-address field before writing any payload or TUC state. It stores the
single u64 mode word 3, cleans the cache line with `DC CVAC`, executes
`DSB SY`, and puts the following argument into TUC register 0:

`(0xff1000 << 32) | (1 << 24) | stack_buffer_address`.

The task submits `(4 << 25)` (`LOAD_SFR_FROM_MEMORY`, register 0), wraps
the queue tail modulo 64 and polls the head with a `0x100000` iteration
limit. It restores SP before the pinned firmware coroutine exit. Statuses
are 0 for head reaching the submitted tail, 1 for an initially busy queue,
2 for polling timeout and 3 for an unsuitable stack address. It does not
submit tensor execution or read back the destination SFR.

The instruction words were independently checked against an AArch64
assembly reference using GNU `as`/`objcopy`; the resulting bytes matched
the Rust generator exactly. The assembler is a verification tool here,
not a runtime/compiler dependency or a vendor model compiler. The
repository generator emits bytes directly.
`verify-rngd-sfr-task.py` executes generated bytes in Unicorn with
synthetic TUC MMIO. Twelve cases cover tail positions 0, 1 and 63 and
completion, busy, timeout and high-stack paths. The harness checks exact
writes, descriptor address, queue wrap, return status and SP restoration.
It shortens the synthetic polling budget to eight iterations after
checking that the generated code initialized the full limit. The JSON
reference is `tests/reference/rngd-sfr-task.json`.

On authorized device `npu2` (`0000:9e:00.0`), with device_state 0 and all
eight PE occupancy entries 0, the generated task returned the successful
Launched response `[0x0000000100030001, 0, 0]`. The integrated
`rngd-boot ... sfr-probe` path was then built and exercised and reported:

```text
RNGD_DIRECT_TASK_RETURN_VERIFIED inference=false
RNGD_SFR_SUBMISSION_VERIFIED readback=false inference=false
```

Post-run device_state remained 0 and all occupancy entries returned to 0.
The diagnostic uses the pinned firmware hash, exclusive dmar lock and
whole-chip idle check already enforced by `rngd-boot`. This confirms
native command submission and queue consumption using the stack-resident
source. It does not prove destination SFR readback, completion of every
internal configuration effect, tensor arithmetic or inference. The source
buffer lifetime is bounded by observed queue consumption; further execution
must establish any additional synchronization required by the tensor unit.

### Native fetch-mode readback

The embedded PE runtime defines `TUC_SFR_BASE = 0x0e000000` and advances
by `0x10000` while configuring physical slices. Combined with the
established fetch offset `0x1000`, this suggested the PE-visible slice-0
fetch address `0x0e001000`. That address correspondence was initially an
inference; the following device experiment verifies its mode-byte view.

`task::load_fetch_mode_readback_probe(mode)` extends the submission
probe with `DSB SY`, an `LDRB` from `0x0e001000`, and a comparison against
the requested mode. It keeps the source stack reservation until after
readback, returns 4 on mismatch, and retains statuses 1/2/3 for busy,
timeout and unsuitable stack. The 196-byte program is emitted directly
as AArch64 words. Its mode-3 bytes also match an independently assembled
reference. The typed mode argument patches both the source value and
comparison immediate.

The synthetic verifier now accepts both task formats. For each of the
four modes it tests three queue positions and five outcomes: completion,
busy, timeout, high stack and readback mismatch. All 60 readback-control
cases pass. The mismatch case deliberately supplies a different SFR byte
and requires status 4; it is not inferred from queue completion. Results
are in `tests/reference/rngd-sfr-readback-task.json`.

The integrated diagnostic was built with the linux feature and exercised
on authorized `npu2` at `0000:9e:00.0`:

```text
rngd-boot 2 BOOTLOADER FIRMWARE sfr-readback-probe 0
rngd-boot 2 BOOTLOADER FIRMWARE sfr-readback-probe 3
```

Both invocations returned successful Launched status 0 and printed
`RNGD_SFR_MODE_READBACK_VERIFIED slice=0 bytes=1 inference=false`.
Each uses the same pinned firmware and checks idle ownership before
staging. The two distinct requested values avoid treating a single
possible reset value as evidence of configuration transfer. Post-run
device_state and all eight occupancy entries were 0.

This verifies one mode byte on physical slice 0 through the PE SFR view,
following a broadcast-address SFR load. It does not establish readback
of the full configuration, every slice, all indirect modes' execution,
or a general synchronization rule for future asynchronous operations.
Native tensor arithmetic and VM inference are established separately in the numerical-kernel sections.

## Main-context execution-mask derivation

The instruction serializer accepts a raw bitmap; it does not establish
which bits a register map requires. Its relocation `0x72421d0` points to
`0x6c80200`, with forwarding leaf `0x6c801d0` exposed at `0x72421c8`.
Tracing callers identifies the EXEC constructor at `0x1927400`:
`0x1927494` narrows its bitmap argument using relocation `0x7242070`
(`0x6c7d390`, a checked u32-to-u16 conversion), then `0x192749a..b9`
stores it in bytes 4–5 of enum tag 11. The serializer call is `0x1927548`.
The caller chain `0x1f92f4b → 0x1fb5190 → 0x1927400` carries the bitmap
without rescaling. At `0x1f92ddc`, relocation `0x723d208` supplies that
bitmap from the register-map enum.

The dispatch leaf at `0x64ce570` skips the enum's eight-byte header and
selects the sub-map helper for tag 1 (`0x72424d8 → 0x6c9f520`), otherwise
the main-map helper (`0x72424a8 → 0x6c9ed80`). The implemented
`main_subunit_bitmap` reproduces only the latter. Its successful path is
`[0x6c9ed80,0x6c9ede8)`, SHA-256
`a4900259a65f97b42b656c7af64540db3f8a427b3feccdd86cdfb94061147bb0`.
Field offsets refer to the previously recovered MainRegisterMap:

| Condition | Bits included |
| --- | --- |
| All eight fetch u16 limits at `0x20` are nonzero | `0x03` |
| All eight dot-product u16 limits at `0xa0` are nonzero | `0x04` |
| Vector route's low mode nibble at `0x160` is 1–5 | `0x08` |
| Transpose byte at `0xfa` is nonzero | `0x10` |
| All eight commit u16 limits at `0x110` are nonzero | `0x20` |

Vector mode 0 contributes no bit; values 6–15 reach the original error
branch and are rejected by the Rust API. The fetch condition contributes
two bits together; this evidence alone does not assign independent
hardware names to those two bits. Nonzero limits are literal u16 values,
not inferred from just their low bytes. The original AVX word comparisons
and movemasks test whether **any** limit equals zero.

`verify-rngd-main-subunits.py` checks the pinned driver SHA-256 and the
dispatch relocations, extracts only this leaf's successful path, and
executes it using a C harness under `qemu-x86_64 -cpu max`. The leaf is
position-independent on this path. Its out-of-range branch lands in an
INT3-filled executable page, so unhandled modes cannot silently execute
unmapped vendor code. Input is read-only during the call and bounded by
guard pages; output is a u32. No ELF dynamic loading, compiler pipeline,
model compilation, firmware, or NPU submission occurs. The same records
are passed to a separately compiled Rust harness linked to the crate.

The 752 cases cover 96 combinations of six vector modes and four path
conditions, 144 cases with each individual limit zeroed, and 512 seeded
cases varying full-map bytes, reserved mode bits, u16 boundary values,
and transpose bytes. Both original and Rust output hashes are
`6b8826f0e8a0f33ee670a4bd4ae2cd8b6de9a477168b717203625cbc1f2c6c3c`.
The reproduction output is `tests/reference/rngd-main-subunits.json`.
The six-test TUC integration harness additionally rejects every mode
6–15 and tests limits of 256, whose low byte is zero.
All six tests pass both on the host and in the Linux kernel QEMU TCG
guest using `validate-npu-vm.py --test-binary`; the guest prints
`POLYTIME_NPU_VM_SELECTED_TESTS_PASSED`. This is a selected encoding-test
run, not the complete workspace suite or an inference run.

The higher-level caller can OR `0x100` or `0x200` into this leaf's result
at `0x1f92e0a`/`0x1f92e14`, based on a separate configuration tag at
`+0x1650`. Those additions and the sub-context helper are not implemented
by this API. This mask derivation does not validate mutually compatible
routes, tensor sizes, or complete SFR configuration and does not establish
native arithmetic or VM inference.

## Vector routing source selectors

The VectorRouteUnit formatter at `0x6ca4170` passes its first field,
`vector_route_unit_source`, to vtable `0x71e5240`. Its Debug method at
`0x71e5258` resolves to wrapper `0x6c87bd0`, which dereferences the field
pointer and forwards through `0x7242260` to `0x6c88240`. This decoder
reads two bytes and extracts four nibbles:

| Bits | Original field name |
| --- | --- |
| 0–3 | `ve_data_io_source` |
| 4–7 | `gacc_out_source` |
| 8–11 | `reduce_unit_source` |
| 12–15 | `arith_unit_source` |

All four fields use the same six-value enumeration: 0 `Null`,
1 `FromDataPath`, 2 `FromReduceChannel`, 3 `FromDistributeChannel`,
4 `FromVRU`, 5 `FromVAU`. The four relative dispatch tables at
`0x15a9db0`, `0x15a9dc8`, `0x15a9de0`, and `0x15a9df8` map encoded
nibbles to those same enum discriminants. The enum formatter
`0x6c88550`, reached through vtable method `0x71e3458`, selects strings
from relative offsets at `0x15aa440` and lengths at `0x15aa410`.
Nibbles 6–15 take explicit invalid-value formatting branches.

`vector::RouteSource` and `vector::RouteSources::encode` directly emit
these two bytes. Their location is VectorRouteUnit offset zero, or
MainRegisterMap offset `0x160`. They do not modify the byte at `+2`,
the validity generator at `+3`, route mask/group size, or index metadata.
The main execution-mask helper checks only `ve_data_io_source` when
deciding whether to add bit `0x08`; the other three source nibbles do
not independently enable that path.

`verify-rngd-vector-route.py` builds a Rust harness against the crate
and captures its output for all 6^4 = 1,296 valid selector tuples. It
maps only the original extraction/dispatch instructions, the four
relative jump tables, a read-only input, and a writable stack in
Unicorn. Calls at `0x6c882cf`, `0x6c88342`, `0x6c883b9`, and `0x6c8842a`
are intercepted before entering the formatting runtime. The verifier
checks the original field-name pointer and length, enum vtable, and
decoded value passed to each call, then skips that formatting call.
Writes outside the stack and execution outside the mapped fragment
are rejected. Forty additional cases set each field to each invalid
nibble and check the original invalid-value branch/vtable. The vendor
compiler pipeline is never invoked.

All 1,296 Rust-generated tuples decode to their intended selectors;
the emitted bytes hash to
`d38d17bedc37c7fe6fff811e0cd8e48cee73f6cb9a45d482271f281146c40989`.
Results are in `tests/reference/rngd-vector-route.json`. The vector
integration harness now contains eight tests; all pass on the host
and in the Linux kernel QEMU TCG guest. Its new test also checks that
changing only the VE data I/O selector to Null disables the vector
execution bit while leaving the arithmetic input selector active.

This establishes source-selector encoding and its relationship to
execution-mask generation. It does not prove that any particular
combination forms a complete valid hardware route or performs tensor
arithmetic. Data-path routing, validity generation, complete SFR
configuration and native/VM inference remain separate requirements.

## Coupled main/fetch channel routing

`data_path_route_main_context` and `data_path_route_channel_config` are
one-byte values at main-map offsets `0x80` and `0x84`. Their apparent
four-byte spacing is not a four-byte scalar width. Both fields use Debug
vtable `0x71e4988`, whose size and alignment entries are 1; its method
`0x71e49a0 → 0x6ca4c70` forwards to the u8 numeric formatter. The aggregate
builder explicitly writes a zero byte at `0x1d51967` to main-map `+0x80`
and a channel-selector byte at `0x1d5198e` to `+0x84`. Neighboring bytes
are copied padding and do not establish additional route fields.

The channel getter `0x723c038 → 0x63ada20` maps the generic record's
qword at `+0x360`: 1 channel becomes selector 0 and 2 channels becomes
selector 1; other generic counts reach an error branch. Its explicit
record alternative reads an already-encoded byte at `+0x6e`. The caller
at `0x1d50832` saves the result at stack `+0x13` and rejects values >=2.
At `0x1d5190e..26`, the same saved selector is shifted left four bits,
combined with the topology nibble saved at stack `+0x16`, and stored at
fetch offset `0x58`. The unchanged selector remains in EDI until the
main-map `+0x84` store.

`fetch::write_main_routing` updates those three fields together. It
accepts typed one/two-channel selection and an already-lowered topology
code <16, emits `topology | ((channels-1)<<4)` at `0x58`, zero at `0x80`,
and `channels-1` at `0x84`. It preserves padding and all other fields,
and rejects topology overflow before making any write. The topology
width is established by formatter `0x6c92ef0`: the topology field takes
the low nibble and channel configuration takes bit 4. This width does
not imply that all 16 codes have a valid hardware topology.

`verify-rngd-main-routing.py` checks the pinned artifact, getter
relocation, primitive vtable size/alignment, and caller save/check
instructions. Unicorn executes the original scalar getter and only the
two identified store fragments. It maps a read-only synthetic getter
input and writable stack, forbids writes outside the stack, and forbids
execution outside those fragments. No compiler pipeline is called.
The 64 cases cover two channel counts, all 16 topology nibbles, and two
padding poisons. All yield the expected three route bytes; copied
padding retains its poison. Results are in
`tests/reference/rngd-main-routing.json`.

The fetch integration harness passes all three tests on the host and
in the Linux kernel QEMU TCG guest, including original-fragment route
byte examples, preservation of unrelated bytes, and unchanged output
on invalid topology. This verifies routing-field generation only.
Topology-specific outer dimensions/chunks, snoop masks, validity
metadata, compatible vector/commit configuration, and hardware tensor
execution have not been established by this check.

## Direct fetch-network metadata

The generic network configuration uses a niche discriminant: its first
qword `0x8000000000000000` selects variant index 0. This is linked to the
name `Direct`, not inferred solely from a zero code. The Debug dispatcher
at `0x6c10470` uses relative table `0x15a45ac`; entry 0 selects
`0x6c104af`, which formats the six-byte string `Direct` at `0x15a60a9`.
The topology helper `0x6bed530` uses the same discriminant transformation
and table `0x15a41e8`; entry 0 selects `0x6bed595`. That branch returns
code 0 and two u64 dimensions of 1, from the constant at `0x1619240`.

The outer-dimension chunk helper `0x6bdbd90` returns 1 for Direct,
independently of its second argument. Its caller `0x62e93b0` supplies a
packet-derived value for other topologies, but Direct does not use it.
The aggregate builder saves the first topology dimension at stack
`+0x150` and multiplies the two dimensions at `0x1d50841..4c`; it saves
the product at `+0x260`. Both are therefore 1 for Direct. The hardware
configuration's `num_slices` u32 at `+0x48` is saved at stack `+0x280`.
The three trailing-zero operations at `0x1d517f0`, `0x1d517ff`, and
`0x1d5180e` produce the outer-size, dim0 and dim1 logarithms. With the
pinned 64-slice configuration these are 6, 0, 0. The caller narrows the
chunk to u16 after an explicit bound check and writes it at fetch
`+0x5c`; the dim1 chunk at `+0x5e` is explicitly zero.

For one channel, fetch bytes `0x58..0x60` are consequently
`00 06 00 00 01 00 00 00`; for two channels the first byte is `10`.
The Direct aggregate path zeroes the 32-byte temporary snoop bitmap at
`0x1d50a68..75` and copies it to fetch `0x60..0x80` at
`0x1d51955..67`. `fetch::write_direct_network` emits these network
fields, clears the snoop bitmap, and applies the coupled main/channel
routing. It requires a nonzero power-of-two hardware slice count and
preserves fetch addressing, transfer counts, other unit configuration,
and padding outside the fields being written. The power-of-two check
prevents silently interpreting trailing-zero count as log2 for an
invalid supplied hardware configuration.

`verify-rngd-direct-network.py` checks the named-variant dispatch and
constant bytes against the pinned driver. A C harness maps only the
original topology and chunk leaf code, the required jump table and
constant, then runs under QEMU user mode. Two poison patterns confirm
code 0, dimensions 1×1 and chunk 1 while exposing untouched result
padding. The chunk helper is tested with second arguments 0 and u64::MAX.
Unicorn then executes the original aggregate log/store fragments for
1, 2, 4, 8, 16, 32 and 64 slices with both channel counts. All fourteen
store cases match the recovered eight-byte network record. No model,
vendor compiler pipeline, firmware, or device execution is involved.
Results are in `tests/reference/rngd-direct-network.json`.

All four fetch integration tests pass on the host and in the Linux
kernel QEMU TCG guest. The Direct-network test starts with poisoned
configuration, verifies replacement of broadcast metadata, preserves
addressing and unrelated bytes, and confirms invalid slice counts leave
the entire map unchanged. This establishes the Direct network portion
of a configuration; it does not verify compatible commit metadata,
complete fetch/vector setup, native arithmetic or VM inference.

## Complete commit-block initialization

Relocation `0x72422c8` resolves to `0x6c893d0`, the commit register-map
constructor called at `0x1d51731`. Its input contains limits/strides
vector pointers and lengths, a u32 base, and two separately passed
access widths. It requires both vector lengths to be eight and each
width to fit u8. Its success result has an eight-byte result tag followed
by the 96-byte commit block. The block layout is:

| Offset | Initialization |
| --- | --- |
| `0x00..0x08` | Zero conversion field and padding |
| `0x08..0x0c` | Input base u32 |
| `0x0c` | RDX low byte, input access width |
| `0x0d` | RCX low byte, output access width |
| `0x0e..0x10` | Zero padding |
| `0x10..0x20` | Eight input u16 limits |
| `0x20..0x40` | Eight input i32 strides |
| `0x40..0x60` | All bits set in slice-enable bitmap |

The last entry is an explicit all-ones AVX store at `0x6c89438..41`,
not a zero default. The constructor initializes the complete block.
No inference about the per-bit meaning of the 256-bit bitmap is required
to reproduce this default.

The aggregate caller replaces the conversion field at
`0x1d52175..86`: it reads one byte from a selected lowered record,
preserves the upper six bytes of the constructor's first qword, clears
the low sixteen bits and ORs in that byte. The high conversion byte
therefore remains zero. For the generic record, `0x1d5213a` selects
aggregate `+0x18b8`: the commit operation starts at `+0x1650`, placing
this byte at operation offset `0x268`.

The generic `CommitUnit` formatter at `0x6474950` explicitly passes
operation `+0x268` to the field named `conversion` at `0x158bd82`.
Its vtable method `0x71b8cf8` resolves to `0x647dc80`. That enum formatter
indexes the length table at `0x158c9a8` and relocated string-pointer table
at `0x71b9230`, establishing these SFR conversion codes:

| Code | Original name | Typed API |
| --- | --- | --- |
| 0 | `NoCommitConversion` | `Conversion::None` |
| 1 | `CommitF32ToBf16` | `Conversion::F32ToBf16` |
| 2 | `CommitF32ToBf16Relu` | `Conversion::F32ToBf16Relu` |

`commit::Configuration::encode` combines this byte patch with the
complete constructor layout and existing addressing-field encoding.
Its conversion field uses this enum rather than arbitrary byte values.
The names establish conversion selection; rounding, NaN handling, signed
zero and general numerical behavior are not established by the field patch.
The activation and neural sections provide separate native evidence for
finite exact-BF16 ReLU and its compatible upstream widths.

`verify-rngd-commit.py` checks the pinned driver digest and constructor
relocation. A C harness maps only the constructor success code, receives
synthetic eight-element limit/stride arrays, and runs it under QEMU user
mode. Its result buffer ends at a guard page; a checked poisoned prefix
bounds writes at the other end. The returned success tag and all 96
output bytes are checked. A Rust harness linked to `polytime-machine-npu`
encodes the same 128 records for each of the three named conversion modes;
all 384 blocks agree with the original constructor plus its separately
verified conversion patch. Cases
vary bases through u32::MAX, input/output widths 0/1/8/255, limits
including zero and 65535, signed strides including i32::MIN/MAX, and
two output poisons. This tests encoding boundaries, not hardware-valid
width or iteration combinations. The common output SHA-256 is
`09da2ec2b7b1ea1ccc6e4e61cb96bcc7cd308aaf452c08091a90f11187121212`.

A separate Unicorn check runs the original conversion-patch fragment
for all 256 byte values while poisoning the high bits of the constructor
word, confirming high-byte clearing and preservation of unrelated bits.
The original constructor comparisons use conversion zero; the 256
patch cases establish the subsequent scalar operation separately. The
384 typed output blocks hash to
`ffd4b8c7d425c5e131e11b961be46466eb6b099c0945fd59b2c1a28250ca656c`.
Unicorn also executes the enum formatter's original lookup instructions
for codes 0, 1 and 2, stopping before the formatting runtime call and
checking the selected name pointer and length. Static checks tie the
generic field offset and aggregate operation offset to the SFR patch.
Results are in `tests/reference/rngd-commit.json`. Neither check invokes
the vendor compiler pipeline or NPU hardware.

The commit integration test also checks signed-stride encoding,
all-ones slice enablement, and main execution-mask activation/deactivation
when the last iteration limit changes from one to zero. It passes on
the host and in the Linux kernel QEMU TCG guest. This completes a
commit-component encoder. Compatible numerical configurations, native
execution and VM inference are established separately in the activation,
integer and BF16 neural sections.

## SRAM DMA round-trip and single-iteration stride requirement

`task::dma_copy_32_via` emits a 1,024-byte diagnostic task: 236 bytes of
AArch64 control code, alignment padding, and two 256-byte Tensor DMA
descriptors at offsets `0x200` and `0x300`. Registers 0–3 hold the first
descriptor and PE sentinels; registers 4–7 independently hold the second.
The four queued words are `0x2c002106`, `0x22010000`, `0x2c20a30e`,
`0x22010000`: DMA_W, WAIT tag 0, DMA_W using the second register bank,
and WAIT tag 0. The task rejects a busy queue, publishes the tail after
DSB SY, and polls at most `0x100000` times. Status 0 means the queue
consumed both transfers/waits, 1 means busy, and 2 means timeout. The
host must also compare data before claiming a successful round trip.

GNU AArch64 assembly of the corresponding control sequence independently
matches the Rust-emitted first 236 bytes. The runtime crate has no
assembler dependency. `verify-rngd-dma-task.py` handles both the original
512-byte single-transfer diagnostic and the new two-transfer form. It
checks exact register writes, descriptor pointers, opcode words and tail
updates in Unicorn for tails 0, 1, 62 and 63, each with complete/busy/
timeout behavior. All twelve two-transfer cases pass; the original
single-transfer cases also pass. Synthetic completion advances the TUC
head and does not emulate DMA data movement. The task integration harness
passes all four tests on the host and Linux kernel QEMU TCG guest.
Control-flow results are in `tests/reference/rngd-sram-dma-task.json`.

The `rngd-boot sram-probe` diagnostic stages the existing nonconstant
32-byte pattern in DRAM and initializes the destination to `0xa5`.
It requests PE-visible DRAM `0xc010300000` → SRAM `0x10000000` →
DRAM `0xc010400000`, then requires independent host PCI DMA readback
of the destination to match. SRAM base `0x10000000` comes from the
embedded runtime's `SRAM_BASE` and `run_parallel_dma`; no guessed BAR
address is involved. Firmware identity, exclusive ownership, initial
idle state and bounded task completion checks remain in effect.

On authorized `npu2` (`0000:9e:00.0`), the directly generated task
returns Launched status 0 and the host reads back all 32 expected bytes:
`13 1a 21 28 2f 36 3d 44 4b 52 59 60 67 6e 75 7c 83 8a 91 98 9f a6 ad b4 bb c2 c9 d0 d7 de e5 ec`.
The executable prints `RNGD_SRAM_DMA_ROUNDTRIP_VERIFIED bytes=32 inference=false`
only after that comparison. This verifies a native SRAM round trip,
not tensor arithmetic or inference.

The first-axis DMA stride must not be inferred irrelevant from a limit
of one. The embedded `run_parallel_dma` explicitly sets both first-axis
strides to `TDMA_WORD_SIZE` (32), even for one-word transfers. Controlled
single-transfer variants establish the following on this device:

| Source stride 0 | Destination stride 0 | Result |
| --- | --- | --- |
| 0 | 0 | Task timeout, status 2 |
| 32 | 0 | Queue completion, status 0 |
| 0 | 32 | Task timeout, status 2 |
| 32 | 32 | Queue completion, status 0 |

All limits are one and higher-axis strides zero in these variants.
A separate variant with the runtime's second-axis DRAM/SRAM strides also
completes; those second-axis strides are therefore unnecessary for this
one-word diagnostic. The production diagnostic emitters use first-axis
stride 32 on both sides and zero higher-axis strides. The two-transfer
native pattern comparison proves that these descriptors move the intended
data. The precise hardware interpretation of zero source stride is not
inferred beyond the observed failure. No clock-control or slice-map
writes are needed for this successful path. A regression test preserves
the first-axis strides in both diagnostic forms.

The embedded runtime provides `configure_slice(invalid_slice_id)`, which
writes logical slice IDs to 65 byte registers starting at `TUC_SFR_BASE`
with `0x10000` stride and marks the invalid physical slice with `0x40`.
The read-only probe below establishes that the minimal boot path already
leaves a valid physical-to-logical ID assignment on npu2.


## Read-only physical-to-logical slice map validation

`task::slice_map_probe` emits 136 bytes of AArch64 control instructions
and uses the same byte-register addresses as embedded `configure_slice`:
`0x0e000000 + physical_index * 0x10000`, with 65 physical indices.
It builds a 64-bit logical-ID set and counts occurrences of excluded ID
`0x40`. Success requires all IDs 0–63 exactly once and exactly one excluded
physical slice, regardless of its position. Status 1 reports a duplicate
logical ID, 2 an ID greater than 64, 3 an incorrect excluded-slice count,
and 4 an incomplete logical-ID set. Reads stop on detected errors or
after at most 65 registers. The task makes no MMIO writes, changes no
stack state, and exits through the pinned firmware coroutine ABI.

Independent GNU AArch64 assembly matches every Rust-emitted byte.
`verify-rngd-slice-map-task.py` runs the direct code in Unicorn with
read-only synthetic SFR pages. It rejects every memory write and any
data read outside the 65 exact byte addresses. Its 69 cases include all
65 possible excluded physical positions, a reversed logical assignment,
duplicate IDs, all-excluded IDs, and out-of-range IDs. All cases pass;
successful cases perform exactly 65 reads. Results are in
`tests/reference/rngd-slice-map-task.json`. No compiler pipeline or
inference is emulated.

`rngd-boot slice-map-probe` invokes the Rust-generated task under the
existing firmware identity, ownership and idle-state checks. On npu2 it
returned Launched status 0 and
`RNGD_SLICE_MAP_VERIFIED physical=65 logical=64 inference=false`.
The original DRAM-to-DRAM `dma-probe` was also rerun successfully after
the SRAM timeouts, including exact 32-byte pattern readback. These results
rule out an absent/duplicate logical slice-ID assignment and loss of
the previously verified basic DRAM DMA path as explanations for the
zero-stride SRAM timeout. These read-only checks do not themselves
establish SRAM data movement or tensor execution; the corrected-stride
round-trip diagnostic above independently verifies SRAM data movement.

The embedded shared ABI exposes `prepare_tuc_clock_control` at `0xfff88`;
`tuc.o` calls this pointer in `commit_block_inner` at offset `0x818` for
core command 2 before queueing its interrupt. Its argument is a queue
position, not evidence of a simple boolean clock-enable ABI. This is a
firmware scheduling path described below; no clock-control invocation
has been added by the slice-map diagnostic.


## Firmware TU clock-control queue

The pinned 53,248-byte firmware (SHA-256
`f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486`)
is disassembled as AArch64 with load base `0x10000`. Initialization at
`0x17848–0x1784c` installs callback `0x19154` into shared address
`0xfff88`. This resolves the indirect runtime call without assuming its
argument is a clock-enable value.

The callback at `0x19154–0x1921c` protects its state by saving DAIF and
masking interrupts. When initialized and not full, its 32-entry queue
stores the low byte of the argument at `0x1b670 + (tail & 31)` and
increments the tail at `0x1b698` with a release store. The head is at
`0x1b690`. A full queue yields through the firmware coroutine; the
uninitialized or reentrant paths wait. The normal enqueue path writes
no MMIO clock register.

The consumer at `0x153d8` reads the queued position and TUC head/tail
registers `0x0c000020` and `0x0c000028`. It retains the queued position
while `(position - head) & 63 < (tail - head) & 63`. Otherwise it advances
the internal queue head and writes `0xa601` to `0x00800c18`, processes
pending core callbacks, waits using the counter at `0x0c000090`, and
writes `0xa001` to the same register. The counter comparison requires
an elapsed value of at least 1500. These are observed register writes;
their individual electrical clock/reset bit meanings are not established.
This sequence does not establish that calling the enqueue callback alone
initializes SRAM, or that SRAM timeout is caused by clock state.

`verify-rngd-clock-control.py --firmware <pinned-firmware>` executes the
original instructions in Unicorn, without patching firmware code. It
verifies 256 enqueue cases (all 64 TUC positions at four internal queue
tails), with no MMIO writes, and 192 consumer cases covering ordinary,
wrapped and empty TUC queues. Synthetic MMIO supplies idle callback queues
and an advancing counter. The checks require the exact clock-write
sequence or no clock writes, the expected internal head change, and
bounded normal return. All 448 cases pass; results are in
`tests/reference/rngd-clock-control.json`. Full internal queue handling,
callback execution, electrical behavior and native inference are outside
this validator's coverage. No vendor compiler pipeline is invoked.


## Fetch/commit candidate: unresolved tensor completion

`build-rngd-copy-candidate.py --output <task>` preserves a reproducible
research candidate, assembled with GNU AArch64 binutils without invoking
a vendor compiler pipeline. It is not a supported kernel. Its descriptors
copy 32 bytes from DRAM `0xc010300000` to SRAM `0x10000000` and from SRAM
`0x10001000` to DRAM `0xc010400000`, with the verified first-axis stride 32.
Between these transfers it copies a 352-byte main SFR block to its stack,
cleans the cache lines, and submits LOAD_SFR through register 8, EXEC
`0x20000023` (fetch and commit), and WAIT_TU `0x22000000`. The block uses
Direct one-channel routing, fetch/commit access width 8, first limit 4,
first stride 8, one fetch flit, four words per packet, and all commit
slice-enable bits. These values form a candidate combination; their
individual encodings do not prove that the combination is executable.

On npu2 the candidate returns task timeout status 2. With `--report-head`,
the same timeout branch reports `16 + head` and returns 20, locating the
stall at queue index 4 (WAIT_TU), after input DMA, DMA wait, SFR load and
EXEC. This narrows the failure to tensor completion, not initial SRAM
transport. No output pattern match or tensor inference is established.
The exact two candidate binaries can be regenerated by the script.

`rngd-boot copy-task-probe <raw-task>` uses the existing firmware checks,
exclusive PE ownership and launch mechanism, stages the nonconstant
32-byte input, poisons the output with `0xa5`, and requires exact independent
PCI DMA output readback. A corrected-stride SRAM DMA round-trip task passes
this new harness and prints `RNGD_COPY_TASK_READBACK_VERIFIED`; the tensor
candidate fails before that marker. The harness does not infer which
operations an arbitrary task performs and never labels its success as
inference. This separates harness validation from candidate validity.


### Candidate SFR readback and unit isolation

The candidate generator's `--sfr-readback` mode submits only LOAD_SFR,
waits for queue consumption, and reads all 352 bytes at slice-0 SFR
`0x0e001000` through byte loads. Every byte is compared against the stack
copy used as the load source; a mismatch returns status 4. This mode
returns status 0 on npu2. It establishes correct slice-0 storage of the
complete candidate prefix, including routing and commit bitmap fields,
rather than merely acceptance of a load command. It does not prove the
configuration's execution semantics or readback on other physical slices.

The stack source is only guaranteed 16-byte alignment. Seven cache-clean
addresses spaced 64 bytes apart cover the 352-byte block even when its
start is 48 bytes into a cache line. Six addresses could omit the final
line in that case. The generator now uses seven; the full candidate still
returns `16 + head = 20`, so this correction alone does not resolve tensor
completion. Source range coverage is a control-code requirement independent
of whether a particular hardware run happens to observe the omitted line.

`--subunits` preserves bounded isolation variants with masks 0, 3, 32 and
35 (none, fetch, commit, both). Native runs with masks 0, 3 and 32 also
reported head 4 at timeout. These do not prove that any individual unit
is defective: inactive or disconnected configurations need not produce a
completion event. The useful conclusions are that the full block is stored
correctly on slice 0 and that varying the enable mask alone did not produce
completion. Compatible fetch/commit semantics and tensor execution remain
unresolved.


### Packet-width and firmware register-cycle variants

The pinned public SDK's `docs/src/computing-tensors/collect-engine.md`
states that downstream units consume 32-byte flits. Its
`docs/src/moving-tensors/commit-engine.md` distinguishes main-context
single-cycle packet commits from sub-context 8-byte multi-write commits.
These source documents motivate testing a one-packet main-context layout;
they are not evidence that the raw register candidate fully implements it.

The generator preserves `--layout input32` (commit input width 32),
`commit32` (input/output widths 32, commit limit 1 and stride 32), and
`packet32` (also fetch width 32, fetch limit 1, stride 32 and one word per
packet). Each was executed on npu2 with `--report-head`; all returned 20,
so changing these packet-width fields alone did not resolve WAIT_TU.

The optional `--clock-cycle` variant replays the two register writes
observed in firmware consumer `0x153d8`: `0xa601` followed by `0xa001` at
`0x00800c18`, before publishing the candidate queue. It polls the same
counter `0x0c000090` for 1500 elapsed ticks, bounded at 65535 polls, and
restores the second register value even if that bound is reached. It does
not call the firmware queue callback or emulate the consumer's pending
core callbacks; therefore it is a register-cycle experiment, not a proven
replacement for firmware scheduling. The original-layout variant also
returned 20. This provides no evidence that the register cycle is required
or sufficient for this candidate. The production crate does not add these
writes to its DMA path. The candidate script reproduces both packet and
register-cycle binaries byte-for-byte.


### Named fetch conversion codes

The `MainFetchLastDimInfo` formatter masks byte 6 with `0xf` at
`0x6c92e30`. Value 15 selects the vtable whose method at `0x71e4050`
resolves to `0x6c932b0`, formatting `InvalidBitPattern` and `invalid_bytes`.
Valid values use method slot `0x71e4090`, resolving to `0x6c92fa0`.
This leaf indexes lengths at `0x15ab5f0` and signed string offsets at
`0x15ab668`. Its original instructions identify the following codes:

| Code | Original name |
| --- | --- |
| 0 | None |
| 1 | Int4ToInt5 |
| 2 | Int4ToInt32 |
| 3 | Int8ToInt9 |
| 4 | Int8ToInt32 |
| 5 | Int16ToInt32 |
| 6 | Float8e4m3ToFloat32 |
| 7 | Float8e5m2ToFloat32 |
| 8 | Bfloat16ToFloat32 |
| 9 | Float16ToFloat32 |
| 10 | Float32ToBfloat16 |
| 11 | Int4ToInt9 |
| 12 | Int16ToInt9 |
| 13 | Float8e4m3ToBfloat16 |
| 14 | Float8e5m2ToBfloat16 |

`verify-rngd-last-dimension.py` executes the original enum lookup in
Unicorn for all 15 valid codes, checks each returned name and length,
and checks the invalid-pattern formatter linkage. `fetch::Conversion`
exposes these codes; `LastDimension::with_conversion` preserves all other
fields, and encoding now rejects code 15. The addressing suite passes
six tests on the host and Linux QEMU guest, including BF16-to-FP32 field
placement and rejection of 15. Numerical conversion behavior is not yet
verified. The copy candidate's code 0 is therefore correctly named None;
its WAIT_TU stall is not evidence of an accidentally selected nonzero
fetch conversion.


### Matched context-bank and broadcast-readback checks

`build-rngd-copy-candidate.py --context 1` selects SFR offset `0x1800`
and bit 24 in both EXEC and WAIT; context 0 uses `0x1000` and a clear bit.
This follows the previously traced configuration consumer's bank offset
`0x1000 | (flag << 11)` and instruction bit placement. The execution
constructor at `0x1927400` receives the context byte in ESI; caller
`0x1fb69af` reloads it from the value saved at `0x1fb51a3`, without
inverting it. These traces do not equate the instruction's bank bit with
the public SDK's Main/Sub enum solely from similar names.

On npu2, `--context 1 --sfr-readback` compares its complete 352-byte
block successfully. The matched context-1 `packet32` candidate still
returns 20 under `--report-head`, locating the stall at WAIT_TU. Merely
moving both the configuration and instructions to the other bank is
therefore insufficient.

`--sfr-readback --all-slices` visits all 65 physical byte-ID registers,
skips the physical slice whose ID is 64, and compares all 352 bytes on
each remaining slice. This mode returns status 0 on npu2. Combined with
the independently verified logical-ID map, it establishes broadcast
storage of this configuration across all 64 active slices. The mode
itself does not validate logical-ID uniqueness; that is the separate
slice-map probe's responsibility.

`verify-rngd-all-sfr-task.py` checks the emitted task in Unicorn with
synthetic LOAD_SFR completion. Four cases cover identical blocks,
a mismatch in the final byte of the first and last active slices, and
a mismatch confined to the excluded slice. Active mismatches return 4;
the other cases return 0. Successful cases read exactly 65 IDs and
64 × 352 configuration bytes, restore SP and publish one LOAD_SFR.
The verifier checks the load argument and copied stack source, rejects
unexpected writes, and confirms the excluded configuration is not read.
Results are in `tests/reference/rngd-all-sfr-task.json`. These negative
cases validate the readback diagnostic; they do not emulate tensor
completion or establish inference.


### Fetch access width is distinct from flit width

The aggregate fetch builder calls slot `0x723c168` at `0x1d50675`, saves
RDX at stack `+0xe8`, bounds it to 255, and stores its low byte at fetch
`+0x1c` (`0x1d51894–0x1d5189c`). There is no logarithm or minus-one
transformation in this final path. The slot resolves to `0x63b0c20`;
its generic main branch dispatches through `0x723bd30` to `0x637bc10`.
The ordinary path calls hardware accessor slot `0x7242580` with ESI zero
at `0x637bcee` and uses the sole returned width. The special adaptation
branch can change EDX before the call and is not named here.

Accessor `0x6cb9e90` returns static u64 width arrays. With context selector
0 and mode selector 0 it returns `[8]` at `0x1627910`; selector 0/mode 1
returns `[4]` at `0x1626910`. Nonzero context selects
`[1, 2, 4, 8, 16, 32]` at `0x15acf10`. The main caller explicitly passes
context selector 0; these are access sizes, not downstream flit sizes.
`verify-rngd-fetch-access-width.py` executes the original selector for
eight cases, including two unused object-pointer poisons, and checks all
returned values. Results are in `tests/reference/rngd-fetch-access-width.json`.
The verifier does not claim complete validation of the generic constructor.

This supports the original candidate's fetch width 8. The experimental
`packet32` layout cannot be treated as the ordinary main-fetch default
merely because its packet is 32 bytes. A separate `packet32 --flits 64`
experiment, testing a possible whole-PE flit-count interpretation, also
returned 20 at WAIT_TU. The generator retains that count option for
reproduction, not as an established valid configuration. Further tracing
must reconcile access iteration counts and commit packet consumption.


### Separating tensor completion from output data movement

`--drain-without-tu-wait` publishes the candidate through EXEC, polls for
consumption of that prefix, performs `0x100000` bounded decrement-loop
iterations, and then publishes output DMA and its DMA wait. It deliberately
omits WAIT_TU and cannot certify tensor completion. `--poison-output`
adds a separate descriptor on TUC registers 12–15, copying host-poisoned
DRAM `0xc010400000` into output SRAM `0x10001000` before input DMA and
EXEC. This prevents pre-existing SRAM content from being mistaken for
new tensor output. The descriptor source/destination and first-axis
strides follow the already verified SRAM DMA path.

With both flags, the queue prefix is poison DMA/wait, input DMA/wait,
LOAD_SFR, EXEC. The second publication is output DMA/wait. On npu2 both
`input32` and `commit32` layouts return task status 0, but the independent
host readback remains 32 bytes of `0xa5`; the copy harness rejects this
as a mismatch. Thus the observed output window is unchanged over this
finite observation period. This does not prove that no other address was
written, or that completion could never occur after a longer interval.
It does rule out treating the successful output DMA as tensor-copy success.

The `single8` layout reduces both fetch and commit limits to one and
sets the fetch word count to one, retaining eight-byte access widths.
With the same poisoning and split-publication procedure, all 32 output
bytes remain `0xa5`. Reducing the iteration count alone therefore does
not produce a visible first output access. Static inspection of the
complete main constructor (`0x1d50540..0x1d525a4`) finds only the initial
writes to route fields `+0x80` and `+0x84`; this constructor contains no
later route-field correction that the candidate omitted.

The generator resolves descriptor/configuration offsets from its assembled
symbol table so additional control code cannot silently invalidate fixed
patch offsets. `--report-head` patches both timeout exits in the split
variant. Invalid combinations of the readback-only and poisoning/draining
modes are rejected.

`verify-rngd-split-copy-task.py` executes the poisoned split task in Unicorn
for initial tails 0, 1, 62 and 63. It requires publications at tail+6 and
tail+8 modulo 64, checks all eight command words, three aligned descriptor
addresses and their source/destination/stride fields, and checks bounded
return with restored SP. Synthetic DMA completion only advances the queue;
it does not emulate data movement or tensor computation. All four cases
pass, with results in `tests/reference/rngd-split-copy-task.json`.


### Repeated input DMA across logical slices

`--broadcast-data` changes the input and optional output-poison DMA
second-axis limits to 64 on both sides. Its DRAM second-axis stride is
zero and SRAM second-axis stride is `0x400000`, repeating the same
32-byte host word across all logical slices. First-axis limits remain
one and strides remain 32. These fields follow the embedded runtime's
slice-space geometry; the zero source stride is independently checked
by the readback controls below.

`--read-input-slice N` selects input SRAM `0x10000000 + N*0x400000` as
the final DMA source. It requires `--broadcast-data --subunits 0
--drain-without-tu-wait`, so the diagnostic cannot mistake tensor output
for verification of the input placement. On npu2, controls for logical
slices 0, 31 and 63 each return the exact 32-byte source pattern and the
host readback marker. This samples first, middle and last slices; it does
not individually verify all 64 destinations.

```sh
python3 hack/polytime/furiosa-npu/build-rngd-copy-candidate.py \
  --output /tmp/broadcast-control.bin --broadcast-data --subunits 0 \
  --drain-without-tu-wait --read-input-slice 63
# On the sandbox, after copying the generated task:
timeout 25 ./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin \
  copy-task-probe /tmp/broadcast-control.bin
```

With `--layout commit32 --full-map --poison-output --broadcast-data
--report-head`, the native task still returns status 22 at WAIT_TU (head
6), after consuming the repeated input and poisoning DMA commands.
The full-map broadcast candidates with `--flits 64` also return status
22 for both `original` and `commit32` layouts. Increasing this count
while repeating the input therefore does not resolve the stall.
Adding `--drain-without-tu-wait` lets output DMA complete, but host
readback remains 32 bytes of `0xa5`. Therefore repeating input placement
across slices does not by itself resolve this candidate's stall. Neither
control nor diagnostic establishes tensor arithmetic or inference.


### Spatial-address linearization and base-space comparison

String cross-references for `negative RNGD address` identify decoder
`0x6c9eba0`; related encoder `0x6c9e7b0` dispatches on the address object's
byte at `+0x30`. Its tag-1 branch bounds local offset by hardware parameter
`+0x18` (4 MiB slice address space), then calls `0x6c9f690` using that
space size. The linearizer scales five coordinates and adds the sixth
local coordinate unchanged at `0x6c9f7e7`. This is arithmetic evidence,
not yet a proof that an unrelocated fetch SFR base uses the same address.

`verify-rngd-spm-linearization.py` executes the complete successful
linearizer with only the global hardware-parameter getter substituted.
It checks 24 combinations of one/two clusters, local offsets 0, 8, 4096
and `0x7ffff`, and spatial coordinates. The parameters are explicit:
64 slices, two data-memory networks, 64 slices per PE, and 4 MiB slice
space. The original returned value matches the weighted-coordinate sum,
with local coefficient one. Coordinate validity, overflow branches and
physical/SFR relocation are outside this verifier's coverage. Results
are in `tests/reference/rngd-spm-linearization.json`.

The candidate's `--base-space pe` diagnostic instead writes fetch base
`0x10000000` and commit base `0x10001000`; `local` retains 0 and `0x1000`.
With `commit32`, output poisoning and the split no-WAIT_TU observation,
the PE-base variant returns from its DMA commands but reads back unchanged
`0xa5` bytes on npu2. It is not adopted as a valid address encoding. The
script reproduces this experiment, while the runtime API continues to
label base values as already-lowered raw fields. The connection from
spatial-address objects through relocation to the executable fetch and
commit base remains to be established.


### Full main-map initialization

`--full-map` expands the candidate configuration from the `0x160` prefix
to the complete `0x528` main map. The inactive vector route has byte `+4 = 63`, the reduce block starts
with qword `0x50000`, and other route/reduce bytes are zero. The
vector arithmetic block receives the four previously recovered
default words at relative offsets `0x20`, `0xa0`, `0x108` and `0x1c8`.
The emitted task reserves 1328 stack bytes, copies 165 qwords, and cleans
22 cache lines to cover all 1320 source bytes for any allowed 16-byte
stack alignment. LOAD_SFR advertises exactly 165 eight-byte words.
This uses recovered defaults; it does not enable vector computation.

On npu2, `--full-map --sfr-readback --all-slices` returns status 0 after
comparing all 1320 bytes on each of the 64 active physical slices. The
full-map `commit32` candidate with output poisoning still times out:
`--report-head` returns 22, meaning head 6 at WAIT_TU after the two added
poisoning commands. Full initialization alone therefore does not repair
this candidate's tensor completion.

`verify-rngd-all-sfr-task.py --map-bytes 1320` independently checks copied
source bytes, the expanded load argument, restored SP and complete SFR
read ranges in Unicorn. Its four positive/negative cases pass; successful
cases perform 65 ID reads plus 64 × 1320 configuration-byte reads, or
84,545 total. First/last active-slice final-byte corruptions return status
4, while the excluded slice is not compared. The 352-byte regression
cases also pass. Results are in `tests/reference/rngd-full-sfr-task.json`.
These checks establish full register storage and diagnostic correctness,
not execution semantics or inference.

The original configuration consumer also supports field-level relocation:
a named field lookup at `0x192ab60–0x192ac12` can obtain a dynamic value
and call `0x18d9150` at `0x192adb0`. Its constant-value path reaches the
same helper at `0x192afd3` for four/eight-byte fields. The helper combines
a checked u32 destination with the field byte width at bit 32. This is
a separate field-write path after the bulk configuration load; identifying
its value expression remains necessary before claiming complete base
relocation semantics. No additional address bias is inferred from the
existence of this path alone.

The dynamic lookup is `0x1d4b830`. The consumer's switch table at
`0x134e250` establishes the selector order independently of string order:

| Selector | Field | Offset qword in lookup input record |
| --- | --- | --- |
| 0 | main fetch base | `+0x18` |
| 1 | main commit base | `+0x38` |
| 2 | sub fetch base | `+0x78` |
| 3 | sub commit base | `+0x98` |

An empty map (`input + 0xf0 == 0`) returns the `-1` absent sentinel before
reading these offsets, causing the consumer to use its constant-field
path. For present entries, the post-lookup branch at `0x1d4b8ff` selects
the qword above. Missing main/sub input records lead to error branches;
missing optional main/sub commit records select offset zero. After
resolving the dynamic identifier, `0x1d4bbbc..0x1d4bc14` passes its
expression and the selected offset to formatting and expression-building
helpers. The format bytes at `0x1667a61` contain a parenthesized first
operand followed by ` + ` and the second operand. This supports an
additive symbolic relocation; it does not establish how the identifier
ultimately maps to SRAM or what unit the evaluated base uses.

`verify-rngd-base-relocation-selection.py` pins the ELF digest, checks the
consumer switch table and field names, executes the complete empty-map
function for all four selectors, and executes the original post-lookup
selector block with distinct offset sentinels. Its 21 cases also cover
missing-record branches and optional zero offsets. Positive cases stop
before expression construction; hash lookup, expression evaluation and
SFR writes are not emulated. Results are recorded in
`tests/reference/rngd-base-relocation-selection.json`. The next unresolved
connection is the dynamic identifier's runtime value and its relation to
the constant base used by the direct candidate.



## Stall command and pre-execution scheduling

The instruction formatter dispatch table at `0x134ef4c`, internal tag 5,
selects `0x196fd8e`. Its exact five-byte name is `Stall`, loaded at
`0x196fda0` and passed with length 5 at `0x196fdb3`. Adjacent raw strings
contain `LoadSfr` immediately before `Stall`; concatenated string output
must not be interpreted as a combined instruction name.

Opcode slot `0x71e2ae8 + 5*8` points to `0000111`, identifying opcode 7.
Serializer tag 5 selects `0x6c81115`; with the pinned 64-register hardware
parameter, it returns a six-bit register field. The usual leading-field
placement yields `(7 << 25) | (register << 19)`. `tuc::stall` implements
this word and rejects registers above 63. `verify-rngd-stall.py` verifies
the formatter/table linkage and executes the original field encoder for
all 64 registers with only the hardware-parameter getter substituted.
It does not execute the serializer's allocation/output helpers.

The producer at `0x1fb67dd–0x1fb69a4` conditionally emits Stall before
EXEC. It requires the operation state at `+0x1978` and a nonzero global
configuration value at `+0x178`. It divides the configured quantity into
chunks at most 255, emits an `arg0` value and passes command base
`0x0e000000` to the register-operand emitter `0x18dc460`. The exact time
unit is not assigned from this observation.

The candidate's `--sfr-stall 255` writes 255 to register 9 and inserts
`0x0e480000` between LOAD_SFR and EXEC. On npu2 the `commit32` variant
returns head-report status 21: the extra Stall is consumed, and the queue
stops at the shifted WAIT_TU index 5. This delay alone does not repair the
candidate. Stall is neither advertised as tensor completion nor treated
as an SFR fence.

The TUC encoding harness passes seven tests on the host and Linux QEMU
guest. The original-field verifier's 64 cases are recorded in
`tests/reference/rngd-stall.json`. These results establish the command
encoding and observed consumption, not numerical tensor execution.


## Vector-route construction and direct-route diagnostic

The main constructor calls `0x1d4e420` at `0x1d50da0`, then copies its
104-byte result to the vector-route block at main-map `+0x160`. This
helper must be distinguished from the arithmetic-default initializer.
For an absent record at input `+0x790`, it selects a route word using
input byte `+0x1b68`: value 2 selects the zero leaf at `0x6c860d0`, while
the other branch selects leaf `0x6c85d80`, returning AX = 1. These are
slots `0x7242230` and `0x7242210`, respectively. The existing route enum
decoder identifies the low-nibble value 1 as `FromDataPath`.

The helper also obtains the hardware slice count, takes its trailing-zero
count and constructs the low-byte mask at `0x1d4e4cf..0x1d4e4e8`, followed
by `not bpl` at `0x1d4e55a`. For 64 slices this is 63, stored at output
`+0xc`, or vector-route block `+4`, at `0x1d4e5e7`. Thus a zero-filled
vector-route block is not this helper's complete absent-record output.
The full meaning of input `+0x1b68` and its additional packing path is
not established here, so the return value 1 alone does not prove a valid
identity operation.

The research generator's `--vector-direct` requires the full main map
and the fetch/commit subunit mask. It writes route byte 1 at `+0x160`,
63 at `+0x164`, and adds vector enable bit 8 to EXEC (mask `0x2b`). This
is an explicitly incomplete candidate, not a production identity kernel.
With `commit32`, repeated input DMA and output poisoning, npu2 still
returns status 22 at WAIT_TU. Its split no-WAIT diagnostic returns task
status zero but the host output remains all `0xa5`. Restoring these two
fields alone does not repair data movement.

The complete absent-record branch is now covered by
`verify-rngd-vector-route-defaults.py`. QEMU user mode executes the original
builder, its route leaves and the tag-1 conversion leaf; only the global
hardware-parameter getter is substituted. Twenty-two cases compare all
104 output bytes, the success tag and untouched output canaries. For tag
2, the only nonzero byte is route-relative `+4 = 63`. For tag 1, the
result additionally has source word 1 and a u16 at `+0x62` equal to
`(kind + 1) | (count << 4)`, for kinds 0–6 and counts 0, 1 and 15.
Results are in `tests/reference/rngd-vector-route-defaults.json`.

The full route formatter at `0x6ca4170` binds `+0x62` to the exact name
`cast_compaction_mode` (string `0x15abe7a`, length 20). Consequently,
the route-1 branch is coupled to a cast/compaction configuration; it must
not be described as a proven identity bypass. The earlier two-field
`--vector-direct` experiment leaves that configuration zero and remains
an incomplete diagnostic. Resolving the cast kind semantics and the
upstream operation is necessary before turning this branch into a valid
kernel. Tag 0 and present-VRU-record branches are outside this verifier.

### Cast/compaction field encoding

The formatter vtable slot `0x71e52b8` resolves to `0x6c87b30`.
It extracts the target with `byte & 7` at `0x6c87b55..0x6c87b67`
and the count with `byte >> 4` at `0x6c87b8b..0x6c87b94`.
Its target formatter, slot `0x71e33f8`, is `0x6c87be0`; the original
length and relative-name tables establish these codes:

| Code | Native target name |
| --- | --- |
| 0 | Nop |
| 1 | Int4 |
| 2 | Int8 |
| 3 | Int16 |
| 4 | Float8e4m3 |
| 5 | Float8e5m2 |
| 6 | Bfloat16 |
| 7 | Float16 |

`vector::CastTarget` and `vector::CastCompaction` encode this two-byte
field at route-relative `+0x62` (main map `+0x1c2`). Bit 3 and the high
byte are cleared, and counts greater than 15 are rejected. The count is
kept as a raw field; it is not labeled an element count. The existing
22-case full-builder verifier also checks the native names. Rust tests
compare representative output words against those builder results and
reject every out-of-range count.

These types expose verified register encoding only. Target names do not
establish rounding, overflow, saturation or a valid surrounding pipeline.
In particular, no cast instruction or numerical inference is claimed to
have executed on the NPU by these tests.

Separately, the original main fetch channel selector at `0x63ada20`
(slot `0x723c038`) reads an ordinary record's `+0x360` count: 1 returns
code 0, 2 returns code 1, and other values reach an error path. Its
alternate record form reads an existing code at `+0x6e`. This connects
the previously recovered channel field encoding to the channel count;
it does not establish which count an arbitrary tensor layout requires.


## Inactive reduce defaults and complete-map readback

The main constructor's absent-reduce path calls slot `0x72422d8` at
`0x1d50f76`. This resolves to the leaf `0x6c894d0`, returning `0x50000`.
The constructor saves that word and copies it to main-map `+0x1c8` at
`0x1d51abb`; the other 96 reduce bytes are zero on this path. This agrees
with the full-map formatter's default comparison at `0x6ca0394`.

The generator's full-map configuration now includes this word and the
verified inactive route byte `+0x164 = 63`. The earlier full-map probes
used zero in these positions; their successful SFR readback established
storage, not conformity to all constructor defaults. With the corrected
values, full-map/all-slice readback again succeeds on npu2, comparing
1320 bytes on each active slice. The four positive/negative synthetic
readback cases also pass. The corrected `commit32` candidate with
repeated input and poisoning still returns status 22 at WAIT_TU, so these
default corrections alone do not establish an executable kernel.

## Installed stress-tool artifact as an additional research input

The authorized sandbox provides `/usr/bin/furiosa-stress-test`, a
39,231,960-byte x86-64 ELF with SHA-256
`d4ec5e851d549b4a033089a7e5f3a25c8c4a5f420a5342a7a68d5c28463c448f`.
It was copied for read-only static inspection, without running the tool
or invoking a compiler. Its `.rodata` includes CBOR-shaped records with
`Renegade::TuExec`, executed-context and profiling metadata. This is a
candidate source for comparison with generated commands, not yet proof
of a decoded executable tensor kernel. A second apparent ELF signature
at file offset 38,057,329 is not a valid ELF header and is not treated as
an embedded executable.

`inspect-rngd-stress-tasks.py` pins this artifact and decodes three CBOR
`task_binaries_map` objects within `.rodata`. The maps contain raw
AArch64 task bytes, a `[chip, cluster, task, padded_bytes]` shape and
per-cluster metadata. The inspector checks exact blob size against the
shape, each actual size against its padded slot, and the entry branch's
in-bounds target. Optional dumps contain extracted code and metadata;
only the structural manifest is retained in the repository at
`tests/reference/rngd-stress-tasks.json`.

| CBOR file offset | Padded bytes per cluster | Actual bytes, clusters 0 / 1 | Entry offsets, clusters 0 / 1 |
| --- | --- | --- | --- |
| `0x68ce62` | 265472 | 265168 / 265408 | `0x392a8` / `0x393a4` |
| `0x7b3543` | 86528 | 85968 / 86384 | `0x8b38` / `0x8a64` |
| `0x7f3fd5` | 133376 | 133216 / 132880 | `0x102f8` / `0x10204` |

The respective per-cluster metadata sets contain 963, 71 and 184
`Renegade::TuExec` records. The latter two also contain `StoTrf` records,
and the third contains `ParallelCopy`. These labels describe shipped
metadata, not a new hardware execution result. The first enclosing EDF
object starts at `0x68cba8` and decodes completely to 1,205,316 bytes;
its input descriptions include attention Q/K/V and a Boolean mask.

Static disassembly of the second map's cluster-0 task identifies a
command-emission helper at `+4`. It emits a supplied command, LOAD_SFR,
and two register-based SFR writes targeting `0xff1018` and `0xff1108`
with four-byte widths. Caller `+0x3e64` supplies EXEC word `0x2001002f`;
another helper call at `+0x6330` supplies `0x20000023`, matching the
candidate's fetch/commit bitmap. This provides concrete generated
sequences for comparison. Config buffers and runtime base relocations
must still be resolved before extracting a self-contained numerical
kernel. The shipped binary is not used as a substitute for independently
generated code.

```sh
python3 hack/polytime/furiosa-npu/inspect-rngd-stress-tasks.py \
  /path/to/furiosa-stress-test --dump-dir /tmp/rngd-stress-tasks
```


## Native fetch/commit copy and data-path isolation

The second shipped task's cluster-0 code sets X21 to page `0x11000` at
`+0x5c78`. The LOAD_SFR argument constructed at `+0x6238..0x6254`
addresses `X21 + 0x4e0 + 0x738`, locating a 352-byte configuration at
binary offset `0x11c18`. Its fetch has width 32, limits `[4,1,1,1,1,1,1,1]`,
stride 32, flit count 4 and word count 16. The commit has input/output
widths 32, the same limits and stride, and the all-ones bitmap. Both
base fields are zero before the generated register-based relocation.
The main data-path byte at `+0x80` is **8**, and the direct-network
field at `+0x59` is 8. The artifact inspector checks these fields.

The research generator independently encodes these values in layout
`shipped128`, while retaining its own AArch64 task, descriptors, bounded
queue polling and output verification. With input/output SRAM at local
0/0x1000, npu2 consumes WAIT_TU and returns status 0. Host readback
matches all 32 checked input bytes. The 128-byte layout's remaining
96 output bytes were not verified; `shipped32` reduces both limits to
one, flits to one and words to four and also passes the 32-byte check.

Controlled native comparisons establish:

| Configuration | Result |
| --- | --- |
| `shipped32`, full map, repeated input, poison | WAIT_TU completes; exact 32-byte output |
| Same, with data-path byte changed to 0 | status 22 at WAIT_TU |
| Same, with network field changed from 8 to 6 | exact 32-byte output |
| `commit32`, data-path byte 8, full map, repeated input, poison | exact 32-byte output |
| `commit32`, data-path byte 8, 352-byte prefix, single-slice input, poison | exact 32-byte output |

The final row retains fetch width 8, four iterations, stride 8, one flit
and four words; commit width is 32 with one iteration and stride 32.
This isolates main data-path byte 8 as the change that repairs that
candidate. The older pinned compiler constructor's observed zero write
must not be generalized into the requirement that all main data paths
use zero. The register's complete bit semantics remain to be recovered.

```sh
python3 hack/polytime/furiosa-npu/build-rngd-copy-candidate.py \
  --output /tmp/copy.bin --layout commit32 --data-route 8 \
  --poison-output --report-head
# After copying the generated task to the sandbox:
timeout 25 ./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin \
  copy-task-probe /tmp/copy.bin
```

The task explicitly poisons output SRAM, DMA-loads the input SRAM,
loads its SFRs, executes mask `0x23`, waits for TU completion, then
DMA-reads output SRAM. Its ARM instructions do not copy the tensor
payload between SRAM windows. Thus this is evidence of native
fetch/commit data movement beyond the previously verified DMA roundtrip.
It is not evidence of arithmetic, model inference or VM inference.
No vendor compiler was invoked; shipped task bytes were used only as
static reverse-engineering evidence.

## Rust-emitted fetch/commit task

`copy::configuration_32` encodes the verified 352-byte prefix, including
main data-path byte 8. It checks 32-byte alignment and the 4 MiB local
slice boundary. `task::tensor_copy_32` emits 1,792 bytes without invoking
an assembler: 121 AArch64 instruction words, three Tensor DMA descriptors,
the configuration, and alignment padding. The descriptor offsets are
512 (input), 768 (output) and 1536 (output initialization); configuration
is at 1024. Its emitted bytes exactly match the independent GNU assembly
candidate for the verified source/destination addresses.

The task reserves 352 stack bytes, rejects source stacks above the 24-bit
LOAD_SFR address space, cleans the configuration's cache lines, and
submits poison DMA/wait, input DMA/wait, LOAD_SFR, EXEC, WAIT_TU and
output DMA/wait. Its bounded poll returns status 2 on timeout, status 1
for a busy queue and status 3 for an unsuitable stack. SRAM and TUC
register ownership requirements are explicit in the API. DMA payload
addresses remain caller-authorized u64 device addresses; the TUC's
40-bit descriptor-pointer constraint is not misapplied to payloads.

`verify-rngd-tensor-copy-task.py` runs the emitted ARM code in Unicorn.
Twelve cases cover four starting tails and completion/busy/timeout.
The verifier checks nine exact queue commands including WAIT_TU,
wraparound, descriptor placement and addresses, first-axis DMA strides,
LOAD_SFR argument and all copied configuration bytes, and restored SP.
It emulates queue completion only, not tensor data movement. Reference
results are in `tests/reference/rngd-tensor-copy-task.json`.

The integrated `rngd-boot ... tensor-copy-probe` generates this Rust task,
stages patterned input and poisoned output, launches it and verifies
32 bytes read back through PDMA. It succeeds on npu2 and emits
`RNGD_TENSOR_COPY_VERIFIED bytes=32 inference=false`. The independently
dumped Rust task also passes the raw-task harness. New Rust tests cover
configuration/mask compatibility, SRAM boundary rejection, alignment,
and descriptor relocation without changes to control code.

```sh
./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin tensor-copy-probe
```

This integrates verified tensor data movement into the crate. Numerical
arithmetic and VM inference are established separately in the numerical-kernel sections; this copy experiment establishes only transport.

## Native FP32 ReLU with BF16 output

The verified copy path also supports commit conversion 2,
`CommitF32ToBf16Relu`. With fetch unchanged, the commit input width stays
32 while output width and stride become 16. The task writes one output
packet containing eight BF16 values, waits for TU completion, then reads
32 bytes through Tensor DMA. Output SRAM is initialized from destination
DRAM beforehand, preserving its trailing 16 bytes.

`activation::relu_bf16_8_configuration` encodes these fields, and
`task::relu_bf16_8` directly emits the corresponding task. The Rust
submission instructions and descriptors are unchanged from the verified
copy task; only its SFR configuration differs. The integrated
`rngd-boot ... relu-probe` stages FP32 values
`[-4, -1, -0.5, 0.25, 0.5, 1, 2, 8]` and checks the BF16 words
`[0x0000, 0x0000, 0x0000, 0x3e80, 0x3f00, 0x3f80, 0x4000, 0x4100]`.
The trailing 16 destination bytes must remain `0xa5`.

Both the independently assembled task and the Rust-emitted task pass this
native check on npu2, returning successful Launched status 0. The latter
prints `RNGD_RELU_BF16_VERIFIED elements=8 inference=false`. As a negative
control, a raw task with commit conversion 1 (BF16 without ReLU) returns
`0xc080, 0xbf80, 0xbf00` for the three negative inputs and is rejected by
the same ReLU checker. Positive values and the preserved tail still
match. This distinguishes actual activation behavior from mere task
completion, byte copying, or plain format conversion.

```sh
./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin relu-probe
```

The host test checks the result from NPU memory; it does not generate the
output with ARM or host arithmetic. The finite fixtures are exactly
representable and do not establish NaN, infinity, signed-zero, saturation
or rounding-tie behavior. This verifies one activation primitive, not
model-level inference, matrix arithmetic or VM execution of a model.

## Executed activation task in a bounded device model

`verify-rngd-activation-vm.py --task FILE` executes the directly emitted
ARM64 task in Unicorn, including its stack copy, cache-maintenance
instructions, register writes, queue publication and firmware exit.
The TUC model consumes the actual queued words and register operands.
Tensor DMA follows the embedded descriptors, LOAD_SFR reads the task's
stack buffer, EXEC interprets the verified fetch/commit configuration,
and waits require completion of the preceding modeled operation.
The model rejects ARM stores outside its stack and TUC MMIO windows;
it does not let ARM control code directly synthesize SRAM results.

The implemented numerical domain is deliberately explicit: eight finite
FP32 values exactly representable as BF16, excluding negative zero.
Nonrepresentable values, NaNs and infinities are rejected instead of
assigning unverified rounding or special-value semantics. The modeled
commit clamps negative values and writes BF16 results while preserving
the initialized output tail. No expected-output vector is supplied to
the device execution logic; the harness compares the final DRAM readback
against separate fixture words.

Eight positive cases combine two numerical fixtures with queue tails
0, 1, 62 and 63. Three modified configurations (wrong data route, plain
conversion instead of ReLU, and unsupported fetch width) are rejected.
Reference results, task digest and exact command traces are in
`tests/reference/rngd-activation-vm.json`.

Both fixture vectors are also checked on hardware. In addition to the
initial fixture, `rngd-boot ... relu-probe alternate` supplies
`[16, -8, 4, -2, 1, -0.25, 0.125, 32]` and obtains BF16 words
`[0x4180, 0, 0x4080, 0, 0x3f80, 0, 0x3e00, 0x4200]`, with the trailing
16 bytes unchanged. Thus model and native task agree on these fixtures.

This ARM virtual-machine/device-model activation test also runs inside
Linux/QEMU using the numerical runner described below. It is not a
cycle-accurate NPU emulator or a replacement for integrating PolyASM
selection and execution through the
workspace's `Machine`/`Emitter`/`Environment` interfaces. Those interfaces
require record selection and environment behavior beyond the raw task
API currently provided by this crate.

## Native integer vector add and multiply

Pattern-guided inspection of the third shipped task, cluster 0, identifies
a complete main-map candidate at offset `0x14f98`. It has main data-path
byte 10, vector route word `0x1005` (VE output from VAU, arithmetic input
from the data path), route byte `+4 = 255`, and inactive reduce word
`0x50000`. The arithmetic block differs from its defaults at `+0xa0`
(`0x30500`), `+0xd8` (`0xf0000102`) and `+0xe0` (`0x2000`). These agree
with the independently recovered fixed-point multiply destination, mode,
predicate and immediate slots. Native experiments below establish that
these fields implement integer multiplication in the reconstructed path;
the byte-pattern discovery alone was not treated as execution proof.

The generator's `--integer-mul 2` uses these fields with immediate 2,
the verified 32-byte fetch/commit geometry, full SFR map and EXEC mask
`0x2b`. `--integer-add 2` changes the fixed-point route to `0x10005`,
uses operation slot `+0xa8` with word `0xf0000101`, and immediate slot
`+0xb0`. Both require the full map and a signed 32-bit immediate.

Native input is `[-7, -1, 0, 1, 2, 3, 16, 127]`. Multiplication yields
`[-14, -2, 0, 2, 4, 6, 32, 254]`; addition yields
`[-5, 1, 2, 3, 4, 5, 18, 129]`. Both tasks complete WAIT_TU and match
all 32 readback bytes on npu2. These initial fixtures establish non-overflowing results. The boundary
fixtures below additionally establish wrapping arithmetic for these modes;
saturation, other modes and every immediate value are not established.

Boundary checks use the same emitted tasks with input
`[-2147483648, -2147483647, -1073741825, -1073741824,
1073741823, 1073741824, 2147483646, 2147483647]`. Native outputs are:

| Operation | Eight signed output values |
| --- | --- |
| Add 2 | `[-2147483646, -2147483645, -1073741823, -1073741822, 1073741825, 1073741826, -2147483648, -2147483647]` |
| Multiply 2 | `[0, 2, 2147483646, -2147483648, 2147483646, -2147483648, -4, -2]` |
| Multiply 2, then add 2 | `[2, 4, -2147483648, -2147483646, -2147483648, -2147483646, -2, 0]` |

These results match 32-bit modular arithmetic, including overflow in the
multiply stage followed by addition. The probe computes its expected bytes
with Rust's `wrapping_mul` and `wrapping_add`; only the checker uses host
arithmetic. Device output still comes from the direct task and DMA readback.
All three return status zero and pass the complete 32-byte comparison on
npu2. Append `overflow` to `add-probe`, `mul-probe` or `affine-probe` to
reproduce these boundary checks. The bounded VM implements modular
arithmetic and retains the same recorded outputs as independent fixtures.

`arithmetic::configuration_8` composes the existing typed route, mode and
predicate encoders to generate this 1320-byte configuration.
`task::integer_scalar_8` emits a 2816-byte ARM task, with the source
configuration at 1024 and the output-initialization descriptor at 2560.
Relative to the copy task, seven instruction words change: stack reserve
and restore, configuration copy count, cache-clean count, LOAD_SFR length,
third descriptor ADR, and EXEC subunit mask. Both Rust-generated tasks
match their independent assembly references byte for byte.

The packed cluster selections choose **input sources**, despite the recovered
enum names beginning with `To`. This is distinguishable only when operations
are composed. With both add and multiply enabled at immediate 2, route
`0x30105` produces `(x + 2) * 2`, whereas `0x10503` produces `x * 2 + 2`.
The former selects cluster I/O for add, add for multiply, and multiply for
cluster output. The latter selects multiply for add, cluster I/O for multiply,
and add for cluster output. For the same input above, the respective native
outputs are `[-10, 2, 4, 6, 8, 10, 36, 258]` and
`[-12, 0, 2, 4, 6, 8, 34, 256]`. Both complete with status zero; the first
correctly fails the affine output checker. This order-sensitive fixture
establishes direction independently of enum naming. Single-operation routes
alone cannot distinguish the directions.

`IntegerScalar::Affine { multiplier, bias }` emits the multiply-then-add
route. Both operation words have the same predicates as the independently
verified primitive operations. There is one EXEC and one WAIT_TU; the
intermediate value is carried inside the arithmetic cluster. The independent
assembly generator accepts both `--integer-mul 2 --integer-add 2`, and its
2816-byte output matches the Rust emitter exactly. `affine-probe` runs the
Rust-generated result on npu2 and verifies all eight signed outputs.

The bounded device model in `verify-rngd-activation-vm.py` accepts
`--kind add`, `mul` or `affine`. It executes the emitted ARM task with
Unicorn and processes the actual DMA descriptors, SFR load and EXEC word.
Its integer evaluator traverses the packed source selections and applies
the immediate values from the loaded SFR image. It rejects unsupported
operation words, predicates, routes and reserved fields;
ARM code cannot write numerical output directly. Two hardware-matched fixtures at four queue tail positions
pass for each primitive and for affine. A ninth affine case reverses the
route and verifies the hardware-observed `(x + 2) * 2` output. Each integer
run also rejects five deliberately corrupted configuration variants.
These results are recorded in `rngd-integer-{add,mul,affine}-vm.json`;
`rngd-integer-affine-task.json` records the separate twelve command/status
checks. The device model is a bounded functional model, not independent
hardware evidence or a general model-inference implementation.

`validate-npu-vm.py --kernel KERNEL --numerical-python PYTHON` packages
this numerical verifier, the selected Python/Unicorn installation and the
Rust emitter's ten task binaries (including two PolyASM-generated pipelines and the dense/MLP tasks) in the Linux/QEMU initramfs. Generation
uses `rngd-emit` from the current worktree; no cached vendor task or compiler
output is substituted. Inside the guest, the 35 Rust test harnesses run
first, followed by all eight ARM/device-model runs. The all-tests marker is
emitted only after both suites succeed. The verified result is 119 Rust
tests, 81 positive numerical cases, 50 invalid-configuration rejections
and fourteen pipeline failure-path cases,
with both `POLYTIME_NPU_VM_NUMERICAL_TASKS_PASSED` and
`POLYTIME_NPU_VM_ALL_TESTS_PASSED` present. Unicorn's translation cache is
limited to 8 MiB per instance because only the short task control routine
is translated; its default allocation exhausted the 1 GiB guest. The
physical NPU is not passed through to the guest: numerical semantics come
from the bounded model, cross-checked against the native fixtures above.

### PolyASM integer record lowering

`machine::NpuMachine` implements `Machine`, `Emitter` and `Environment`
behind the `polyasm` feature. `XLoad32LeO32`, `Xmul32S32`, `Xadd32U32`,
`XStore32LeO32` and `Ret` are selected into checked scalar expressions.
Whole-record lowering requires eight contiguous lanes per layer with the
same scalar arithmetic, immutable address arguments and explicit bound
input/output/scratch windows. Each subsequent layer must read the preceding
scratch output. Unknown instructions, register returns, overlapping bindings,
incomplete lanes, stale dependencies, out-of-window loads and address-register
clobbers are rejected. Up to sixteen sequential layers are emitted without
host arithmetic. `Machine::region` requires `answers = Some(0)`; the typed
emitter road uses the same memory-only kernel contract. All required typed
methods forward to the same selector, so unsupported rows cannot silently
succeed on a different emission road.

The environment stages address arguments but does not run a task through
`enter`; a device launch with the bound DRAM windows is required. Capabilities
identify ARM64 control code and 32-bit guest tensor addresses, and advertise
no host linear-memory window or floating/vector register bank. This is an
emission backend for the stated subset, not an unrestricted PolyASM runner.

`rngd-polyasm 3` emits three affine layers through typed PolyASM directives.
Its bytes match `rngd-emit pipeline ... 3` exactly. The resulting artifact was
submitted with `rngd-boot ... pipeline-task-probe FILE` on npu2 and returned
`[-42, 6, 14, 22, 30, 38, 142, 1030]`. Both two- and three-layer PolyASM
artifacts also run in the Linux/QEMU numerical suite. `polyasm_machine` tests
compare typed and record-selection roads and reject invalid semantics before
writing output code. A no-std `polyasm` build for wasm32 also succeeds.

### Sequential layers with device-resident intermediates

`pipeline::integer_8` links any nonempty sequence of the supported integer
layer configurations into one firmware task. Each layer retains the verified
2816-byte position-independent body, inline descriptors and full SFR image.
The first reads the input window, intermediate layers read and write the
scratch window, and the last writes the output window. All windows are
caller-owned, 32-byte aligned and distinct at the pipeline boundary. A
middle layer uses scratch in place; its input DMA completes before the
arithmetic operation and its output DMA completes before the next layer.
No host callback, CPU tensor calculation or return to firmware occurs
between successful layers.

At each nonfinal layer, the original exit instruction at `+0x1e0` becomes
`cbnz x0, +8`; `+0x1e4` branches to the next 2816-byte block; `+0x1e8`
retains `br x9` to firmware's exit routine. The task has already restored
SP and set x9 on either path. Thus status zero continues, while busy,
invalid-stack or timeout statuses return immediately. The final layer
retains the original exit sequence. These patches occupy existing padding
and do not move any descriptor or PC-relative reference. Total code size
is checked before output is written; invalid or overlapping boundary
windows and empty layer lists are rejected.

For native input `[-7, -1, 0, 1, 2, 3, 16, 127]`, two affine layers
(each `2x + 2`) produce `[-22, 2, 6, 10, 14, 18, 70, 514]`. Three produce
`[-42, 6, 14, 22, 30, 38, 142, 1030]`. Both complete with status zero on
npu2 and match all 32 output bytes. The three-layer case also establishes
the middle layer's in-place scratch transfer. The PE sees one launch
request and one completion response for either pipeline.

```sh
./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin pipeline-probe 2
./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin pipeline-probe 3
cargo run --locked -q -p polytime-machine-npu --features std \
  --example rngd-emit -- pipeline c010300000 c010400000 3 > /tmp/rngd-pipeline.bin
python3 hack/polytime/furiosa-npu/verify-rngd-activation-vm.py \
  --kind pipeline --task /tmp/rngd-pipeline.bin
```

The bounded VM executes both pipelines at four queue-tail positions. It
consumes 18 or 27 actual TUC commands and validates the final output against
the native fixture. It also starts with a busy queue and withholds completion
after each nonfinal layer. Fault tests shorten only the polling counter to
32 iterations; the emitted conditional branches, status handling and stack
restoration remain unchanged. They verify the exact number of published
layers, status 1 or 2, restored SP and untouched final output. Five invalid
SFR variants per pipeline are rejected separately. These cases run inside
the Linux/QEMU numerical suite; references are
`tests/reference/rngd-pipeline2-vm.json` and `rngd-pipeline3-vm.json`.
This is sequential execution of the supported eight-element integer layers.
The `polyasm` feature now provides record selection for this integer subset.
Richer tensor shapes, branching model graphs and additional numerical
operators remain separate implementation work.

The integrated `add-probe` and `mul-probe` paths use these Rust emitters,
and both reproduce the native results. The command verifier checks twelve
queue/status cases per task, including the full configuration copied to
the expanded stack and its LOAD_SFR argument. It does not emulate vector
arithmetic. Results are in `rngd-integer-add-task.json` and
`rngd-integer-mul-task.json` under `tests/reference/`.

```sh
./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin add-probe
./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin mul-probe
./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin affine-probe
```

The checked-in emitter example makes the task reproducible without hardware
or an assembler. The numerical VM validator requires Python with Unicorn:

```sh
cargo run --locked -q -p polytime-machine-npu --features std \
  --example rngd-emit -- affine c010300000 c010400000 > /tmp/rngd-affine.bin
python3 hack/polytime/furiosa-npu/verify-rngd-activation-vm.py \
  --kind affine --task /tmp/rngd-affine.bin
```

These operations extend native numerical coverage beyond the commit
activation. Fixed-shape dense/ReLU composition and QEMU model inference are
established separately in the native BF16 inference section; arbitrary graph
lowering remains outside the implemented subset.

## Runtime queue initialization versus hardware setup

The embedded `03e7a3a1f2d70988-tuc.o` object has SHA-256
`f158fbbd7df7e197ed6e5d72ff5229e7cbded488616fd16497c68af67db42e2b`.
Its `tuc_init` at text offset `0xe40` reads software state at `0xff128`.
For zero state, it reads TUC head/tail at `0xc000020/28`, initializes
software queue records at `0xfc880`, caches the queue positions, and
computes runtime addressing metadata. Both branches install the interrupt
handler pointer at `0xffff8` and clear software state at `0xffee0`.
The function does not write SFR, TUC queue or clock MMIO registers.

`verify-rngd-tuc-init.py` executes the complete function for zero/nonzero
initial state and three head/tail combinations. It applies the object's
four ADRP/ADD relocations for the handler; no helper is substituted. Hooks constrain every data read/write, verify the two MMIO
reads only on the zero-state branch, and reject any MMIO write. All six
cases pass; initial queue records, cached positions, handler relocation
and restored SP are checked. Results are in
`tests/reference/rngd-tuc-init.json`.

This excludes an omitted hardware-enable write inside this specific
runtime function as an explanation for the direct candidate's stall.
It does not exclude missing setup elsewhere in firmware or generated
tasks, and does not establish TU readiness or inference.


### Complete pinned TUC serializer inventory and packed operands

`instruction::Instruction` directly encodes all 21 variants in the pinned
serializer's dispatch table, plus the separately recovered runtime `DMA_W`.
This is completeness **for that software table**, not proof that it enumerates
all RNGD hardware commands or that every listed variant is usable on RNGD.
In particular, the isolated Add/AddImmediate schedules described below did
not complete successfully. They must not be selected by inference lowering.

`verify-rngd-instruction-set.py` checks the driver's SHA-256, loads only the
field-packing branches and their dispatch table, and substitutes the hardware
register-count getter with 64. Allocation and compiler output helpers are
excluded. It checks every internal variant with the zero operand, 56 one-hot
operand bits, and 64 deterministic mixed operands: 2,541 cases. The checked
Rust encoders also reject oversized fields rather than reproducing the
original serializer's silent truncation.

All words below are numeric `u32` values stored little-endian. `r0..r3` are
six-bit TUC register indices at bits 19, 13, 7, and 1, respectively. Register
contents are separate 64-bit operand data, not part of the instruction word.
The examples are encoding examples; execution preconditions and supported
native schedules remain those documented in the individual sections.

| Instruction | Opcode | Operand fields / example | Expected encoded word |
| --- | ---: | --- | --- |
| `Nop` | 0 | none | `0x00000000` |
| `ImmToSfr` | 1 | register 1; immediate 42 | `0x0208002a` |
| `SetSfrFromRegister` | 2 | registers [1,2] | `0x04084000` |
| `LoadSfrFromMemory` | 4 | register 1 | `0x08080000` |
| `LoadSfr` | 5 | registers [1,2] | `0x0a084000` |
| `Stall` | 7 | register 1 | `0x0e080000` |
| `ParallelMemSet` | 8 | registers [1,2,3] | `0x10084180` |
| `ParallelCopy` | 10 | registers [1,2] | `0x14084000` |
| `LoadTable` | 11 | registers [1,2] | `0x16084000` |
| `LoadRegisterFile` | 12 | registers [1,2,3,4] | `0x18084188` |
| `LoadVectorRegisterFile` | 13 | registers [1,2,3,4] | `0x1a084188` |
| `Execute` | 16 | context false, main 0, units 0x27 | `0x20000027` |
| `Wait` | 17 | context false, selector 1, ID 0 | `0x22010000` |
| `Interrupt` | 18 | none | `0x24000000` |
| `DmaWide` | 22 | registers [1,2,3,4] | `0x2c084188` |
| `Profile` | 24 | register 1 | `0x30080000` |
| `ProfileImmediate` | 25 | kind 1, ID 42 | `0x3201002a` |
| `ProfileFlush` | 26 | none | `0x34000000` |
| `SetProfileId` | 27 | none | `0x36000000` |
| `SetProfileIdImmediate` | 28 | kind 1, context false, ID 42 | `0x3802002a` |
| `Add` | 32 | registers [1,2,3] | `0x40084180` |
| `AddImmediate` | 33 | registers [1,2], immediate 42 | `0x4208402a` |

`Execute` and `Wait` use bit 24 for context, bits 16–23 for the main/selector,
and bits 0–15 for units/ID. `ImmToSfr` has a 19-bit immediate;
`AddImmediate` has a 13-bit immediate. Profile-immediate kind is nine bits;
set-profile-immediate kind is eight bits above the context bit.

To reproduce the isolated serializer checks:

```sh
python hack/polytime/furiosa-npu/verify-rngd-instruction-set.py "$RNGD_DRIVER"
cargo test --locked -p polytime-machine-npu --no-default-features --test instruction_set --test operand_encoding
```

The native control fixture reads back all 64 TUC operand registers. NOP plus
Stall(register 0 = 2) completed and preserved the initialized values.
Four Add and five AddImmediate fixtures returned a launch failure; the
ParallelMemSet candidate did not return a matching IPC completion. These
observations do not establish arithmetic semantics, a memset address unit,
or command availability on this generation. The device returned to idle and
the existing 14 compute cases passed afterward. The full inputs and outputs
are in `tests/reference/rngd-control-native.json`; reproduce with
`build-rngd-control-fixtures.py OUTPUT_DIRECTORY` and
`rngd-instruction-probe 2 BOOT FIRMWARE OUTPUT_DIRECTORY` on the reserved chip.
Do not use those failed fixtures as supported application examples.

`inspect-rngd-field-catalog.py` finds string references in the configuration
implementation's `0x6c70000..0x6cc0000` code region and assigns them to ELF
unwind function ranges. Its catalog contains 103 formatter functions and
598 name references, including nested records. This bounded region is not
an enumeration of every hardware function in the binary.

`inspect-rngd-packed-fields.py` executes 28 selected packed-record Debug
formatters in Unicorn. Rust formatting calls are intercepted to capture the
field name, vtable size, and value bytes, without executing formatting
internals or the vendor compilation pipeline. Three reference-wrapper
formatters (`0x6c794b0`, `0x6c87b30`, `0x6ca4550`) receive a pointer to a pointer;
the remaining selected packed records receive their bytes directly. Each
record is checked with zero, 64 single-bit inputs, and 64 deterministic mixed
inputs. All 28 completed, and all 1,792 mixed-input results match the recovered
bit mappings. This proves extraction/encoding equivalence, not hardware
execution semantics.

```sh
python hack/polytime/furiosa-npu/inspect-rngd-field-catalog.py "$RNGD_DRIVER" > field-catalog.json
python hack/polytime/furiosa-npu/inspect-rngd-packed-fields.py "$RNGD_DRIVER" field-catalog.json > packed-fields.json
```

`operand` provides all 28 raw record encoders, with 156 named, range-checked
fields. Reserved fields and uncovered bits are zero. Fields deliberately use
unsigned raw values; semantic constraints, signed interpretations, address
units and supported enumeration values require the surrounding unit's
contract. The table records each field as `name@lsb:width` within one
little-endian 64-bit word:

| Record | Formatter address | Fields |
| --- | --- | --- |
| `RegisterFileWriteMode` | `0x6c791d0` | `branch_write_mode@0:1`, `branch_write_base@16:16`, `branch_write_limit@32:16`, `write_cmp_op@48:2`, `write_execution_id@56:4`, `write_execution_id_mask@60:4` |
| `FxpFpConvert` | `0x6c794b0` | `enable@0:1`, `integer_width@1:5` |
| `ReduceLayerMode` | `0x6c7a320` | `data_path@0:1`, `num_rows@2:2`, `depth@4:2`, `accumulation_mode@8:3`, `acc_indexer_proceed@12:1`, `fxp_shift_rounding_mode@14:2`, `row0_op_mode@16:3`, `row1_op_mode@20:3`, `accumulation_limit@24:16`, `acc_indexer_base@40:8` |
| `ParallelMemSetArg1` | `0x6c7d810` | `immediate_value@0:32`, `dim1_size_log@32:8` |
| `ParallelCopyArg1` | `0x6c7d8f0` | `destination_address@0:32`, `slice_size_log@32:8`, `dim1_size_log@40:8`, `words_per_packet@48:8` |
| `LoadTableArg0` | `0x6c7da00` | `fetch_base@0:24`, `fetch_limit@24:24`, `table_lookup_width@48:4`, `table_banks@52:12` |
| `LoadTableArg1` | `0x6c7db20` | `commit_base@0:24`, `topology@24:8`, `slice_dim@32:8`, `dim0_size@40:8`, `dim1_size@48:8`, `words_per_packet@56:8` |
| `ParallelMemSetArg2` | `0x6c7dc60` | `limit1@0:16`, `stride1@16:16` |
| `ParallelCopyArg0` | `0x6c7dd30` | `source_address_begin@0:32`, `source_address_end@32:32` |
| `LoadRegisterFileArg0` | `0x6c7de00` | `fetch_base@0:24`, `fetch_size@24:8`, `rx_flit_count@32:16`, `type_conversion@48:4`, `register_file_write_mode@52:2`, `fetch_sequencer_mode@54:1`, `write_mac_row_interleaving@55:1`, `zeropoint@56:8` |
| `LoadRegisterFileArg3` | `0x6c7dfc0` | `limit1@0:8`, `limit2@8:8`, `limit3@16:8`, `limit4@24:8`, `stride1@32:8`, `stride2@40:8`, `stride3@48:8`, `stride4@56:8` |
| `LoadVectorRegisterFileArg0` | `0x6c7e150` | `fetch_base@0:24`, `fetch_size@24:8`, `rx_flit_count@32:16`, `type_conversion@48:4`, `fetch_sequencer_mode@54:1` |
| `LoadVectorRegisterFileArg1` | `0x6c7e300` | `topology@0:8`, `slice_dim@8:8`, `dim0_size@16:8`, `dim1_size@24:8`, `words_per_packet@32:16`, `register_file_write_skip_flit_count@48:16` |
| `LoadRegisterFileArg1` | `0x6c7e450` | `topology@0:8`, `slice_dim@8:8`, `dim0_size@16:8`, `dim1_size@24:8`, `flits_per_packet@32:8`, `dim0_chunk_size@40:8`, `register_file_write_skip_flit_count@48:10`, `interleaving_flit_count_high@58:6` |
| `LoadRegisterFileArg2` | `0x6c7e600` | `register_file_write_row_base@0:12`, `register_file_write_row_count@16:12`, `register_file_write_mac_rows@28:4`, `register_file_write_flits_per_period@32:12`, `register_file_write_valid_flits_per_period@48:12`, `interleaving_flit_count_low@60:4` |
| `LoadVectorRegisterFileArg2` | `0x6c7e780` | `register_file_write_row_base@0:16`, `register_file_write_row_count@16:16`, `register_file_write_row_stride@32:8` |
| `LoadVectorRegisterFileArg3` | `0x6c7e880` | `limit1@0:8`, `limit2@8:8`, `limit3@16:8`, `limit4@24:8`, `stride1@32:8`, `stride2@40:8`, `stride3@48:8`, `stride4@56:8` |
| `LoadSfrArg0` | `0x6c7eab0` | `fetch_base@0:24`, `fetch_limit@24:24`, `sfr_address@48:16` |
| `LoadSfrArg1` | `0x6c7eb90` | `topology@0:8`, `slice_log_size@8:8`, `dim0_log_size@16:8`, `dim1_log_size@24:8`, `data_offset@32:8`, `size@40:16`, `words_per_packet@56:8` |
| `ParallelMemSetArg0` | `0x6c7ed90` | `source_address_begin@0:32`, `source_address_end@32:32` |
| `LoadSfrFromMemoryArg` | `0x6c7ef60` | `address@0:24`, `size@24:8`, `sfr_address@32:32` |
| `CastCompactionMode` | `0x6c87b30` | `mode@0:3`, `count@4:4` |
| `VectorUnitOpMode` | `0x6c8af50` | `op_mode@0:4`, `arg_mode@4:4`, `reg0_cmp_op@8:2`, `reg1_cmp_op@10:2`, `reg2_cmp_op@12:2`, `rhs_or_rf_cmp_op@16:2`, `acc_cmp_op@18:2`, `reg0_execution_id@24:4`, `reg0_execution_id_mask@28:4`, `reg1_execution_id@32:4`, `reg1_execution_id_mask@36:4`, `reg2_execution_id@40:4`, `reg2_execution_id_mask@44:4`, `rhs_or_rf_execution_id@48:4`, `rhs_or_rf_execution_id_mask@52:4`, `acc_execution_id@56:4`, `acc_execution_id_mask@60:4` |
| `MainFetchLastDimInfo` | `0x6c92d20` | `last_dim_pad_value@0:32`, `last_dim@32:3`, `pad_order@35:1`, `last_dim_rightmost_valid_count_dim@36:4`, `last_dim_left_pad_size@40:7`, `type_conversion@48:4`, `last_dim_left_pad_mode@54:1`, `zero_point_dims@56:8` |
| `MainFetchModeIndirectTableInfo` | `0x6c93300` | `fetch_mode@0:2`, `num_zero_points@4:2`, `zero_point0@8:8`, `zero_point1@16:8`, `indirect_pointers_table_entry_size@24:3`, `tables@28:4`, `indirect_pointer_table_base@32:22`, `indirect_access_dim@56:3`, `table_base_mode@59:1`, `indirect_table_pointer_size@60:2`, `zero_point_tail_mode@63:1` |
| `DotProductEngineAccInfo` | `0x6ca4550` | `acc_limit@0:16`, `acc_cols@16:6`, `acc_reset@24:1`, `acc_major@28:1` |
| `RegisterFileInterleaving` | `0x6ca5560` | `write_interleaving_flit_count@0:10` |
| `RegisterFileFetch` | `0x6ca5830` | `write_mode@0:2`, `write_mac_rows@2:4`, `write_skip_flit_count@6:10`, `write_row_base@16:11`, `write_mac_row_interleaving@27:1`, `write_row_count@28:12`, `write_flits_per_period@40:12`, `write_valid_flits_per_period@52:12` |

For example, the verified BF16 dot schedule's TRF words can be constructed as:

```rust
use polytime_machine_npu::arch::furiosa::rngd::operand::{LoadRegisterFileArg0, LoadRegisterFileArg2};
let fetch = LoadRegisterFileArg0 { fetch_base: 0x20, fetch_size: 32, ..Default::default() }.encode()?;
assert_eq!(u64::from_le_bytes(fetch), 0x20000020);
let rows = LoadRegisterFileArg2 { register_file_write_row_count: 2, register_file_write_mac_rows: 8, register_file_write_flits_per_period: 1, register_file_write_valid_flits_per_period: 1, ..Default::default() }.encode()?;
assert_eq!(u64::from_le_bytes(rows), 0x1000180020000);
# Ok::<(), polytime_machine_npu::Error>(())
```

This example supplies operand data for the established `dot::task` schedule;
it does not imply that arbitrary combinations of the raw fields are legal.


### Whole-task acceptance boundary

The required acceptance unit includes the complete instruction/hardware scope,
training, inference, FFT, sparse operations, nonlinear operations, the current
popular Ollama model universe, and a matched published model-performance
comparison. No individual numerical result, known-opcode table, or successful
model can certify this unit on its own.

`validate-rngd-end-to-end.py` defines one final acceptance verdict and records
missing coverage as failure. Its recorded complete invocation fails, with
6/250 functional cases passing. Full catalog execution, the complete hardware
instruction universe and a matched four-card serving benchmark remain open
requirements. `rngd-model-fixtures.json` contains the pinned Qwen3-0.6B
fixture; the whole run also includes five separately generated synthetic
decoder fixtures. `rngd-acceptance-requirements.json` preserves the full
hardware scope.

The [Ollama catalog](https://ollama.com/search?o=popular) snapshot contains
240 model entries across 12 popular-sort pages. Pagination requires the
`HX-Request: true` header; ordinary full-page requests ignore the requested
page. `ollama-catalog.json` records request headers, URLs, response hashes,
the ordered model names and exhausted pagination. This catalog includes
embedding, multimodal and non-dense model families as well as text decoders.
It is an execution inventory, not a record of supported or passing models.

The [published Furiosa Qwen3 benchmark](https://furiosa.ai/blog/rngd-rtx-pro-6000-real-world-efficiency-benchmark-qwen3)
uses Qwen3-32B on four RNGD cards and reports approximately 1,500 aggregate
output tokens/s at batch 64 and 1,100 at batch 32 with its March 2026 SDK.
The direct backend's one-chip Qwen3-0.6B correctness run has different weights,
size, schedule and concurrency. Its timing is not a reproduction of that
published result.

The decoder source now accepts indexed BF16 safetensors shards and untied
`lm_head.weight`. Elementwise graphs are bounded to 8,192-value sections;
normalization and rotary graphs are separated by normalization group/head.
Attention uses DPE matrix contractions for query/key scores and weighted values,
with native FP softmax between the contractions. Prompt IDs can be supplied as a
comma-separated sequence; prefill updates every layer's KV cache before decoding.
The total prompt/generated sequence is bounded to 1,024 tokens. No tokenizer
or chat template is inferred from token IDs. The shape ceiling allows dense Qwen3 configurations with hidden width at most
5,120 and intermediate width at most 32,768. The complete execution receipt
records the pinned pretrained decoder and small synthetic fixtures with
multi-token prompts, indexed shards and untied heads. These receipts establish
their recorded shapes and configurations; larger model dimensions retain
separate execution requirements.
The CPU comparison script can accept a manifest pinning every checkpoint
shard and metadata file; without it, the original Qwen3-0.6B weight hash remains
mandatory. Neither general checkpoint loading nor CPU reference support
establishes a native architecture implementation.


### Dense-decoder coverage in the whole-task execution

The shared decoder source includes Qwen2, Llama and Mistral family selection,
optional projection-bias application on the NPU, conditional Qwen3 Q/K
normalization, Mistral sliding-window cache selection, and default, linear and
Llama-3 rotary constants. Other rotary algorithms and MoE families are rejected.
The graph arrangement follows the official
[Qwen2](https://github.com/huggingface/transformers/blob/v4.57.1/src/transformers/models/qwen2/modeling_qwen2.py)
and [Llama](https://github.com/huggingface/transformers/blob/v4.57.1/src/transformers/models/llama/modeling_llama.py)
implementations; the frequency interpolation is described by the official
[rotary parameter implementation](https://github.com/huggingface/transformers/blob/v4.57.1/src/transformers/modeling_rope_utils.py).
The whole execution records passing full-logit comparisons for synthetic
Qwen3, Qwen2, Llama and Granite. Mistral native generation completes, with
reference initialization failing on an optional tokenizer dependency.
The source correction selects the generated WordLevel tokenizer directly;
it carries no replacement execution receipt. Those bounded model receipts
leave general GGUF loading, arbitrary checkpoints, full-catalog compatibility
and published-performance reproduction as separate requirements.


### Connected synthetic model: native and ARM64 VM evidence

`examples/rngd-virtual-model.rs` implements a deterministic signal classifier.
A BF16 8-by-16 DPE projection feeds an eight-point complex FFT and inverse FFT.
The graph applies square root, logarithm, tanh, GELU, Mish, SiLU, sine, cosine,
exponential and fused multiply-add, then trains a four-output CSR head for two
SGD steps with learning rate 0.125. Its final output consists of four logits,
four softmax probabilities, eight updated weights and one mean-squared loss.
The host transfers projection values to the next graph without computing the
model's forward arithmetic. Rust emits ARM/TUC bytes directly.

`hack/polytime/furiosa-npu/validate-rngd-virtual-model.py` executes this connected
model on RNGD and in the ARM64 emulator and compares all 17 final outputs against
an independent double-precision implementation. The graph contains 2,171
operations. Both executions have maximum absolute error
`2.7822369352836773e-08`. Native elapsed time is 9,535 microseconds for this
synthetic workload. The executable SHA-256 is
`ea300c54c97661d8e8959e79af27c161d0c3ab7cc8eba9ac0b3a934ba4d376b0`.
The exact model, reference values and observed outputs are preserved in
`tests/reference/rngd-virtual-model.json`.

This evidence establishes the connected classifier's numerical behavior.
Complete hardware ISA coverage, all catalog architectures and a matched
published LLM performance result remain separate acceptance requirements.
The ARM64 emulator result describes its modeled hardware path; the Linux guest
suite's earlier record describes a different execution environment and revision.
The whole-task runner excludes standalone component suites and opcode probes.


### Synthetic dense-decoder checkpoint preparation

`hack/polytime/furiosa-npu/create-rngd-synthetic-checkpoints.py` prepares five
seeded BF16 checkpoints using the Qwen3, Qwen2, Llama, Mistral and Granite model classes.
Each has two layers, hidden width 32, intermediate width 64, two query heads,
one KV head and a 64-token vocabulary. Qwen3 uses tied embeddings and explicit
head width 16. Llama uses Llama-3 rotary scaling; Mistral uses a four-token
sliding window. Five prompt tokens followed by three generated tokens exercise
prefill, decoding and the window boundary. Saving with 10 KB shard limits
produces indexed safetensors inputs for the multi-shard loader.

The generator records seeds, library versions and hashes for every generated
checkpoint and tokenizer file. Its manifest identifies each fixture as a
synthetic model. It performs input preparation only. The whole-task acceptance
runner accepts these inputs through `--synthetic-models`; each model executes
the native decoder followed by independent full-logit comparison. The complete
catalog, full hardware coverage and published performance requirements retain
their original scope. Synthetic model timings describe their reduced shapes.

These fixture-generation and runner changes await whole-task execution. The
recorded signal-classifier result and earlier pretrained Qwen3 result establish
their respective workloads; each checkpoint family receives execution evidence
when the whole-task runner produces its native and reference receipts.


### Dense-decoder BF16 boundaries and DPE attention

The decoder implements query/key and probability/value contractions with
`Session::matvec_large`. Cached keys form matrix rows; cached values are
transposed by copying BF16 words. This routes both contractions through DPE
instead of issuing a scalar graph for each key and output column.

RMS normalization converts its normalized values to BF16 before multiplying
learned BF16 weights. Attention converts matrix scores, scaled scores and
softmax probabilities at their BF16 boundaries. Rotary coefficients are
configuration/position constants; the device converts them and separately
rounds both products and their sum. The ordering follows the eager BF16
reference implementation cited above. These source changes await execution
through the whole-task acceptance entry point.


The prepared dense fixtures use PyTorch 2.13.0 and Transformers 5.17.0. Each
checkpoint has six BF16 shards. Configurations, dependency versions, seeds and
file hashes are recorded in `tests/reference/rngd-synthetic-checkpoints.json`.
The loader accepts both top-level `rope_theta`/`rope_scaling` and the newer
`rope_parameters` representation. CPU checkpoint preparation and reference
comparison set `TORCH_DEVICE_BACKEND_AUTOLOAD=0` before importing PyTorch.

### Canonical TUC word decoding

`Instruction::decode([u8; 4])` recovers every variant supported by the pinned
serializer encoder, including DMA_W. It derives operands from the documented
bit ranges, then re-encodes the instruction to enforce zero reserved bits.
Unknown opcodes and noncanonical words return errors. For example,
`Instruction::decode([0, 0, 0, 0])` produces `Instruction::Nop`.
The decoder supplies word-level inspection; device execution retains the
schedule and operand-data requirements documented for each instruction.
This decoder source awaits whole-task execution.


### Whole opcode-space semantic contract

`tests/reference/rngd-instruction-semantics.json` accounts for all 128 values
in the seven-bit TUC opcode field. Its 22 encoder entries include operand
contracts, call forms and concrete encoded examples. Public runtime constants
also identify DMA (19) and WAIT_INTERRUPT (21). Every value carries the four
hardware-probed command words of the complete opcode-field sweep, its observed
bounded queue result and a universal call through `opcode::command_word`, so
each row states a byte-level call form, the archived stimulus and its observed
queue result. Instruction data effects require independent witnesses.
Packed operand layouts carry formatter addresses and source-bit mappings for
all 28 recovered records.

`assemble-rngd-instruction-contract.py` constructs this ledger from existing
evidence without executing device code. Each semantic-completion field is a
separate execution obligation. The whole-task runner consumes the complete
ledger and produces one final verdict across instruction semantics, hardware
functions, model execution and published performance. Opcode-space accounting
establishes the inspection boundary; operation meanings and reserved values
require their corresponding architecture and execution evidence.

The whole-task entry point records each invocation in a locked, persistent
counter before starting execution. The configured target is one invocation;
its result remains recorded through errors and timeouts. This supports the
single-execution acceptance contract and prevents accidental repeated runs.


### Complete opcode-space hardware sweep

The embedded `tuc.h` union `tuc_command_t` closes the encodable command
universe. `option` occupies bit 0, four six-bit operand indices occupy bits 1,
7, 13 and 19, and `opcode` occupies bits 25 through 31. Seven opcode bits fix
the universe at 128 values, so one sweep across all 128 values covers the
opcode field. Operand combinations, firmware state and device effects remain
separate dimensions of the instruction contract.

`opcode::universe_probe` emits one AArch64 control task per probed word. The
task clears TUC general registers 0 through 3 so every operand index reads a
defined zero, rejects a queue that holds work, stores the probed word at
`TUC_COMMAND_QUEUE_ENTRY[tail]`, advances `TUC_COMMAND_QUEUE_TAIL`, and polls
`TUC_COMMAND_QUEUE_HEAD` for 4,194,304 iterations. Every task exits with
status zero and publishes a 32-byte DRAM record carrying the probed opcode,
the outcome, the unspent poll budget and the last head the task reads, so each
probe keeps the session available for the word after it. A word the controller
holds occupies the queue, and the driver reboots the chip before it publishes
the next word.

`examples/rngd-opcode-universe.rs` publishes each of the 128 values four
times: with operand indices `[0, 0, 0, 0]` and `[0, 1, 2, 3]`, each with the
option bit clear and set. One run on npu0 produces 512 records, keeps
`device_state` at 0 for the whole sweep, and reboots the chip 438 times
without a single failed reservation. `verify-rngd-opcode-universe.py` turns
the records into `tests/reference/rngd-opcode-universe.json`, which requires
all 512 probes and fails on any gap.

The 23 values the controller retires appear below. Cells list the four probed
words in order: zero operands with the option bit clear, `[0, 1, 2, 3]` with
the option bit clear, zero operands with the option bit set, and `[0, 1, 2,
3]` with the option bit set.

| Opcode | Pinned name | Zero / indexed / option / indexed+option |
| --- | --- | --- |
| 0 | `Nop` | retire, retire, retire, retire |
| 1 | `ImmToSfr` | retire, retire, retire, retire |
| 2 | `SetSfrFromRegister` | retire, retire, retire, retire |
| 3 | `unnamed` | retire, retire, retire, retire |
| 5 | `LoadSfr` | retire, pend, retire, pend |
| 6 | `unnamed` | retire, pend, retire, pend |
| 7 | `Stall` | retire, retire, retire, retire |
| 8 | `ParallelMemSet` | retire, retire, retire, retire |
| 9 | `unnamed` | retire, retire, retire, retire |
| 10 | `ParallelCopy` | retire, pend, retire, pend |
| 11 | `LoadTable` | retire, pend, retire, pend |
| 12 | `LoadRegisterFile` | retire, pend, retire, pend |
| 13 | `LoadVectorRegisterFile` | retire, pend, retire, pend |
| 16 | `Execute` | retire, pend, retire, retire |
| 17 | `Wait` | pend, retire, retire, retire |
| 18 | `Interrupt` | retire, retire, retire, retire |
| 19 | `TUC_COMMAND_DMA` | retire, fault, retire, fault |
| 20 | `unnamed` | retire, retire, retire, retire |
| 21 | `TUC_COMMAND_WAIT_INTERRUPT` | retire, retire, retire, retire |
| 22 | `DmaWide` | retire, fault, retire, fault |
| 24 | `Profile` | retire, retire, retire, retire |
| 25 | `ProfileImmediate` | retire, retire, retire, retire |
| 26 | `ProfileFlush` | retire, retire, retire, retire |

Values 4, 14, 15, 23 and 27 through 127 hold the queue for the whole poll
budget under all four probed words. The four values 3, 6, 9 and 20 retire
while the pinned serializer and the embedded header name neither of them, so
the hardware command set exceeds the pinned software inventory. The five
values 4, 27, 28, 32 and 33 carry pinned serializer names and hold the queue,
so their operand schedules supply their data effects.

Opcodes 19 and 22 fault the PE with operand indices `[0, 1, 2, 3]` and retire
with zero operands. Both encode DMA commands, so a nonzero operand index
selects a register whose cleared descriptor pointer drives the DMA engine into
its error path. That fault distinguishes decoded DMA commands from the values
that hold the queue.

### Indirect Tensor DMA index contract

The embedded `dma_desc_t` places the descriptor opcode in `metadata` bits
[1:0] with values 0 for TensorLoop, 1 for SourceIndirect and 2 for
DestinationIndirect. `indirect_access` bits [2:0] name the dimension and bit 8
selects the entry kind, with 0 for an indirect address and 1 for an indirect
list address. Thirty-two signed `indirect_indices` close the descriptor.

`tuc::IndirectDma` encodes those fields over the direct `TensorDma` layout, and
`task::dma_descriptor_task` wraps any 256-byte descriptor in the DMA_W and WAIT
schedule that `dma_copy_32` uses. `examples/rngd-indirect-dma.rs` uploads eight
32-byte source rows, each filled with its own row number, three index tables of
different widths, and a destination filled with `0xff`, then publishes seven
descriptors in one session.

Address entries follow an additive contract: iteration `i` of the indirect side
reaches `base + i * stride + indirect_indices[i]`, and the index counts bytes.
Indices `[96, 32, 224, 0, 160, 64, 192, 128]` over a 32-byte stride therefore
reach byte offsets `[96, 64, 288, 96, 288, 224, 384, 352]`.

With descriptor opcode 1 the destination rows carry source tags
`[3, 2, 0, 3, 0, 7, -1, -1]`, where `-1` marks a row whose 32 bytes differ and
which the index tables at offsets 256 through 448 supply. With descriptor
opcode 2 the destination rows carry `[255, 255, 1, 3, 255, 255, 255, 5]`,
where `255` marks a row the scatter leaves at its fill value and where
iteration 3 overwrites iteration 0 at byte offset 96. The example recomputes
all 256 destination bytes from the additive model and compares the whole
buffer, and both directions match byte for byte.

List entries keep the loop addresses in place for a table of signed word
offsets, a table of unsigned double-word offsets and a table of unsigned
double-word device addresses, each named by an index the descriptor carries.
All five list cases produce the identity copy `[0, 1, 2, 3, 4, 5, 6, 7]`, so a
further descriptor field enables the list path.

`verify-rngd-indirect-dma.py` pins the run as
`tests/reference/rngd-indirect-dma.json` and requires both address cases to
match the model. `tests/indirect_dma.rs` recomputes the model from the uploaded
source image and compares it against the pinned rows, so the host suite and the
QEMU guest suite both hold the contract.

### Catalog architecture map and checkpoint fixtures

The acceptance run requires an end-to-end native result for each of the 240
models the pinned Ollama catalog lists. `assemble-rngd-model-coverage.py` reads
the catalog and its registry manifests, groups every entry by the architecture
family its manifest declares, and names the transformers configuration class,
the transformers model type and the structural paths each family keeps. The
registry answers a `latest` manifest for 220 entries.
`resolve-ollama-unmanifested.py` lists the real tags the other 20 publish and
resolves 6 of them through their smallest weight-carrying tag, which names
`granite` for granite4.1 and granite4.1-guardian, `llama` for wizardlm,
`qwen35` for ornith-1.5, `qwen4exp` for qwen3.8-flash-next and
`nemotron_h_omni` for nemotron3. The other 14 publish a `cloud` tag alone, so
the map records their cloud availability. All 240 entries carry a row.

51 families cover the catalog. The largest eight appear below.

| Family | Models |
| --- | --- |
| `llama` | 89 |
| `qwen2` | 16 |
| `granite` | 10 |
| `bert` | 8 |
| `gemma3` | 7 |
| `phi3` | 7 |
| `mistral3` | 6 |
| `deepseek2` | 6 |

The 73 entries in `model.rs::ARCHITECTURES` classify model configuration
shapes. `decoder.rs` and `examples/rngd-qwen.rs` implement a direct host-side
decoder for selected shapes; the archived Qwen3-0.6B receipt claims one earlier
direct physical run and remains separate from this run's evidence. The requested
PolyASM `wasm-direct run --machine rngd`
whole-model route has 0 verified catalog models of 240. The separate
`POLYASM_WHOLE_MODEL_ARCHITECTURES` registry is empty, and all 51 catalog
families await that execution route. The separate
`POLYASM_VERIFIED_CATALOG_MODELS` registry also names zero models, so an
architecture alone cannot promote every checkpoint in its family. The table
below records numerical
behavior encoded by the direct decoder for selected architecture descriptions.

`create-rngd-catalog-fixtures.py` builds one reduced synthetic BF16 safetensors
checkpoint per catalog name. The fixture records architecture structure and
reduces hidden size to 32, layer count to 2 and vocabulary to 64. Each fixture
includes safetensors shards, a tokenizer, and a `checkpoint-manifest.json`
with SHA-256 values. These shape fixtures are separate from the published
complete checkpoints and the PolyASM VM result the final gate requires.

`tests/model_coverage.rs` checks 240 classification rows and 240 synthetic
fixture names against the catalog, while checking PolyASM readiness against
the separate Rust implementation registry. Current PolyASM readiness is
0 of 240.

### Direct decoder architecture descriptions and numerical behavior

`examples/rngd-qwen.rs` reads one published `config.json`, selects the entry of
`model::ARCHITECTURES` whose twelve axes match it, and answers with the exact
step a configuration waits on whenever the table carries an entry for every
other axis and leaves that one open. An offline `--check` over the 240 staged
catalog fixtures resolves 212 against the naming table and names an open step
for the other 28. The 212 resolved rows match naming descriptions; these rows
do not supply PolyASM VM execution receipts.

| Architecture description | Catalog families | Direct decoder behavior |
| --- | --- | --- |
| `llama-grouped-query` | `llama`, `exaone`, `solar`, `laguna`, `muse-glimmer` | Root mean square normalization with a learned weight ahead of each branch, one residual sum per branch, a sigmoid-linear gate times an up projection, half-split rotation over the whole head, a causal mask, and the inverse square root of the head width on every score. |
| `dynamic-ntk-grouped-query` | `llama` releases naming a dynamic scaling, `internlm2` | The llama contract with the rotary base raised by the ratio of the run length to the trained length, taken to the head-width exponent. |
| `qwen2-projection-bias` | `qwen2`, `qwen25vl` | The llama contract with a learned bias on the query, key and value projections. |
| `qwen3-query-key-norm` | `qwen3`, `qwen35`, `qwen3vl` | The llama contract with a per-head root mean square normalization on the query heads and the key heads ahead of the rotation. |
| `qwen3moe-query-key-norm-routing` | `qwen3moe`, `qwen35moe`, `qwen4exp` | The query and key head normalization with a softmax router, top-k selection and weights renormalized over the selection. `mlp_only_layers`, `decoder_sparse_step` and `moe_layers` place the dense layers of the stack. |
| `mistral-sliding-window` | `mistral3`, `phi3` | The llama contract with every layer reading the most recent `sliding_window` positions. |
| `granite-scaled-residual` | `granite` | The embedding row times `embedding_multiplier`, `attention_multiplier` on every score, `residual_multiplier` on each branch output, and the vocabulary projection divided by `logits_scaling`. |
| `granitemoe-routing` | `granitemoe` | The granite scalars with a softmax router, top-k selection and renormalized weights. |
| `gemma-unit-offset-norm` | `gemma` | Root mean square normalization scaled by one plus the learned weight, a Gaussian-error gate times an up projection, the embedding row times the brain float nearest the square root of the hidden width, and `query_pre_attn_scalar` setting the score scale. |
| `gemma2-sliding-pattern` | `gemma2` | The unit-offset normalization on both sides of each branch, a hyperbolic tangent cap at `attn_logit_softcapping` on the scores, a cap at `final_logit_softcapping` on the logits, and the published layer type list naming the windowed layers. |
| `gemma3-local-global-rope` | `gemma3`, `gemma4` | The gemma2 block with a per-head unit-offset normalization on the query and key heads, `rope_local_base_freq` on the windowed layers, `rope_theta` on the full-attention layers, and the layer type list naming which layers window. |
| `gemma3n-altup-per-layer` | `gemma3n` | Four parallel streams that predict the block input and correct it against the block output, a low-rank Laurel branch joined to the attention output, a gated per-layer embedding added to every passive stream, value heads divided by their own root mean square, a unit score scale, a hyperbolic tangent cap on the logits, and `num_kv_shared_layers` trailing layers reading the keys and values of the matching earlier layer. |
| `cohere-parallel-block` | `command-r` | Centering normalization with a learned weight alone, one normalization feeding attention and the feed-forward branch, a per-head centering normalization on the query and key heads, adjacent-entry rotation, and the logits times `logit_scale`. |
| `cohere2-sliding-pattern` | `cohere2`, `cohere2moe` | The cohere block with the rotation reaching the windowed layers alone, the full-attention layers reading position-free scores, and the layer type list naming the windowed layers. |
| `partial-rotary-projection-bias` | `chatglm` | Rotation over the leading `partial_rotary_factor` of each head, the tail carried through unchanged, and a learned bias on the query, key and value projections. |
| `glm4v-sandwich-norm` | `glmocr` | The partial rotation with a normalization on the attention output and on the feed-forward output, and a learned bias on the query, key and value projections. |
| `glm4-moe-shared-routing` | `glm4moelite` | A sigmoid router whose learned bias selects the experts, sigmoid weights renormalized over the selection, one always-on shared expert, `first_k_dense_replace` dense layers, and per-head root mean square normalization on the query and key heads. |
| `deepseek-latent-attention-interleaved` | `deepseek2`, `deepseekocr` | A compressed key and value latent with its own normalization, a decoupled rotary key every head shares, a compressed query with its own normalization, adjacent-entry rotation over the rotary half, a sigmoid router whose learned bias selects the experts, weights renormalized and multiplied by `routed_scaling_factor`, and one shared expert. |
| `olmo2-post-norm` | `olmo2` | Each branch reads the residual and normalizes its own output, with one wide root mean square weight over the whole query projection and one over the whole key projection. |
| `olmo3-sliding-pattern` | `olmo3` | The post-norm block with the published layer type list naming the windowed layers and each layer kind reading its own rotary base. |
| `exaone4-sliding-pattern` | `exaone4` | The post-norm block with a per-head root mean square weight on the query and key heads and the layer type list naming the windowed layers. |
| `phi2-qk-layernorm-gelu-tanh` | `phi2` | One centering normalization feeding both branches, a per-head centering normalization on the query and key heads, rotation over the leading half of each head, a tanh-approximated Gaussian-error unit, and a learned bias on every projection. |
| `falcon-parallel-split-norm` | `falcon` | Attention reads `ln_attn` and the feed-forward branch reads `ln_mlp`, both over the block input, one sum joins both outputs to the residual, the feed-forward branch takes the error-function Gaussian unit, and every projection carries a learned bias. |
| `stablelm-parallel-qk-norm` | `stablelm` | One normalization feeding both branches, a per-head centering normalization on the query and key heads, rotation over the leading `partial_rotary_factor` of each head, and a bias on the query, key and value projections. |
| `nemotron-unit-offset-partial-rotary` | `nemotron` | Centering normalization scaled by one plus the learned weight and shifted by the learned bias, a squared rectifier between the up and down projections, and rotation over the leading half of each head. |
| `starcoder2-sliding-window` | `starcoder2` | Centering normalization with a learned bias, a tanh-approximated Gaussian-error unit, a bias on every projection, and every layer reading the most recent `sliding_window` positions. |
| `gpt-bigcode-gelu-tanh` | `starcoder` | One key and value head serving every query head, a learned position table added to the embedding row, centering normalization with a learned bias, a tanh-approximated Gaussian-error unit, and a bias on every projection. |

The axis table carries a further set of entries the refinement path reaches
from a published configuration: `llama3-rope-scaling`, `linear-rope-scaling`,
`yarn-rope-scaling`, `llama-multi-head` and `llama-multi-query` cover the
rotary and head-layout answers a llama-shaped configuration names, and
`gemma2-soft-capped-logits`, `cohere2-sliding-interleave`, `olmo2-post-norm`,
`starcoder2-gelu-tanh`, `phi3-long-rope`, `phi3-long-rope-causal`,
`partial-rotary` and `nemotron-squared-relu` hold the same block layout under
the parity window, the causal mask or the plain centering operator.

The direct decoder plan records the window, rotation, routing, branch width,
and key-sharing axes. A PolyASM whole-model path must carry the same numerical
behavior into the VM execution route.

The following components are among the work remaining across all 51 families.

| Family | Open step |
| --- | --- |
| `qwen3next` | The gated delta linear attention mixer: the causal depthwise convolution, the per-value-head delta rule recurrence and its gated normalization. |
| `minimax` | The same gated delta linear attention mixer the qwen3next lineage carries. |
| `nemotron_h_moe`, `nemotron_h_omni` | The Mamba-2 state-space mixer on the linear attention layers: the selective scan recurrence, its four-tap causal convolution and the `A_log` and `dt_bias` gate scalars. |
| `lfm2` | The short convolution mixer on the convolution layers: the gated causal convolution over `in_proj`, `conv` and `out_proj`. |
| `lfm2moe` | The same short convolution mixer, beside a routed branch and an expert bias router the table covers. |
| `mllama` | The cross attention layers, whose image key and value states reach a decoder input. |
| `llama4` | The chunked attention mask, the per-layer rotation `no_rope_layers` names, the position-dependent attention temperature, and the weight-free pairwise query and key normalization. |
| `gptoss` | The expert gate: a clamped alpha-scaled sigmoid over a unit-shifted up projection, with a learned bias on each expert projection and on the router. |
| `dbrx` | The clamp `clip_qkv` applies to the query, key and value projections. |
| `bert`, `nomic-bert`, `nomic-bert-moe` | The segment embedding every token reads, the normalization of the embedding sum ahead of the first block, and the dense transform the final state passes before the vocabulary projection. |

`tests/reference/rngd-model-coverage.json` records a classification for each
of the 240 catalog names and marks all 240 as awaiting a PolyASM whole-model
route. `tests/reference/rngd-catalog-fixtures.json` keeps one synthetic BF16
fixture for each name. The final acceptance runner rejects synthetic fixtures
for published-model execution.

### PCIe controller source inventory and direct register plans

The 2026.3.1 driver source inventory covers 44 C/header files, 496 definitions,
115 named or anonymous aggregates, and 421 control API references. It retains
file hashes, source lines, conditional macro definitions and flat homogeneous
bitfield positions. `inspect-rngd-control-source.py` generates
`tests/reference/rngd-control-source.json` in one traversal. This artifact
establishes source coverage; hardware effects are separate execution evidence.

`pcie::Transfer` constructs eight ordered BAR0-relative writes for direct or
scatter/gather DMA. Parameter words select PCIe interface 0 or AXI4M0 interface
4; translated peer traffic selects TLP type 5. Address low/high words and
length precede the final control word. The direct-mode control word is
`0x23a1`: START, stop at length/error, interrupt at end/error, PCI interrupt
interface. Scatter/gather adds bit 3 and the two-bit descriptor mode at bit 24.
The API checks channel indices, nonzero lengths and the driver's 47-bit DMA
address contract, including linear-transfer end addresses.

The PF DMA channel block is BAR0 + `0x40000000 + 0x400 + channel*0x40`.
VF channel registers subtract `0x400` from the PLDA register offsets; the VF
interrupt block adds `0x3000`. Host status at offset `0x18c` has DMA-end bits
0..7 and DMA-error bits 8..15. Acknowledgement writes only the selected
physical channel's observed bits, preserving unrelated interrupt sources.
`pcie::Status` exposes completion, source, destination and descriptor errors.

The driver enables PCI memory decoding, bus mastering and a coherent 47-bit
DMA mask before DMA submission. It reserves and maps BAR0, derives the bridge
base, configures channels and interrupts, then publishes transfers. Host DMA
addresses require pinned mappings and exclusive channel ownership. The pure
Rust plan API leaves those responsibilities, MMIO ordering and DMA barriers to
the transport. Register plans await the single control/PCIe execution.

The execution counter now maintains separate compute and control/PCIe
categories, each with a target of one invocation and a preserved run history.


The PLDA scatter/gather descriptor is 32 bytes: initial status at byte 0,
control at byte 4, next-link at byte 8, source at byte 16 and destination at
byte 24. Control bits 0, 1..3 and 4..7 hold status request, type and interrupt
condition. Bits 8..31 hold length, with zero representing exactly 16 MiB.
The next pointer occupies bits 5..63; bit 4 is next-ready and bits 0..3 are
stop conditions. `pcie::Descriptor::encode` writes these fields little-endian,
checks 32-byte next-pointer alignment, field widths and 47-bit address extents,
and initializes status to zero. Caller ownership supplies pinned coherent
storage and publication ordering for a descriptor chain.

The driver's source describes MSI-X allocation with up to 32 vectors, with
local interrupt indices fixed at 24..31 and sharing when fewer vectors are
available. PCIe DMA completion uses the requested length and the channel's
START/status flags; reaching length and an interrupt are distinct observations.
The source inventory retains the normal completion, abort, timeout and status
acknowledgement call sites for the control execution's expected transitions.


### Whole-image reference indexing

`inspect-rngd-command-references.py` scans the entire pinned ELF text section
for RIP-relative command/record references, resolves enclosing functions using
EH-frame ranges, and checks instruction boundaries through disassembly. Its
record includes call operands and relative-relocation slots for the selected
functions. `rngd-command-references.json` records the scanned name set and
addresses; `rngd-instruction-formatter-dispatch.json` maps all 21 serializer
variants to their formatter branches and opcodes. These records establish
static provenance for table entries. Device state effects retain their
separate execution obligations.

`rngd-current-build.json` pins the Rust source files and build-log digest for
the complete all-feature example build. This establishes compilation/linking
of the exact source snapshot identified by that artifact. Native and VM numerical evidence
is supplied by their execution records.

The same artifact records `cargo build --locked -p polytime-machine-npu
--no-default-features --lib`, establishing that the direct instruction,
operand, firmware-control and PCIe field encoders compile under `no_std`.
Both build logs are preserved in `tests/reference/build-evidence/` with
their SHA-256 values. These compilation records contribute zero test
invocations and leave the whole functional pass fraction unchanged.


### Public vector semantics and operand selection

The pinned public source separates all vector operation types from their
semantic implementation. `inspect-rngd-vector-semantics.py` indexes every
variant and its semantic branch in one pass. The resulting
`tests/reference/rngd-vector-semantics.json` contains 60 operation variants in
13 groups, source hashes, four binary operand-selection modes and seven
ternary modes. This gives source-level mathematical contracts for logic,
fixed-point arithmetic, floating-point arithmetic, clipping and reductions.
Hardware encodings, schedules and device receipts are separate table columns.

For the integer operations, `historical_native_cases` links the preserved
`rngd-word-native.json` fixtures by operation name, case index and file digest,
including their exact input/output vectors and recorded verdict. Those
fixtures predate the declared whole-test baseline. They establish bounded
historical observations; they carry no new invocation and supply no current
source-snapshot or complete-domain verdict. Source/native conflicts remain
explicit, including the saturating-left-shift boundary case.

The unary floating-point contract flushes input/output subnormals to signed
zero and canonicalizes NaN to `0x7fc00000`. Sine/cosine accept absolute input
bits up to `0x40c90fda`; greater magnitudes produce canonical NaN. The VM's
unary evaluation now applies these rules. Q31 multiplication uses a signed
64-bit product rounded after a 31-bit scale reduction, with MIN×MIN saturated
to MAX. The indexed source also specifies rounded arithmetic shifts and
reduction identity values. These source-derived rules await the designated
whole execution's native comparison.

Static formatter loads establish two additional TUC operand records:
`ImmToSfrArg` stores 32-bit address and size at bits 0 and 32;
`SetSfrFromRegisterArg` stores a 32-bit SFR address and eight-bit size, with
24 high reserved bits. Their field-load addresses are retained in the Rust
source. The operand module therefore contains 30 records; the original
28-record execution artifact retains its original scope.

The vector semantic table joins each public operation with its ALU choices
and the available direct encoder call. Source parsing supplies the actual
mode, routing word, arithmetic register offset and operand position from
`word.rs` and `float.rs`. The 41 encoder associations include all 11 public
fixed-point operations. Floating-point bitwise operations reuse the raw
eight-word logic path; their inputs and results are IEEE bit patterns.
The Q31 and rounded-shift VM rules derive from the pinned semantic source;
their whole-execution receipts remain separate fields.

ALU allocation has a one-use-per-configuration constraint. Multiplication
offers three resource choices: `FpMul0`, `FpMul1` and `FpFma`. The existing
default floating-point multiply task selects `FpMul0`; explicit
`MultiplySecond` and `MultiplyOnFma` variants select `FpMul1` and `FpFma`.
The latter use arithmetic offsets `0x168`/`0x110`, routes
`0x560000`/`0x100006` and modes 1/3. Route legality and
data dependencies impose additional constraints on any optimizer using
these resource choices. Inter-slice reductions retain their separate unit
classification because the public API supplies no vector `alu()` mapping.

`rngd-instruction-semantics.json` is the shared contract for the control
opcode space, the public compute operations and the PCIe register-plan API.
It pins the component inventories and current encoders by SHA-256, carries
the 30 operand layouts, and keeps native/VM execution receipts explicit.
Generating the contract reads source and evidence; the designated complete
execution supplies the numerical and device-state results.

The table also preserves five concrete disagreements between public
semantic functions and existing native receipts. With operands `(-7, 2)`,
the public Clip `AbsMin` returns `2`, whereas the integer mode-2 and FP32
mode-4 candidates return `-2`. With operands `(-1, 2)`, the analogous
`AbsMax` candidates return `-2` where the public function returns `2`.
Those candidates therefore retain a separate classification. For saturating
left shift of `1` by `31`, the public i32 multiplication expression uses
`1 << 31` as a negative multiplier; the native receipt returns `INT_MAX`.
The direct VM model uses a widened left shift followed by signed saturation,
matching that native result. Source version, hardware mode and observed
semantics are separate evidence dimensions in the contract.

### PCIe register transport

`pcie_mapping::Bridge` maps 16 KiB of BAR0 starting at bridge offset
`0x40000000`. `wasm-direct-core::mmap::Mmap` owns the mapping and
`wasm-direct-core::sys::bus::RegisterMap` supplies volatile register access.
The constructor accepts a caller-established PF channel reservation bitmap;
every channel access checks that bitmap. Reservation includes exclusion of
the kernel's DMA-channel producer. This transport leaves PCI binding and
IOMMU/pinned-buffer lifetime with the caller.

`Bridge::start` resolves the complete register plan before publication,
observes the channel START bit, writes seven parameter/address/length
registers, orders those writes, and publishes CONTROL last. A controller
read drains posted writes. Status and running observations use acquire
ordering before CPU consumption of DMA output. Interrupt acknowledgement
contains only observed DMA-end/error bits for the reserved channel.
The PF mapping accepts physical-function plans; the pure register-plan
encoder separately describes virtual-function offsets.

### Granite decoder scaling

The dense decoder reads Granite's `embedding_multiplier`,
`attention_multiplier`, `residual_multiplier` and `logits_scaling` from the
checkpoint configuration. Generated vector tasks apply embedding scaling,
attention score scaling, both residual-branch multipliers and final logit
division on the NPU, preserving the BF16 boundaries of the reference model.
Its synthetic checkpoint uses respective values 1.5, 0.2, 0.75 and 1.25 so
every scaling path contributes to the output. The pinned CPU reference uses
Transformers 5.17.0 and torch 2.13.0; `reference-python.py` selects those
cached packages and disables accelerator backend autoloading. Input
generation creates weights and metadata only. Numerical receipts belong to
the designated whole execution.

### Fresh model and performance receipts

The complete execution entry point fetches each native model manifest and
independent full-logit comparison into a unique directory for that model
attempt. Attempt indices advance even when a model fails, preserving every
earlier result. Source hashes pin the Rust emitters, decoder and VM/reference
scripts; changes during execution invalidate the combined verdict.

Performance comparison uses the fresh native manifest after its numerical
comparison passes. It checks model identity, precision, card count, batch
size and prompt/generated lengths against the publication. Request throughput
includes prefill; decode throughput subtracts the first-token duration and
counts subsequent tokens. These two timing boundaries remain distinct.
The measured rate must reach the configured published rate. Reduced
synthetic checkpoints retain their numerical role and separate classification.

`rngd-published-performance.json` pins the official Qwen3-32B reference and
chart digest. Publication details absent from the text and chart remain
explicit null fields. Matching those conditions and producing a native
measurement are separate obligations from recording the published number.

The driver inventory also records 456 function definitions and 2,563
call-like expressions across the pinned 44 C/header files. Each function
entry carries its parameter declaration, register/macro references, switch
cases and source-positioned call arguments. Call ordering denotes lexical
source order; control-flow branches, loops and indirect targets retain their
source context. This provides a navigation map for PCI initialization, DMA
submission/completion, ioctl dispatch and cleanup contracts.

The DMA stop behavior comes from `npu_dma_transfer_stop` in
`npu_pdma_pci.c`; these are source-derived control rules:

| Observed condition | Source action | Reported outcome |
| --- | --- | --- |
| Successful wait and START already clear | Return without another control write | Successful stop |
| Successful wait, STATUS exactly 1, START still set | Clear START and reread CONTROL/STATUS | Successful stop |
| Interrupted wait (`-ERESTARTSYS`) | Clear START, read STATUS, acknowledge this channel's pending flags | Successful stop |
| Error, incorrect-end, source/destination/descriptor error bits | Write CONTROL zero, reread error state, acknowledge pending flags | Failure, including any persistent error |
| Other unsuccessful wait with START set | Clear START and acknowledge pending flags | Failure |

The START bit normally clears in hardware at transfer completion. A completed
length indication and an interrupt are distinct observations. Buffer release
therefore follows the owned transfer's completion/quiescence contract; a
request to stop alone supplies no successful transfer result. The status
bit decoder additionally treats the over-transfer bit as an error.

### Whole-execution evidence and instruction-table scope

`tests/reference/rngd-complete-acceptance-run-1.json` is the authoritative
receipt for the complete acceptance invocation. Its verdict is **failed**.
The functional result is **6/250 (2.4%)**: 240 catalog model requirements,
six additional decoder fixtures, one spectral training/inference model and
three complete-scope gates. Build, upload and directory preparation are
procedural steps excluded from that denominator.

| Whole-model case | Recorded result |
| --- | --- |
| Spectral training/inference | VM and native pass; maximum absolute error 2.7822369352836773e-08 |
| Pretrained Qwen3-0.6B | Native generation and independent full-logit comparison pass; tokens 9707, 21806, 0 |
| Synthetic Qwen3, Qwen2, Llama | Native generation and independent full-logit comparisons pass |
| Synthetic Granite | Native generation and independent full-logit comparison pass; recorded logits match exactly |
| Synthetic Mistral | Native generation completes; CPU reference initialization fails on a tokenizer dependency mismatch |
| Complete ISA, hardware functions, catalog and published performance | Requirements remain incomplete; whole verdict fails |

The Mistral native manifest and three 64-logit FP32 files from that same
whole invocation are preserved under
`tests/reference/complete-acceptance-run-1/receipts-244/`. They record prompt
tokens `[1,4,5,6,7]`, generated tokens `[10,1,26]` and a 214-ms request.
`mistral-native-provenance.json` identifies the original remote output
directory. Retrieving these existing files creates no new execution receipt
and leaves the failed reference comparison and whole verdict intact.

The Mistral reference loader selects `PreTrainedTokenizerFast` for the
generated WordLevel tokenizer. That source correction has no new numerical
receipt. The pretrained Qwen3-0.6B request takes 734.577 seconds for two
generated tokens; this measurement has a different model and execution
configuration from the published Qwen3-32B performance reference.

`rngd-instruction-semantics.json` schema 3 gives all 128 seven-bit opcode
values an explicit classification. Its 22 implemented encoding rows include
operand bit positions, encoding ranges, reserved-zero masks and little-endian
example bytes. Thirty packed operand layouts and 60 public vector-operation
contracts describe the currently recovered software interface. The table
pins the serializer, source inventories and existing whole-execution receipt
by SHA-256. Model success establishes the recorded model result; individual
instruction semantics and the complete hardware instruction universe retain
their own evidence requirements. Unknown opcode values retain unknown status.

Static table generation reads sources and receipts only. It performs zero
device or VM test invocations. The cumulative count from the declared
baseline is compute **1**, control/PCIe **0**; these counts describe the
designated whole-test invocations and preserve earlier receipts separately.

### Complete embedded TUC function inventory and DMA bookkeeping

The runtime inspector records all 21 named `.text` functions in the pinned
`tuc.o`, including local handlers and slow paths. Each function carries its
symbol range, decoded byte count, instruction bytes and operands. Relocation
entries retain the symbol, section, value, addend and relocation type. This
preserves external references without linking or executing vendor code.
The inventory and extracted contracts reside in `rngd-runtime-analysis.json`;
the instruction table imports the contracts and pins that file's digest.

`wait_pcie_dma` occupies `[0xb00,0xc24)`. Its request has `done` at byte 0,
`ready` at byte 1, the 16-bit completion ID at byte 2 and the 64-bit size at
byte 24. A true `done` returns immediately. Otherwise the function services
pending batches and waits for interrupt progress until `ready` becomes true.
Its idle wait uses the trampoline at `0xfffc0` with arguments `(0x200,0,0)`.
For a nonzero transfer size, completion uses `(completion_id | 0x300,0,0)`;
after that call the function sets `done=1`. For a ready zero-size request it
sets `done=1` directly. These are runtime control-flow contracts; firmware
completion behavior remains a separate boundary.

The software Tensor DMA FIFO has usage at `0xff180`, head at `0xff188`,
tail at `0xff190`, and 32 byte-sized entries starting at `0xffea8`.
`record_dma_push`, `[0x16e0,0x1724)`, marks the ID used, stores it at the
current tail and advances the tail modulo 32. `record_dma_wait`,
`[0x1724,0x17a8)`, returns false when the requested usage bit is clear.
Otherwise it removes FIFO entries through the requested ID inclusive,
clears their usage masks with XOR, advances the head modulo 32, and adds the
removed count to deferred descriptor release at `0xff168`, returning true.
These routines perform software bookkeeping. Their caller supplies unique
live IDs, reserved capacity, consistent FIFO state and completion ordering.

For example, usage `0x18`, head 0 and queue `[3,4]` followed by
`record_dma_wait(4)` yields usage zero, head 2 and a deferred release increment
of 2. This is a derived example. Both routines form masks with a 32-bit shift
followed by signed extension: ID 31 produces `0xffffffff80000000` in the
64-bit usage word. That observed implementation detail belongs in any runtime
compatibility analysis; a plain unsigned 64-bit `1 << id` has different high
bits. Full disassembly establishes these transformations, while native and VM
execution fields for these newly extracted contracts remain empty.

### Firmware core-interrupt protocol

The embedded runtime's software block kinds form a separate namespace from
hardware TUC opcodes. `push_core_interrupt_command(kind, ...)` stores kind
and argument words in shared queues, then `commit_block_inner` emits the
hardware `Interrupt` command (opcode 18). The completion handler dispatches
the stored kind. The complete six-value enum in the embedded header has the
following static implementation contract:

| Kind | Arguments (u64 words) | Producer/consumer effect | Wait predicate |
| --- | --- | --- | --- |
| 0, none | 0 | Common block resource release | No timestamp predicate |
| 1, PCIe DMA | 1: request bitmap | Visit selected requests in ascending bit order; submit nonzero sizes and publish readiness | DMA completion uses `wait_pcie_dma` |
| 2, TU clock control | 0 | Before publishing Interrupt, invoke prepare callback with current command tail; consumer releases block | No timestamp predicate |
| 3, TUC timestamp | 1: timestamp | Unsigned maximum with the timestamp at `0xfc808` | Stored timestamp ≥ requested timestamp |
| 4, IPC timestamp | 2: pointer, timestamp | Store timestamp through pointer | Pointed timestamp ≥ requested timestamp |
| 5, three-cluster IPC timestamp | 4: three pointers, timestamp | Store timestamp to every non-null pointer | Every non-null pointed timestamp ≥ requested timestamp |

The argument-count table at `.rodata+0x10` contains `[1,0,1,2,4]` for
kinds 1–5; kind 0 takes the zero-argument branch. Handler range
`[0x2a0,0x594)` consumes the same counts. Kind 3 is monotonic by maximum;
kinds 4 and 5 perform direct stores, so their callers own timestamp-ordering
invariants. For example, publishing 9 over an existing 12 keeps 12 for kind
3 and writes 9 for kind 4. Kind 5 accepts null slots, while kind 4 dereferences
its single pointer directly.

PCIe request records start at `0xfc880`, with 32 records of 32 bytes each.
Bitmap `5` selects records 0 and 2. The handler rejects set-bit indices above
31 and records already marked ready or done. For a nonzero size it calls the
function pointer at `0xfff90` with source, destination and size, retains the
low-byte completion ID, and publishes `ready=1`. A zero size skips submission,
preserves the record's completion ID and publishes readiness. The TU clock
prepare callback is at `0xfff88`; its argument is the current command tail.

Every completion selects block `0xfc000 + 32*(block_head & 63)`. The record
holds a u32 interrupt index at offset 0, u64 register and descriptor release
counts at offsets 8 and 16, and kind at offset 24. The handler adds those
counts to heads `0xff110` and `0xff148`, advances core argument head
`0xff138` by the kind's arity, sets software command head `0xff100` to the
32-bit interrupt index plus one, and increments block head `0xff120`.

`wait_core_interrupt_command` enqueues a dependency and returns after
enqueueing it. The software capacity is 32 batch entries and 128 wait words.
`try_clear_command_batch_queue` evaluates entries in order. On a satisfied
predicate it consumes the relevant wait words, publishes `new_tail & 63` to
hardware TUC tail `0x0c000028`, and advances the batch head. It stops at the
first unsatisfied predicate. This distinguishes dependency enqueueing from
completion waiting and supplies the publication ordering needed by an
independent scheduler. Static disassembly covers the producer, handler,
dependency enqueue and publication ranges; firmware/hardware execution proof
remains a separate requirement.

`src/arch/furiosa/rngd/control.rs` independently encodes all six software
command kinds. `CoreCommand::arguments()` returns the kind and active u64
words; `Arguments::encode()` writes just those words in little-endian order.
The PCIe request mask is a u32, matching the 32-record handler limit. IPC
pointer encoding checks eight-byte alignment, requires a nonzero pointer for
the single-destination kind, and permits null slots for the triple kind.
`wait_arguments()` accepts the three timestamp kinds. Resource reservation,
callback preparation and ordered publication remain scheduler obligations.
The argument encoder performs no pointer access or device submission.

For example, `CoreCommand::IpcTimestamp { destination: 0x1000, timestamp: 9 }`
produces kind 4 and words `[0x1000,9]`, serialized as
`00 10 00 00 00 00 00 00 09 00 00 00 00 00 00 00`.
Those argument bytes belong in the software core-argument ring. The hardware
word emitted for the associated interrupt is separately `0x24000000`.

`CoreCommand::completion_block(index, used_registers, used_descriptors)`
returns the zero-padded 32-byte `tuc_block_t` record and its argument words.
For the IPC example above with interrupt index 17, two registers and one
descriptor, the record has u32 17 at offset 0, u64 2 at offset 8, u64 1 at
offset 16 and kind byte 4 at offset 24. The caller publishes the record and
arguments before the associated hardware interrupt. Resource counts retain
their u64 representation; the scheduler establishes that they correspond to
live reservations.

`CoreCommand::dependency(new_tail)` returns the zero-padded eight-byte
`command_batch_t` record and timestamp arguments. The u32 tail occupies
offset 0 and kind occupies offset 4. A tail of 65 and kind 4 encode as
`41 00 00 00 04 00 00 00`; the eventual hardware tail write uses 1. Keeping
the software tail intact until publication preserves the runtime's separate
software and hardware indexing contracts. The method accepts timestamp
commands only; PCIe completion and clock preparation use their own paths.

### PCI enable and interrupt namespaces

The 2026.3.1 driver's `npu_pdma_dev_pci_enable` enables PCI memory resources,
sets bus mastering, establishes a coherent 47-bit DMA mask, conditionally
enables legacy AER support, saves PCI state and optionally enables ASPM L1
on the endpoint and upstream bridge. OS DMA/IOMMU mappings remain part of
that contract. This path supplies no independent PLDA address-translation
table programming recipe.

`npu_setup_irqs` requests 1–32 vectors with MSI-X by default and MSI under
`CONFIG_USE_MSI`. Its initial host-mask assignment clears all three fields
of the 32-bit mask, resulting in zero. The DMA handler `npu_dma_isr` returns
`IRQ_NONE`; DMA completion processing follows the polling/status path.
Vector allocation alone therefore establishes no DMA interrupt completion
service. Management interrupt registration has its own source handling and
compile-time branches.

PLDA host mask/status words use bits 0–7 for DMA end, 8–15 for DMA error and
16–31 for local requests. Mask registers are at BAR0 `0x40000188` for PF
and `0x40003188` for VF. `pcie::interrupt_mask` computes a single-channel
update from a supplied snapshot; its caller serializes the complete
read/modify/write transaction against other mask writers. For channel 2,
enabling both flags in snapshot `0x80000000` yields `0x80000404`.

The RNGD MSI-X source interface is a different namespace. Its status and
write-one-clear registers are BAR0 `0x40022000` and `0x40022010`, with
management doorbell indices 0–15 occupying bits 8–23. For example, observed
status `0x00000500` and owned doorbell index 0 produce a clear write of
`0x00000100`, preserving doorbell 2's pending status. The pure encoder
`pcie::acknowledge_management` implements that mask. It leaves vector
allocation, handler installation and ordered MMIO publication to the caller.
The existing `Bridge` mapping covers the PLDA block only; this separate
MSI-X source block requires its own mapping.

The transfer encoder also requires every descriptor-list address to be
32-byte aligned. Linear source/destination operands keep their byte-address
semantics. The source and destination checks follow the selected scatter/
gather mode, so a linear operand gains no descriptor-alignment restriction.

`pcie::Parameters` encodes every named non-reserved source/destination
parameter field: interface bits 0–3, TLP type 16–18, translation-request
no-write bit 19, attributes 20–22, ECRC forwarding bit 23 and traffic class
24–26. Interface and TLP enums retain the values declared in the driver;
attributes and traffic class reject values above 7. PCIe translated-memory
parameters with other fields zero encode as `0x00050000`. Actual translation
privileges and supported transaction classes remain platform preconditions.

`pcie::Control` encodes start, pause, scatter/gather enable and type,
length/error stop conditions, EOP enable, interrupt conditions and target,
descriptor update and both descriptor-interface selections. Reserved bits,
including the header's reserved start-on-SOP condition, remain zero.
`Control::transfer(None)` selects the driver's ordinary length/error policy
and encodes as `0x000023a1`. Source-only, destination-only and combined
scatter/gather encode as `0x010023a9`, `0x020023a9` and `0x030023a9` under
the same policy. `Transfer::writes` uses this encoder for its final CONTROL
write. These are register-format contracts; combinations outside recorded
native schedules retain their own device-support requirements.

The driver's `npu_pdma_start_request` selects combined scatter/gather and
passes `req->desc_handle` as both source and destination, with the request's
total size and direction. An independent caller reproducing that source
recipe supplies the same mapped descriptor-list address to both fields of
`Transfer`. This source observation leaves other hardware interpretations of
the combined-mode destination register outside the established contract.

The complete driver source inventory additionally resolves all 63
`PLDA_REG` enum declarations and associates 17 homogeneous bitfield records
with their nearest named containing declaration. Of the enum expressions,
62 contain integer literals and arithmetic only; `PLDA_DMA_LENGTH_MAX`
retains its external `SZ_4G` expression. Values are resolved through a
restricted syntax-tree evaluator, with no C execution, macro expansion or
device access. The enum includes constants such as channel count and page
shift alongside address offsets, so the inventory preserves that distinction
in its scope rather than treating every value as a mapped register.

Each bitfield view records source location, owning declaration, bit offset,
width and mask. Offsets are local to the homogeneous integer allocation
unit. For example, the DMA descriptor has two distinct views under
`plda_pcie_dma_desc2_t`: a 32-bit control word and a 64-bit next-descriptor
word. Their enclosing byte offsets remain the separately established 4 and
8. The complete inventory includes PCIe link status, bridge version, host
and local interrupt status, source/destination transfer parameters, DMA
control/status and MSI-X source fields. The instruction table embeds these
views and pins the source inventory digest.

### Reduction identities, shape rules and optimizer obligations

The vector-operation inventory records the public identity expression for
each of the 14 intra/inter-slice reduction variants. Integer add and
saturating add use zero; integer max/min use `i32::MIN`/`i32::MAX`.
Floating add uses zero, max/min use negative/positive infinity and
inter-slice multiplication uses one. These are public source contracts;
native reduction mode encodings, reduction trees and nonfinite behavior
remain separate hardware obligations.

`vector_intra_slice_reduce::<Reduce, OutTime, OutPacket>(op)` operates on a
Standalone Way4 stage. It retains Chip/Cluster/Slice and reduces labelled
Time/Packet factors, rejects broadcasting, and keeps the last reduced tag
starting from zero. A grouped stream has no matching intra-slice reduction
method. The operation reserves `ReduceAccTree` in the vector allocation.

`vector_inter_slice_reduce::<OutSlice, OutTime>(op)` retains Chip/Cluster/
Packet and transforms Slice/Time factors. Its reference permits destination
broadcast factors. It may enter from the initial tensor or an allowed
IntraFirst stage; the resulting inter-slice tensor resets tags to zero and
starts a new vector state. The reference mapping rule reduces source factors
absent from the destination, with added destination factors gated by the
broadcast flag. The inventory pins both `vector_tensor.rs` and the shared
tensor reduction API alongside the scalar semantics.

An independent optimizer must preserve reduction ordering where the
operation is non-associative. Saturating i32 addition over
`[2147483647,1,-1]` yields `2147483646` when left-grouped and `2147483647`
when right-grouped. FP32 addition with nearest-even rounding over
`[16777216,1,-16777216]` yields zero when left-grouped and one when
right-grouped. Wrapping i32 addition has modulo-2^32 associativity, while
tag, routing and memory dependencies still constrain scheduling. These
derived examples describe optimizer obligations; they are separate from
device execution receipts.

### Public lowering contracts and private implementation boundary

`inspect-rngd-lowering-contracts.py` statically indexes configuration and
validation entry points in `furiosa-opt-lower` and `furiosa-opt-lower-types`.
`rngd-lowering-contracts.json` records 30 source files, 35 public
`config_`/`validate_`/`check_` functions and 10 public constants. It preserves
signatures, source lines, function digests, qualified error symbols and
lexical conditions. Conditions retain their lexical scope rather than
claiming a complete logical precondition. Unit-test modules lie outside this
inventory; no compiler entry point is invoked.

Nine indexed functions directly cross the private `sys` boundary: transpose,
fetch, fetch lift bases, fetch base alignment, commit, exact division,
relaxed division, switch and pad configuration. Their public input/output
types and failure variants define interfaces, while the unavailable bodies
remain independent recovery requirements. Public bodies can also depend
transitively on private helpers; the table records direct calls only.

The source constants establish 32-byte flits, 8-KiB VRF capacity, a 1-KiB
VRF cache, eight-byte SRAM access and DM write alignment, 32 temporal
accumulator columns, eight-byte fetch/commit base units and eight entries
in the shared fetch/commit sequencer. These values are source-interface
facts; valid combinations also depend on each mapping and execution mode.

The public VRF operand validator requires an ALU access window of four or
eight elements, rejects write holes, and requires each packet access to be
either one broadcast address or one contiguous run. It separately checks
whole-stream coverage. Changing only a tensor's reshape declaration cannot
repair a physical axis permutation. These constraints inform independent
operand layout and scheduling decisions, while direct device configuration
continues to use the recovered bit layouts and their execution evidence.

### Recovery of all PE groups after an interrupted four-card server

The pinned 2026.3.1 vendor source establishes the shutdown request before
hardware experimentation. `include/npu_mgmt_adm_uapi.h:36-37` assigns
`CMD_ID_NPU_INIT=102` and `CMD_ID_NPU_DEINIT=103` (file SHA-256
`cc21496cb452c9d4ca7134496aed257b90738e22c6c737dd015f0e2aad9bd83c`).
`src/npu_pe_ncdev.c:275-309` sends ID103 on PE-node close with one payload
word, `ncdev->pe_ids << pe_id_start`, then retires the node's host resources
(file SHA-256
`aa648ba54d18d121b675fd0d14049416c22a98c9d8da25fdd09565be78dcaece`).
The same file's `:109-124` sends ID102 with PE bitmap, virtual device ID,
image size and address. `src/npu_pdma_ioctl.c:99-141` obtains the PE firmware
region, copies the signed PE image into its per-PE HBM slot and records its
address before PE-node open (file SHA-256
`8392cac7b151a793f5f41651e230e5aff91da95d764c789c7f6c97ae1fe23fa1`).

An interrupted four-card serving run provided the recovery condition: the
next official 2026.3.0 server VM enumerated all four cards, then its guest
driver reported PE_ATU firmware code `-16` on NPUs 0, 2 and 3, a PE-firmware
DMA stop on NPU 1, and an `EBUSY` model-loader result. The preserved VM log is
`/mnt/build/polytime-npu-work/official-gpt-oss-baseline-2026-09-24/serve-tokenid-first-failure.log`
(SHA-256 `7c79c85cfc9fc98a553e397bd1c08ea17eda80a19428034cdc17e7dc8d11d34f`,
lines 590–635). The prior driverless 9e VM had established ID103 PE0 recovery
after PE_ATU code `-16`; the eight-PE official deployment required both
four-PE groups on each card.

`src/arch/furiosa/rngd/virt.rs` implements `AdminCommand::deinit_pes(mask)`
as the source-derived ID103 one-word request. `retire_pe_groups` takes the
function through `wasm-direct-core` PCI opening and VFIO, verifies the RNGD
bridge and live PCIe link, requires the PF configuration to assign all eight
PEs and all eight DMA channels, and claims idle DMA channels. It submits
mask `0x0f`, then `0xf0`, using the existing management SQ/CQ completion
checks. The example `examples/rngd-retire-pe-groups.rs` exposes this one
operation per PCI BDF. The `recover` mode of
`hack/polytime/furiosa-npu/run-official-gpt-oss-vm.sh` checks host card
identity, exclusive IOMMU groups, ownership locks and idle host nodes;
passes all four cards to a 2-GiB KVM Linux VM with guest Intel IOMMU; runs
the example on guest BDFs `01:00.0` through `04:00.0`; and restores all four
host `furiosa_rngd` bindings on exit. The PE shutdown uses no vendor
compiler or firmware image.

The reproducible invocation in this workspace is:

```sh
cargo build --offline -q -p polytime-machine-npu --all-features --example rngd-retire-pe-groups
scp /mnt/build/connected-data-lake/target/debug/examples/rngd-retire-pe-groups \
  hack/polytime/furiosa-npu/run-official-gpt-oss-vm.sh furiosa-npu-sandbox:/mnt/build/
ssh furiosa-npu-sandbox 'sudo -n /bin/bash /mnt/build/run-official-gpt-oss-vm.sh prepare'
ssh furiosa-npu-sandbox 'sudo -n /bin/bash /mnt/build/run-official-gpt-oss-vm.sh recover'
```

`prepare` regenerates the initramfs after a guest-init change. `recover`
requires all four host cards to be bound to `furiosa_rngd`, their IOMMU
groups to be separate and their host device nodes to be idle; its cleanup
trap rebinds every card to the original driver.

The recovery VM returned successful management completions for both masks on
all four cards and printed `OFFICIAL_VM_PE_RECOVERY_COMPLETE`. Its guest
powered off, the wrapper exited zero, and all four host drivers were
restored. The log is
`/mnt/build/polytime-npu-work/official-gpt-oss-baseline-2026-09-24/recover.log`
(SHA-256 `c7042990dd629e25c22c9a09d52b74ebd0645a042395ddbf6ffa5fec4c8d65f9`,
lines 557–568). A subsequent four-card official 2026.3.0 VM loaded the
60.8-GiB GPT-OSS-120B checkpoint and answered 20 independent streaming
HTTP POST requests with status 200. Its final server log has SHA-256
`3db87d13ab6517bff6c301f19ad0f83cc413e8180ba8e76ede827101ef9af7c7`;
the raw cURL report has SHA-256
`566b1434d190ac0d68bcc3220486ede2d7a9cfbf02711b9505bde814cad0e9f8`.
These receipts establish recovery of this retained four-card PE state and
reproducible model loading. The cURL report retains its strict full-token
TPOT value as null: each stream carried 249 explicit token IDs while server
usage reported 256 completion tokens. Other firmware states require their
own recovery proof.

### PolyASM placement boundary for the 128-value TUC sweep

The seven-bit `tuc_command_t` opcode field admits values `0..127`.
This census covers the TUC command field. The control PE's AArch64 task
instructions, tensor/vector configuration registers, DMA descriptor formats
and firmware/admin/PCI control interfaces form additional hardware-facing
instruction and control namespaces.
`src/arch/furiosa/rngd/opcode.rs:118-205` emits one 256-byte ARM PE control
task for one command word and records its opcode, queue outcome, remaining
poll budget and observed queue head in 32 bytes. The archived
`tests/reference/rngd-opcode-universe.json` contains four operand/option
stimuli for each value, 512 rows in all. It reports 23 decoded values under
those stimuli: 74 `Retired`, 434 `Pending` and four `LaunchFailed` probe
outcomes. A retired queue entry establishes command consumption. Full
data effects, legal operand domains, fault behavior and ordering require
independent witnesses.

The pinned `rngd-instruction-semantics.json` has 128 inventory rows and 17
rows flagged `data_effect_established`, while zero rows carry
`whole_task_execution`, `legal_operands_verified`, `fault_behavior_verified`
or `reserved_verified`. The strict final acceptance gate therefore counts
zero complete opcode effect contracts. Its 128 `semantic_completion=true`
fields track ledger assembly; the execution and operand fields set the
hardware-effect verdict.

The archived sweep producer
`examples/rngd-opcode-universe.rs:114-158` submits each task through
`Session::execute_task` and reopens the PE after a pending or failed command.
That direct example is outside the requested `wasm-direct run`/`gateway`
instantiation path. The current PolyASM RNGD machine admits five scalar
instruction forms plus one proved 8×16 contraction
(`src/arch/furiosa/rngd/machine.rs:258-289,1792-1860`). Its record entry
executes an exact verified dot task or a bounded integer tensor record
(`machine.rs:2655-2790`); the scalar lowerer has a 16-layer limit. The
placement prover and region reject a TUC command sweep record before device
submission (`machine.rs:1855-1860,2933-2950`).

A `wasm-direct run` sweep therefore requires a separate PolyASM intrinsic
and proof for the TUC task bytes, a result format covering all 512 cases,
and session recovery between occupied-queue cases. The archived
direct-example trace remains separate from VM-instantiated PolyASM evidence.
The remaining effect contracts require independent device witnesses for
valid operands and expected outputs, beyond the four archived queue stimuli.

### Public ISA and PCI source boundary

The [Furiosa RNGD product specification](https://developer.furiosa.ai/latest/en/overview/rngd.html)
publishes PCIe Gen5 x16, 48 GB HBM3, 256 MB SRAM, BF16/FP8/INT8/INT4
throughput classes and eight SR-IOV virtual functions. The Furiosa-authored
[ISCA 2024 TCP paper](https://furiosa.ai/download/FuriosaAI-tensor-contraction-processor-isca24),
§V-A, describes a 64-entry tensor-unit command queue and the abstract
`dma`, `load`, `exec` and `wait` sequence. These are architecture and
programming-model contracts. The full 128-value TUC word table, operand bit
layouts, BAR reset states and per-command result vectors remain separate
contracts.
The same paper's architecture discussion explicitly focuses on dense models
and places fine-grained sparse operations outside native hardware support;
software gather/scatter or dense lowering has a separate correctness and
performance contract from a native sparse contraction claim. The inspected
paper PDF has SHA-256
`a8c4ca98d8f5d192dd579438d26ff413a11769061992126391ad196e71dceef0`.

The pinned public [`furiosa-opt` v0.8.1 changelog](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/CHANGES.md)
publishes seven contraction operand types (`i4`, `i5`, `i8`, `i9`,
`f8e4m3`, `f8e5m2`, `bf16`), four baked table conversions, eight Time
Reducer accumulator slots and a 1 KiB VE cache. It states that RNGD lacks
`f32` and `bf16` subnormals and canonicalizes NaN. It also states that the
public runtime embeds vendor-built firmware whose source is outside that
distribution. These statements constrain numerical answer keys and legal
high-level programs. Direct TUC encodings and proof of the associated
hardware paths require separate evidence in this project. The finite BF16
8-by-16 VM tile checks its own 32-byte result; a subnormal/NaN oracle remains
separate.

The public source tree at revision
`9b9cf0fdc78df00cdc430eae725a5ad9084a735e` was inspected as a read-only
[GitHub tarball](https://api.github.com/repos/furiosa-ai/furiosa-opt/tarball/9b9cf0fdc78df00cdc430eae725a5ad9084a735e)
(`SHA-256 d02185fd4bba2467d55c010d52d219d22e746d940acc8d3f0ad7be6cbb9d01e5`,
383 `.rs/.md/.h/.c/.toml/.py` files). Exact source searches found zero
`tuc_command_t` and `TUC_COMMAND_` occurrences. The tree contains references
to vISA/LIR/EDF and `npu-visa-translate`, while the actual
[`furiosa-opt-lower` entrypoint](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-lower/src/lib.rs)
identifies a prebuilt, hidden `furiosa-opt-lower-impl` library; its
[`build.rs`](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-lower/build.rs)
downloads the static archive. The local `tuc.h` used for the seven-bit
encoder came instead from the pinned released compiler binary by the
extraction procedure above. The public runtime's
[image ABI](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/abi/README.md)
defines task packaging and host/device agreement. TUC effects require
independent witnesses.

| Evidence layer | Established here | Open contract for full ISA/PCI guarantee |
| --- | --- | --- |
| Public Furiosa architecture, changelog and runtime source | Hardware capacities, supported high-level operation types, numeric caveats, 64-entry queue model, signed-image and host ABI | All 128 command meanings, valid operand domains, exact output/fault semantics and full driverless PCI register contract |
| Pinned released binary extraction and local serializer | Seven-bit opcode location, 128 encodable values, selected named records and packing | Whether each value is supported, reserved, generation-specific or depends on hidden setup |
| Archived 512-row queue sweep | Four zero-initialized command words per value; bounded `Retired`, `Pending` or IPC failure observations | Independent command effects, postconditions, complete legal operands, timeouts and reset behavior |
| Current VM-instantiated PolyASM receipt | Exact direct VFIO affine/BF16/key-projection output for selected native task sequences | Universal TUC execution semantics, full PCI error/interrupt coverage, all hardware features |

One VM process can carry a single comprehensive ISA suite after a contract
is defined for each supported value: exact task bytes and legal setup;
guarded memory, SFR and register before/after states; independent expected
values, including special numerics; completion and fault outcomes; and
deterministic queue/session recovery. Reserved and generation-specific
values need independently sourced expected rejection behavior. A single
`wasm-direct run --machine rngd` invocation must retain device identity,
bootloader/firmware hashes and raw case receipts. The current 512-row probe
is an opcode-field experiment, and the current selector refuses that sweep
before placement. The strict per-opcode effect gate therefore remains
**0/128**; a concrete all-ISA pass/fail vector awaits per-opcode effects and
legal operands beyond the reviewed public files and archived zero-operand
schedules.

### Hardware-error bit classification in the vendor driver

The pinned `furiosa-driver-rngd-2026.3.1` source
`src/npu_pdma_pci.c:615-637` (SHA-256
`7888590fb56e7c5d94224e02c49486301f9791172eaee25197d651fccf983ad3`)
checks `HW_ERROR` during probe. PLL-lock failure bit 0 and HBM-training
failure bit 1 return `-EIO`; invalid power-sense bit 2 emits `Pwrsense
invalid` and probe continues. `src/doorbell_hw_error.h:22-24` defines
those masks. A raw `HW_ERROR != 0` gate in the independent driver has a
stricter meaning than this vendor probe contract and can reject a usable
card on power-sense bit 2. Vendor `src/npu_mgmt.c:96-105` (SHA-256
`0fd39c25e07c2aca9f147e41f75c6f9ebc6f4e3fbf9af2be198a2801321c7d48`)
gates an admin command on the software `npu_hw_is_err` state. The independent
implementation instead read the raw BAR value. `src/npu_trace.h:71-87` (SHA-256
`722a2de0cd784e733a61f018fa05949fe876131270c5232442435f32fdcd00be`)
increments that state through `npu_hw_err`; the power-sense branch calls
plain `dev_err`.

In the independent four-card Linux VFIO VM, the preserved guest log
`/mnt/build/polytime-npu-work/driver-agent-4card-driver-vendor-error-guest.log`
(SHA-256 `34d0a382ce4aba28d2e3564a07505694064f66b4ab8bd617fc92a9c86934b4d1`)
records card 0 with `HW_ERROR=0x4` at line 744, four bound card nodes at
747-772, then a device-serial-number `IoError` and only cards 1-3 in
`furiosa-smi info` at 773-781. The archived log establishes that failure;
the source comparison identifies the divergent gate. The corrected driver
removes the raw BAR gate while preserving its faulted-queue guard. A fresh
16 GiB Linux VFIO VM bound all four cards, and the installed `furiosa-smi
info` listed npu0 through npu3 with 36–39 W. It printed
`OFFICIAL_VM_DRIVER_READY`, powered down, and restored all four host
drivers. Its guest log is
`/mnt/build/polytime-npu-work/driver-agent-4card-driver-admin-gate-guest.log`
(SHA-256 `705431f0af79c7ca7a1b0eaafe27c222018a8df7fc6e381532a7dd4e1213d142`);
the wrapper log is
`/mnt/build/polytime-npu-work/driver-agent-4card-driver-admin-gate.log`
(SHA-256 `af74672f3253bb01635219212a960578c3a86b675d27b5657b3f067f4f9ce6d8`).
Full-model serving remains a separate VM result.

### Official 2026.3.0 serving entry and peer-memory boundary

The installed `furiosa-llm==2026.3.0` server code at
`/mnt/build/venvs/furiosa-llm-2026.3.0/lib/python3.12/site-packages`
passes the resolved `npu:...` device string into
`furiosa.llm_native.llm.NativeLLMEngine`
(`furiosa_llm/api.py:426-433,505-510`, SHA-256
`56223e07459ea6a4987e6412ce5aff2474a75cfec9d1f572b3210d54642a03f9`).
Automatic device selection calls `furiosa_smi_py.list_devices` and reads each
PE's `core_status` (`furiosa_llm/utils.py:513-540`, SHA-256
`58224088dcd5042c3102d507b3a5b173e97caceb94683e2c6ffad43c9ab01014`).
These are the Python entry contracts for the four-card server.

A read-only byte search of the three installed native extensions counted
zero exact ASCII `p2pmem` and `P2PMEM` substrings. The inspected files and
SHA-256 values are `furiosa/llm_native.cpython-312-x86_64-linux-gnu.so`
`3cd726474870d6b38b2fd7c636f2884d9b6efd51c0b2899e978035affbe716f8`,
`furiosa/native_llm_common.cpython-312-x86_64-linux-gnu.so`
`540d44fde247f32074cbd603f248c07f1eadb1f71cb7af96d4a35dacc5a1548a`,
and `furiosa/native_torch.cpython-312-x86_64-linux-gnu.so`
`faf48a92d1b4fe8d35576164c50f45adc230732784ff82d89ebbb2029c712219`.
The `furiosa_llm` Python source scan likewise found zero explicit p2pmem ioctl or mmap
calls. This static search defines the visible symbol/path evidence; runtime
syscalls remain the decisive witness for actual peer-node use.

The vendor driver defines two distinct peer interfaces. Its
`src/npu_dmar_ncdev.c:222-338` (SHA-256
`3361e8474ac7cdce9804db5c9110627d600e08526b08b40511b907b0b40fbae6`)
handles `NPU_DMAR_SET_GROUP` (`'N'/0x05`,
`include/npu_mgmt_uapi.h:45-60,72-78`, SHA-256
`20222ecc7709849e419e578c068a7fc659a4aaee4d40cdd7c26566713fe9fb12`).
It sorts the local/remote NPU descriptors, maps each remote BAR2 4-GiB
window and BAR4 47.5-GiB DRAM window for PCI DMA, programs the SoC ATU,
and returns remote DMA addresses and sizes. The separate
`/dev/rngd/npu{N}p2pmem` interface returns BAR4 peer-pool metadata and PCI
distance and maps allocated `pci_p2pdma` pages into a shared VMA
(`src/npu_p2pmem_ncdev.c:66-178,221-268`, SHA-256
`654210baf0e4138274209d361024e33c8e225b85442d667c872a687fd52c80ee`).
The installed UAPI `include/npu_p2pmem_uapi.h:23-36` has SHA-256
`1ade8a12f560488d68fbdfe15b9320a3899cb0c70754166d9c608ddac9946870`.

The official four-card VM boot log
`/mnt/build/polytime-npu-work/official-gpt-oss-baseline-2026-09-24/serve-tokenid-final.log:541,550,559,568`
records all four 47.5-GiB P2PDMA pools at driver probe, followed by a
working HTTP server. Pool registration establishes the driver's provider
state. A future syscall trace can establish whether that particular
`NativeLLMEngine` session opens the peer-memory node, calls its ioctls or
maps a VMA; the current source and VM receipts establish the separate
`dmar` and `p2pmem` ABI contracts.

The independent driver's first 104 GiB four-card serving VM reached the
official TP32 32-PE mesh, then the SDK reported `npu0pe0-3: EINVAL` before
HTTP readiness. A second VM kept the same official checkpoint and recorded
90 userspace syscall traces. The first device error in those traces is
`ioctl(.../dev/rngd/npu{0..3}dmar, _IOC(READ|WRITE, 'N', 5, 0xc8), ...) = -1
EINVAL` on each card. `0xc8` is 200 bytes. The installed C flexible-tail
`npu_dmar_group_desc` encodes an eight-byte header; the 2026.3 SDK allocates
eight 24-byte descriptor slots and encodes the 200-byte capacity. The
independent `node::control` originally admitted only size eight, so it
rejected the official SDK before `peer::set_group` or PE open. The bound
descriptor parser still limits `remote_num` to seven. The preserved guest
log is `/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-diagnostic-guest.log`
(SHA-256 `ef8d356d7167c4c9e57b3e0c09a9fd72e0393d3ce5256fe79279c5eee0f9fa6a`);
the 90 trace files are pinned by
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-diagnostic-trace/SHA256SUMS`
(SHA-256 `510db85311e3560c7241f5b54860ec0ef4900e2343323aa4647b9700ce39a280`).
The observed SDK request size is now admitted by the independent parser.
The next 104 GiB VFIO VM established the first peer group on each of four
cards. The SDK opened a second DMAR session and submitted the same group;
the independent driver's PE quiescence guard returned `-EBUSY`. The SDK
surfaced `npu0pe0-3: EBUSY` before HTTP readiness. The guest log at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-dmar-200-guest.log`
has SHA-256
`04e627f2e6f628f7f35b0a9b14c0f4ba73a02c672cbfb9eb102e9274732657f5`;
the syscall trace manifest at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-dmar-200-trace/SHA256SUMS`
has SHA-256
`010bcbfd4d7e8e592f1e5c1b554b86cf273dba625ccefa8a5fd182715b7ee953`.
The guest's `furiosa-smi ps` returned an empty table after engine failure.
All four host driver bindings were restored after this VM.

This second ABI difference was resolved against the vendor's
`src/npu_dmar_ncdev.c:260-270`: when `p2p_map2[vid].addr` exists, the
vendor copies the established BAR4 address and size into the new request
and continues without another remap or firmware command. That source
reuses the mapping by local virtual ID alone. The independent driver now
recognizes a repeated group only when ATS, local virtual ID and the sorted
remote chip/virtual IDs match its active group. It returns the existing
addresses before PE quiescence; a changed group still requires quiescence.
This exact-match rule supports the observed SDK replay and prevents a
different peer set from inheriting stale DMA addresses. The compiled
combined module has SHA-256
`b5425fe8b0b811be660f94552437af14d3bf3dbe411692915638cfa8fb913d34`;
the corresponding source stamp is
`924f82462909c5536435f36b0b3608d88429c9b837e29179d6beda35c74a285f`.
The next 104 GiB VM records whether the official engine advances beyond
this replay contract.

That VM returned success for the repeated `NPU_DMAR_SET_GROUP` on all four
cards. The next official SDK operation was management ioctl `N/3`, the
`PE_ATU` command for PEs 4–7. The independent driver returned `-EBUSY`
because `peer::program_atu` required *every* PE on the card to be closed,
while PEs 0–3 were already open. The guest reported `npu0pe4-7: EBUSY`
before HTTP readiness. The preserved guest log
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-dmar-reuse-guest.log`
has SHA-256
`7694b75563c215766d89109b76903ccb42df6be27d3192c7e64a08f99cfcedd9`;
its syscall trace manifest
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-dmar-reuse-trace/SHA256SUMS`
has SHA-256
`2182d1604df901e0ae2b52b9b72f3baaa7546b262f916b05640042e30528bc00`.
The VM powered down, and all four host driver bindings were restored.

The pinned vendor `src/npu_mgmt_ncdev.c:214-297` (SHA-256
`dd95fe9c69b0593dcfc5d6f1831042fa200129094fd5e935f139d86fa7037cd8`)
encodes the requested `pe_ids` mask into `PE_ATU` and updates the selected
PE data entries. The independent driver's placement gate now tests that
mask against open PE ownership, allowing the disjoint second group while
retaining the overlap guard. The combined module has SHA-256
`3154fc7d06212efe22c03c38485c3cbc1f0cac1ec32d619f15f9314918bb5405`
and source stamp
`a02b699a488b5ab011e79117f1271162aab1d2927829b1985e660735a2649296`.
Its VM result is the next hardware witness.

The 104 GiB VM with this PE-mask gate passed both DMAR sessions and both
disjoint PE-group ATU calls on all cards. Each `pe0-3` and `pe4-7` node
opened; each capability ioctl returned 2. Eight 96-byte shared PE mappings,
eight `io_uring_setup` calls and eight `io_uring_enter` calls completed.
The native engine then surfaced `loading EDF
edfs/first_tokenwise_tw4.edf` and closed before HTTP readiness. The guest
log `/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-atu-mask-guest.log`
has SHA-256
`01c91c2bc6ff8ad994d4c26e1047b5b41d1e51946b7f320fb37835d6c5335f1b`;
its syscall trace manifest
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-atu-mask-trace/SHA256SUMS`
has SHA-256
`36d35b322f41f23424af355989ba2c23a1d90c3d40b03c08adad31096924db96`.
The trace captured successful submission but not the PE IPC CQ payload or
EDF file/PDMA transfer results. The next diagnostic records SQE buffer
lengths, PE opcode-1 CQ header/result and channel read/write failures in
one VM. The four host card bindings were restored after this run.

The fifth 104 GiB VM added kernel logs at the `node_uring_cmd` descriptor
and PE SQ/CQ exchange, preserving the syscall trace. Eight PE groups each
sent an `io_uring` IPC request with `in_len=buf_len=222`; all eight
completed with four CQ words, 32 response bytes and first response word
zero. The native engine entered DP-group loading, then reported
`loading EDF edfs/last_tokenwise_moe_with_lm_head_tw4.edf` before HTTP
readiness. The guest log at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-ipc-diagnostic-guest.log`
has SHA-256
`6391eda7434f6e22d8985856926568be702dfa28604a880cdccf0d35c2ba1244`;
its syscall trace manifest at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-ipc-diagnostic-trace/SHA256SUMS`
has SHA-256
`544de604dcae0fd97a06b68f20448f4f8786bb2bdf46bc5f320a547c7c33c241`.
All four host driver bindings were restored, with no QEMU process left.
The kernel's `io_uring/uring_cmd.c:277-287` completes a synchronous
callback return of zero as CQ result zero; vendor `npu_pe_ncdev.c:713-742`
uses an asynchronous completion instead, and `pe_ipc.c:234-249,324-345`
also reports result zero. The observed callback contract therefore matches
that core completion value. The later EDF failure remains an unresolved
payload, DMA or loader contract, rather than a proven `io_uring` submission
failure.
