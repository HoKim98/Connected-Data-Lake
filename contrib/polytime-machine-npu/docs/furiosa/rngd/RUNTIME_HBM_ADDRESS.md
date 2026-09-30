# 자체 런타임 HBM 주소 공간

2026-09-29. `runtime/driver.rs`의 관리 ATU·PDMA·PE 주소를 연결한다.
변수 A는 `DriverConfig.hbm_base`, O는 세션 arena 안의 byte offset이다.

| 경계 | 주소 |
|---|---|
| PE가 읽는 가상주소 | `0xc020000000+O` |
| task argument slot | `0x20000000+O` |
| 관리 ioctl3의 HBM base | `A` |
| PDMA ch0 descriptor의 local 주소 | `A+O` |
| HBM physical 주소 | `A+O+0x10000000` |

PF의256MiB reservation은 관리 HBM 창과 PDMA에서 공통 적용한다.
`allocate`와 `dma_address`는 같은 PF-local 기준을 사용한다.
기본 A는0xc020000000, arena 크기는47GiB다.
여러 카드의 공유 텐서는 [RESIDENT_SHARED_HBM.md](RESIDENT_SHARED_HBM.md)의 별도32bit 구역에 배치한다.
커널 PDMA는 `module/node.rs`의 `PF_HBM_OFFSET=256<<20`을 더한다.
커널의 `peer.rs::program_atu`는 관리 명령0에 base·size를 전달한다.
PE remote DMA는512MiB 기준을 뺀 뒤 A와 PF256MiB를 더한다.
두 함수에 걸친 원형 주소식은 [PE_PEER_HBM.md](PE_PEER_HBM.md)에 둔다.

OP-TEE 원형의0x1eab4는 PE ATU HBM 구성을 기록한다.
+0x1008은 base low32,+0x100c는 `(base>>32)-0xc0`를 받는다.
+0x1010/+0x1014는 size low32/high32를 받는다.
명령8은 PE별 유지 byte를 읽어 이 구성을 보존한 뒤 peer 창을 준비한다.

```sh
aarch64-linux-gnu-objdump -D -b binary -m aarch64 \
 --start-address=0x1eab4 --stop-address=0x1eb34 \
 /mnt/build/polytime-own-runtime/management-firmware/management-2026.2.2-optee.bin
```

## 실제 Run에서 읽은 주소

Qwen의 첫 상주 task registry는 address=0xc030f60000, bytes=0xc9d0,entry=0이었다.
기존 PDMA 전송은 PF reservation을 먼저 빼고 descriptor를 만들었다.
그 결과 physical0xc030f60000에 프로그램을 썼고 PE는physical0xc040f60000을 읽었다.
활성 PE0의 SRAM 첫16B는 `c3bab4ba473c98bbfd3bfa3a93bc533c`였다.
physical0xc040f60000의 첫16B도 같은 값이었고 BF16 가중치 영역과 연결됐다.
physical0xc030f60000의 첫16B는 `a9050014050096d2261c0072e501a0f2`였다.
이는 branch로 시작하는 실제 AArch64 task 이미지다.
첫 Run은 STATE+b0에ESR_EL1=0x02000000을 기록하고 status−5를 돌려줬다.
이 ESR의 EC0은 실행한 명령의 예외를 나타내며 원인 해석은 명령 바이트에서 시작한다.

## 활성 세션에서 직접 읽기

SPM 읽기는 PE group FD를 보유한 활성 코어의 수명 안에서 수행한다.
아래는 NPU VM 안의 자체 채널을 통한 physical HBM 읽기다.

```python
import os
fd = os.open('/dev/rngd/npu3ch0', os.O_RDWR)
for physical in [0xc030f60000, 0xc040f60000]:
    data = os.pread(fd, 16, physical - 0x10000000)
    print(hex(physical), data.hex())
os.close(fd)
```

관리32bit 읽기와 SPM pointer는 [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)에 둔다.
현재 부팅의 SPM pointer는 Image+0x836e08에서 읽는다.
task1의 registry는SPM+0x2c0010에 address:u64,bytes:u32,entry:u32를 담는다.
실행 창은SPM+0, exception ESR/FAR는SPM+0x2b00b0/b8에 둔다.
새 세션은 같은 A를 ATU와 PDMA에 전달하고 모든 프로그램·텐서에 같은 변환을 적용한다.
