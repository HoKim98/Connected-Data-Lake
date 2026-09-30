# 관리 CPU를 통한 PE ATU 구성

2026-09-29. 관리 펌웨어2026.2.2의 PCI 공유 메모리와 Linux TEE ABI를 사용한다.
호스트 구현은 `src/runtime/management_atu.rs`, 관리 CPU용 ELF 생성기는
`src/runtime/pe_bootstrap.rs::emit_management_atu`다.
장치의 기존 관리 펌웨어가 명령을 수신하며, 자체 ELF는 Linux syscall을 직접 호출한다.
호스트 SDK와 TEEC 라이브러리의 실행·링크 횟수는0이다.

## 원본 추출

입력 패키지와 Image 추출 명령은 [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)에 둔다.
전체 펌웨어에서 gzip offset98f110의 스트림을 풀면25,911,296B newc 자료를 얻는다.

```python
from pathlib import Path
import zlib, stat
p=Path('/mnt/build/polytime-own-runtime/management-firmware')
b=(p/'package-2026.2.2/lib/firmware/furiosa-rngd/rngd_fw_v2026.2.2.bin').read_bytes()
b=zlib.decompressobj(31).decompress(b[0x98f110:])
i=0
while b[i:i+6]==b'070701':
    v=[int(b[i+6+j*8:i+14+j*8],16) for j in range(13)]
    name=b[i+110:i+110+v[11]-1].decode()
    start=(i+110+v[11]+3)&~3
    data=b[start:start+v[6]]
    i=(start+v[6]+3)&~3
    if name in ('bin/pci_ftpd','usr/bin/sdevmem') and stat.S_ISREG(v[1]):
        out=p/'rootfs'/name
        out.parent.mkdir(parents=True,exist_ok=True)
        out.write_bytes(data)
```

`pci_ftpd`의 ELF 심벌이 command dispatcher와 queue 구조를 제공한다.
`objdump -d -C`에 아래 PC 범위를 주면 각 필드의 적재·게시 명령을 읽는다.

| PC 범위 | 동작 |
| --- | --- |
| `402034..402368` | SQ/CQ 인덱스와 고정 슬롯 |
| `4036a8..40392c` | 명령 문자열 실행과 출력 포맷 |
| `40449c..4044c4` | opcode1..107 jump table, table VA40972c |
| `40496c..4049b4` | opcode12 → command executor |

## PCI 공유 메모리 계약

관리 ioctl248B의 ID128 payload4는 제어 구역, payload5는 데이터 구역을 돌려준다.
결과3words는 offset low32/high32와 size32다.
npu3 직접 결과는 제어`04200000/00100000`, 데이터`04300000/02000000`이었다.
관리 Image base는ffffffc010000000이다.
Image+834260의 u64는 공유 메모리 가상 base이며 직접 값ffffffc020000000이었다.
물리 base는c010000000, 호스트 BAR4의 offset은 결과 offset과 같다.
호스트 구현은 관리 READ32/WRITE32와 동적 base를 사용한다.

| 제어 구역 offset | 배치 |
| --- | --- |
| `0,4` | SQ head,tail; 각u32, 증가 후AND1023 |
| `8,c` | CQ head,tail; 각u32, 증가 후AND1023 |
| `1000` | 고정 SQE264B: opcode32,count32,문자열256B |
| `61000` | 고정 CQE272B: opcode32,count32,status32,reserved32,payload256B |

단일 명령을 게시하며 SQ/CQ 각각 head=tail인 상태에서 시작한다.
SQE를 쓴 뒤 SQ tail을 게시하고, CQ tail 증가를 받은 뒤 status를 읽고 CQ head를 게시한다.
opcode12의 문자열은 끝0을 포함해256B 안에 둔다. 장치 daemon은1초 간격으로 SQ를 읽는다.
데이터 구역 header의 +0=`f2542022`, +4=전체 출력 크기, +28=본문 크기다.
본문은+140에서 시작하며 각 출력 줄 뒤에0바이트를 둔다.
자체 구현은 이번 명령 완료 뒤의 본문만 읽는다.

2026-09-29 직접 게시한 `ls /dev/tee* /sys/kernel/debug/renegade`가 완료status0을 돌려줬다.
출력에서 `/dev/tee0`, `/dev/teepriv0`, `secure_iatu`, `secure_oatu`, `secure_pe_atu`를 읽었다.
`secure_pe_atu` 아래에는 pe0_atu..pe7_atu와 pe_atu_err_report_on이 있다.

## 자체 관리 ELF와 TEE 호출

`polytime-npu-image --kind management-atu --pe-mask 15 --peer 0 --output /tmp/polytime-atu.elf`
명령이 선택 마스크와 가상 ID를 고정한 AArch64 ELF를 생성한다.
ELF64 little-endian, machine183, entry200080, PT_LOAD base200000을 사용한다.
syscall 번호는 openat56, ioctl29, write64, exit93이다.
TEE UUID는 `1b291ebe-6684-11ed-9bc1-e73b06831304`다.
UUID의 network byte 배열은 관리 Image+513940에 있고,
native UUID 배열은 OP-TEE+95b20과 `sdevmem`의400c04..400c30에 있다.

| ioctl | 인수 |
| --- | --- |
| `8010a402` | buf_data16B → open_session56B; UUID16, client16, login0, cancel0, session/ret/origin, count0 |
| `8010a403` | buf_data16B → invoke24B + parameter4×32B |
| `8004a405` | session ID32 |

invoke header는 func8,session,cancel0,ret,origin,count4다.
각 parameter는 attr64,a64,b64,c64이며 attr1을 사용한다.
a값은 순서대로 physical PE,group mask,virtual ID,fused flag다.
fused flag는 mask의 선택 PE 수가2개 이상이면1이다.
선택된 physical PE마다 명령8을 호출하고 세션을 닫는다.
관리 펌웨어의 같은 인수 구성은 Image35d224..35d2a4에 있다.

출력 `PTATU 0 00000000`은 모든 선택 PE의 구성 완료를 뜻한다.
실패 출력의 첫 숫자는1=openat,2=open session,3=invoke이며 마지막8자리는 반환값이다.
호스트 prepare는 자체 ELF를 base64 문자열로 `/tmp/polytime-atu-MASK-VID`에 전송하고 실행한다.
실행 후 임시 파일을 삭제하고 자체 raw PE 업로드와 코어 시작을 이어간다.
PE의 모델 명령 경로는 [PE_BOOTSTRAP_RUNTIME.md](PE_BOOTSTRAP_RUNTIME.md)에 둔다.

2026-09-29 자체 gateway의 npu3/mask15/VID0 prepare가 완료 marker를 수용했다.
이어 자체 커널의 raw90,112B 적재와 PE0 tensor 준비가 시작됐다.
자체 PE는 core active 뒤4ms에 ready를 게시했고, Init과 후속 EDF 전송이 진행됐다.
같은 시점의 PE0 ATU conversion/table-invalid/fail0..3 상태는 모두0이었다.
관리 접근 복구는 PCI 명령12에서 NEC clock21f→reset3de0→idle request0 순서로 진행했다.
각 물리주소는80140010/80140014/80142008이며32bit 폭을 사용한다.
이 실행에서 관리 채널 재활성화 후 ID0 시간 초과가 이어졌다.
PCI 명령12로 관리 CPU에 `reboot -f`를 보낸 뒤 heartbeat39와 물리 PCIe 링크32GT/s×16을 읽었다.
관리 CPU 재기동은 VM의 해당 PCI endpoint 제거를 동반한다. VM 종료 뒤 같은 구성으로 다시 시작한다.
