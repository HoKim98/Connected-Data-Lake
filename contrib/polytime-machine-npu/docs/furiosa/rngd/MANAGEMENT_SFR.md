# 관리 2026.2.2의 실제 SFR 접근

2026-09-29. 자체 드라이버 VM의 관리 ID113은 `2026.2.2, c96cc0d`를 반환했다.
이 문서는 해당 장치의 주소와 명령열을 사용한다.
관리 2026.3.0의 별도 부팅 순서는 [MANAGEMENT_BOOT.md](MANAGEMENT_BOOT.md)에 둔다.
자체 transport와 주소 해석 구현은 `src/runtime/sfr.rs`다.

## 입력과 재현

```sh
cd /mnt/build/polytime-own-runtime/management-firmware
curl -fL 'https://asia-northeast3-apt.pkg.dev/projects/furiosa-ai/pool/noble/furiosa-firmware-image-rngd_2026.2.2_all_b7c827f085546525358debba6d30db55.deb' -o rngd-firmware-2026.2.2.deb
dpkg-deb -x rngd-firmware-2026.2.2.deb package-2026.2.2
python3 - <<'PY'
from pathlib import Path
b=Path('package-2026.2.2/lib/firmware/furiosa-rngd/rngd_fw_v2026.2.2.bin').read_bytes()
Path('management-2026.2.2-arm64-image.bin').write_bytes(b[0x19e060:0x9de060])
Path('management-2026.2.2-optee.bin').write_bytes(b[0x30e00:0xc7608])
Path('management-2026.2.2-board.dtb').write_bytes(b[0x18eecc:0x19ba77])
PY
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x361a68 --stop-address=0x361b30 management-2026.2.2-arm64-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x3703c4 --stop-address=0x3708a8 management-2026.2.2-arm64-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x36e524 --stop-address=0x36e798 management-2026.2.2-arm64-image.bin
```

ARM64 Image 크기는 `0x840000`, OP-TEE는 `0x96808`, DTB는 `0xcbab`다.
Linux banner는 `5.10.73-2026.2.2-gc96cc0d8e98d-dirty`다.
Image 파일 상대 PC를 아래 표의 기준으로 사용한다.

## 관리 READ32/WRITE32 계약

자체 management node의 ioctl은 `0xc0f84e02`, 인수는248B다.
SQE124B 뒤 CQE124B를 배치한다. 양쪽 word0은 명령, word1은 payload word 수다.
CQE word0의 high16은 signed 상태, low16은 명령 ID다.
ID100 payload=`[address_low,address_high]`, 결과 payload는 u32 하나다.
ID101 payload=`[address_low,address_high,value]`, 결과 payload 수는0이다.
두 명령의 주소는 관리 CPU의 가상주소다. handler는 `361ac8`, `361a98`이다.
READ32/WRITE32를 이용한 NEC clock/reset/idle 조작이 직접 실행에서 완료됐다.

장치의 Image 가상 base는 `0xffffffc010000000`이다.
base+0은 실제 `0x14190000`, base+`0x361a84`는 `0x94003a50`을 돌려줬다.
pointer는 low32/high32를 각각 읽어 결합한다. 다음 코드는 VM 안에서 실행한다.

```python
import fcntl, struct
with open('/dev/rngd/npu0mgmt', 'r+b', buffering=0) as f:
    def read32(address):
        b=bytearray(248)
        struct.pack_into('<IIII',b,0,100,2,address&0xffffffff,address>>32)
        fcntl.ioctl(f,0xc0f84e02,b,True)
        return struct.unpack_from('<I',b,132)[0]
    at=0xffffffc010000000+0x834268
    nec=read32(at)|(read32(at+4)<<32)
    print(hex(nec),hex(read32(nec+0x10)),hex(read32(nec+0x14)))
```

직접 결과는 NEC=`0xffffffc010b08000`, +10=`0x210`, +14=`0x3def`였다.
NEC+`2000/2004/2008/2400/2404/2408`은 각각 `0xf`였다.

## 보드 데이터와 PE0의 매핑

아래 저장 위치는 Image base에 더한다. PE별 pointer stride는8B다.
주소는 현재 부팅의 직접 결과이며, 구현은 매번 pointer를 읽는다.

| 저장 위치 | 내용 | PE0 직접 값 |
| --- | --- | --- |
| `834250` u32 | silicon bank | 0 |
| `834268` u64 | NEC pointer | `ffffffc010b08000` |
| `836d70+8*p` | PEC pointer | `ffffffc010bd0000` |
| `836db8+8*p` | PEcore pointer | `ffffffc0108e5000` |
| `836f80` | spare slice 번호 배열 pointer | `ffffff80047de180` |
| `836f88+8*p` | slice pointer | `ffffffc013000000` |
| `836fc8+8*p` | slice control pointer | `ffffffc010e10000` |
| `8380d8+8*p` | TUC pointer | `ffffffc010c21000` |
| `838120+8*p` | tensor DMA pointer | `ffffffc010c43000` |
| `838178+48*p` | physical PE/local PE/cluster: 각u32 | 0/0/0 |

ID120 결과9words는 `[1,1,354,1,1,1,1,1,3]`이었다.
첫8words는 `35f1a4`의 PE 설정값, 마지막 word는 `35f170`의 장치 설정값이다.
`36d900`은 PE 설정값의 low10bit를 PEC+`c00`에 쓴다. 설정값0은−22로 처리한다.
`7d2230`의 reset 주파수는500,000,000Hz였다.
`371394`는 Hz 입력을 올림한 kHz로 cpufreq 경로에 전달한다.

## 시작·종료와 SFR 필드

실제 ID102 handler `361a68`은 count>4의 주소·크기를 `3703c4`에 직접 전달한다.
초기화 중 SRAM 적재 `370790→36e6d0→36e524`에서 `36e594→35d910` 인증을 호출한다.
`35d978`은 TEE 명령1, parameter4개를 구성하고, `35da04`가 TEE 오류를−22로 바꾼다.
따라서2026.2.2는 NEC/PEC/슬라이스 준비 후 인증 단계에 도달한다.
2026.3.0은 ID102 handler에서 인증을 먼저 수행한다.
직접−22 결과의 원인을 더 좁힐 때 이 실행 순서와 PEC 설정0 경로를 함께 다룬다.

| 순서/PC | 동작 |
| --- | --- |
| `3704f0→35d224` | TEE 명령8: physical PE,group mask,virtual ID,fused flag |
| `370514→371394` | PE reset 주파수 적용 |
| `370528→360770` | NEC+10의 bit`cluster*5+local` set |
| `37053c→360874` | NEC+14의 같은 bit clear |
| `370550→3609d0` | NEC+`2008+400*cluster`의 local bit clear; +2000 clear 대기 |
| `370560→36d780` | PEC+c04 OR7 |
| `370568→36d7d0` | PEC+c08 AND~7 |
| `370588→371394` | 정규 PE 주파수 적용 |
| `370594→36d900` | PEC+c00 설정low10bit |
| `3705a4→36d820` | PEC+d24 low3bit가7이면 d20 low3bit clear; d28 clear 대기 |
| `3705d4→36efd4` | slice control+8에 `ordinal|(fused<<32)` u64 |
| `3705f0→36f154` | physical slice0..64의 +0에 logical 번호 u64 |
| `370600→36ee94` | spare 외 slice의 +308에3→0, +300에ffff를 각각u64 |
| `370658→36f364` | TUC+8에 fusion word u64 |
| `370680→36f530` | tensor DMA+8에 같은 fusion word u64 |
| `370698→36e150` | SPM/IPC 각각4KiB씩 zero DMA |
| `370790→36e6d0` | image 인증·raw 부분 DMA 적재 |
| `37081c→36dbc0` | PEcore+4 OR1f |
| `370824→36db30` | PEcore+58/38/70/90/94=`8/8/3f/c0/ff` |
| `37082c→36dc10` | PEcore+8 ANDffffff00 |

physical slice p의 base는 slice pointer+`p*0x10000`이다.
spare 번호s의 logical 번호는64, p<s이면p, p>s이면p−1이다.
fusion word는 low32=ordinal, bit32=선행 PE 있음, bit33=후속 PE 있음이다.
`3707a0→36f770`은 관리 타이머 상태 byte를 설정한다.
`370838/40/48`은 관리 IRQ 설정, `370874`는 그룹 IRQ 처리로 이어진다.
종료 `36fb40`: NEC idle 요청 set→+2004 set 대기→clock bit clear→reset bit set 순서다.

## PE 주소 변환의 별도 경계

OP-TEE `ff20..10004`는 IATU=`80000000/10000`, OATU=`80010000/10000`,
PE ATU=`80040000/80000` 물리 영역을 매핑한다. PE ATU stride는`0x10000`이다.
명령8 handler는 `1f040..1f17c`, low-level write는 `1ea3c→10198`다.
PE ATU+20/+24/+38에1, +3008에`0x3ffff`, +0에1을 쓴다.
`1ea44`는16개 peer 창과 local virtual-ID 창을 구성한다.
HBM 구성은 `1eab4`이며 앞서 ID0으로 정한 HBM 구역의 유지 플래그를 함께 사용한다.
BAR0의 물리 base80000000과 PE ATU base80040000의 차이는40000이다.
직접 BAR0+40000의 enable/routes 읽기는 각각ffffffff를 반환했다.
자체 커널의 `native_boot.rs`가 NEC/PEC/슬라이스/PEcore 시작·종료를 구현한다.
자체 PE의 모델 응답과 목표3 성능 수치는 실제 실행 완료 후 기록한다.

## 자체 raw 이미지 기동 연결

커널 소스 경로는 `examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module/native_boot.rs`다.
채널 ioctl4의 첫u32는 bit31=자체 raw 경로, low8=PE mask다.
`runtime/driver.rs::upload_bootstrap`이 bit31을 설정한다.
`pe.rs::start`는 CQ 등록 뒤 자체 시작 함수를 호출하고, close에서 자체 종료를 호출한다.
관리 banner 2026.2.2와 bank0을 선택하고, PE별 board pointer를 매번 읽는다.
PEC/PEcore/슬라이스/TUC/tensor DMA 제어는 관리32bit 명령과 동적 pointer를 사용한다.
BAR4의 staged image를 관리32bit 쓰기로 lead PE SRAM에 복사한다.
PE 물리 stride=`0x20000000`, SPM 크기=`0x380000`, IPC 크기=`0x10000`이다.
PEcore=`0x600000`, PEC=`0x800000`, tensor DMA=`0xc00000`, TUC=`0xc000000`이다.
slice=`0xe000000`, slice control=`0xeff0000`이다.
선택된 모든 PE의 tensor 하드웨어를 준비하고 lead PE ARM 코어를 기동한다.
PE_ATU의 HBM 범위는 관리 ID0, CQ outbound는 ID1이 구성한다.
관리 CPU의 TEE 명령8로 peer 창과+20/+24/+38/+3008/+0 초기화를 연결한다.
2026-09-29 자체 모듈은 Linux7.0.0-30용으로 링크 완료했다.
직접 실행에서 NEC 준비 후 BAR2 PEC+d28 읽기가ffffffff로 이어져−110을 반환했다.
같은 실행 뒤9d 포트가 DPC Trigger+ 상태가 됐다. [PCI_DPC.md](PCI_DPC.md)에 복구 순서를 둔다.
현재 구현은 PEC 제어를 관리 pointer로 옮겼으며, 자체 코어 기동을 마치고 Init 응답을 연결한다.

## SRAM 적재의 직접 경계

관리 Image+`836e00+24*p`는 SPM 물리주소, +8은 가상주소, +16은 크기를 담는다.
IPC 배열은 Image+`836ec0+24*p`에서 같은24B 배치를 사용한다.
PE0 직접 값은 SPM=`100000000/ffffffc011000000/380000`,
IPC=`100400000/ffffffc010cd0000/10000`이었다.
관리 PEC/슬라이스/TUC/tensor DMA 설정은 PE0에서 직접 완료했다.
그 뒤 BAR2+0의32bit 값은ffffffff였다.
BAR4 staged image의 첫u64=`f2a00400d2800000`을 BAR2+0에 적재한 뒤에도ffffffffffffffff를 읽었다.
후속 실행 경로는 관리 SPM pointer로 raw 이미지90,112B를 적재한다.
lead의 IPC queue1KiB와 PEC+`800+4*q`/+`900+4*q`를0으로 초기화한다.
SPM 전체 zero는 자체 raw 적재와 런타임의 상태 영역 초기화로 나누어 진행한다.
PEcore 시작 뒤 STATE+`a0`의 준비 상태와 예외 ESR/FAR를 읽어 기동 결과를 전달한다.

2026-09-29 npu1(물리9e)에서 관리 쓰기로90,112B 적재를 완료했다.
SPM 첫word=`d2800000`, PE0..3 tensor 설정 완료, core active 뒤12ms에 STATE+a0=1을 읽었다.
커널은 BAR2 SQ 초기 head/tail을 수용하고 opcode1·48B Init을 게시했다.
해당 Init은60초 뒤−110으로 끝났다. 다음 경계는 PE의 SQ 소비와 CQ 응답 게시다.
`native_boot::report`는 PE 정지 앞에서 ESR/FAR, SQ head/tail, header, INPUT 첫word를 함께 읽는다.
종료 뒤 NEC clock/reset은`210/3def`로 돌아간다. SPM 접근은 활성 코어의 수명 안에서 수행한다.

## CQ 접근 예외와 ATU 필드 연결

npu2(물리e3)의 자체 PE가 Init48B를 읽고 SQ head/tail을7/7로 진행했다.
INPUT 첫word=`304e5450`, STATE+a8=`59682f00`으로 Init timeout 값을 적재했다.
이어 CQ 첫읽기에서 ESR_EL1=`96000010`, FAR_EL1=`5000200000`을 기록했다.
이 값은 같은 EL의 data abort, synchronous external abort와 CQ 첫word 주소를 연결한다.
커널의 정지 직전 상태 수집에서도 같은 값과 header=`0106000000000001`을 읽었다.

DTB의 NEC physical=`80140000`, host doorbell SRAM=`80100000`, PLDA=`c0000000`다.
자체 드라이버의 BAR0 offsets=`140000/100000/40000000`과 물리 base80000000을 연결한다.
PE ATU peer 창i의 offset=`2000+16*i`, u32 네 개는 base low/high와 size low/high다.
초기 peer base=`4000000000+i*100000000`, size=`100000000`이다.
local VID의 창만 base=`100000000`, size=`100000000`으로 덮어쓴다.
코어 시작 직전 STATE+a0와 ESR/FAR를0으로 적재해 새 기동의 준비 상태를 받는다.
BAR0 enable/routes의 직접 값ffffffff에서 커널은−5로 끝났다.
PE 내부 ATU 첫읽기도 STATE+a0=2, ESR=96000010, FAR=80040000으로 끝났다.
현재 PE emitter는 관리 CPU에서 주소 변환을 준비한 뒤 자체 이벤트 루프로 진입한다.
관리 CPU의 PCI 명령12와 TEE 호출 경로는 [MANAGEMENT_ATU.md](MANAGEMENT_ATU.md)에 둔다.
