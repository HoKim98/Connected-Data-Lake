# RNGD 관리 펌웨어의 PE 시작 계약

2026-09-29. 관리2026.3.0의 ID102 부팅 계약을 정적 명령열로 구체화한다.
입력은 공식 APT 패키지의 `rngd_fw_v2026.3.0.bin`,19,709,440B다.
실제 장치의2026.2.2 주소와 인증 호출 순서는 [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)에 둔다.
아래 PC는 추출한 ARM64 Image 또는 OP-TEE payload의 파일 상대 주소다.
분석 과정은 패키지 추출과 정적 명령 읽기를 사용했다.

## 입력과 추출 재현

```sh
cd /mnt/build/polytime-own-runtime/management-firmware
curl -fL 'https://asia-northeast3-apt.pkg.dev/projects/furiosa-ai/pool/noble/furiosa-firmware-image-rngd_2026.3.0_all_ab80b9258be3034775809478a33c36fa.deb' -o rngd-firmware.deb
dpkg-deb -x rngd-firmware.deb package
python3 - <<'PY'
from pathlib import Path
import struct
b=Path('package/lib/firmware/furiosa-rngd/rngd_fw_v2026.3.0.bin').read_bytes()
p=b.index(b'ARM\x64')-56
n=struct.unpack_from('<Q',b,p+16)[0]
Path('management-arm64-image.bin').write_bytes(b[p:p+n])
Path('management-optee.bin').write_bytes(b[0x30e00:0xc8608])
Path('management-board.dtb').write_bytes(b[0x18fecc:0x19c47b])
print(hex(p),n)
PY
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x361c54 --stop-address=0x361df0 management-arm64-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x35db10 --stop-address=0x35dc3c management-arm64-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x21190 --stop-address=0x21308 management-optee.bin
```

GPT header는 file `0x1000`, partition entry는 `0x1200`에 있다.
`DBG_CERT`는 LBA40..55, `ATF`는 LBA56..38487을 차지한다.
FIP header=`0x7e00`, 40B entry는 UUID16B/offset64/size64/flags64로 구성한다.
FIP offset은 FIP header를 기준으로 한다. 주요 payload는 다음과 같다.

| payload | firmware file offset | bytes |
| --- | --- | --- |
| OP-TEE header | `0x30c00` | `0x1c` |
| OP-TEE executable | `0x30e00` | `0x97808` |
| U-Boot | `0xc8800` | `0xa4348` |
| FIT container | `0x18fe00` | `0x11386bf` |
| Board DTB | `0x18fecc` | `0xc5af` |
| ARM64 Linux Image | `0x19ecac` | `0x840000` |

## ID102의 데이터와 반환 순서

관리 SQE는32bit word `[command,count,payload...]`다.
자체 driver의 payload는 `[pe_mask,virtual_id,total_bytes,address_lo,address_hi]`다.
직접 실행 SQE=`[0x66,5,1,0,0x16000,0x1e700000,0xc0]`다.
응답 first word=`0xffea0066`은command102/status−22를 담는다.

| ARM64 Image PC | 처리 |
| --- | --- |
| `361c58..361c64` | count≤4는주소0/raw size0을선택하여flash image경로로진입 |
| `361c68..361c78` | 전달주소와size가모두양수이면인증경로진입 |
| `361c7c..361cac` | 주소≥`0xc010000000`,주소+size≤`0xc01fffffff`,u64범위조건 |
| `361cbc` | `35db10(address,total_bytes,&raw_bytes)`호출 |
| `361cc8..361cd4` | 인증서비스가돌려준raw_bytes를`36a964(mask,vid,address,raw_bytes)`에전달 |
| `361dc4..361de4` | 인증서비스의오류코드를관리CQE의signed16bit status에전달 |
| `35db78..35dba4` | TEE command1,4개parameter;주소low/high,size,출력raw_bytes구성 |
| `35dbac..35dc0c` | TEE의 오류 ret 값을 host status−22로 변환 |
| `35dbb4..35dbbc` | TEE출력parameter에서raw_bytes저장 |

`0xc01e700000+0x16000=0xc01e716000`은 위 주소 범위 안에 있다.
관리 커널의 PE 초기화 `36a964`보다 인증 호출이 앞선다.
raw90112B 이미지와 아래 인증서 탐색 조건은2026.3.0의 인증 경계를 설명한다.
장치 내부 TEE 반환 원문은 별도 관측 대상이며 현재 관리 CQE 관측은−22다.

## OP-TEE의 PERT 구획

OP-TEE `21190`은 parameter 종류 `0x211`을 받는다.
`211a8`은 전달 물리주소와 size를 mapping하며 `211bc`가 cache 처리를 호출한다.
`21234..2127c`는 payload 내 `-----BEGIN CERTIFICATE-----`27B를 찾는다.
`21280..21290`은 raw 길이=`header_offset`, 인증서 길이=`total−header_offset−384`로 `20b14`를 호출한다.
`212f8`은 성공한 raw 길이를 출력 parameter에 저장한다.
탐색 실패는 `212e0→211dc→211ec`의 `0xffff0006` 반환으로 이어진다.
관리 커널 `35dc04`가 이 결과를−22로 변환한다.
이 값은 PE task의 PTN0 프레임 해석과 TUC 실행보다 앞선 부팅 경계에서 발생한다.

SDK3 전달물은 raw294912B+인증서·서명3589B=298501B다.
위 계약에 대입하면 raw=`0x48000`, 인증서3205B, 끝 서명384B다.
인증서는 RNGD Root CA와 PERT image identity를 연결한다.
공급 이미지 주소와 host 생성 규약은 [PE_BOOTSTRAP_RUNTIME.md](PE_BOOTSTRAP_RUNTIME.md)에 둔다.

## 관리측 물리 주소와 SFR

Board DTB의 `/furiosa_top`은64bit 주소/크기 cell을 사용한다.
PE index p=0..7의 관리측 base=`0x100000000+p*0x20000000`다.
아래 주소는 관리 CPU 물리주소다. PCI BAR aperture는 별도 주소 번역 조건을 갖는다.

| DTB 대상 | 물리주소/크기 |
| --- | --- |
| NEC | `0x80140000` / `0x4000` |
| PE SPM | `base+0` / `0x380000` |
| PE IPC | `base+0x400000` / `0x10000` |
| PE core control | `base+0x600000` / `0x100` |
| PEC | `base+0x800000` / `0x10000` |
| Tensor DMA | `base+0xc00000` / `0x400` |
| TUC | `base+0xc000000` / `0x400` |
| Slice | `base+0xe000000` / `0x410000` |
| Slice control | `base+0xeff0000` / `0x10000` |
| PE image staging | `0xc01e700000` / `0x1000000` |

| Image PC | SFR 동작 |
| --- | --- |
| `360970`, `3609c4` | NEC+`0x10`의bit`cluster*5+pe`를각각set/clear |
| `360a20`, `360a74` | NEC+`0x14`의같은bit를각각set/clear |
| `360ad0` | NEC+`0x2008+cluster*0x400`에bit pe를set하고+`0x2004`의set을기다림 |
| `360bd0` | 위+`0x2008`의bit pe를clear하고+`0x2000`의clear를기다림 |
| `367d70` | PEC+`0xc04`에read-modify-write OR7 |
| `367dc0` | PEC+`0xc08`에read-modify-write AND~7 |
| `367ef0` | PEC+`0xc00`에장치설정값low10bit저장;설정값0은−22 |
| `367e10` | PEC+`0xd24`low3bit=7이면+`0xd20`low3bitclear후+`0xd28`low3bit0대기 |
| `3681b0` | PEcore+4에read-modify-write OR`0x1f` |
| `368120` | PEcore+`58/38/70/90/94`에각각`8/8/3f/c0/ff`32bit게시 |
| `368200` | PEcore+8에read-modify-write AND`0xffffff00` |

`36a964`의 성공 순서는 NEC 준비→PEC 준비→SRAM 준비·raw 이미지 copy→PEcore 활성화다.
`368c70`은 주소/size가 양수인 경우 `368bb0`의 DMA copy를 선택한다.
주소 또는 size0 경로는 장치 flash의 `pe_boot.bin`을 선택한다.
`368bb0`은 raw 길이를 DTB의 SPM 크기와 비교한 뒤 DMA copy를 호출한다.

## DTB 주소 재현

```sh
dtc -I dtb -O dts management-board.dtb
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x360970 --stop-address=0x360ce0 management-arm64-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x367d70 --stop-address=0x367f5c management-arm64-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x368120 --stop-address=0x368250 management-arm64-image.bin
```

실제 VM에서 BAR0+`0x140000`과 BAR2 PEcore/PEC 읽기는 `0xffffffff`를 돌려줬다.
같은 시점의 BAR0 관리 SQ/CQ와 PLDA 영역은 각 큐 index와 CONTROL`0x030023a8`을 돌려줬다.
관리측 SFR 주소표를 PCI BAR의 직접 접근 주소로 사용하려면 aperture 번역을 먼저 구체화한다.
현재 VM에서 PE 시작 결과와 함수 응답은 계속 진행할 구현 경계다.
