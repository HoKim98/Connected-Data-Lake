# PE 이미지 적재 계약과 자체 기동

2026-09-29, 관리2026.2.2와 자체 Linux7.0.0-30 드라이버의 직접 실행을 기준으로 한다.
관리 바이너리 추출 명령과 주소 기준은 [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)에 둔다.

## 이미지 포맷

OP-TEE `21214..21230`은27B PEM 시작 문자열의 첫 위치를 찾는다.
그 위치 앞의 bytes가 raw PE 이미지다.
전체 크기에서 raw 크기와384B를 뺀 나머지가 인증서 체인 크기다(`21270..21280`).
`20b0c`은 체인을 파싱하고 첫 인증서를 root, 마지막 인증서를 leaf로 사용한다.
마지막384B는 RSA3072 PSS 서명이다(`20f80..20fa8`).
raw 부분에32B 알고리즘 결과를 적용하며 PSS salt 길이는 가변이다.
`20c74→4b86c`는 장치 root-key 상태를 읽는다.
`4b900..4b924`의 LCS≤1 또는3은 `ffff000b`를 돌려주고 `20ce8` 정책 분기로 이어진다.
그 외 상태는 장치 root material과 인증서 root material의 비교로 이어진다.

다음 명령으로 해당 명령열을 읽는다.

```sh
cd /mnt/build/polytime-own-runtime/management-firmware
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x20a00 --stop-address=0x21300 management-2026.2.2-optee.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x4b86c --stop-address=0x4b944 management-2026.2.2-optee.bin
```

## 자체 이미지 생성과 실행 결과

```sh
cargo run -p polytime-machine-npu --features linux --bin polytime-npu-image --   --output /mnt/build/polytime-own-runtime/authored-pe0.bin   --chip 0 --lead-pe 0 --peer 0 --peers 1
```

생성된 raw 크기는90,112B다.
자체 RSA3072 root와 leaf 인증서의 PEM 및 NUL을 이어3,071B chain을 구성했다.
raw 뒤 chain과384B PSS를 이어93,567B 적재 이미지를 구성했다.
개인 키는 소유자 전용 디렉터리와0600 권한 파일로 관리한다.
VM에서 HBM 구성 ioctl3은0, 이미지 업로드 ioctl4는93,567을 반환했다.
PE0 open은22번 오류를 반환했다.
관리 ID102는 인증 오류 및 PEC 설정0을 모두−22로 처리한다.
이 직접 결과의 해석 범위는 이미지 업로드 완료와 PE 시작 요청의−22 응답이다.
장치 root-key 상태와 TEE 내부 반환값은 별도 관측 대상으로 남겨 둔다.
2026-09-29 VM의 네 PCI 함수에서 BAR0+`10004c`의 LCS 값5를 직접 읽었다.
`4b900..4b924`의 LCS 분기는 이 값에서 장치 root material을 읽는 경로로 진행한다.
root material의 실제 내용과 인증 오류 위치는 별도 상태로 유지한다.

## 현재 자체 실행 경로

자체 런타임은 raw 이미지를 ioctl4의 bit31 경로로 적재한다.
자체 커널이 NEC/PEC/슬라이스/PEcore 순서를 수행하고 raw를 SRAM에 직접 복사한다.
실행 코드와 제어 SFR 계약은 [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)에 연결한다.
모델 상주 준비는 자체 PE의 Init 응답, EDF Load, Run 순서로 진행한다.
