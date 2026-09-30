# RNGD 포트의 DPC 해제

2026-09-29, 자체 VM PE 시작 중−110 응답 뒤9d 카드의 링크가 내려갔다.
호스트 `0000:9c:00.0`은9d 카드 하나를 연결하는 하위 포트다.
`lspci -t`로 연결 범위를 먼저 읽는다. 복구 명령은 해당 포트에 적용한다.
직접 상태: DPC capability=`0x220`, Trigger+, Reason01, Source9d00, RPBusy−였다.
Reason01은 endpoint의 ERR_NONFATAL 수신을 나타낸다.

[Linux dpc_reset_link](https://raw.githubusercontent.com/torvalds/linux/master/drivers/pci/pcie/dpc.c)는
링크가 내려가고 RP busy가 해제된 상태에서 DPC Status Trigger에1을 써서 차단을 해제한다.
이 포트의 status 주소는 capability+8=`0x228`이다.

```sh
ssh furiosa-npu-sandbox 'sudo lspci -s 9c:00.0 -vv'
ssh furiosa-npu-sandbox 'sudo setpci -s 9c:00.0 228.w=0001'
sleep 1
ssh furiosa-npu-sandbox 'sudo sh -c "echo 1 > /sys/bus/pci/rescan"; lspci -s 9d:; readlink /sys/bus/pci/devices/0000:9d:00.0/driver'
```

직접 실행에서9d 장치와 호스트 드라이버 binding이 복구됐다.
앞선 `reset_subordinate`와 rescan 실행은 Trigger+ 상태를 유지했다.
복구 뒤 동일한64 CPU·104 GiB·4카드 VM을 기동했다.
PE 시작 시간 초과의 개별 SFR 위치는 자체 드라이버의 주소별 오류 출력으로 좁힌다.
