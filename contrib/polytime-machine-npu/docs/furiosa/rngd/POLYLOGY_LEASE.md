# RNGD polylogy lease

RNGD 카드의 선택·reset·모듈 적재·bind·VFIO 인계·VM·반납은 polylogy lease 하나로 집행한다. 카드 수와 위치는 그래프와 lease가 정한다.

| class 필드 | 값의 출처 |
|---|---|
| `vendor`, `devices` | `PCI_VENDOR_ID`, `rngd::PCI_DEVICE_ID` |
| `cluster_width` | `rngd::CLUSTER_PES` |
| `management_class`, `management_function` | `rngd_mgmt`, `busname` |
| `health_attribute`, `healthy` | `device_state`, `0` |
| `occupancy` | `pe_occupancy`(PE 수 = 줄 수) |
| `module` | `furiosa_rngd`, 자체 모듈 파일, `io_metrics`, `ipc_timeout_ms=3600000` |
| `host_link` | `Architecture::Rngd.pcie_link()` |
| `external_locks` | `/run/polytime-rngd-claim.lock` flock, 노드 스크립트가 더하는 mkdir lock |

`polytime-npu-claim --class`가 class JSON을 출력한다. `acquire` 요청의 `class` 필드가 `<state>/classes/furiosa.ai_rngd.json`을 쓴 다음 grant한다.

| mode | 사용처 | 함수 처리 |
|---|---|---|
| `host` | `DeviceClaim`(gateway, VM 안 runtime, VM 안 `polydoom-rngd`) | reset → `insmod` → bind → 관리 device 대기 |
| `vfio` | `npu-vm.sh`, `run-polydoom-rngd-vm.sh`, 노드 VM 스크립트 | single-member group 확인 → vfio-pci 인계 → `vm` |

`vm`은 카드마다 root port 하나를 만들고, root port의 `pref64-reserve`는 카드 64bit prefetchable BAR 합(RNGD 70 GiB)을 올림한 2의 거듭제곱(128 GiB)이다. `switches: true`는 host switch마다 root port + `x3130-upstream` + 카드별 `xio3130-downstream`을 만든다. SeaBIOS는 이 switch 아래 카드 두 장의 64 GiB BAR4 하나를 downstream window 밖에 두고, guest 커널은 그 BAR를 `failed to assign`으로 보고한다. 메모리는 카드의 NUMA node에 bind하고 SMBIOS uuid는 lease id다. qemu 직렬 출력은 `<state>/vm/<id>.log`다. `release`가 VM cgroup을 끝내고 모든 함수를 이전 binding으로 돌린다.

노드 스크립트의 polylogy 호출:

```sh
polytime-npu-claim --class | jq -c '{op:"survey", class:.}' |
  sudo wasm-direct-npu run --namespace polylogy --name control polylogy_control.poly | cat
```

`/etc/polylogy/config.json`의 `readySecs`가 qemu 기동과 관리 device 대기의 한도다. mkdir lock의 owner가 config `owner`와 같으면 lease는 그 lock을 바깥 holder에게 남긴다.
