# RNGD polylogy lease

RNGD 카드의 선택·reset·모듈 적재·bind·VFIO 인계·VM·반납은 polylogy lease 하나로 집행한다. 카드 수와 위치는 그래프와 lease가 정한다.

| class 필드                                | 값의 출처                                                                |
| ----------------------------------------- | ------------------------------------------------------------------------ |
| `vendor`, `devices`                       | `PCI_VENDOR_ID`, `rngd::PCI_DEVICE_ID`                                   |
| `cluster_width`                           | `rngd::CLUSTER_PES`                                                      |
| `management_class`, `management_function` | `rngd_mgmt`, `busname`                                                   |
| `health_attribute`, `healthy`             | `device_state`, `0`                                                      |
| `occupancy`                               | `pe_occupancy`(PE 수 = 줄 수)                                            |
| `module`                                  | `furiosa_rngd`, 자체 모듈 파일, `io_metrics`, `ipc_timeout_ms=3600000`   |
| `host_link`                               | `Architecture::Rngd.pcie_link()`                                         |
| `external_locks`                          | `/run/polytime-rngd-claim.lock` flock, 노드 스크립트가 더하는 mkdir lock |

`runtime::claim::rngd_class`가 class를 만들고, runner `experiment`가 그 JSON을 `acquire` 요청에 싣는다. `acquire` 요청의 `class` 필드가 `<state>/classes/furiosa.ai_rngd.json`을 쓴 다음 grant한다.

| mode   | 사용처                                               | 함수 처리                                       |
| ------ | ---------------------------------------------------- | ----------------------------------------------- |
| `host` | plan group `backend::deploy`(gateway, VM 안 runtime) | reset → `insmod` → bind → 관리 device 대기      |
| `vfio` | runner `experiment`의 노드 VM                        | single-member group 확인 → vfio-pci 인계 → `vm` |

`vm`은 카드마다 root port 하나를 만들고, root port의 `pref64-reserve`는 카드 64bit prefetchable BAR 합(RNGD 70 GiB)을 올림한 2의 거듭제곱(128 GiB)이다. `switches: true`는 host switch마다 root port + `x3130-upstream` + 카드별 `xio3130-downstream`을 만든다. SeaBIOS는 이 switch 아래 카드 두 장의 64 GiB BAR4 하나를 downstream window 밖에 두고, guest 커널은 그 BAR를 `failed to assign`으로 보고한다. 메모리는 카드의 NUMA node에 bind하고 SMBIOS uuid는 lease id다. qemu 직렬 출력은 `<state>/vm/<id>.log`다. `release`가 VM cgroup을 끝내고 모든 함수를 이전 binding으로 돌린다.

재부팅한 노드는 카드를 vendor 모듈에 두고 vfio-pci를 내려 둔다. 이 상태의 `vfio` acquire는 `drivers_autoprobe`에 0을 쓰고 vfio-pci를 `modprobe`한다. 이 쓰기는 io-uring `OpenAt`가 열기 플래그를 그대로 커널에 넘기는 `wasm-direct-npu`에서 1 byte를 쓴다. 플래그를 버리는 빌드는 파일을 읽기 전용으로 열고, pwrite의 EBADF를 0 byte로 받아 `WriteZero`로 끝난다. 그래서 노드에는 이 트리에서 빌드한 `wasm-direct-npu`를 stage한다.

`/etc/polylogy/config.json`의 `readySecs`가 qemu 기동과 관리 device 대기의 한도다. mkdir lock의 owner가 config `owner`와 같으면 lease는 그 lock을 바깥 holder에게 남긴다.
