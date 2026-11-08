# PCIe Downstream Port Containment

NPU 함수 `9d:00.0`의 upstream port `9c:00.0`은 DPC capability를 제공한다. capability status의 config offset `0x228`에서 Trigger bit0은 downstream link containment, RPBusy는 root-port recovery 상태를 나타낸다. Linux PCI core `drivers/pci/pcie/dpc.c::dpc_reset_link`는 link·RPBusy를 읽고 Trigger bit0 W1C를 사용한다.

| 입력 상태                        | register 동작                              | PCI 함수 결과          |
| -------------------------------- | ------------------------------------------ | ---------------------- |
| `Trigger=1, RPBusy=0, Link Down` | `0x228.w=0x0001` W1C                       | port containment 해제  |
| downstream link 열거             | `/sys/bus/pci/rescan`에 `1` 기록           | `9d:00.0` 함수 등록    |
| 드라이버 소유권                  | `/sys/bus/pci/devices/0000:9d:00.0/driver` | 연결된 PCI driver 이름 |

Slot14 전원 제어는 root-port DPC와 별도 기능이다. 함수 reset·VFIO·관리 firmware의 책임 구간은 [PCI_RESET_API.md](PCI_RESET_API.md)에 있다.

```sh
lspci -s 9c:00.0 -vv
setpci -s 9c:00.0 228.w
readlink /sys/bus/pci/devices/0000:9d:00.0/driver
```
