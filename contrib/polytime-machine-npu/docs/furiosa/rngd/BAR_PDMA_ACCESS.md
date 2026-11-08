# PCI BAR·관리 물리주소

공식 `npu_fn_config.h`와 `npu_pdma_pci.c::npu_pdma_dev_ioremap`은 PLDA bridge를 PF BAR0 offset `0x40000000`에 둔다. 자체 `transfer.rs::Bridge::attach`는 이 구간을 `pci_iomap`으로 소유한다. PLDA 내부 offset `r`의 `resource0` file offset은 `0x40000000+r`이다.

| 자원                                  | BAR file offset 또는 기준 물리주소    |
| ------------------------------------- | ------------------------------------: |
| HOST IRQ status/W1C                   | BAR0 `0x4000018c`                     |
| channel `c` parameter                 | BAR0 `0x40000400+0x40*c`              |
| channel `c` LENGTH/CONTROL/STATUS/PRC | BAR0 `0x40000418/41c/420/424+0x40*c`  |
| PE `p` IPC 창                         | BAR2 `0x20000000*p`                   |
| PE SQ, tail/head                      | PE 창 `+0x400000/+0x800800/+0x800900` |
| HBM PCI aperture                      | BAR4                                  |

공식 `pe_ipc_address_map.h`의 PE 창 크기는 512MiB다. 자체 `node.rs::node_mmap`은 선택 BAR의 PCI resource와 file offset을 결합한다. HOST status의 bit `c`와 `c+8`은 채널 end/error이며 관측 bit를 같은 레지스터에 기록하여 W1C 처리한다. 상세 상태와 channel CONTROL은 [PDMA_FIELDS.md](PDMA_FIELDS.md)에 있다.

관리 DT의 자원 `reg`은 물리 PE `p=0..7`별 기준값에 `0x20000000*p`를 더한다. NEC는 전역 자원이다.

| 자원                  | 기준 물리주소               | extent               |
| --------------------- | --------------------------: | -------------------: |
| NEC                   | `0x80140000`                | `0x4000`             |
| PEC                   | `0x100800000`               | `0x10000`            |
| core                  | `0x100600000`               | `0x100`              |
| slice / slice control | `0x10e000000 / 0x10eff0000` | `0x410000 / 0x10000` |
| TUC / tensor DMA      | `0x10c000000 / 0x100c00000` | `0x400 / 0x400`      |
| PE SPM                | `0x100000000`               | `0x380000`           |

관리 Image 명령 100/101은 VA 대상 `LDR W`/`STR W`를 실행한다(`Image+0x361d28/+0x361cf8`). BAR2 offset은 PE local 주소와 1:1이고 PE 자원 경로는 IPC(`+0x400000`)와 PEC doorbell(`+0x800800`) 구간이다. PE SPM은 관리 CPU mapping(명령 101), slice·TUC·tensor DMA word는 PE 자신이 기록한다. PE image 경로는 host→HBM PDMA, 원형 관리 DMA의 HBM→SPM 물리 복사 또는 자체 `copy_user_to_spm`의 host→SPM 물리 복사를 사용한다. 관리 SPM record `{physical,mapped_va,length}`의 `mapped_va`는 CPU MMIO 주소다.

```sh
ssh furiosa-npu-sandbox 'grep -nE "PE_ADDR_SIZE|PE_IPC_MEM_OFFSET|PEC_DB_TAIL" /usr/src/furiosa-driver-rngd-2026.3.1/src/pe_ipc_address_map.h'
rg -n 'fn attach|node_mmap|copy_user_to_spm' examples/furiosa-npu-driver-rngd/guest/src/kmod/{transfer,node}.rs
rg -n 'place_image|boot_report|fn order' contrib/polytime-machine-npu/src/runtime/pe_window.rs
```
