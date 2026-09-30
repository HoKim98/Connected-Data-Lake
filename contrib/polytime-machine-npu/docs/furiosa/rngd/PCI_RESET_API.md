# Official reset APIs and DMA initial state

Read on2026-09-28 from original2026.3.1 source and current NPU-host sysfs.
Source root: `/mnt/build/polytime-goal2-gpt/official-driver-package-2026.3.1/root/usr/src/furiosa-driver-rngd-2026.3.1/`.
The current paired-serving owner serializes card use and the next VM boot.

## PCI function reset

All four host functions `0000:9d:00.0`, `0000:9e:00.0`, `0000:e3:00.0`, `0000:e4:00.0` expose `reset` and `reset_method`.
Each current `reset_method` reads `flr bus`; `reset` has write-only permissions.
[Linux PCI ABI](https://raw.githubusercontent.com/torvalds/linux/master/Documentation/ABI/testing/sysfs-bus-pci) defines reset value1 and the supported-method ordering.
[PCI sysfs implementation](https://raw.githubusercontent.com/torvalds/linux/master/drivers/pci/pci-sysfs.c) dispatches reset1 to `pci_reset_function`.
The method setter also accepts `flr` alone and `default` to restore the supported order.
Root completed four function resets at20:12:58..20:13:00UTC with active handles0 and the original host driver bound.
The executed API retained each existing `flr bus` method order:
```sh
printf '1\n' > /sys/bus/pci/devices/<BDF>/reset
```
Root started original7 + SDK3 at20:13:29UTC with the same IRQsplit,64CPU,104GB VM and selected model inputs.
At20:17:50UTC, all four cards retained HOST0xfc and eight channels per card read CONTROL0x30023a8/START0.
The current analysis performed0 sysfs writes and0 device mutations.

## Official management interface

`include/npu_mgmt_adm_uapi.h:56` defines `CMD_ID_DEVICE_RESTART=121`.
The same header exposes `_IOWR('N',2,struct npu_admin_cmd)`, request0xc0f84e02 on x86-64, through `/dev/rngd/npu<i>mgmt`.
The248B argument contains a124B SQE and124B CQE: u16 command, u16 reserved/return code, u32 payload count,29u32 data words.
`src/npu_mgmt_ncdev.c:185..209` copies the SQE to the firmware doorbell and returns its CQE.
Restart121 payload semantics belong to the firmware consumer; the driver supplies the transport and command identity.
Sysfs `reboot_reason` and `coldboot_required` report state through read-only attributes.

## HOST end latch boundary

`src/npu_pdma_pci.c:296..334` clears only the selected channel end/error bits through HOST W1C.
Its callers at427 and472 cover abort/error stop; status polling at712..764 also consumes selected HOST flags.
Probe1192..1265 configures software channels, IRQs and management; DMA transfer start477..660 retains existing HOST end bits.
Module `no_bus_reset=false` at `src/npu_pdma.c:71` clears the PCI no-bus-reset quirk through probe's `npu_set_quirks`.
Current host `/sys/module/furiosa_rngd/parameters/no_bus_reset` reads `N`.
[BAR access](BAR_PDMA_ACCESS.md) records quiescent HOST W1Cfc→0 on four cards at20:18:50UTC; [bus scope](PCI_RESET_SCOPE.md) records the reserved candidate.
