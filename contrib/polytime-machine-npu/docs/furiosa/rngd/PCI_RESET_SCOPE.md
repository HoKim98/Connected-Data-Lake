# PCI function and secondary-bus reset scope

Read on2026-09-28 from original2026.3.1 source and NPU-host PCI topology.
[Linux6.8 PCI source](https://raw.githubusercontent.com/torvalds/linux/v6.8/drivers/pci/pci.c) anchors the host reset implementation.
Driver root: `/mnt/build/polytime-goal2-gpt/official-driver-package-2026.3.1/root/usr/src/furiosa-driver-rngd-2026.3.1/src/`.

## Callbacks and hardware method

`npu_pdma_pci.c:1362..1367` registers error_detected, slot_reset, mmio_enabled and resume.
Its reset_prepare/reset_done function pointers are0; slot_reset1348 restores PCI configuration and reports recovered.
Manual sysfs reset enters `pci_reset_function`5666 → save/disable5388 → selected reset method → restore5419.
The kernel invokes reset_prepare/reset_done when those pointers exist; current official callbacks supply0 pointers.
[AER recovery](https://raw.githubusercontent.com/torvalds/linux/v6.8/drivers/pci/pcie/err.c) calls slot_reset through `pcie_do_recovery` and `report_slot_reset`.
Manual reset follows the selected hardware method and configuration restore path.
FLR uses `pcie_reset_flr`4896 → `pcie_flr`, setting DeviceControl.BCR_FLR and waiting for the function.
`flr bus` tries the listed methods in order and returns after the first success.
Bus method5350 chooses a supported slot reset or `pci_parent_bus_reset`5308 → immediate bridge SecondaryBusReset.
The parent-bus path requires exactly the selected function on its secondary bus; extra PCI devices return ENOTTY.
`no_bus_reset=false` clears PCI_DEV_FLAGS_NO_BUS_RESET, permitting this method.

## Current physical topology

| NPU function | Immediate bridge | Shared upper switch | PCI endpoint count below immediate bridge |
| --- | --- | --- | --- |
| 0000:9d:00.0 | 0000:9c:00.0 | 0000:9b:00.0 | 1 |
| 0000:9e:00.0 | 0000:9c:01.0 | 0000:9b:00.0 | 1 |
| 0000:e3:00.0 | 0000:e2:00.0 | 0000:e1:00.0 | 1 |
| 0000:e4:00.0 | 0000:e2:01.0 | 0000:e1:00.0 | 1 |

Reproduce with `readlink -f /sys/bus/pci/devices/<NPU>` and list the resulting immediate parent directory.
Each bridge class is060400; each endpoint class is120000. PCI endpoint siblings counted0 for all four buses.
Bus-only endpoint reset therefore targets one NPU's immediate secondary bus; resetting9b/e1 would expand scope to multiple cards.
Root-owned command after all card use ends, applied consistently before each paired VM:
```sh
printf 'bus\n' > /sys/bus/pci/devices/<NPU>/reset_method
printf '1\n' > /sys/bus/pci/devices/<NPU>/reset
printf 'default\n' > /sys/bus/pci/devices/<NPU>/reset_method
```
The official reset callbacks perform0 PLDA HOST W1C writes; poll/stop owns that path at296/427/472/712.
Actual20:17:50UTC: FLR retained HOST0xfc with all channels START0; [quiescent HOST W1C](BAR_PDMA_ACCESS.md) reached0 on four cards at20:18:50UTC. Bus-only remains a source-supported candidate with0 actual writes.
