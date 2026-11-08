# RNGD driver interface: management and firmware upload

The own kernel module (`examples/furiosa-npu-driver-rngd/guest/src/kmod`)
follows the management queue, the management and PDMA ioctl layouts and the
PCI probe rules of the installed Furiosa RNGD 2026.3.1 source
(`/usr/src/furiosa-driver-rngd-2026.3.1` on the NPU node), the released
`libfuriosa_smi.so`, and readings inside a Linux KVM guest with RNGD
functions passed through by VFIO. The vendor files carry a proprietary
banner; the module derives numeric layouts and behaviour from them and
carries its own Rust code. PE groups and peer DMA are in
[DRIVER_PE_PEER](DRIVER_PE_PEER.md); channel transfers and memory export are
in [DRIVER_CHANNELS](DRIVER_CHANNELS.md).

The [Furiosa prerequisite guide](https://developer.furiosa.ai/latest/en/get_started/prerequisites.html)
documents the `furiosa-driver-rngd`, `furiosa-smi` and `furiosa-smi info`
workflow, and the [SMI CLI guide](https://developer.furiosa.ai/latest/en/device_management/system_management_interface/furiosa_smi_cli.html)
shows the identity, temperature, power and PCI fields a successful `info`
call renders.

| Area                    | Vendor files                                                                                      |
| ----------------------- | ------------------------------------------------------------------------------------------------- |
| doorbell and management | `src/doorbell_device.c`, `src/doorbell_address_map.h`, `src/npu_mgmt.c`, `src/npu_mgmt_ncdev.c`   |
| function layout         | `src/npu_fn_config.h`, `src/npu_address_map.h`, `src/npu_mgmt_hwmon.c`                            |
| PE and peer             | `src/npu_pe_ncdev.c`, `src/pe_ipc.c`, `src/pe_ipc_address_map.h`, `src/pe_pdma.{c,h}`             |
| channels and peers      | `src/npu_pdma_ioctl.c`, `src/npu_pdma_pci.c`, `src/npu_dmar_ncdev.c`, `src/npu_pdma_remote.c`     |
| peer memory             | `src/npu_p2pmem_ncdev.c`                                                                          |
| UAPI                    | `include/npu_mgmt_adm_uapi.h`, `npu_mgmt_uapi.h`, `npu_pdma_uapi.h`, `npu_p2pmem_uapi.h`          |

## Reading method

1. The reference C declarations give PCI BAR offsets, doorbell register
   layout, queue framing, command IDs and ioctl structure sizes. The
   `doorbell_address_map.h` expressions compile in a small userspace
   program with `SZ_1K=1024`, which prints the offsets `admin.rs` records.
2. `strings -tx` and `nm -D` on `libfuriosa_smi.so` show the names
   `device_uuid`, `device_sn`, `device_state`, `pe_occupancy`, `version` and
   `npu_clocks` beside the SMI read-error strings: the user-facing sysfs
   dependency, apart from the exit code, which reads zero with or without a
   rendered device row.
3. KVM guests with one RNGD `1ed2:0001` function on `vfio-pci` show the bound
   module, its sysfs attributes, `furiosa-smi info/ps` and the ioctl and DMA
   probes on the console, and record the management queue head and tail
   registers when an admin request times out.
4. PE open, release, `write_iter` and `uring_cmd` trace from
   `npu_pe_ncdev.c` into `pe_ipc.c`, `pe_pdma.c` and the UAPI; queue sizes,
   header bit fields, firmware address translation and the CQ buffer
   lifetime compare with an ID 1/102/103 console transcript of a VFIO guest.
5. `npu_dmar_ncdev.c` and `npu_pdma_remote.c` compare with the 24-byte peer
   descriptor and 8-byte dmar group header in `npu_mgmt_uapi.h`: peer BAR
   offsets, the 47.5 GiB range, the 16-entry remote map, the management ID 5
   payload and PE DMA address conversion.
6. `strace -f -yy` on `furiosa-smi info` inside a single-card KVM guest shows
   a 13-byte `busname` read (`0000:01:00.0\n`) and an open of
   `/sys/class/rngd_mgmt/rngd!npu0mgmt/dev`. `npu_mgmt.c:262-288` sets a
   nonzero `devt`, `class`, groups and `cdev_device_add` on the same object,
   so the module shares `rngd_mgmt` and the management `devt` between the
   sysfs attributes and the character node.
7. `npu_mgmt_hwmon.c:186-193` multiplies raw RMS and maximum power words by
   1000 before publishing hwmon microwatts, and the module performs the same
   conversion.

The module builds for kernel `7.0.0-30-generic` and loads and unloads inside
the runner's VM.

## Management queue

`npu_fn_config.h` places the 1 KiB doorbell memory at BAR0 + `0x100000` and
its SQ control at BAR0 + `0x100400`. The queue has 32 four-byte words. A
submission holds a four-byte command word, a four-byte payload count and up
to 29 payload words. A completion uses the same size, with the command ID in
bits 0–15 and signed firmware status in bits 16–31.

| Location relative to BAR0 | Purpose                    |
| ------------------------- | -------------------------- |
| `0x100000 + 0x164`        | CQ tail, written by device |
| `0x100000 + 0x168`        | CQ head, written by host   |
| `0x100000 + 0x16c`        | SQ entry words             |
| `0x100000 + 0x1ec`        | CQ entry words             |
| `0x100000 + 0x3fc`        | hardware error word        |
| `0x100400 + 0x000`        | SQ tail, written by host   |
| `0x100400 + 0x008`        | SQ head, written by device |

The host takes an idle SQ, writes the entry and advances SQ tail modulo 32.
It waits for CQ head and tail to differ, reads at most 29 response words,
advances CQ head modulo 32, checks the matching command ID and returns the
signed firmware status. `admin.rs` serializes this per PCI function and
bounds the wait to 1000 sleep iterations. A timed-out or malformed
completion marks that function's admin queue faulted, and the timeout
diagnostic carries the raw hardware-error word. The same lock drains active
commands during PCI removal before BAR0 unmaps.

| Command ID | Input                                                             | Response use                                  |
| ---------- | ----------------------------------------------------------------- | --------------------------------------------- |
| 108        | none                                                              | `device_state`: first word equals 1 for alive |
| 112        | none                                                              | first 16 bytes format `device_uuid`           |
| 113        | none                                                              | NUL-terminated `fw_version` text              |
| 116        | 0 for SN, 1 for PN                                                | NUL-terminated `device_sn` or `device_pn`     |
| 128        | 7 for PE firmware region                                          | 64-bit region offset plus 32-bit length       |
| 231        | cluster index and PE index                                        | PE governor name, four text words             |
| 0          | packed PE mask and HBM base/size                                  | PE ATU programming                            |
| 1          | PE ID, host CQ IOVA and PF function ID                            | register completion queue                     |
| 5          | remote virtual ID, group size, ATS/OATU mode, BAR2 and BAR4 IOVAs | install peer memory                           |
| 102        | PE mask, virtual NPU ID, FW size and address                      | start PE group                                |
| 103        | PE mask                                                           | stop PE group                                 |

The `npu_clocks` attribute reads eight PE frequency words at doorbell
offsets `0x2f0,0x2f4,0x2f8,0x2fc,0x304,0x308,0x30c,0x310`; the two NoC
frequency words separate the PE groups. Values outside 1 MHz through 2 GHz
render as zero, as the vendor's range check does. The `npu_governor`
attribute queries command 231 for two clusters of four PEs and renders rows
`pe00:` through `pe13:`, the Governor column of `furiosa-smi info --format
full`.

## Management ioctls

The management ioctl type is ASCII `N`. Command number 2 carries the
248-byte submission and completion pair, number 3 an 18-byte packed PE ATU
descriptor, and number 4 returns the NPU function ID directly. The module
checks the request's encoded size before copying user memory. The PE ATU
descriptor converts to firmware's 12-byte layout: type and PE mask followed
by two 40-bit little-endian values. Address and size stay within the device
DRAM range at 4 KiB alignment before a write.

## PE firmware upload

The local channel ioctl numbers are 2 (host to device), 3 (device to host)
and 4 (PE firmware upload), with argument sizes 24, 24 and 16 bytes. The
upload descriptor names a PE bitmap, a byte count and a user image pointer.
Management command 128 with type 7 locates the shared PE firmware region;
a firmware answer without a region selects offset `0x0e700000` and size
16 MiB. The region divides over eight PEs, and the first selected PE fixes
the destination at device address
`0xc000000000 + region offset + per-PE size * first PE`.

The module copies user bytes into coherent buffers in 64 KiB chunks, encodes
one 32-byte PLDA descriptor per chunk through the freestanding transfer
stream, and starts the PLDA channel with the descriptor's DMA address. The
host waits for the controller's START bit to clear and for the decoded
status to show completion, within 1000 ms. On a transfer error it requests
STOP and waits for quiescence before freeing DMA memory; a channel that
keeps running keeps those mappings allocated, preserving the memory the
controller addresses.

## Probe and hardware error rules

`npu_pdma_pci.c:617-636` returns `-EIO` for the PLL lock and HBM training
bits 0 and 1 of the hardware error word. Power-sense bit 2 prints a
diagnostic and probe returns zero. A function reading raw hardware error
`0x00000004` holds that value across re-reads, so the `boot_failure` value
interface admits bit 2 and keeps bits 0 and 1 fatal.

The vendor admin gate (`npu_mgmt.c:96-105`) calls `npu_hw_is_err`, which
`npu_trace.h:81-87` defines as a software `dev_error` counter; the
power-sense diagnostic uses `dev_err`, which leaves that counter as it
stands. The own admin path gates on its software queue fault state the same
way: uncertain completions fail, and the warning bit passes to firmware.

The PCI capability advertises FLR, and sysfs lists the `flr bus` reset
methods. The [Furiosa upgrade guide](https://developer.furiosa.ai/latest/en/get_started/upgrade_guide.html)
applies firmware changes through a cold reboot. A function reset through the
`bus` reset method (the pciehp slot reset of its downstream port) restarts a
management firmware that stops completing; the card then answers management
commands. Management command 121 reboots the SoC (reboot reason `0x2`), and a
BMC chassis power cycle cold boots every card (reboot reason `0x0`). After
each of the three, every PE holds a pending FIQ until its first official
PEOS run; a task that clears DAIF.F on such a PE enters the FIQ handler
over and over, and the own runtime's tasks keep DAIF.F set and poll the TUC
head ([PCI_RESET_API](PCI_RESET_API.md)). A management CPU that stalls on a
register read of a clock-gated PE keeps its reboot reason and heartbeat
across the `bus` reset and a link disable pulse; a BMC chassis power cycle
returns that card. Every
driver hardware run takes a leased function inside a Linux KVM/VFIO guest.
