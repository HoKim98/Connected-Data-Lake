# RNGD Vendor Tooling Interface Specification

This specification states what the FuriosaAI userspace asks of an RNGD
kernel driver. It covers the seven `furiosa-smi` subcommands and the
published `furiosa-llm serve` path. Each contract row carries its
evidence class, so an independent driver knows which rows it must
satisfy exactly, which rows it satisfies by inference, and which rows
remain open.

**Contents**

- [1. Scope and evidence classes](#section-1)
- [2. Vendor tooling on the build host](#section-2)
- [3. Shared device surface](#section-3)
- [4. `furiosa-smi info`](#section-4)
- [5. `furiosa-smi status`](#section-5)
- [6. `furiosa-smi ps`](#section-6)
- [7. `furiosa-smi version`](#section-7)
- [8. `furiosa-smi topo`](#section-8)
- [9. `furiosa-smi governor`](#section-9)
- [10. `furiosa-smi drain`](#section-10)
- [11. Temperature and power arithmetic](#section-11)
- [12. `furiosa-llm serve furiosa-ai/gpt-oss-120b`](#section-12)
- [13. Vendor functions this tree carries no contract for](#section-13)
- [14. Conformance checklist](#section-14)

<a id="section-1"></a>

## 1. Scope and evidence classes

This document specifies the driver-visible surface. It does not specify
tensor semantics, instruction encodings or firmware ABI; those belong to
[COMPUTING.md](COMPUTING.md), [ENCODINGS.md](ENCODINGS.md) and
[CONTROL.md](CONTROL.md).

Every row carries exactly one evidence class.

| Class | Meaning |
| --- | --- |
| **O** | Observed. A live-host capture or the pinned vendor driver source index records this value directly. |
| **D** | Derived. An inference from an observed value or from a contract this tree carries, with no direct record. |
| **U** | Unknown. No record and no contract fixes this value. |

### 1.1 The four observation sources

| Source | Subject |
| --- | --- |
| **C1** PCI identity capture of `0000:9d:00.0` | vendor, device, class, subsystem, driver name |
| **C2** `hwmon` attribute dump of one RNGD function | twelve temperatures, two power attributes, `name` |
| **C3** `strace` of `furiosa-smi info` | the file set that one subcommand opens |
| **C4** Printed output of `info`, `ps` and `version` | column sets and one data row each |

### 1.2 The vendor driver source index

`tests/reference/rngd-control-source.json` is the decisive source. It is
a structured index of the RNGD **2026.3.1** driver tree: 44 files each
pinned by SHA-256, 496 preprocessor definitions, 115 aggregate
declarations, 456 function contracts with their ordered call
expressions, and 421 control-API references. Its `npu_mgmt_ncdev.c`
entry carries SHA-256
`dd95fe9c69b0593dcfc5d6f1831042fa200129094fd5e935f139d86fa7037cd8`,
the same file
[REVERSE_ENGINEERING.md](../../../REVERSE_ENGINEERING.md) cites for the
`device_state` polarity, so the index and that analysis describe one
driver.

A row citing a file and line of that index is **O**: the value is
recorded, not inferred. This document names the file and the function
for every such row.

### 1.3 This tree's own contracts

Rows citing `src/arch/furiosa/rngd/runtime.rs`,
`src/arch/furiosa/rngd/pcie.rs`, `src/arch/furiosa/rngd/queue.rs`,
`src/arch/furiosa/rngd/transport.rs`, `src/arch/furiosa/device.rs` or
`src/pci.rs` describe **this tree's implementation**, which is a
reconstruction. Where such a row disagrees with the source index, the
source index governs and this document says so. §6.2 records one such
disagreement.

<a id="section-2"></a>

## 2. Vendor tooling on the build host

The build host carries no vendor userspace, no vendor driver source tree
and no RNGD function. Static inspection of `furiosa-smi` or
`libfuriosa_smi.so` is unavailable here, and every execution of either
belongs inside the QEMU guest.

These commands establish the absence.

```sh
command -v furiosa-smi furiosa-llm; echo "exit=$?"
ldconfig -p | grep -c -i furiosa
ls /sys/class/rngd_mgmt /dev/rngd
lspci -d 1ed2:
ls -d /usr/src/furiosa-driver-rngd-*
find / -xdev \( -name 'furiosa-smi*' -o -name 'libfuriosa_smi*' \
  -o -name 'furiosa-llm*' \) ; # repeated for /mnt/build and /home
```

Their output:

```text
exit=1
0
ls: cannot access '/sys/class/rngd_mgmt': No such file or directory
ls: cannot access '/dev/rngd': No such file or directory
(lspci -d 1ed2: printed nothing)
zsh: no matches found: /usr/src/furiosa-driver-rngd-*
(the three find invocations printed nothing)
```

The absence of the vendor driver source tree does not block this
document, because §1.2's index carries that tree's content in structured
form inside this repository.

<a id="section-3"></a>

## 3. Shared device surface

Every subcommand reaches the driver through four surfaces. This section
states them once.

### 3.1 The PCI endpoint

| Item | Value | Class | Record |
| --- | --- | --- | --- |
| Vendor | `0x1ed2` | O | C1 |
| Device | `0x0001` | O | C1 |
| Class | `0x120000` (processing accelerator) | O | C1 |
| Subsystem vendor, subsystem device | `0x1ed2`, `0x0001` | O | C1 |
| PF driver name | `furiosa_rngd` | O | C1, and the string in the index |
| VF driver name | `furiosa_rngd_vf` | O | index string |
| Management magic | `0x1ed20001` | O | `npu_mgmt.h:51` `NPU_MGMT_MAGIC` |
| Functions present | `0000:9d:00.0`, `0000:9e:00.0`, `0000:e3:00.0`, `0000:e4:00.0` | O | C1 |
| Index mapping | ascending BDF order gives `npu0`..`npu3` | D | C1 plus `npu_id_show` |
| Negotiated link | Gen5 x16 | D | `src/arch/furiosa/mod.rs::pcie_link` |

The endpoint attributes `furiosa-smi info` reads are exactly the set the
C3 strace touched:

```text
class  config  device  vendor  subsystem_device  subsystem_vendor
current_link_speed  current_link_width  numa_node  local_cpus
hwmon/  hwmon/hwmonN/  temp*_input  temp*_label
power1_average  power1_label
```

Of these, everything but the `hwmon` subtree is published by the Linux
PCI core once the driver binds the function. A driver supplies the
binding, not the attributes. The `hwmon` subtree is the driver's own
registration; §3.3 states it.

### 3.2 The management character device and its sysfs attributes

| Item | Value | Class | Record |
| --- | --- | --- | --- |
| PF class directory | `/sys/class/rngd_mgmt` | O | `npu_mgmt.h:56` `NPU_MGMT_CLASS_NAME` |
| VF class directory | `/sys/class/rngd_mgmt_vf` | O | `npu_mgmt.h:54` |
| PDMA class directories | `rngd_pdma`, `rngd_pdma_vf` | O | `npu_pdma.h:48,51` |
| Instance name | `rngd!npu{index}mgmt` | D | `src/arch/furiosa/mod.rs::management_name`, matching the sysfs escaping of a `/` in a device name |
| PEs per device | 8 | O | `npu_fn_config.h:76` `NPU_PE_NUM` |
| Clusters per device | 2, four PEs each | O | `npu_fn_config.h:81,82` |
| VFs per device | 8 | O | `npu_fn_config.h:74` `NPU_VF_NUM` |
| Management doorbell IRQs | 16 | O | `npu_fn_config.h:95` `NPU_MGMT_IRQ_NUM` |

`npu_mgmt_ncdev.c` defines 61 functions, of which the following are
sysfs show/store handlers. This is the complete attribute surface of the
management device in 2026.3.1, and it is the single most important table
in this document.

| Attribute | Direction | Handler | What it yields |
| --- | --- | --- | --- |
| `platform_type` | show | `platform_type_show:478` | `NPU_PLATFORM_TYPE`, the literal `FuriosaAI` (`npu_mgmt.h:48`) |
| `device_type` | show | `device_type_show:471` | `NPU_DEVICE_TYPE`, the literal `RNGD` (`npu_mgmt.h:50`) |
| `busname` | show | `busname_show:462` | `pci_name(mctrl->pdev)`, the BDF |
| `npu_id` | show | `npu_id_show:1009` | `mctrl->npu_id`, the `N` of `npuN` |
| `device_state` | show | `device_state_show:541` | `1` when `npu_hw_is_err`; otherwise the admin-command result |
| `hw_error` | show | `hw_error_show:1142` | one `name = ERR|OK` line per `HW_ERROR_LIST` entry |
| `heartbeat` | show | `heartbeat_show:485` | `db_readl(HEARTBEAT_ADDR)` |
| `reboot_reason` | show | `reboot_reason_show:498` | `COLD_RESET` on `COLD_RESET_MARK`, `WARM_RESET` on `WARM_RESET_MARK`, otherwise `0x%08x` of the `REBOOT_REASON_ADDR` word |
| `coldboot_required` | show | `coldboot_required_show:1323` | `db_readl(INFO_COLDBOOT_REQ_ADDR)` |
| `version` | show | `version_show:569` | `"%s, %s"` of `NPU_MOD_VERSION` and `NPU_COMMIT_NUMBER` |
| `fw_version` | show | `fw_version_show:706` | an admin command, cached in `ncdev->fw_version_cache` |
| `pert_version` | show | `pert_version_show:844` | deprecated; `0.0.0, 0000000` when absent |
| `board_revision`, `soc_id`, `device_uuid` | show | `board_revision_show`, `soc_id_show`, `device_uuid_show` | cached identity words |
| `device_sn`, `device_pn` | show, store | `device_sn_show`, `device_pn_show` and their stores | serial and part number |
| `pe_occupancy` | show | `pe_occupancy_show:824` | `NPU_PE_NUM` lines of `"%d"`, each `(bitmap >> pe_id) & 1` |
| `cur_pe_ids` | show | `cur_pe_ids_show:448` | the comma-joined live PE-fusion id strings |
| `new_pe_ids` | store | `new_pe_ids_store:357` | creates PE character devices for the parsed id list |
| `remove_pe_ids` | store | `remove_pe_ids_store:413` | destroys those character devices |
| `npu_governor` | show, store | `npu_governor_show:922`, `npu_governor_store:889` | per-PE governor name, `"pe%d%d: %s"` of cluster and PE |
| `npu_governor_list` | show | `npu_governor_list_show:956` | the available governor names |
| `npu_clocks` | show | `npu_clocks_show:575` | one clock in hertz per PE, from the `FREQ_*` doorbell words |
| `throttle_reason` | show | `throttle_reason_show:1122` | `Throttle reason = 0x%08x` |
| `throttle_reason_list` | show | `throttle_reason_list_show:1108` | the bitmap name and mask of each reason |
| `indicator_led` | store | `indicator_led_store:514` | an admin command carrying the parsed integer |
| `pe_ipc_timeout_ms` | show, store | `pe_ipc_timeout_ms_show`, `..._store` | the PE IPC timeout |
| `pe_timer_onoff`, `pe_timer_period_ms` | show, store | `pe_timer_*` | the PE timer |
| `npu_timezone` | show, store | `npu_timezone_show`, `..._store` | `time_cmd_t` operations |
| `vf_num` | show, store | `vf_num_show`, `vf_num_store:1162` | the VF count, bounded by `NPU_VF_NUM` |
| `is_rngd_max_secondary` | show | `is_rngd_max_secondary_show` | present only on RNGD-MAX, gated by `_is_rngd_max` |

Every row of that table is **O**, from `npu_mgmt_ncdev.c` at the named
line. `npu_mgmt_ncdev_attrs_groups_init:1433` assembles the group and
appends the RNGD-MAX conditional attributes.

`src/arch/furiosa/device.rs::probe` reads three of these attributes:
`platform_type`, `device_state` and `busname`, in that order. It refuses
any device whose `platform_type` is not `FuriosaAI` or whose
`device_state` is not `0`. `discover` enumerates the class directory,
strips the `rngd!npu` prefix and the `mgmt` suffix, requires the
remainder to parse as a `u8`, sorts the indices and probes each.

### 3.3 The hwmon registration

`npu_mgmt_hwmon.c` registers one hwmon device per PCI function.

| Item | Value | Class | Record |
| --- | --- | --- | --- |
| Registration call | `hwmon_device_register_with_groups(&mctrl->pdev->dev, mctrl->name, mctrl, hwmon_groups)` | O | `npu_mgmt_hwmon_init:286` |
| Parent | the PCI device, so the subtree is `<pci device>/hwmon/hwmonN/` | O | the same call |
| Device name | `rngd%u` of `npu_id`, giving `rngd0` on `npu0` | O | the index string and C2 |
| Channel count | fourteen: twelve temperature, two power | O | the `npu_mgmt_hwmon.c:44` enum |
| Read path | `sensor_readl(mctrl, ADDR)`, a `readl` into the doorbell window | O | `sensor_readl:29`, `npu_sensor_show:141` |
| Label path | `npu_sensor_label_show:81`, a switch over the same fourteen | O | `npu_mgmt_hwmon.c:81` |

The enum `NPU_SENSOR_TEMP_PEAK, …, NPU_SENSOR_PWR_MAX_TOTAL` fixes the
channel order, and `npu_sensor_show` fixes each channel's source word.
Resolving `doorbell_address_map.h` gives the byte offsets, since
`DB_ENTRY_SIZE` is 4 and each entry is `DB_ENTRY_NEXT` of the previous.

| hwmon attribute | Label | Sensor enum | Doorbell symbol | Offset | C2 value |
| --- | --- | --- | --- | --- | --- |
| `temp1_input` | `PEAK` | `NPU_SENSOR_TEMP_PEAK` | `TEMP_PEAK_ADDR` | `0x274` | 30644 |
| `temp2_input` | `NPU_PE0` | `NPU_SENSOR_TEMP_PE0` | `TEMP_CL0PE0_ADDR` | `0x278` | 25544 |
| `temp3_input` | `NPU_PE1` | `NPU_SENSOR_TEMP_PE1` | `TEMP_CL0PE1_ADDR` | `0x27c` | 24690 |
| `temp4_input` | `NPU_PE2` | `NPU_SENSOR_TEMP_PE2` | `TEMP_CL0PE2_ADDR` | `0x280` | 24838 |
| `temp5_input` | `NPU_PE3` | `NPU_SENSOR_TEMP_PE3` | `TEMP_CL0PE3_ADDR` | `0x284` | 23954 |
| `temp6_input` | `NPU_PE4` | `NPU_SENSOR_TEMP_PE4` | `TEMP_CL1PE0_ADDR` | `0x298` | 25294 |
| `temp7_input` | `NPU_PE5` | `NPU_SENSOR_TEMP_PE5` | `TEMP_CL1PE1_ADDR` | `0x29c` | 25046 |
| `temp8_input` | `NPU_PE6` | `NPU_SENSOR_TEMP_PE6` | `TEMP_CL1PE2_ADDR` | `0x2a0` | 24433 |
| `temp9_input` | `NPU_PE7` | `NPU_SENSOR_TEMP_PE7` | `TEMP_CL1PE3_ADDR` | `0x2a4` | 24524 |
| `temp10_input` | `MEMORY0` | `NPU_SENSOR_TEMP_MEMORY0` | `TEMP_HBM0_DRAM_ADDR` | `0x2b8` | 25000 |
| `temp11_input` | `MEMORY1` | `NPU_SENSOR_TEMP_MEMORY1` | `TEMP_HBM1_DRAM_ADDR` | `0x2bc` | 24000 |
| `temp12_input` | `AMBIENT` | `NPU_SENSOR_TEMP_AMBIENT` | `TEMP_AMBIENT_ADDR` | `0x2c0` | 21000 |
| `power1_average` | `RMS_TOTAL` | `NPU_SENSOR_PWR_RMS_TOTAL` | `PWR_RMS_TOTAL_ADDR` | `0x2c4` | 36000000 |
| `power1_max` | — | `NPU_SENSOR_PWR_MAX_TOTAL` | `PWR_MAX_TOTAL_ADDR` | `0x31c` | 225000000 |

The channel-to-attribute numbering is **D**: hwmon numbers channels from
one in enum order, and the C2 labels match that order exactly. Every
other column is **O**.

Two facts follow and matter for an independent driver.

1. `NPU_PE0`..`NPU_PE3` read cluster-zero words and `NPU_PE4`..`NPU_PE7`
   read cluster-one words. The hwmon PE numbering is the flat `0..7`
   numbering, and the doorbell numbering is `cluster × 4 + pe`. The two
   agree only because `NPU_CLUSTERS` is 2 and `NUM_PE_PER_CLUSTER` is 4.
2. Units follow the hwmon convention: `temp*_input` is millidegrees
   Celsius and `power1_*` is microwatts. The driver publishes the
   doorbell word unchanged, so the firmware writes hwmon units.

### 3.4 The doorbell window

The hwmon channels, `heartbeat`, `reboot_reason`, `coldboot_required`,
`npu_clocks` and `hw_error` all read one 1 KiB doorbell window.
`doorbell_address_map.h` lays it out, and resolving the chain gives:

| Region | Range | Contents |
| --- | --- | --- |
| VF configuration and data | `0x00`–`0x3f` | eight `VF_CONF` and eight `VF_DATA` words |
| Static info | `0x40`–`0x50` | HBM size in MiB, max board, cold-boot request, LCS |
| PCI TTY | `0x54`–`0x163` | four head/tail words, then 32 RX and 32 TX entries |
| Admin queue | `0x164`–`0x26b` | CQ tail, CQ head, 32 SQE words, 32 CQE words |
| Status | `0x26c`–`0x273` | `REBOOT_REASON_ADDR`, `HEARTBEAT_ADDR` |
| Telemetry | `0x274`–`0x2ef` | 20 temperature words then 12 power words |
| Frequency | `0x2f0`–`0x317` | five cluster-zero then five cluster-one clocks |
| Power ceiling | `0x31c` | `PWR_MAX_TOTAL_ADDR`, the forward end |
| Hardware error | `0x3fc` | `HW_ERROR_ADDR`, one word below `DOORBELL_MEM_END` |

Every offset is **O** by resolution of `doorbell_address_map.h`. The
window holds twenty temperature words, of which hwmon publishes twelve;
`TEMP_CL0NOC`, `TEMP_CL0TOP`, `TEMP_SOCCPU`, `TEMP_HBM0`,
`TEMP_CL1NOC`, `TEMP_CL1TOP`, `TEMP_PCIE` and `TEMP_HBM1` are read by
nothing in `npu_mgmt_hwmon.c`. It holds twelve power words, of which
hwmon publishes two.

<a id="section-4"></a>

## 4. `furiosa-smi info`

### 4.1 Printed form

```text
Arch | Device | Firmware | Temp. | Power | PCI-BDF
rngd | npu0 | 2026.2.2, c96cc0d | 31.02 C | 36.00 W | 0000:9d:00.0
```

Both the column set and that row are **O**, from C4.

### 4.2 What each column requires

| Column | Source | Class |
| --- | --- | --- |
| `Arch` | the architecture name; `device_type` shows `RNGD`, and the tool lower-cases it to `rngd` | D |
| `Device` | `npu{npu_id}`, from `npu_id_show` | O |
| `Firmware` | `fw_version`, whose handler emits the admin-command payload as a string | O |
| `Temp.` | `hwmon/hwmonN/temp1_input`, §11.2 | D |
| `Power` | `hwmon/hwmonN/power1_average`, §11.1 | O |
| `PCI-BDF` | `busname`, or the function's sysfs directory name | O |

`2026.2.2, c96cc0d` has exactly the `"%s, %s"` shape `version_show`
uses, and `fw_version_show` emits a single cached string obtained by
admin command, so the firmware side composes that pair. The column is
**O** as an attribute and **D** as the tool's chosen source, because the
C3 strace summary lists no management attribute.

### 4.3 The file set

The C3 strace establishes that `furiosa-smi info` opens, per PCI
function, the attribute set §3.1 lists, and opens the directory
`/dev/rngd`. It issues no ioctl on that path. This is **O**.

The strace summary lists no path under `/sys/class/rngd_mgmt`, yet the
printed row carries a firmware version that only `fw_version` supplies.
Two readings remain, and this document does not choose between them:

| Reading | Class |
| --- | --- |
| The strace summary is partial and the tool also read `fw_version` | U |
| `libfuriosa_smi.so` obtains the firmware string another way | U |

An independent driver satisfies `info` by publishing `fw_version`
regardless, because the attribute exists in 2026.3.1 and nothing else
carries that string.

### 4.4 The driver obligations

1. Bind each RNGD function so the PCI core publishes the §3.1
   attributes. **O**
2. Register one hwmon device per function under the function's own
   sysfs directory, with the §3.3 fourteen channels and the name
   `rngd{npu_id}`. **O**
3. Create the directory `/dev/rngd`, which the tool opens and reads.
   **O** that it is opened; §12.3 states its entries.
4. Publish `device_type`, `npu_id`, `busname` and `fw_version` on the
   management device. **O**

<a id="section-5"></a>

## 5. `furiosa-smi status`

The subcommand name is **O** from C4. Its printed columns are not
captured, so §5.3 stays open. What it can read is fully recorded.

### 5.1 Device-level state

| Attribute | Value contract | Class |
| --- | --- | --- |
| `device_state` | `1` when `npu_hw_is_err(&mctrl->pdev->dev)`; otherwise the negated device-alive admin response, so `0` is healthy | O |
| `hw_error` | a block headed `<HW ERR STATUS>`, then one `%-20s = %4s` line per `HW_ERROR_LIST` entry, each `ERR` or `OK`, checked by `npu_hw_error_check(db_mem, HW_ERR_BITMAP(i))` | O |
| `heartbeat` | the `HEARTBEAT_ADDR` word, `0x270` | O |
| `coldboot_required` | the `INFO_COLDBOOT_REQ_ADDR` word, `0x48` | O |
| `reboot_reason` | `COLD_RESET`, `WARM_RESET`, or the raw `REBOOT_REASON_ADDR` word at `0x26c` | O |
| `throttle_reason` | `Throttle reason = 0x%08x` from an admin command | O |

The RNGD polarity is the negation of the Warboy polarity, and
`src/arch/furiosa/device.rs::probe` encodes both:

| Architecture | Attribute | Ready value |
| --- | --- | --- |
| Warboy | `alive` | `1` |
| RNGD | `device_state` | `0` |

A driver that publishes `device_state` with that polarity, plus
`platform_type` and `busname`, supplies everything
`src/arch/furiosa/device.rs` needs to declare a device ready. **O**

### 5.2 PE-level state

Each PE character device carries two sysfs attributes of its own,
defined in `npu_pe_ncdev.c`.

| Attribute | Handler | What it yields | Class |
| --- | --- | --- | --- |
| `alloc_status` | `alloc_status_show:939` | twelve `name: 0x%llx` lines: `dram_capacity`, `dram_usage`, `dram_available`, `shared_capacity`, `shared_usage`, `shared_available`, `sram_capacity`, `sram_usage`, `sram_available`, `inst_capacity`, `inst_usage`, `inst_available` | O |
| `metrics` | `metrics_show:899` | one `key: 0x%llx` line per PERT entry, read with `readq` from the PE completion window | O |

`alloc_status_show` refuses a PE that is not open, validates a magic
word and re-reads under a sequence counter with `smp_rmb`, so the
reported triple is a torn-free snapshot. A driver must reproduce that
sequence discipline or the attribute reports inconsistent totals.

### 5.3 Open items

| Item | Class |
| --- | --- |
| The column set `status` prints | U |
| Which of §5.1 and §5.2 it reads | U |
| Whether a nonzero `device_state` is decomposed through `hw_error` in the printed table | U |

[REVERSE_ENGINEERING.md](../../../REVERSE_ENGINEERING.md) records a
function that reached `device_state=1` and did not return to `0` after
FLR and after a secondary-bus reset. That establishes the flag latches;
it does not establish what `status` prints when it latches.

<a id="section-6"></a>

## 6. `furiosa-smi ps`

### 6.1 Printed form

```text
PID | NPU core | CMD
```

The column set is **O** from C4, and an empty table when nothing holds a
core is **O**.

### 6.2 The vendor reservation mechanism, and this tree's divergence

**The vendor reserves a core by exclusively opening its PE character
device.** `npu_pe_ncdev_open:190` is the whole mechanism:

| Step | Line | Effect |
| --- | --- | --- |
| Take `mctrl->pe_data_lock` | 204 | serialise every reservation on the device |
| `for_each_set_bit(pe_id, &ncdev->pe_ids, mctrl->fn_conf->pe_num)` | 205 | test each PE the node covers |
| Refuse with `"PE(%u) already in use"` | 208 | a second opener of any covered PE fails |
| `for_each_set_bit` again | 212 | mark each covered PE in use |
| Initialise allocation status, CQ, IPC handler, firmware and SQ | 222–238 | bring the PE up |

`npu_pe_ncdev_release:292` reverses it, clearing the same bits under the
same lock at line 321. `renegade_npu_pe_data_in_use:74` is the shared
predicate and asserts the lock is held.

`pe_occupancy_show:824` then publishes that in-memory bitmap:

```c
sysfs_emit_at(buf, len, "%d\n", (pe_state_bitmap >> pe_id) & 0x1)
```

one line per PE, `NPU_PE_NUM` lines, each exactly `0` or `1`.

**This tree reserves a chip differently, and the difference is a
defect.** `src/arch/furiosa/rngd/runtime.rs:288`:

```rust
        let reservation = open("dmar")?;
        reservation
            .try_lock()
            .map_err(|source| io_error(&node("dmar"), source.into()))?;
        let occupancy = PathBuf::from(format!(
            "/sys/class/rngd_mgmt/rngd!npu{chip}mgmt/pe_occupancy"
        ));
        let occupied = std::fs::read_to_string(&occupancy)
            .map_err(|source| io_error(&occupancy, source))?;
        if occupied.split_whitespace().count() != 8
            || occupied.split_whitespace().any(|v| v != "0")
        {
            return Err(Error::Unavailable(
                "inference session requires an idle RNGD chip",
            ));
        }
```

`node` expands to `/dev/rngd/npu{chip}{suffix}`
(`src/arch/furiosa/rngd/runtime.rs:277`), so the lock is a whole-file
advisory `flock` on `/dev/rngd/npu{chip}dmar`.

The `dmar` node is not a reservation node. `npu_dmar_ncdev.c` defines
`npu_dmar_ncdev_open:52` as `atomic_inc(&dmar->open_count)` and nothing
else, and `npu_dmar_ncdev_release:62` as a decrement followed by
`__unset_group`. The node's purpose is the peer-to-peer group mapping of
§12.6. It accepts unlimited concurrent openers, and the vendor driver
never consults an advisory lock on it.

| Statement | Class |
| --- | --- |
| The vendor reserves a PE by exclusive open of its PE node | O |
| `pe_occupancy` reports that reservation as eight booleans | O |
| The `dmar` node counts openers and maps P2P groups | O |
| An advisory `flock` on `dmar` excludes only other users of this tree | D |
| This tree's reservation is invisible to the vendor driver and to any other vendor client | D |

An independent driver implements the vendor mechanism, not this tree's.
A process that holds `npu0pe0` open holds PE0, and nothing else does.

### 6.3 How a holder becomes a row

`pe_occupancy` answers the `NPU core` column and answers nothing else:
its fields are booleans, so a `1` names an occupied core and never names
its occupier.

The 44-file index publishes no PID anywhere. The driver knows the caller
— `npu_mgmt_ncdev_ioctl:330` and `npu_mgmt_ncdev_mmap:170` both log
`task_pid_nr(current)` — but every such use is a `pr_debug_id` trace,
not a sysfs value, and no attribute in §3.2 carries a PID.

The mechanism that remains, and the one §6.2 makes available, is the
open file descriptor. A process holding PE `k` of device `N` holds an
open fd on that PE's character device, so the holder is discoverable by
walking `/proc/<pid>/fd` and resolving each symlink to a `/dev/rngd`
node. This reading explains three captured facts at once:

| Fact | Explanation under the fd reading | Class |
| --- | --- | --- |
| `ps` needs `sudo` | `/proc/<pid>/fd` of another user's process is root-only | D |
| `ps` prints a `CMD` column | once the PID is known, `/proc/<pid>/cmdline` supplies it, as for every process lister | D |
| `ps` prints nothing when no core is held | no fd resolves to a PE node | D |

The whole of §6.3 is therefore **D**. The alternative, that
`libfuriosa_smi.so` reads a PID from a path the index does not carry, is
**U** and would require a driver attribute that 2026.3.1 does not
define.

### 6.4 The driver obligations

| Obligation | Class |
| --- | --- |
| Create one character device per PE and per fusion group under `/dev/rngd` | O |
| Refuse a second opener of any PE a node covers, under one per-device lock | O |
| Publish `pe_occupancy` as `NPU_PE_NUM` lines of `0` or `1` | O |
| Clear the bits on release, including on abnormal process exit, since release runs from the file's `release` handler | O |
| Publish no PID; the fd graph carries the holder | D |

<a id="section-7"></a>

## 7. `furiosa-smi version`

### 7.1 Printed form

```text
furiosa-smi 2026.1.1
device driver 2026.3.1, e28c5c0
```

Both lines are **O** from C4.

### 7.2 The driver line is fully resolved

`version_show:569` is one statement:

```c
sysfs_emit(buf, "%s, %s\n", NPU_MOD_VERSION, NPU_COMMIT_NUMBER)
```

and `version.h`, SHA-256
`d00484d576fceca7f62a445f1e50ee03eb1a8fdbff24c111eb5e7a2c8b4cf547`,
defines

```c
#define NPU_COMMIT_NUMBER "e28c5c0"
#define NPU_MOD_VERSION   "2026.3.1"
```

which is exactly the printed `device driver 2026.3.1, e28c5c0`.

| Item | Value | Class |
| --- | --- | --- |
| Attribute | `version` on the management device | O |
| Format | `"%s, %s\n"` | O |
| Value in 2026.3.1 | `2026.3.1, e28c5c0` | O |
| The tool reads that attribute for this line | — | D |
| `furiosa-smi 2026.1.1` | compiled into the tool; no driver interaction | O |

This is the one subcommand whose driver obligation is a single string on
a single attribute. An independent driver publishes `version` with its
own value in the same `"<version>, <commit>"` shape.

### 7.3 Two version spaces

`version` is the driver package version. `fw_version` is the firmware
version `info` prints. `2026.3.1, e28c5c0` and `2026.2.2, c96cc0d` are
values in two different spaces that happen to share a format.
`src/arch/furiosa/rngd/pcie.rs` names 2026.3.1 as the source of its
register contracts, which is the driver space. An independent driver
reports its own value in the driver space and leaves the firmware space
to the firmware.

<a id="section-8"></a>

## 8. `furiosa-smi topo`

The subcommand name is **O** from C4. Its printed form is not captured.
Its input is recorded.

### 8.1 The driver supplies a peer-to-peer distance

`npu_p2pmem_ncdev.c` defines an ioctl on the `p2pmem` node whose whole
purpose is a device-to-device distance.

| Item | Contract | Class |
| --- | --- | --- |
| Node | `/dev/rngd/npu{N}p2pmem` | O |
| ioctl | `NPU_P2PMEM_GET_DISTANCE`, handled by `npu_p2pmem_get_distance:83` | O |
| Argument in | a BDF string of at most `MAX_BDF_LEN` bytes, copied from user at line 92 | O |
| Resolution | `get_pdev_from_bdf(mctrl, bdf_str)` at line 97 | O |
| Computation | `pci_p2pdma_distance_many(pdev, clients, 1, true)` at line 104 | O |
| Argument out | the distance, traced as `"P2PMEM distance from %s to %s: %d"` | O |
| Companion ioctl | `NPU_P2PMEM_GET_INFO`, handled by `npu_p2pmem_get_info:66–80`, returning the BDF, `pci_resource_start(BAR4) + p2pmem_offset` and `p2pmem_size` | O |
| The P2P BAR | `NPU_PCI_BAR4` | O |

A full table is then `n²` `GET_DISTANCE` calls, one per ordered pair of
the BDFs `GET_INFO` reports. That composition is **D**.

### 8.2 Corroborating inputs

| Input | Path | Class |
| --- | --- | --- |
| NUMA node | `<pci device>/numa_node` | O that `info` reads it, C3 |
| Local CPU mask | `<pci device>/local_cpus` | O that `info` reads it, C3 |
| PCI position | the BDF and the parent bridge chain in sysfs | D |

From the four captured BDFs, `0000:9d:00.0` and `0000:9e:00.0` share one
bus neighbourhood and `0000:e3:00.0` and `0000:e4:00.0` share another.
`pci_p2pdma_distance_many` returns a smaller distance within a pair than
across pairs, so the two pairs separate. **D**

### 8.3 Open items

| Item | Class |
| --- | --- |
| The distance vocabulary the table prints | U |
| Whether a chip-to-chip link exists outside PCIe, and whether `topo` reports it | U |
| Whether `topo` also reads `numa_node` and `local_cpus` | U |

`src/arch/furiosa/rngd/queue.rs` carries `MAX_CHIPS = 8` and indexes
cluster registers as `rank * 8 + lead`, and `npu_dmar_ncdev.c:43`
carries `MAX_NPU_IN_GROUP = 8`. The two eights agree, and that
agreement is **D**.

<a id="section-9"></a>

## 9. `furiosa-smi governor`

The subcommand name is **O** from C4. Its driver surface is fully
recorded, and this document withdraws any claim that it is unserved.

### 9.1 The three governor attributes

| Attribute | Handler | Contract | Class |
| --- | --- | --- | --- |
| `npu_governor` show | `npu_governor_show:922` | one admin command, then one `sysfs_emit_at(buf, len, "pe%d%d: %s\n", cl, pe, name)` line per PE | O |
| `npu_governor` store | `npu_governor_store:889` | duplicates the written buffer, `strncpy`s it into `admin_cmd.sqe.data`, issues the admin command, and reports `"set governor failed: %d"` on refusal | O |
| `npu_governor_list` show | `npu_governor_list_show:956` | one admin command, then `sysfs_emit(buf, "%s\n", names)` | O |

The printed key is `pe<cluster><pe>`, with `cluster` in `0..1` and `pe`
in `0..3`, matching `NPU_CLUSTERS = 2` and `NUM_PE_PER_CLUSTER = 4`. The
governor is therefore **per PE**, named by a string, and its legal
values are whatever `npu_governor_list` reports.

| Question | Answer | Class |
| --- | --- | --- |
| What does a governor set? | a named policy per PE, resolved by firmware through an admin command | O |
| Where is it written? | `npu_governor` on the management device | O |
| What are the legal values? | the strings `npu_governor_list` returns | O |
| What is the scope? | one PE, addressed as cluster and PE within cluster | O |
| The specific governor names | — | U |
| The default governor | — | U |
| Whether a setting survives unbind | — | U |

### 9.2 The observables a governor changes

| Attribute | Handler | Contract | Class |
| --- | --- | --- | --- |
| `npu_clocks` | `npu_clocks_show:575` | reads `freq_dbm[i]` for `MIN(NPU_PE_NUM, dbm_num)` entries and emits `"%u\n"` of `npu_clk_freq_hz[i]` | O |
| `throttle_reason` | `throttle_reason_show:1122` | `Throttle reason = 0x%08x` from `admin_cmd.cqe.data[0]` | O |
| `throttle_reason_list` | `throttle_reason_list_show:1108` | a header `Throttle reason bitmaps:`, then `"%-30s = 0x%08X"` per `THROTTLE_REASON_LIST` entry | O |
| `power1_average` | §3.3 | the achieved power in microwatts | O |
| `temp1_input` | §3.3 | the achieved peak temperature | O |

The `FREQ_*` doorbell words at `0x2f0`–`0x317` are the ten clocks
behind `npu_clocks`: `FREQ_CL0PE0`..`FREQ_CL0PE3`, `FREQ_CL0NOC`, then
`FREQ_CL1PE0`..`FREQ_CL1PE3`, `FREQ_CL1NOC`. `npu_clocks_show` reports
at most `NPU_PE_NUM` of them, so the two NOC clocks are read only when
the driver's `freq_dbm` table places them within the first eight. Which
eight the table selects is **U**.

### 9.3 The driver obligations

An independent driver serves `governor` by publishing `npu_governor`,
`npu_governor_list` and `npu_clocks`, and by carrying an admin-command
path to firmware that resolves a governor name into a per-PE clock
policy. The attribute surface is **O**; the admin command's own opcode
and payload layout are **U**, because the index records the call
`npu_mgmt_admin_cmd(mctrl, &admin_cmd)` and not the `cmd_id` constants.

<a id="section-10"></a>

## 10. `furiosa-smi drain`

The subcommand name is **O** from C4. It is the one subcommand with no
recorded driver surface at all.

### 10.1 The index carries no drain attribute

A search of all 456 function contracts and all 496 definitions for
`drain` returns exactly one name, `pe_ipc_cq_drain` in `pe_ipc.c:208`,
which drains the PE IPC completion queue inside the driver. No sysfs
attribute, no ioctl and no character-device operation in 2026.3.1
carries the name. The §3.2 attribute table, which is complete for
`npu_mgmt_ncdev.c`, contains no drain attribute.

| Statement | Class |
| --- | --- |
| RNGD driver 2026.3.1 publishes no attribute named `drain` | O |
| `pe_ipc_cq_drain` is an internal ring drain, not the subcommand | O |
| The subcommand therefore acts outside the attribute surface, or through an attribute named otherwise | D |

### 10.2 The candidate mechanisms

Three mechanisms in the recorded surface could implement a drain, and
nothing distinguishes them.

| Candidate | Evidence | Class |
| --- | --- | --- |
| `remove_pe_ids` destroys the PE character devices, so no process can open a core, while open holders keep theirs until release | `remove_pe_ids_store:413` | U |
| `mctrl->block_usage`, a `bool` in `struct npu_mgmt_ctrl`, gates new use; the index records the field and no writer | the aggregate declaration | U |
| `libfuriosa_smi.so` or a userspace daemon refuses new reservations and the driver is untouched | — | U |

### 10.3 What a correct drain must respect

Whatever the request path, the completion condition is fixed by
contracts this tree already carries.

| State machine | Contract | Class |
| --- | --- | --- |
| PE reservation release | every PE node closed, so `pe_occupancy` reads `NPU_PE_NUM` zeroes | O |
| PLDA DMA channel stop and acknowledge | `src/arch/furiosa/rngd/pcie_mapping.rs`, `request_stop` then `acknowledge`, for each of the eight channels | D |
| P2P group teardown | `__unset_group` on the last `dmar` close | O |

`src/arch/furiosa/rngd/runtime.rs::open_virt` performs the channel half:

```rust
        for channel in 0..pcie::CHANNELS {
            bridge.request_stop(channel)?;
            bridge.acknowledge(channel)?;
        }
```

[CONTROL.md](CONTROL.md) §10.5 states the governing rule, CTL-011: a
START clear request and its readback do not establish DMA quiescence,
and a DMA buffer is not released before the transfer end is confirmed. A
`drain` that stops channels and declares the device drained violates
CTL-011.

### 10.4 Open items

| Item | Class |
| --- | --- |
| Whether `drain` refuses new reservations, waits for existing ones, or reclaims them | U |
| The path `drain` writes | U |
| The observable that says a drain completed | U |
| The path that restores a drained device | U |
| The interaction between `drain` and a latched `device_state=1` | U |

<a id="section-11"></a>

## 11. Temperature and power arithmetic

### 11.1 Power reproduces exactly

The `Power` column is `power1_average` converted from microwatts to
watts and printed with two decimals.

```text
36000000 / 1000000 = 36.0        printed as "36.00 W"
```

C2 and C4 state this identity directly: `furiosa-smi` renders
`36000000` as `36.00 W`. The rule is:

```text
Power = round(power1_average / 1_000_000, 2), formatted "%.2f W"
```

`power1_average` is `PWR_RMS_TOTAL_ADDR` at doorbell `0x2c4`, whose
hwmon label is `RMS_TOTAL`, so the printed watt figure is the total
root-mean-square board power. `power1_max` is `PWR_MAX_TOTAL_ADDR` at
`0x31c`, 225.00 W, and `info` does not print it. The identity is **O**;
the formatting rule is **D**.

### 11.2 Temperature reads one channel

The `Temp.` column is `temp1_input` converted from millidegrees Celsius
to degrees Celsius and printed with two decimals.

```text
Temp. = round(temp1_input / 1000, 2), formatted "%.2f C"
```

Channel one is `TEMP_PEAK_ADDR` at doorbell `0x274`, labelled `PEAK`,
which is the device's own maximum across its internal sensors.
`furiosa-smi` therefore performs no reduction: the firmware already
reduced, and the tool reads the reduced word. The channel identity is
**O**; the tool reading that channel is **D**.

### 11.3 The printed 31.02 does not come from the captured snapshot

C4 pairs the printed `31.02 C` with C2's `temp1_input` of `30644`,
which is `30.64 C`. No arithmetic over the twelve captured values
produces `31.02`, and this is decidable rather than a matter of opinion.

An exhaustive search over all 4095 nonempty subsets answers it:

```python
import itertools
vals = [30644, 25544, 24690, 24838, 23954, 25294, 25046, 24433,
        24524, 25000, 24000, 21000]
mean_hits = sum_hits = 0
for r in range(1, 13):
    for c in itertools.combinations(vals, r):
        if round(sum(c) / len(c) / 1000, 2) == 31.02:
            mean_hits += 1
        if round(sum(c) / 1000, 2) == 31.02:
            sum_hits += 1
print(max(vals), sum(vals), sum(vals) / 12, mean_hits, sum_hits)
```

Its output:

```text
30644 298967 24913.916666666668 0 0
```

No subset mean and no subset sum reaches `31.02`. The mean result is
decisive on its own: the largest of the twelve values is `30644`, so no
mean, no maximum and no minimum of any subset exceeds `30.644`. The
named candidates all fail:

| Candidate | Value | Printed |
| --- | --- | --- |
| `temp1_input` alone | 30644 | 30.64 |
| Maximum of all twelve | 30644 | 30.64 |
| Mean of all twelve | 24913.9166… | 24.91 |
| Mean of the eight `NPU_PE*` | 24790.375 | 24.79 |
| Maximum of the eight `NPU_PE*` | 25544 | 25.54 |
| Sum of all twelve | 298967 | 298.97 |

C2 and C4 are two samples of a live sensor taken at different instants,
`376` millidegrees apart. `31.02 C` is a `temp1_input` of `31020` at the
moment `furiosa-smi` ran. The §11.2 rule holds, and the two captured
numbers are not two views of one reading.

The consequence is a rule for this project: the specific pairing
`30644 → 31.02` is **not** reproducible and must never become a test
fixture. A test that asserts a printed temperature against a separately
sampled `temp1_input` tests sensor stillness, not the formatting rule.
A conforming test reads one value once and asserts its two decimals.

### 11.4 Consequence for a conforming driver

A driver satisfies the `Temp.` column by publishing `temp1_input` as the
`TEMP_PEAK_ADDR` doorbell word in millidegrees and `temp1_label` as
`PEAK`, and the `Power` column by publishing `power1_average` as the
`PWR_RMS_TOTAL_ADDR` word in microwatts and `power1_label` as
`RMS_TOTAL`. It performs no arithmetic; the firmware supplies hwmon
units and the tool supplies the decimal point.

<a id="section-12"></a>

## 12. `furiosa-llm serve furiosa-ai/gpt-oss-120b`

### 12.1 What the model card fixes

| Item | Value | Class |
| --- | --- | --- |
| Command | `furiosa-llm serve furiosa-ai/gpt-oss-120b` | O |
| Listening port | 8000, OpenAI-compatible API | O |
| Tensor-parallel size | 32 PEs | O |
| Card mapping | four RNGD cards at eight PEs each | O |
| Expert weight format | MXFP4 | O |
| Attention, router, embedding | higher precision than MXFP4 | O |
| Local checkpoint | `/mnt/build/models/furiosa-ai/gpt-oss-120b`, 70 GB, fifteen shards plus `config.json` and the tokenizer | O |
| Published rate | 5.8 ms per output token on two RNGD cards | O |

[SERVING.md](SERVING.md) §5 carries the same command, port and mapping,
and §6 the request body the measurement loop sends. This section
specifies the driver surface beneath that HTTP surface.

### 12.2 Device discovery

| Step | Contract | Class |
| --- | --- | --- |
| 1. Enumerate management instances | `/sys/class/rngd_mgmt`, one per bound PF | O |
| 2. Confirm each is a FuriosaAI RNGD platform | `platform_type` is `FuriosaAI`, `device_type` is `RNGD` | O |
| 3. Read each index | `npu_id` | O |
| 4. Confirm each is healthy | `device_state` is `0` | O |
| 5. Resolve each to a PCI function | `busname` | O |
| 6. Read each chip's free PEs | `pe_occupancy`, eight lines of `0` or `1` | O |
| 7. Read the available fusion nodes | `cur_pe_ids` | O |

Four healthy devices at `NPU_PE_NUM = 8` each is the 32-PE claim. The
device count is **O** from C1; the per-device PE count is **O** from
`npu_fn_config.h:76`.

`src/arch/furiosa/device.rs::discover` performs steps 1, 2, 4 and 5. It
does not read `npu_id`, `pe_occupancy` or `cur_pe_ids`.

### 12.3 Nodes the serve path opens

Per device, the node names are `/dev/rngd/npu{N}{suffix}`
(`src/arch/furiosa/rngd/runtime.rs:277`). The suffix set observed on the
accelerator host is:

```text
bar0  bar2  bar4  ch0..ch7  ch0r..ch7r  dmar  mgmt  p2pmem
pe0..pe7  pe0-1  pe0-3
```

The index names the creator of each family:

| Suffix family | Created by | Contract | Class |
| --- | --- | --- | --- |
| `mgmt` | `npu_mgmt_ncdev_init:1553`, `npu_default_devname_fmt` | the §3.2 attribute surface, `NPU_MGMT_ADMIN_CMD` ioctl, and a BAR mmap gated by `__npu_vma_to_bar_index` | O |
| `bar0`, `bar2`, `bar4` | `npu_bar_ncdev_init:453`, one per BAR with a resource start, `npu_bar_devname_fmt` | `NPU_BAR_GET_INFO` returning start and end, `npu_bar_export_dmabuf`, and `npu_bar_ncdev_mmap` | O |
| `dmar` | `npu_dmar_ncdev_init:387`, `npu_dmar_devname_fmt` | `NPU_DMAR_SET_GROUP` and unset; §12.6 | O |
| `p2pmem` | `npu_p2pmem_ncdev_init:221`, `npu_p2pmem_devname_fmt` | `NPU_P2PMEM_GET_INFO`, `NPU_P2PMEM_GET_DISTANCE`, `npu_p2pmem_alloc_mmap` | O |
| `pe0`..`pe7`, `pe0-1`, `pe0-3` | `npu_pe_ncdev_init:1067` from `build_pe_ids_string(mctrl->fn_conf)`, `npu_pe_devname_fmt`; and `new_pe_ids_store:357` at runtime, `npu_pe_new_devname_fmt` | exclusive open per §6.2, `NPU_PE_GET_CAPS`, `io_uring` IPC, `alloc_status`, `metrics` | O |
| `ch0`..`ch7`, `ch0r`..`ch7r` | the PDMA class, `npu_devname_fmt` and `npu_remote_devname_fmt` (`npu_pdma_pci.c`, `npu_pdma_remote.c`) | `NPU_PDMA_TO_DEVICE`, `NPU_PDMA_FROM_DEVICE`, the remote table at `NPU_PDMA_P2P_ATS_ENABLE` | O |

The `r` suffix is the **remote** channel family: `npu_pdma_remote.c`
builds its nodes with `npu_remote_devname_fmt` and dispatches its own
ioctl table starting at `NPU_PDMA_P2P_ATS_ENABLE`. The plain `chN`
family is local PDMA. That reading is **D**, from the two format symbols
and the two ioctl tables.

This tree exercises five suffixes, and only those five carry a use
contract in `runtime.rs`:

| Suffix | Use in this tree | Class |
| --- | --- | --- |
| `dmar` | whole-file advisory lock; see §6.2, which shows this is wrong | D |
| `ch0` | PDMA host-to-device and the bootstrap descriptor | D |
| `ch4` | PDMA device-to-host | D |
| `mgmt` | PE-visible window configuration | D |
| `pe0` | `io_uring` `URING_CMD` IPC to PE0 | D |

The pairing of `ch0` with host-to-device and `ch4` with device-to-host,
out of eight channels, is this tree's choice and not a recorded vendor
rule. The rule that assigns a channel to a transfer is **U**.

### 12.4 ioctls

`src/arch/furiosa/rngd/runtime.rs::ioctl` composes the request number as

```rust
    let request =
        0xc0004e00 | (length(core::mem::size_of::<T>())? << 16) | number;
```

which is `_IOWR('N', number, T)`: direction bits `0xc0000000`, type
`0x4e` for `'N'`, and the argument size in bits 29:16. The driver
validates both halves: `npu_mgmt_ncdev_ioctl:323` and
`npu_pdma_ioctl:158` each take `_IOC_NR(cmd)`, check `_IOC_TYPE(cmd)`,
bound the number between a per-file `START_NR` and `END_NR`, and
dispatch through a table built by `NPU_IOCTL_DEFINE`. Rejection logs
`"Invalid IOCTL cmd. NR(%u), TYPE(%d)"`.

| Node family | Table base | Class |
| --- | --- | --- |
| `mgmt` | `NPU_MGMT_ADMIN_CMD` | O |
| `chN` | `NPU_PDMA_TO_DEVICE` | O |
| `chNr` | `NPU_PDMA_P2P_ATS_ENABLE` | O |
| `peN` | `NPU_PE_GET_CAPS` | O |
| `barN` | `NPU_BAR_GET_INFO` | O |
| `dmar` | `NPU_DMAR_SET_GROUP` | O |
| `p2pmem` | `NPU_P2PMEM_GET_INFO` | O |

The numeric value of each command macro is **U**: the index records the
dispatch structure and the first name of each table, not the `_IOWR`
expansions.

The four numbers this tree issues are:

| Node | Number | Argument | Meaning | Class |
| --- | --- | --- | --- | --- |
| `chN` | 2 | `Dma { source u64, destination u64, size u32, flags u32 }` | host to device | D |
| `chN` | 3 | the same `Dma` | device to host | D |
| `chN` | 4 | `Firmware { pes u32, size u32, data u64 }` | stage the signed bootloader | D |
| `mgmt` | 3 | `Window { kind u8, pes u8, base u64, size u64 }` | configure the PE-visible window | D |

`npu_pdma_ioctl.c` defines exactly three handlers besides the
dispatcher: `npu_pdma_dma_to_device`, `npu_pdma_dma_from_device` and
`npu_pdma_copy_pe_fw`. The three match this tree's numbers 2, 3 and 4 in
role. That correspondence is **D**.

The window this tree configures is `kind = 0`, `pes = 1`,
`base = 0xc020_0000_00`, `size = (48 << 30) - (512 << 20)`, matching
`PE_WINDOW_BASE` and `PE_WINDOW_SIZE` in
`src/arch/furiosa/rngd/pcie.rs`. `npu_address_map.h` confirms the
geometry from the driver side: `NPU_DRAM_INWARD_ADDR = 0xc000000000`,
`NPU_DRAM_SIZE = SZ_48G`, `NPU_FW_SIZE = SZ_512M`,
`PE_HBM_ADDR_BASE = 0xc000000000`, and `NPU_DRAM_BASE` is `SZ_256M` in
the PF build and `0` in the VF build. The 256 MiB PF offset is exactly
the difference [CONTROL.md](CONTROL.md) §3 records between PDMA and
PE-visible addresses. **O**

[CONTROL.md](CONTROL.md) §2 records that the public runtime and the
installed driver disagree on two numbers: the public runtime asks for
`N/0` as a PDMA capability query and `N/2` as a BAR usable window, while
the installed driver dispatches `N/0` as BAR information and has no
`N/2` in that role. An independent driver chooses one ABI and states
which; it cannot satisfy both. This is **O**, from the two failures the
reference runtime produced, `asking PDMA capabilities: EINVAL` and
`asking for the usable window: EINVAL`.

### 12.5 The PE command path

`furiosa-llm` submits work to a PE through `io_uring`.
`npu_pe_ncdev_uring_cmd:641` is the handler, and it fixes the ABI:

| Item | Value | Class |
| --- | --- | --- |
| Descriptor | `struct npu_pe_ipc_desc`, fetched by `__io_uring_get_cmd` | O |
| Fields read | `in_len`, `buf_len`, `buf` (a user pointer via `u64_to_user_ptr`) | O |
| Refusal 1 | `io_size = in_len + DRIVER_HEADER_SIZE` overflowing, or exceeding `(PE_IPC_Q_ENTRY_NUM - 1) * PE_IPC_ENTRY_SIZE - DRIVER_HEADER_SIZE` | O |
| Refusal 2 | `ubuf_len < in_len` | O |
| Copy in | `copy_from_user(ipc_ctx->buf, ubuf, in_len)` | O |
| Cancellation | `pe_ipc_context_remove` then `io_uring_cmd_done_compat(ioucmd, -ECANCELED, …)` | O |
| Ring entries | `PE_IPC_Q_ENTRY_NUM = 127` | O |
| Entry size | `PE_IPC_ENTRY_SIZE = 8` | O |
| Driver header | `DRIVER_HEADER_SIZE = PE_IPC_ENTRY_SIZE = 8` | O |

The maximum input is therefore `(127 - 1) * 8 - 8 = 1000` bytes, which
is 125 eight-byte words. `src/arch/furiosa/rngd/transport.rs`
independently carries `SUBMISSION_RING = 127`, `MAX_PAYLOAD_WORDS = 125`
and the `input > 125 * 8` refusal, so this tree's encoder and the driver
agree exactly on the ceiling. That agreement is the strongest single
corroboration in this document.

`transport.rs::ipc_command` fixes the inlined 16-byte payload:

| Payload bytes | Field | Rule | Class |
| --- | --- | --- | --- |
| 7:0 | buffer address | nonzero, 8-byte aligned | D |
| 9:8 | capacity | a multiple of 8, at least the input length | D |
| 11:10 | input length | nonzero, a multiple of 8, at most 1000 | O for the ceiling, D for the offsets |
| 15:12 | reserved | zero | D |

The driver replaces the buffer contents with the firmware response
before it posts the CQE, so a CQE result of `0` is delivery success and
the firmware status inside the buffer is the request result. The buffer
stays mapped and writable until the CQE arrives.

`transport.rs::dma_command` carries the public runtime's separate
`io_uring` PDMA opcode space:

| Host memory | Direction | Opcode | Class |
| --- | --- | --- | --- |
| Pageable | device to host | 0 | D |
| Pageable | host to device | 1 | D |
| dma-buf | device to host | 3 | D |
| dma-buf | host to device | 4 | D |

A pageable payload is a `u64` segment count and a `u64` descriptor
pointer; a dma-buf payload is a `u32` fd, a `u32` count and a `u64`
descriptor pointer. A segment is `source u64`, `destination u64`,
`length u64`, 24 bytes. `npu_pdma_uring_cmd.c` corroborates the dma-buf
half with `npu_pdma_dmabuf_dma_dir`, `npu_pdma_iov_setup_desc_dmabuf`,
`npu_pdma_dmabuf_validate_desc`, `npu_pdma_dmabuf_alloc_request` and
`npu_pdma_dmabuf_free_request`. Which path `furiosa-llm` chooses for
bulk weights is **U**.

### 12.6 How four cards become one group

This is the mechanism a 32-PE tensor-parallel job needs, and it is fully
recorded. `npu_dmar_ncdev_set_group:222` on the `dmar` node:

| Step | Line | Contract | Class |
| --- | --- | --- | --- |
| Copy `struct npu_dmar_group_desc` from user | 240 | the group request | O |
| Refuse `remote_num` above `MAX_NPU_IN_GROUP = 8` | 246 | `"too many remote_npu(%u)"` | O |
| Copy `remote_num` entries of `struct npu_dmar_npu_desc` | 250 | the remote list | O |
| Sort local and remote by `__sort_remote_list` | 258 | assigns each a `vid` | O |
| Resolve each remote by `npu_get_pci_dev_by_npu_id` | 273 | id to `pci_dev` | O |
| Map each remote BAR2 | 282 | `__dma_map_by_bar(dmar, remote_pdev, 2, 0, SZ_4G, ats)` | O |
| Map each remote BAR4 | 294 | `__dma_map_by_bar(dmar, remote_pdev, 4, NPU_DRAM_BASE, NPU_DRAM_SIZE - NPU_FW_SIZE, ats)` | O |
| Publish to firmware | 309 | `db_set_npu_device_memory2(mctrl, vid, bar2_dma_addr, bar4_dma_addr, remote_num + 1, ats)` | O |
| Return the assigned list | 326 | `copy_to_user(udesc->remote_list, …)` | O |
| Tear down | `__unset_group` on the last close | O |

So a four-card group is one `NPU_DMAR_SET_GROUP` per card, each naming
the other three, and the group's remote windows are 4 GiB of BAR2 and
`48 GiB − 512 MiB` of BAR4 per peer. The `ats` flag selects address
translation services. Peer memory is additionally exposed by
`npu_p2pmem_ncdev_init:221`, which calls
`pci_p2pdma_add_resource(pdev, NPU_PCI_BAR4, size, offset)` and
`pci_alloc_p2pmem`, with
`size = min(mctrl->hbm_size, NPU_DRAM_SIZE) - NPU_FW_SIZE` and PF
`offset = NPU_DRAM_BASE` (256 MiB). The pinned 2026.3.1 source fixes
`NPU_FW_SIZE = 512 MiB` (`npu_p2pmem_ncdev.c:240–245`,
`npu_address_map.h:44–59`); the official four-card VM registered 47.5 GiB
per card (`serve-tokenid-final.log:541,550,559,568`). This replaces the
earlier 48 GiB pool inference. A `mhp_get_pluggable_range` check warns
about KASLR when the hot-plug range refuses.

The pinned source SHA-256 values are
`654210baf0e4138274209d361024e33c8e225b85442d667c872a687fd52c80ee`
for `npu_p2pmem_ncdev.c` and
`6737b9ac72f92eebfe08beac92807ff03513bb94411d0f9257d26fa5125ef975`
for `npu_address_map.h`.

This tree carries no contract for `NPU_DMAR_SET_GROUP`,
`npu_dmar_group_desc`, `npu_dmar_npu_desc` or `db_set_npu_device_memory2`.
§13 lists that gap.

### 12.7 PE fusion

A 32-PE job claims PEs through fusion nodes, not through eight separate
opens per card.

| Step | Contract | Class |
| --- | --- | --- |
| Default nodes at probe | `npu_pe_ncdev_init:1067` builds them from `build_pe_ids_string(mctrl->fn_conf)` | O |
| Additional nodes at runtime | write an id string to `new_pe_ids`; `npu_pe_list_build` parses it and `npu_pe_ncdev_cdev_new` creates one node per entry | O |
| Parser shapes | `npu_mgmt_pl.c` distinguishes `is_pe_format` from `is_fusion_format`, with `fusion_pe_parse` for the latter | O |
| Listing | `cur_pe_ids` shows the live id strings, comma-joined | O |
| Removal | write to `remove_pe_ids`; matching entries are released | O |
| Claim | exclusive open of the node, which reserves every PE in its `pe_ids` mask at once, §6.2 | O |

The node names `pe0-1` and `pe0-3` are fusion nodes covering PEs
`{0,1}` and `{0,1,2,3}`. `src/arch/furiosa/rngd/queue.rs::PeRange`
describes the same partitioning from the ring side:

| Item | Value | Class |
| --- | --- | --- |
| PE range count | 1, 2 or 4 | D |
| Lead alignment | `lead % count == 0` and `lead + count <= 8` | D |
| PE mask | `((1 << count) - 1) << lead` | D |
| BAR window offset | `lead * 512 MiB + 0x400000` | D |
| Index | `rank * 8 + lead`, `rank < 8` | D |
| Entry offset | `1024 * index` | D |
| Tail, head offsets | `0x400800 + 4 * index`, `0x400900 + 4 * index` | D |
| BAR mapping size | `0x401000` | D |
| Completion mmap offset and size | `0x10000`, 4096 bytes | D |

The counts 1, 2 and 4 and the mask agree with the observed fusion node
names, so the two describe one partitioning. **D**

[CONTROL.md](CONTROL.md) §2 records that `npu_pe_ncdev_mmap` permits
offset zero alone and maps allocation status, not a completion queue,
while the public runtime expects a `0x10000` completion region. The
index corroborates the driver side: `npu_pe_ncdev.c` defines
`hbm_alloc_status_init`, `npu_pe_ncdev_mmap` and a separate
`npu_pe_ncdev_cq_init`, and `alloc_status_show` reads the allocation
status through a magic and sequence counter. An independent driver
states which of the two mappings it implements. **O** that they differ,
**U** which one `furiosa-llm` requires.

### 12.8 Model loading

| Item | Requirement | Class |
| --- | --- | --- |
| Weight residency | 70 GB of shards must reach device memory across four cards | O |
| Per-device DRAM | `NPU_DRAM_SIZE = SZ_48G`, less `NPU_FW_SIZE = SZ_512M` | O |
| Transfer path | `NPU_PDMA_TO_DEVICE` on the local channels, or the `io_uring` PDMA path | D |
| Per-transfer ceiling | `MAX_TRANSFER_LENGTH` `1 << 32`; `MAX_DESCRIPTOR_TRANSFER` `1 << 24` | D |
| DMA address width | 47 bits | D |
| Descriptor | 32 bytes, 32-byte aligned | D |
| Scatter/gather | status, control, next link, source, destination, per CONTROL.md §10.4 | D |
| Peer-to-peer | `p2pmem` exposes BAR4 through `pci_p2pdma_add_resource`; §12.6 | O |
| Host page pinning and IOMMU mapping | required by CTL-009; the driver supplies it | D |
| Free-space check before load | `alloc_status` reports `dram_available`, `shared_available`, `sram_available`, `inst_available` | O |

Four windows of `48 GiB − 512 MiB` hold 70 GB with room. How
`furiosa-llm` partitions the fifteen shards across them is **U**.

### 12.9 What the serve path needs that this tree does not supply

| Item | Class |
| --- | --- |
| `NPU_DMAR_SET_GROUP`, its two descriptor structs and `db_set_npu_device_memory2` | U as an encoding; O as a mechanism |
| PE fusion node creation through `new_pe_ids`, and the id-string grammar `npu_mgmt_pl.c` parses | U as a grammar; O as a mechanism |
| Exclusive-open reservation in place of the `dmar` `flock`, §6.2 | O as a mechanism; absent from this tree |
| The remote `chNr` channel family and `NPU_PDMA_P2P_ATS_ENABLE` | U |
| MXFP4 weight residency and the conversion the device expects | U |
| Interrupt delivery to userspace beyond the `io_uring` CQE | U |
| Model-load ordering across four cards and the barrier that ends it | U |

<a id="section-13"></a>

## 13. Vendor functions this tree carries no contract for

This is the honest remainder of the reverse engineering. A function
appears here when this tree carries no constant, no encoder, no parser
and no specification row that fixes it. Rows are grouped by what they
cost.

The index of §1.2 records **what exists**. This list records **what this
tree can serve**. A function recorded in the index and absent from this
tree is still a gap, because a document is not an implementation.

### 13.1 Attributes the tooling reads and this tree never touches

Twenty-six of the twenty-eight management attributes in §3.2 have no
reader and no writer anywhere in `contrib/polytime-machine-npu/src/` or
`crates/wasm-direct-core/src/`. `src/arch/furiosa/device.rs` reads
`platform_type`, `device_state` and `busname`;
`src/arch/furiosa/rngd/runtime.rs:292` reads `pe_occupancy`. Nothing
reads the rest.

| # | Function | Consequence |
| --- | --- | --- |
| 1 | `version` and `fw_version` | `furiosa-smi version` prints no driver line and `info` prints no `Firmware`. |
| 2 | `device_type`, `npu_id` | `info` has no `Arch` and no `Device`. |
| 3 | `hw_error`, `throttle_reason`, `throttle_reason_list`, `heartbeat`, `reboot_reason`, `coldboot_required` | `status` has no state vocabulary. |
| 4 | `npu_governor`, `npu_governor_list`, `npu_clocks` | `governor` has nothing to read or write. |
| 5 | `cur_pe_ids`, `new_pe_ids`, `remove_pe_ids` | PE fusion nodes cannot be created or listed. |
| 6 | `indicator_led`, `pe_ipc_timeout_ms`, `pe_timer_onoff`, `pe_timer_period_ms`, `npu_timezone`, `vf_num` | six control surfaces are unreachable. |
| 7 | `board_revision`, `soc_id`, `device_uuid`, `device_sn`, `device_pn`, `pert_version`, `is_rngd_max_secondary` | device identity beyond the PCI header is unavailable. |
| 8 | `alloc_status` and `metrics` on the PE node | free memory and PERT counters are unavailable, so a model load cannot be size-checked. |

### 13.2 The hwmon registration

| # | Function | Consequence |
| --- | --- | --- |
| 9 | hwmon registration in code. §3.3 and §3.4 specify the fourteen channels, their doorbell offsets and their units, and no file under `contrib/polytime-machine-npu/src/` or `crates/wasm-direct-core/src/` contains the text `hwmon`. | `furiosa-smi info` prints no `Temp.` and no `Power` against this tree. |
| 10 | The doorbell window as a driver-side object: `db_readl`, `db_writel` and the 1 KiB map of §3.4. | Every doorbell-backed attribute is unreachable. |
| 11 | The eight unpublished temperature words and ten unpublished power words of §3.4. | Their meaning and whether a newer tool prints them are unknown. |

### 13.3 Process and reservation surface

| # | Function | Consequence |
| --- | --- | --- |
| 12 | Exclusive-open PE reservation. This tree takes an advisory `flock` on `dmar` instead, §6.2. | This tree's reservation is invisible to every vendor client, and two clients can hold the same PE. |
| 13 | Publication of `pe_occupancy` from a driver-held bitmap. | `ps` prints an empty table forever, including while a core is held. |
| 14 | PID attribution. The index publishes no PID; §6.3's fd-walk reading is derived and untested. | `ps` cannot fill its `PID` or `CMD` columns until a guest run confirms the mechanism. |
| 15 | Release on abnormal process exit. The vendor clears the bitmap from the file `release` handler; this tree relies on `flock` being dropped. | Equivalent in effect, different in mechanism, and untested here. |
| 16 | Per-PE multi-tenancy. The `dmar` `flock` is whole-chip, so two processes cannot hold four PEs each. | The vendor's eight-way tenancy is not represented. |

### 13.4 Lifecycle surface

| # | Function | Consequence |
| --- | --- | --- |
| 17 | The admin-command ABI: `npu_mgmt_admin_cmd`, the `sqe_t` and `cqe_t` layouts and every `cmd_id`. Ten attributes and `device_state` route through it, and this tree carries no encoding for any of them. | `governor`, `throttle_reason`, `fw_version`, `device_state` and the identity attributes are all unreachable. |
| 18 | `drain` in full, §10.4. | `drain` is unimplementable. |
| 19 | Device reset and recovery. [TODO.md](TODO.md) T03 holds this open. A latched `device_state=1` survived FLR and a secondary-bus reset. | A failed device stays failed. |
| 20 | Interrupt handling as a driver obligation. `pcie.rs` encodes MSI-X layout, mask and W1C status, and this tree drives no handler. `npu_fn_config.h` names 8 PDMA, 8 PE and 16 management doorbell interrupts. | Completion delivery rests on polling. |
| 21 | Firmware loading as a driver obligation. This tree stages a hash-pinned bootloader from userspace; the driver's own `RENEGADE_SHMEM_TYPE_FW_BIN` path and `npu_pdma_copy_pe_fw` are uncharacterised. | A driver built from this tree requires userspace to supply firmware. |
| 22 | The PCI TTY at doorbell `0x54`–`0x163`, and `npu_tty.c`'s 35 functions. | The device console is unavailable. |
| 23 | `debugfs.c` and `debugfs_pe.c`, 35 functions including the PCIe Xpress bridge register dump. | No driver introspection. |

### 13.5 Device node surface

| # | Function | Consequence |
| --- | --- | --- |
| 24 | `bar0`, `bar2`, `bar4`: `NPU_BAR_GET_INFO`, `npu_bar_export_dmabuf`, `npu_bar_ncdev_mmap` and the dma-buf operations. | Userspace that maps or exports a BAR has no path. |
| 25 | `ch0r`..`ch7r` and the `NPU_PDMA_P2P_ATS_ENABLE` table, 18 functions in `npu_pdma_remote.c`. | Half the channel namespace is unserved. |
| 26 | `ch1`, `ch2`, `ch3`, `ch5`, `ch6`, `ch7`, and the rule that assigns a channel to a transfer. | Two of eight channels are usable. |
| 27 | `p2pmem`: `GET_INFO`, `GET_DISTANCE`, `npu_p2pmem_alloc_mmap`, `p2pmem_show`. | `topo` is unimplementable and card-to-card transfer has no path. |
| 28 | `pe1`..`pe7` and the fusion nodes as opened nodes. Only `pe0` is opened anywhere. | Only PE0 is reachable, against a 32-PE requirement. |
| 29 | The `/dev/rngd` directory as an enumeration contract. `furiosa-smi info` opens it, and this tree never creates or reads it. | A driver may populate it wrongly and pass every test here. |
| 30 | `NPU_PE_GET_CAPS`. | The PE capability query the public runtime calls has no answer. |

### 13.6 Multi-device surface

| # | Function | Consequence |
| --- | --- | --- |
| 31 | `NPU_DMAR_SET_GROUP`: `npu_dmar_group_desc`, `npu_dmar_npu_desc`, the `vid` assignment, the BAR2 and BAR4 remote maps and `db_set_npu_device_memory2`, §12.6. | A four-card group cannot be formed, so tensor parallelism has no path. |
| 32 | The `ats` flag and the address-translation path it selects. | Remote addressing mode is unchosen. |
| 33 | The eight-chip `rank` in `queue.rs::registers`, and its relation to `MAX_NPU_IN_GROUP` and to the `vid` `set_group` assigns. | Cluster ring addressing is unanchored beyond rank zero. |
| 34 | Virtual functions: `rngd_mgmt_vf`, `rngd_pdma_vf`, `NPU_VF_NUM = 8`, `vf_num`, the `VF_CONF`/`VF_DATA` doorbell block and the `NPU_DRAM_BASE` difference between PF and VF builds. | The whole VF surface is unserved. |

### 13.7 Numerical surface the serve path needs

| # | Function | Consequence |
| --- | --- | --- |
| 35 | MXFP4 expert weights: the device layout, the scale placement and the contraction that consumes them. | `gpt-oss-120b` expert weights cannot be resident in the published format. |
| 36 | The mixed-precision split the card states for attention, router and embedding. | The published accuracy cannot be reproduced. |

A vendor function this tree cannot serve is a function that was never
reverse engineered. Thirty-six such functions are listed above.

<a id="section-14"></a>

## 14. Conformance checklist

An independent driver claims a subcommand only when every row of its
section holds against a guest run. Until such a run exists, the level
reached is stated per function and never aggregated.

| Subcommand | Rows an implementation must satisfy | Rows currently unimplementable from this tree |
| --- | --- | --- |
| `info` | §3.1, §3.2, §3.3, §4.2, §4.4, §11.1, §11.2 | items 1, 2, 9, 10, 17 |
| `status` | §3.2, §5.1, §5.2 | items 3, 8, 17 |
| `ps` | §6.2, §6.3, §6.4 | items 12, 13, 14, 16, 28 |
| `version` | §7.2 | item 1 |
| `topo` | §8.1, §8.2 | item 27 |
| `governor` | §9.1, §9.2, §9.3 | items 4, 17 |
| `drain` | §10.3 | item 18 |
| `furiosa-llm serve` | §12.2 through §12.8 | items 8, 12, 24–34 |

Three levels are distinguished for every function separately, and a
claim names its level: **compiles**, **loads in the guest**, **works in
the guest**. A driver that compiles is not one that loads, and one that
loads is not one that works.
