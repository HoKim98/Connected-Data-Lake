# RNGD driver identity

This document specifies what an independent RNGD driver publishes so that
vendor userspace finds the same device it finds under the vendor driver: the
PCI identity it claims, the order in which it brings the PLDA bridge up, and
the hwmon class it registers with twelve temperature channels and one power
channel.

The implementation of this specification is
`examples/furiosa-npu-driver-rngd/guest/src/identity.rs`, the freestanding
half, and `examples/furiosa-npu-driver-rngd/guest/src/kmod/identity.rs`, the
Rust-for-Linux half that calls it.

## 1. Evidence classes

Every statement carries one mark.

| Mark | Meaning |
| --- | --- |
| O | Observed. A live capture of a bound function, or a recorded fact of the pinned RNGD 2026.3.1 source index, always with its file and line. |
| D | Derived. A conclusion that follows from observed facts, with the inference named. |
| U | Unknown. Nothing in this tree establishes it. |

The pinned index is the file
`contrib/polytime-machine-npu/tests/reference/rngd-control-source.json`. It
holds forty-four files of RNGD 2026.3.1, each with a SHA-256, together with
496 preprocessor definitions, 115 aggregates, 456 function contracts carrying
ordered call expressions, and 421 control-API references. A reference of the
form `file.c:123` below names a line that index records.

## 2. The PCI identity

### 2.1 The words a function publishes

| Word | Value | Mark | Source |
| --- | --- | --- | --- |
| Vendor | `0x1ed2` | O | `PCI_VENDOR_ID_FURIOSA`, `npu_fn_config.h:22`; the `vendor` attribute of `/sys/bus/pci/devices/0000:9d:00.0` |
| Device | `0x0001` | O | `PCI_DEVICE_ID_FURIOSA_RNGD`, `npu_fn_config.h:24`; the `device` attribute of the same function |
| Class | `0x120000` | O | The `class` attribute of the same function. Base class `0x12` is the PCI processing accelerator class, with a zero subclass and interface |
| Subsystem vendor | `0x1ed2` | O | The `subsystem_vendor` attribute of the same function |
| Subsystem device | `0x0001` | O | The `subsystem_device` attribute of the same function |
| Driver name | `furiosa_rngd` | O | `NPU_MOD_NAME`, `npu_pdma.h:52`; the `driver` symbolic link of the same function |

The accelerator host carries four such functions, `0000:9d:00.0`,
`0000:9e:00.0`, `0000:e3:00.0` and `0000:e4:00.0`, presented as `npu0` through
`npu3` (O).

### 2.2 Parts this driver does not serve

`npu_fn_config.h` declares two further FuriosaAI device words beside the one
above (O):

| Name | Value | Line |
| --- | --- | --- |
| `PCI_DEVICE_ID_FURIOSA_RNGD_PLUS` | `0x0002` | `npu_fn_config.h:25` |
| `PCI_DEVICE_ID_FURIOSA_RNGD_VF` | `0x0003` | `npu_fn_config.h:26` |

This driver matches `0x0001` alone. A function carrying FuriosaAI's vendor word
with either of the other device words is a part this driver refuses, and the
refusal is a value: `rngd_identity_accepts` answers zero and the probe answers
`-ENODEV`.

The contents of the vendor driver's own `pci_device_id` table are U. The index
records definitions, aggregates and function contracts, and no table entry. The
identity above is established twice over without it: from the header constants
and from the live function.

### 2.3 What this tree already carried

The vendor word and the device word stand in this tree already, and this driver
restates neither.

| Place | What it carries |
| --- | --- |
| `contrib/polytime-machine-npu/src/arch/furiosa/mod.rs:52` | `PCI_VENDOR_ID` of `0x1ed2` |
| `contrib/polytime-machine-npu/src/arch/furiosa/rngd/virt.rs:34` | `PCI_DEVICE_ID` of `0x0001`, paired as `1ed2:0001` |
| `contrib/polytime-machine-npu/src/arch/furiosa/rngd/virt.rs:303` | The configuration-header match against `1ed2:0001` |
| `contrib/polytime-machine-npu/tests/virt_pci.rs:116` | An assertion that a decoded identity reads `0x1ed2` |
| `contrib/polytime-machine-npu/docs/furiosa/rngd/VIRT_PCI.md:46` | The identity row of the virtual-function specification |
| `contrib/polytime-machine-npu/docs/furiosa/rngd/CONTROL.md:45` | The identity row of the control specification |
| `contrib/polytime-machine-npu/docs/furiosa/rngd/VENDOR_TOOLING.md:129` | The identity rows of the vendor-tooling specification |
| `hack/polytime/furiosa-npu/inspect-npu-host.py:37` | A host inspection that keeps a function whose `vendor` reads `0x1ed2` |

Two things were absent before this driver and are new here: the class word
`0x120000` as a match criterion, and the subsystem pair as a match criterion.
Neither appeared in any Rust source of this tree.

### 2.4 How the match is expressed

The kernel's `kernel::pci::Vendor` is a struct with named associated constants
and a private `from_raw`, and it carries no constant for `0x1ed2` (O, measured:
`pci::Vendor::from_raw(0x1af4)` answers `error[E0599]: ... private associated
function`). The table is therefore written through
`kernel::bindings::pci_device_id` and registered through
`kernel::bindings::__pci_register_driver`.

The entry names all five words, with `class_mask` of `0x00ffffff` so the base
class, subclass and interface all match exactly:

| Field | Value |
| --- | --- |
| `vendor` | `0x1ed2` |
| `device` | `0x0001` |
| `subvendor` | `0x1ed2` |
| `subdevice` | `0x0001` |
| `class` | `0x00120000` |
| `class_mask` | `0x00ffffff` |

The probe re-reads all five words from the function's own `pci_dev` and refuses
any identity the freestanding half does not accept, so an entry widened by
mistake still yields a refusal rather than a bind.

## 3. The instance number and the chip name

`npu_pdma_ctrl_init` assigns an instance through `npu_pdma_id_alloc(pdev)` at
`npu_pdma.c:1120` and announces it as `assigned npu_id: %d` at `npu_pdma.c:1128`
(O). `npu_pdma_id_alloc` at `npu_pdma.c:1087` counts FuriosaAI functions ahead
of this one by domain and BDF with `pci_domain_nr`, `pci_dev_id` and
`pci_get_device(PCI_VENDOR_ID_FURIOSA, PCI_ANY_ID, dev)`, allocates with
`ida_alloc_min(&npu_ida, id_counter, GFP_ATOMIC)` at `npu_pdma.c:1103`, and
warns `bdf order (%d) and ida alloc id (%d) mismatch` when the two disagree at
`npu_pdma.c:1109` (O).

`npu_mgmt_ctrl_init` forms the hwmon chip name with
`snprintf(mctrl->name, sizeof(mctrl->name), "rngd%u", mctrl->npu_id)` at
`npu_mgmt.c:901` (O).

**The naming rule.** The chip name is the literal `rngd` followed by the
decimal instance number, with no padding and no separator. The first RNGD
function on the host takes instance zero and names its chip `rngd0`; the four
functions of the accelerator host name `rngd0`, `rngd1`, `rngd2` and `rngd3`
(D, from the bus-order allocation above). This driver holds eight instances,
`rngd0` through `rngd7`, which is the bound `MAX_NPU_IN_GROUP` of eight.

## 4. The bridge bring-up

### 4.1 The vendor's order

`npu_pdma_dev_probe` at `npu_pdma_pci.c:1192` calls, in this recorded order
(O):

| Step | Call | Line |
| --- | --- | --- |
| 1 | `npu_platform_data_init` | 1205 |
| 2 | `npu_pdma_dev_pci_enable` | 1207 |
| 3 | `npu_pdma_dev_ioremap` | 1211 |
| 4 | `npu_check_boot_failure` | 1215 |
| 5 | `npu_read_fn_config` | 1219 |
| 6 | `npu_hw_dma_chan_init` | 1224 |
| 7 | `npu_pdma_ctrl_init` | 1226 |
| 8 | `npu_setup_irqs` | 1230 |
| 9 | `renegade_mgmt_init` | 1234 |

and announces `rngd is ready` at line 1246. `renegade_mgmt_init` at
`npu_mgmt.c:998` registers the character devices and calls
`npu_mgmt_hwmon_init` at `npu_mgmt.c:1060`, so the hwmon chip is the last
object the bring-up publishes (O).

The recorded contents of the steps this driver performs:

| Call | What it does | Lines |
| --- | --- | --- |
| `npu_pdma_dev_pci_enable` | `pci_enable_device_mem`, `pci_set_master`, `dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(47))`, `pci_save_state`, `npu_aspm_enable_l1` | `npu_pdma_pci.c:669`, `672`, `674`, `683`, `686` |
| `npu_pdma_dev_ioremap` | `pci_request_mem_regions(pdev, NPU_MOD_NAME)`, then `ioremap(pci_resource_start(pdev, 0), pci_resource_len(pdev, 0))` into `ndev->bar0` | `npu_pdma_pci.c:593`, `598` |
| `npu_check_boot_failure` | `npu_hw_error_check(db_mem, ...)` against three masks | `npu_pdma_pci.c:620`, `626`, `632` |
| `npu_read_fn_config` | eight `readl(db_mem + VF_CONF*)`, then `__plda_bridge_ver` and `pcie_link_status` | `npu_pdma_pci.c:970`-`982` |
| `npu_setup_irqs` | `pci_alloc_irq_vectors`, then `plda_writel(ndev, imask_host.raw, PLDA_IMASK_HOST)` and `plda_readl_retry(ndev, PLDA_IMASK_HOST)` | `npu_pdma_pci.c:890`, `910`, `911` |

`__plda_bridge_ver` reads `PLDA_BRIDGE_VER` at `npu_pdma_pci.c:550` and prints
`bridge ver: 0x%x, product_id: 0x%x, dma_num: %d` at `:551`, answering
`device is in unknown state` at `:555` when the word does not name the expected
bridge (O). `pcie_link_status` reads `PLDA_PCIE_BASIC_STATUS` at
`npu_pdma_pci.c:580` (O).

### 4.2 The registers, with the line that establishes each

| Register | BAR0 offset | Mark | Source |
| --- | --- | --- | --- |
| PLDA bridge block base | `0x4000_0000` | O | `PCIE_BRIDGE_OFFSET`, `npu_fn_config.h:27`; `pcie.rs:7` carries it as `BRIDGE` |
| MSI-X interface block base | `0x4002_0000` | O | `MSIX_INTF_OFFSET`, `npu_fn_config.h:37`; `pcie.rs:10` carries it as `MSIX` |
| Doorbell window base | `0x0010_0000` | O | `DB_IPC_MEM_OFFSET`, `npu_fn_config.h:38`, referenced on the lines that form `db_mem` at `npu_pdma_pci.c:618` and `npu_pdma_pci.c:965` |
| `PLDA_BRIDGE_VER` | `0x4000_0000` | O | `plda_address_map.h:1` offset `0x0`; reached by `Function::Physical::bridge_version` at `pcie.rs:183` |
| `PLDA_PCIE_BASIC_STATUS` | `0x4000_0018` | O | `plda_address_map.h:26` offset `0x18`; `pcie.rs:188` |
| `PLDA_IMASK_HOST` | `0x4000_0188` | O | `plda_address_map.h:58` offset `0x188`; `pcie.rs:198` |
| `PLDA_ISTATUS_HOST` | `0x4000_018c` | O | `plda_address_map.h:59` offset `0x18c`; `pcie.rs:193` |
| `HW_ERROR_ADDR` | doorbell `0x3fc` | O | `doorbell_address_map.h:155`, `DB_ENTRY_PREV(DOORBELL_MEM_END)` with `DOORBELL_MEM_SIZE` of `SZ_1K` at `:27` and `DB_ENTRY_SIZE` of four at `:30` |

The bridge product identity is `PLDA_BRIDGE_PRODUCT_ID` of `0x511` at
`plda_address_map.h:94`, which `pcie.rs:34` carries as `PRODUCT_ID` (O). The
version word carries it in bits 12 through 23, the field
`BridgeVersion::product_id` reads at `pcie.rs:698`, with the version in bits 0
through 11 and the DMA channel count in bits 24 through 27 (O, `pcie.rs:696`
and `:700`).

The link status word carries the negotiated width in bits 0 through 7 and the
speed in bits 8 through 13 (O, `pcie.rs:713` and `:715`).

`INITIAL_HOST_MASK` of zero at `pcie.rs:54` is the value the vendor's host mask
holds after `npu_setup_irqs` clears all three of its fields (O).

### 4.3 The order this driver follows

The identity stream performs the steps below and stops at the first refusal,
releasing everything it took. MSI-X vector allocation and interrupt handler
installation are absent on purpose: they belong to the transfer stream, and
this stream leaves every host source masked so that no source can raise an
interrupt before a handler exists.

| Step | Action | Register touched |
| --- | --- | --- |
| 1 | Match the PCI header against the identity of section 2 | none |
| 2 | `pci_enable_device_mem`, then `pci_set_master` | none |
| 3 | `dma_set_mask_and_coherent` with a 47-bit mask | none |
| 4 | `pci_request_selected_regions` over the memory BARs, under the driver name | none |
| 5 | `pci_iomap` of BAR0, after checking that it reaches the bridge block | none |
| 6 | Read the bridge version and accept product `0x511` | read `0x4000_0000` |
| 7 | Read the PCIe link status and report width and speed | read `0x4000_0018` |
| 8 | Read the doorbell hardware error word and refuse a boot failure | read `0x0010_03fc` |
| 9 | Publish the initial host interrupt mask and read it back | write and read `0x4000_0188` |
| 10 | Register the hwmon chip of section 5 | none |

The coherent DMA mask of 47 bits is `DMA_BIT_MASK(47)` at `npu_pdma_pci.c:674`,
which `pcie.rs:21` carries as `DMA_ADDRESS_BITS` (O).

The three boot failures step 8 refuses are the three masks
`npu_check_boot_failure` tests (O):

| Bit | Name | Message | Source |
| --- | --- | --- | --- |
| 0 | `DOORBELL_HW_ERR_PLL_LOCK_FAIL_MASK` | `device boot failure: PLL lock fail` | `doorbell_hw_error.h:21`, tested at `npu_pdma_pci.c:620` |
| 1 | `DOORBELL_HW_ERR_HBM_TRAINING_FAIL_MASK` | `device boot failure: HBM training fail` | `doorbell_hw_error.h:23`, tested at `npu_pdma_pci.c:626` |
| 2 | `DOORBELL_HW_ERR_PWR_SENSE_INVALID_MASK` | `Pwrsense invalid` | `doorbell_hw_error.h:24`, tested at `npu_pdma_pci.c:632` |

A driver that refuses a function for a power-sense failure refuses the very
sensor path section 5 publishes, which is why step 8 stands before step 10.

`npu_aspm_enable_l1` at `npu_pdma_pci.c:686` and the eight `VF_CONF` reads of
`npu_read_fn_config` are absent from this stream's order. The first is a link
power-state choice with no recorded argument value (U); the second reads the
function's processing-element and channel allocation, which the serve and
transfer streams own.

## 5. The hwmon class

### 5.1 Registration

`npu_mgmt_hwmon_init` at `npu_mgmt_hwmon.c:286` calls
`hwmon_device_register_with_groups(&mctrl->pdev->dev, mctrl->name, mctrl,
hwmon_groups)` at `:292`, and `npu_mgmt_hwmon_deinit` at `:278` calls
`hwmon_device_unregister(mctrl->hwmon_dev)` at `:281` (O). The chip's parent is
the PCI function, so the class appears at `<pci device>/hwmon/hwmonN/`, which
is where `furiosa-smi info` reads it (O, from the strace of that command).

The kernel this tree builds against generates no hwmon bindings, because
`linux/hwmon.h` is absent from its `bindings_helper.h`: `hwmon` appears zero
times in `rust/bindings/bindings_generated.rs` (O, measured). The two calls are
therefore declared by the driver and resolved by modpost against
`Module.symvers`, where both stand as GPL exports of vmlinux (O, measured:
`hwmon_device_register_with_groups` CRC `0x9801d8df` and
`hwmon_device_unregister` CRC `0xddd4de9c`, with `CONFIG_HWMON=y`).

### 5.2 The channel order

The sensor enum at `npu_mgmt_hwmon.c:44` declares fourteen channels in this
order (O, recorded verbatim in the index):

```
NPU_SENSOR_TEMP_PEAK, NPU_SENSOR_TEMP_PE0, NPU_SENSOR_TEMP_PE1,
NPU_SENSOR_TEMP_PE2, NPU_SENSOR_TEMP_PE3, NPU_SENSOR_TEMP_PE4,
NPU_SENSOR_TEMP_PE5, NPU_SENSOR_TEMP_PE6, NPU_SENSOR_TEMP_PE7,
NPU_SENSOR_TEMP_MEMORY0, NPU_SENSOR_TEMP_MEMORY1, NPU_SENSOR_TEMP_AMBIENT,
NPU_SENSOR_PWR_RMS_TOTAL, NPU_SENSOR_PWR_MAX_TOTAL,
```

`npu_sensor_show` at `npu_mgmt_hwmon.c:141` switches over exactly those
fourteen cases and issues exactly fourteen `sensor_readl` calls, one per case,
at lines 151, 154, 157, 160, 163, 166, 169, 172, 175, 178, 181, 184, 187 and
191 (O). `npu_sensor_label_show` at `:81` switches over the same fourteen cases
(O).

The pairing of each case with the address read three lines later is D: the two
recorded lists stand in the same order, with one `sensor_readl` per case and a
uniform three-line stride, and no case reads two addresses.

### 5.3 The twelve temperature channels

Each row gives the attribute, its label, its doorbell offset and the definition
the offset resolves from. Offsets resolve inside `doorbell_address_map.h` from
`VF_CONF0` of zero at `:39` with `DB_ENTRY_SIZE` of four at `:30`, through
`VF_DATA0_ADDR = DB_ENTRY_OFFSET(VF_CONF0, VF_CONF_NUM)` at `:49` with
`VF_CONF_NUM` of eight at `:48`. Every value below is the resolved number, and
every definition below is one the index records as referenced by
`npu_sensor_show`.

| Attribute | Label | Unit | Doorbell offset | Definition | Line | Mark |
| --- | --- | --- | --- | --- | --- | --- |
| `temp1_input` | `PEAK` | millidegree Celsius | `0x274` | `TEMP_PEAK_ADDR` | `doorbell_address_map.h:88` | O |
| `temp2_input` | `NPU_PE0` | millidegree Celsius | `0x278` | `TEMP_CL0PE0_ADDR` | `:91` | O |
| `temp3_input` | `NPU_PE1` | millidegree Celsius | `0x27c` | `TEMP_CL0PE1_ADDR` | `:94` | O |
| `temp4_input` | `NPU_PE2` | millidegree Celsius | `0x280` | `TEMP_CL0PE2_ADDR` | `:95` | O |
| `temp5_input` | `NPU_PE3` | millidegree Celsius | `0x284` | `TEMP_CL0PE3_ADDR` | `:96` | O |
| `temp6_input` | `NPU_PE4` | millidegree Celsius | `0x298` | `TEMP_CL1PE0_ADDR` | `:101` | O |
| `temp7_input` | `NPU_PE5` | millidegree Celsius | `0x29c` | `TEMP_CL1PE1_ADDR` | `:104` | O |
| `temp8_input` | `NPU_PE6` | millidegree Celsius | `0x2a0` | `TEMP_CL1PE2_ADDR` | `:105` | O |
| `temp9_input` | `NPU_PE7` | millidegree Celsius | `0x2a4` | `TEMP_CL1PE3_ADDR` | `:106` | O |
| `temp10_input` | `MEMORY0` | millidegree Celsius | `0x2b8` | `TEMP_HBM0_DRAM_ADDR` | `:111` | O |
| `temp11_input` | `MEMORY1` | millidegree Celsius | `0x2bc` | `TEMP_HBM1_DRAM_ADDR` | `:114` | O |
| `temp12_input` | `AMBIENT` | millidegree Celsius | `0x2c0` | `TEMP_AMBIENT_ADDR` | `:115` | O |

Each channel also publishes `tempN_label` carrying the label text of its row.

The label strings themselves are O from the live host: the twelve
`hwmon/hwmonN/tempN_label` attributes of `0000:9d:00.0` read `PEAK`, `NPU_PE0`
through `NPU_PE7`, `MEMORY0`, `MEMORY1` and `AMBIENT` in exactly that order.
They are absent from the index, which records no string literal of
`npu_sensor_label_show`.

**Why the run is not contiguous.** The eight processing elements split across
two clusters, `NPU_CLUSTERS` of two at `npu_fn_config.h:81` with
`NUM_PE_PER_CLUSTER` of `NPU_PE_NUM / NPU_CLUSTERS` at `:82` and `NPU_PE_NUM`
of eight at `:76` (O). `NPU_PE0` through `NPU_PE3` read cluster zero and
`NPU_PE4` through `NPU_PE7` read cluster one, and the five words between
`0x284` and `0x298` belong to `TEMP_CL0NOC_ADDR`, `TEMP_CL0TOP_ADDR`,
`TEMP_SOCCPU_ADDR` and `TEMP_HBM0_ADDR`, which the hwmon class does not publish
(O, `doorbell_address_map.h:97` through `:100`).

**Eight temperature words stay unpublished.** `TEMP_CL0NOC`, `TEMP_CL0TOP`,
`TEMP_SOCCPU`, `TEMP_HBM0`, `TEMP_CL1NOC`, `TEMP_CL1TOP`, `TEMP_PCIE` and
`TEMP_HBM1` are read by `debugfs.c` alone, at lines 623, 624, 625, 626, 631,
632, 633 and 634, and by no hwmon path (O). An independent driver that
published them would publish a class the vendor does not, so this driver
publishes twelve channels and no more.

### 5.4 The power channel

| Attribute | Label | Unit | Doorbell offset | Definition | Line | Mark |
| --- | --- | --- | --- | --- | --- | --- |
| `power1_average` | `RMS_TOTAL` | microwatt | `0x2c4` | `PWR_RMS_TOTAL_ADDR` | `doorbell_address_map.h:118` | O |
| `power1_max` | (none) | microwatt | `0x31c` | `PWR_MAX_TOTAL_ADDR` | `doorbell_address_map.h:151` | O |

`power1_label` carries `RMS_TOTAL` and names the whole power channel. hwmon
names a power channel once, so `power1_max` publishes no label of its own; a
caller asking for one reads a refusal that says exactly that, rather than a
repeated string.

`power1_average` is the total RMS board power the firmware reports, and
`power1_max` is the card's own limit. The live host read `power1_average` as
`36000000` and `power1_max` as `225000000`, which `furiosa-smi info` renders as
`36.00 W` while printing no maximum (O).

`PWR_MAX_TOTAL_ADDR` resolves from a different anchor than the rest:
`DB_ENTRY_NEXT(RSVD1_ADDR)` at `:151`, with `RSVD1_ADDR` at `:149` one entry
above `FREQ_CL1NOC_ADDR`. It therefore stands above the ten frequency words at
`0x2f0` through `0x314`, not beside `power1_average` (O).

**Ten power words stay unpublished.** `PWR_RMS_CL_TOTAL`, `PWR_TOTAL`,
`PWR_PCI_TOTAL`, `PWR_AUX_TOTAL`, `PWR_PCI_3P3V`, `PWR_PCI_12V`, `PWR_AUX_CL0`,
`PWR_AUX_CL1`, `PWR_AUX_VDDC` and `PWR_AUX_HBM_VDDC` are read by `debugfs.c`
alone, at lines 617 and 636 through 644 (O).

### 5.5 The unit rule, and the arithmetic the driver does not do

`npu_sensor_show` ends with
`snprintf(buf, PAGE_SIZE, "%d\n", sensor)` at `npu_mgmt_hwmon.c:199`, where
`sensor` is the word `sensor_readl` returned from a plain `readl` at
`npu_mgmt_hwmon.c:32` (O).

**The driver performs no arithmetic on a sensor.** The firmware already
supplies hwmon units: a temperature word is millidegrees Celsius and a power
word is microwatts. The driver publishes the word and `furiosa-smi` inserts the
decimal point, rendering `36000000` as `36.00 W`.

The vendor prints with `%d`, so the published value is the 32-bit word read as
a signed integer. A sensor below zero reaches userspace as a negative number,
and a word with its top bit set is a negative reading rather than a value above
two billion. This driver carries the same rule.

`temp1_input` reads `TEMP_PEAK_ADDR`, whose label is `PEAK`: the firmware has
already reduced its internal sensors to one maximum, and the driver publishes
that reduced word. The driver performs no reduction over the twelve channels
(D, from the channel identity being `TEMP_PEAK_ADDR` and from the show path
doing nothing but `readl` and `snprintf`).

**A pairing that must never become a fixture.** The recorded capture pairs a
printed `31.02 C` with a `temp1_input` of `30644`, which is `30.64 C`. An
exhaustive search over all 4095 nonempty subsets of the twelve captured values,
testing both subset mean and subset sum against `round(x/1000, 2) == 31.02`,
returns zero hits in both, and the largest of the twelve is `30644`, so no
mean, maximum or minimum of any subset can reach `31.02`. The two numbers are
two samples of a live sensor at different instants. A test that asserts a
printed temperature against a separately sampled `temp1_input` tests sensor
stillness, not the formatting rule. A conforming test reads one value once and
asserts its two decimals.

### 5.6 A channel with no register answers unavailable

Every channel of sections 5.3 and 5.4 has a register contract, so none is
unavailable today. The path exists all the same, and it is the rule this driver
holds to: a channel whose source this tree does not name answers a refusal, and
its `input` attribute answers `-ENODATA` rather than a number.

`rngd_hwmon_available` answers zero for such a channel and
`rngd_hwmon_offset` answers a refusal code. **A fabricated temperature is never
published.** A number appears in a sysfs attribute of this driver only when the
doorbell window supplied the word it came from.

## 6. The surface the freestanding half publishes

The kernel half restates no reverse-engineered number. It reads every one of
them back through this `extern "C"` surface, so a correction to the record
reaches the kernel with no edit to the kernel file.

| Export | Answers |
| --- | --- |
| `rngd_identity_vendor`, `rngd_identity_device`, `rngd_identity_class` | The three header words of section 2.1 |
| `rngd_identity_subsystem_vendor`, `rngd_identity_subsystem_device` | The two subsystem words |
| `rngd_identity_accepts` | One for the identity of section 2.1, zero for every other |
| `rngd_identity_name` | `furiosa_rngd` |
| `rngd_identity_probe`, `rngd_identity_remove` | Admission of one instance number to the eight-slot table |
| `rngd_identity_steps`, `rngd_identity_step` | The bring-up order of section 4.3 |
| `rngd_identity_control_bar`, `rngd_identity_control_bytes` | BAR zero, and the bytes a mapping must reach |
| `rngd_identity_bridge_version_offset`, `rngd_identity_link_status_offset` | The two bridge registers of section 4.2 |
| `rngd_identity_host_mask_offset`, `rngd_identity_initial_host_mask` | The host mask register and the value published into it |
| `rngd_identity_doorbell_offset`, `rngd_identity_doorbell_bytes` | The doorbell window's base and size |
| `rngd_identity_hardware_error_offset` | `0x3fc` |
| `rngd_identity_dma_address_bits` | `47` |
| `rngd_identity_bridge_recognized`, `rngd_identity_bridge_product`, `rngd_identity_bridge_channels` | The bridge version word decoded |
| `rngd_identity_link_width`, `rngd_identity_link_speed` | The link status word decoded |
| `rngd_identity_boot_failure`, `rngd_identity_boot_failure_name` | The three boot failures of section 4.3, each named |
| `rngd_hwmon_name` | `rngd0` through `rngd7` |
| `rngd_hwmon_channels`, `rngd_hwmon_temperatures` | Fourteen, and twelve |
| `rngd_hwmon_label` | The label of one channel |
| `rngd_hwmon_input_name`, `rngd_hwmon_label_name` | The attribute names of one channel |
| `rngd_hwmon_offset`, `rngd_hwmon_available` | One channel's doorbell offset, and whether it has one |
| `rngd_hwmon_reading` | One doorbell word carried through as a signed value |

## 7. What stays unknown

| Subject | Mark | What is missing |
| --- | --- | --- |
| The vendor's own `pci_device_id` table | U | The index records no table entry. The identity is established from the header constants and the live function instead |
| The `pci_dev` field the vendor matches `class` against | U | Whether the vendor's table constrains the class at all, or matches on vendor and device alone |
| `npu_aspm_enable_l1`'s argument | U | The link power state the vendor selects at `npu_pdma_pci.c:686` |
| The doorbell pointer `sensor_readl` uses | D | `db_mem` is `bar0 + DB_IPC_MEM_OFFSET` at `npu_pdma_pci.c:618` and `:965`, and the hwmon path reads the same address map. Which of the six pointers `__mgmt_bar0_ioremap` forms at `npu_mgmt.c:648`-`653` the hwmon path holds is not recorded |
| The per-instance `sizeof(mctrl->name)` | U | The bound on a chip name. This driver holds twenty-four bytes, which covers `rngd` and any instance number an eight-slot table produces |
| `MODULE_DEVICE_TABLE` | U | This driver publishes no modalias entry, so a matching function binds on an explicit load rather than on hotplug autoload |
| The eight unpublished temperature words and ten unpublished power words | O | Their addresses are recorded; no hwmon channel publishes them, so this driver publishes none |

## 8. Levels

This specification is written from the record. The levels the implementation
reached are reported separately, per function, by
`examples/furiosa-npu-driver-rngd/runner`. A driver that compiles is not one
that loads, and one that loads is not one that works.

No statement in this document claims that a sensor was read from an RNGD
function. Sections 5.3 and 5.4 specify which word each attribute reads; whether
the read happened is a level, not a specification.
