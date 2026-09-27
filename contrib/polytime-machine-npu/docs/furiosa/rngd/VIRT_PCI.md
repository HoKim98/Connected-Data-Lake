# RNGD Driverless virt-pci Specification

**Contents**

- [1. Scope](#section-1)
- [2. Function Identity](#section-2)
- [3. BAR Layout](#section-3)
- [4. Operator Binding Steps](#section-4)
- [5. Bring-Up Register Writes](#section-5)
- [6. Image Staging Plan](#section-6)
- [7. DMA Ownership Rules](#section-7)
- [8. Stage Sequence and Refusals](#section-8)
- [9. Contracts Hardware Establishes](#section-9)
- [10. Provenance of Every Fact](#section-10)
- [11. Implementation and Check Index](#section-11)

The normative terms SHALL, SHALL NOT, SHOULD, MAY, `undetermined` and
`Reserved` carry the meanings [README.md](README.md) §3 defines. Numeric and
address conventions follow [README.md](README.md) §4: bit 0 is the LSB and
`40000000h` is hexadecimal.

<a id="section-1"></a>

## 1. Scope

This document specifies how a host reaches RNGD over virt-pci with no vendor
kernel driver. The path binds `vfio-pci` to the endpoint, maps its BARs, and
drives the PLDA PCIe bridge and the RNGD queue registers directly. It replaces
the vendor interface [CONTROL.md](CONTROL.md) §2 describes: the `/dev/rngd`
character nodes, the bootstrap and window ioctls, and the
`rngd_mgmt` sysfs class take no part in it.

`wasm-direct run --machine rngd --machine-npu-pci DDDD:BB:SS.F` selects this
path. The PCI address names the function in the executing Linux VM. The
alternative `--machine-npu-chip INDEX` selects the kernel node session;
the two selectors are mutually exclusive. The VM runner presents a virtual
Intel IOMMU when it passes an RNGD function through QEMU, and its
`--no-module` mode allows the function to be bound by `PciDevice::open`.
The direct session has passed PLDA identity, link and channel ownership,
signed bootloader DMA and exact readback, PE initialization, and a BF16
eight-by-sixteen contraction through a Linux KVM guest on physical RNGD
`0000:9e:00.0`. The audited VM receipt is
`/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/bf16-audited-9e.log`.
The same path produced an exact FP32 key-projection tile from the locally
downloaded GPT-OSS-120B checkpoint; its VM receipt is
`/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/gptoss-tile-9e.log`.

Everything the bring-up reads or writes is a BAR offset, a configuration
register, or a Linux sysfs attribute that the kernel serves for every PCI
function. The specification states which of those contracts this document
carries and which of them hardware establishes, and it names each remaining
contract exactly, so a run on hardware closes a named gap instead of
discovering an unnamed one.

<a id="section-2"></a>

## 2. Function Identity

| Item | Value |
| --- | --- |
| PCI vendor:device | `1ed2:0001` |
| Header type | 0, an ordinary endpoint |
| Identity source | `config` bytes 0:1 and 2:3 of the 64-byte header |
| Subsystem identity | `config` bytes 44:45 and 46:47, informational |

The opener reads the first 64 bytes of
`/sys/bus/pci/devices/<addr>/config`. Linux serves that span to an
unprivileged reader, so the driverless path recognizes the function before it
changes any PCI state. A header whose type field carries a bridge layout, a
vendor of `0000h` or `ffffh`, or any identity other than `1ed2:0001` SHALL
answer with an error value and leave the function untouched.

`crate::pci::Identity::from_config` decodes the header and
`virt::is_rngd` matches it. The class code plays no part in the match: the
identity pair alone selects the function.

<a id="section-3"></a>

## 3. BAR Layout

| BAR | Role | Windows this path addresses |
| --- | --- | --- |
| 0 | PLDA bridge and RNGD MSI-X source block | `40000000h`+`4000h`, `40020000h`+`3000h` |
| 1 | unused | none |
| 2 | Per-processing-element submission rings | `lead*512MiB + 400000h`, `401000h` bytes |
| 3 | unused | none |
| 4 | Host-visible device memory aperture | undetermined |
| 5 | unused | none |

BAR sizes come from `/sys/bus/pci/devices/<addr>/resource`, whose six leading
lines carry `start end flags` in hexadecimal, one line per standard BAR. A
line of three zero words names a BAR the function leaves unimplemented, and
every other line names an extent of `end - start + 1` bytes. A table with
fewer than six lines, a word without the `0x` prefix, or an extent whose end
precedes its start SHALL answer with an error value.

`virt::Window` carries one mapped extent inside one BAR and converts a
BAR-relative register address into an offset inside that extent. A register
below the window, at or past the window's last complete 32-bit word, or
misaligned SHALL answer with an error value. `virt::BRIDGE_WINDOW` and
`virt::MANAGEMENT_WINDOW` name the two BAR0 windows, and
`virt::queue_window` names one PE range's BAR2 window.

The two BAR0 windows are separate namespaces. `40022000h` is the RNGD MSI-X
source status word, not a PLDA bridge register, and the bridge window rejects
it.

BAR0 SHALL contain both BAR0 windows whole: an endpoint whose BAR0 extends
below `40023000h` answers with an error value rather than a truncated
mapping. BAR2 SHALL contain the PE0 submission window whole.

<a id="section-4"></a>

## 4. Operator Binding Steps

The operator performs these steps once per host. They need root; the bring-up
itself needs only access to the resulting device nodes.

1. Enable the IOMMU in the kernel command line: `intel_iommu=on iommu=pt`, or
   `amd_iommu=on iommu=pt`. The driverless path requires an IOMMU group,
   because host DMA buffers reach the device through `VFIO_IOMMU_MAP_DMA`.
2. Load the VFIO modules: `modprobe vfio-pci`.
3. Release the endpoint from the vendor driver, when one holds it:
   `echo 0000:65:00.0 > /sys/bus/pci/drivers/furiosa_rngd/unbind`.
4. Confirm the group:
   `readlink /sys/bus/pci/devices/0000:65:00.0/iommu_group` names
   `/sys/kernel/iommu_groups/<group>`, and every function in that group must
   be free for `vfio-pci` for the group to be viable.
5. Grant the caller `/dev/vfio/vfio` and `/dev/vfio/<group>`.

On the four-card sandbox, a warm host reboot once left PCI slot
`e2:00.0 → e3:00.0` absent while its adjacent `e2:01.0 → e4:00.0` slot
remained present. A BMC chassis power cycle restored all four endpoints
`9d`, `9e`, `e3`, and `e4` with the vendor driver and firmware `2026.2.2`
healthy. Before four-card placement, the operator checks all four PCI
functions and their `furiosa-smi info` rows; a missing PCI function is a
chassis enumeration condition, outside the VFIO session's reset contract.

`virt::Function::open` binds an unbound function to `vfio-pci` with ordinary
sysfs writes and clears `driver_override` after the bind. It accepts an
already bound `vfio-pci` function. Another driver retains ownership until
the operator releases that function. Then
`wasm_direct_core::sys::bus::pci::PciDevice::open` opens the VFIO container,
checks the API version and the Type-1 IOMMU extension, attaches the group to
the container, obtains the device fd, maps the BAR0 and configuration regions
from that fd, and sets the configuration command register.

A function with no IOMMU group takes the `uio_pci_generic` path instead. That
path supplies no IOVA translation, so it serves register access alone and
SHALL NOT carry an RNGD image transfer.

<a id="section-5"></a>

## 5. Bring-Up Register Writes

The opener performs the writes below in this order. Offsets in BAR0 are
absolute BAR-relative addresses; `ch` ranges over the eight physical channels.

| Order | Location | Width | Access | Meaning |
| --- | --- | --- | --- | --- |
| 1 | `driver_override`, `bind` | text | W | Bind `vfio-pci` to the endpoint |
| 2 | config `04h` bit 2 | 16 | RMW | Bus Master Enable, which the DMA channels require |
| 3 | config `04h` bit 10 | 16 | RMW | Interrupt Disable set, leaving INTx off |
| 4 | BAR0 `40000000h` | 32 | R | `PLDA_BRIDGE_VER`; bits 23:12 read `511h` |
| 5 | BAR0 `40000018h` | 32 | R | `PCIE_BASIC_STATUS`; bits 7:0 carry the lane count, 13:8 the speed |
| 5a | BAR0 `00100000h` through `00100010h` | 5×32 | R | Function assignment: PF index 0, PE bitmap bit 0, DMA bitmap bits 7:0, doorbell index 0, function ID 0 |
| 6 | BAR0 `4000041ch + ch*40h` | 32 | R | `DMA_CONTROL`; bit 0 reports a running transfer |
| 7 | BAR0 `4000041ch + ch*40h` | 32 | W | Clear bit 0 while preserving every other bit, when bit 0 stands |
| 8 | BAR0 `4000018ch` | 32 | R | `ISTATUS_HOST`; bits 7:0 are DMA end, 15:8 DMA error |
| 9 | BAR0 `4000018ch` | 32 | W1C | Write back only bit `ch` and bit `ch+8` of the observed word |

Steps 6 through 9 run once per channel and leave every channel idle with no
stale end or error bit. Step 9 SHALL write only the observed bits the caller
owns; a full-word write would acknowledge another owner's interrupt.

The opener reads back each posted write's register before treating it as
published, because a PCIe register write is posted until a read of the same
controller drains it.

| Location | Width | Access | Meaning |
| --- | --- | --- | --- |
| BAR0 `40000188h` | 32 | RMW | `IMASK_HOST`; bit `ch` enables end, bit `ch+8` enables error |
| BAR0 `40022000h` | 32 | R | RNGD MSI-X source status; PEs in bits 7:0, doorbells in 23:8 |
| BAR0 `40022010h` | 32 | W1C | RNGD MSI-X source clear, the same bit layout |

The five assignment words are read from live BAR0 before the DMA channel
claim. A PF/VF assignment with a moved PE, partial DMA bitmap, or different
doorbell index stops before any image transfer because this path uses PE0's
physical-function address map. The audited 9e VM test passed this check.

Those three registers belong to interrupt delivery. The bring-up above uses
polling and leaves the mask at its reset value, so a caller that allocates
MSI-X vectors owns the read-modify-write of `40000188h` and serializes it
against every other writer.

<a id="section-6"></a>

## 6. Image Staging Plan

One image transfer is one PLDA channel plan. `virt::host_to_device` and
`virt::device_to_host` build it, and `pcie::Transfer::writes` publishes the
eight ordered writes.

| Order | BAR0 offset | Value |
| --- | --- | --- |
| 1 | `40000400h + ch*40h` | `SRCPARAM`: interface `0h` for PCIe, `4h` for AXI master 0 |
| 2 | `40000404h + ch*40h` | `DESTPARAM`, the opposite interface |
| 3 | `40000408h + ch*40h` | Source address bits 31:0 |
| 4 | `4000040ch + ch*40h` | Source address bits 63:32 |
| 5 | `40000410h + ch*40h` | Destination address bits 31:0 |
| 6 | `40000414h + ch*40h` | Destination address bits 63:32 |
| 7 | `40000418h + ch*40h` | `LENGTH` in bytes |
| 8 | `4000041ch + ch*40h` | `DMA_CONTROL` `23a1h`, which carries START in bit 0 |

START stands in the eighth write alone. The seven parameter, address and
length writes SHALL be published before it, and a memory barrier SHALL
separate them from it. Completion is a separate observation: `40000420h + ch*40h`
carries `STATUS` and `40000424h + ch*40h` carries the processed length. A host
buffer SHALL stay pinned until the channel has stopped, whether the transfer
ended, errored or was stopped.

Scatter/gather is available through the same plan: `030023a9h` selects the
combined mode, in which one 32-byte-aligned descriptor list address goes in
both the source and destination address registers.
[CONTROL.md](CONTROL.md) §10.4 carries the descriptor layout.

Address spaces the plan carries:

| Namespace | Base | Meaning |
| --- | --- | --- |
| Host | IOVA from `VFIO_IOMMU_MAP_DMA` | The pinned host buffer |
| PDMA | `c020000000h` | Device memory as the PLDA channels address it |
| PE-visible | `c010000000h` | The same memory as a processing element addresses it |

`virt::pdma_address` converts a PE-visible address into its PDMA address by
adding the physical function's `10000000h` window displacement, and refuses
an address outside the programmed window. `virt::FIRMWARE_STAGING`
(`c020100000h`) is the PDMA address of the service firmware image, whose
PE-visible address is `virt::FIRMWARE_PE_STAGING` (`c010100000h`).
`Session::write` and `Session::read` accept the PE-visible address and apply
the displacement exactly once before programming PDMA.

<a id="section-7"></a>

## 7. DMA Ownership Rules

1. The physical function owns eight PLDA channels, numbered 0 through 7, at a
   `40h` stride. A virtual function's block sits `400h` lower and its
   interrupt block `3000h` higher.
2. A channel SHALL have exactly one owner. The driverless path takes the
   endpoint away from every other driver before it writes a channel register,
   so a `Bridge` built from a `vfio-pci` function reserves all eight.
3. Every DMA address SHALL fit in 47 bits, and a transfer's last byte SHALL
   fit in the same 47 bits. This is the coherent mask the controller carries.
4. A descriptor-list address SHALL be 32-byte aligned. A linear data address
   carries no added alignment.
5. `LENGTH` accepts the whole 32-bit register. One descriptor moves at most
   `1000000h` bytes, and the zero encoding of its 24-bit length field denotes
   exactly that extent.
6. A host buffer reaches the device through `VFIO_IOMMU_MAP_DMA`, which
   answers with the IOVA the channel plan carries. The buffer SHALL stay
   mapped and pinned from before START until after the channel has stopped.
7. A failed, timed-out or stopped transfer leaves buffer ownership with the
   device until the channel's own status reports it stopped. Clearing START
   and reading it back requests a stop; it does not prove quiescence.
8. Interrupt acknowledgement writes only the owned channel's bits. The mask
   register's read-modify-write is serialized against every other writer.

<a id="section-8"></a>

## 8. Stage Sequence and Refusals

`virt::Stage::ORDER` is the bring-up sequence, and
`Session::open_virt(address, bootloader, firmware, timeout)` walks it.

The management exchange uses BAR0 memory at `100000h` and controller
registers at `100400h`. SQ tail/head are at `100400h`/`100408h`; CQ
tail/head are at `100164h`/`100168h`; the SQE and CQE word arrays start at
`10016ch` and `1001ech`. An entry carries a command word, payload count and
up to 29 payload words in a 32-word queue. The host publishes the SQ tail
after writing the entry and advances CQ head after reading and validating
the completion. These addresses and the ordering come from the pinned
2026.3.1 `npu_fn_config.h`, `doorbell_address_map.h` and
`doorbell_device.c` identified in [REVERSE_ENGINEERING.md](../../../REVERSE_ENGINEERING.md).

| # | Stage | Contract | State |
| --- | --- | --- | --- |
| 0 | `OpenFunction` | vfio-pci ownership through `PciDevice` | carried |
| 1 | `MatchIdentity` | `1ed2:0001` in the configuration header | carried |
| 2 | `ReadBridgeVersion` | BAR0 `40000000h`, product `511h` | carried |
| 3 | `ReadLinkStatus` | BAR0 `40000018h` | carried |
| 4 | `QuiesceChannels` | read BAR0 `VF_CONF0`–`VF_CONF4`, require PF/PE0/all-eight-DMA/function-zero assignment, then check BAR0 `4000041ch`, `4000018ch` | 9e VFIO VM verified |
| 5 | `StageBootloader` | doorbell `GET_SHMEM_INFO` type 7, then PDMA upload and exact readback of the signed bootloader in its inward-HBM PE slot | 9e VFIO VM verified |
| 6 | `ProgramPeWindow` | management `PE_ATU` command ID 0 with packed HBM base and size | 9e VFIO VM verified |
| 7 | `ReleasePeReset` | management `NPU_INIT` command ID 102 with PE mask, virtual device ID, image length and PE address | 9e VFIO VM verified |
| 8 | `StageFirmware` | PDMA upload and exact readback at `c020100000h` | 9e VFIO VM verified |
| 9 | `OpenSubmissionPath` | BAR2 PE0 submission ring and pinned host completion page; bootloader and firmware IPC | 9e VFIO VM verified |

The opener executes every stage against the VFIO-owned device. It obtains
exclusive ownership of all eight PLDA DMA channels, maps the PE0 submission
window in BAR2, registers a pinned host completion page, and owns PE0 through
`NPU_DEINIT` on session drop. A device refusal identifies the failed stage.
The five `VF_CONF` words begin at BAR0 `100000h`; their live values gate the
fixed PE0/physical-function address plan before the first DMA register write.
The `PE_ATU` `-16` response can reflect a PE left active by an earlier VM
exit. Under exclusive VFIO ownership the opener issues `NPU_DEINIT` once and
retries `PE_ATU` once. Both the direct VFIO run and a subsequent official
driver run then produced the expected 32-byte PolyASM affine result on 9e.

`open_virt` validates its inputs before it touches PCI state: the bootloader
and firmware SHALL hash to the pinned digests `BOOTLOADER_SHA256` and
`FIRMWARE_SHA256`, and the timeout SHALL fall in `(0, 60]` seconds.

The direct VM evidence is in
`/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/recovery-9e.log`: guest
commands 7 and 8 returned zero and the host driver was restored. The
subsequent official-driver VM evidence is in
`/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/official-after-recovery-9e.log`:
guest commands 3 and 4 returned zero and the host driver was restored.

### Firmware address fault isolated by the compiler-marked guest

The first compiler-marked GPT-OSS tile VM reached the PE boot IPC and
received `[2, 0, 0]` from the signed bootloader. The pinned
[public bootloader ABI](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/abi/src/bootloader.rs#L9-L42)
names code 2 `NoImage`: the requested image did not begin with
`IMAGE_MAGIC ^ token` at the PE-visible address.

The command that staged the 53,248-byte service firmware had passed a
**PDMA** address `c020100000h` into `Session::write`, whose contract accepts
a **PE** address and adds `10000000h`. It uploaded to `c030100000h` and
read back from that same incorrect location. Exact DMA readback alone did
not establish that the bootloader would see the image at its requested PE
address `c010100000h`.

The fix passes `FIRMWARE_PE_STAGING=c010100000h` to `Session::write` and
`Session::read`, deriving the PDMA address `c020100000h` once, and sends that
same PE address in the boot IPC. The regenerated PolyASM record 1331 ran in
the 9e VFIO Linux VM through `wasm-direct run --machine rngd
--machine-record 1331`; the real NPU returned the 32 FP32 output bytes
`0000d93900003e3c0000efbc00008ebc0000ccbc0000e8bc0000883c0000813b`.
The independent checkpoint oracle has the same bytes and SHA-256
`8210c71fc4b849c56a87696955bc9c3c18c5948c39d06448448ad8fce9a9c5cb`.
The VM serial log `/mnt/build/polytime-marker-direct-vm/work/marker.log` has
SHA-256 `fc553c1efeb8ee6d7ccb954163ff4897fa829a4c8bbbad3cc463feb60e19715d`;
it records `MARKER_DIRECT_VM_PASS`, `rc=0` and host driver restoration.

<a id="section-9"></a>

## 9. Hardware Validation Scope

Each entry connects the observed VM result to its implementation contract.

| Contract | VM observation | Where it lands |
| --- | --- | --- |
| BAR extents | BAR0 and BAR2 cover the mapped bridge, doorbell and PE0 queue | §3 table |
| Bootloader staging destination | management region reply, upload and 12,797-byte exact readback | `Stage::StageBootloader` |
| PE initialization | management `NPU_INIT` returned success for PE0 after window setup | `Stage::ReleasePeReset` |
| PE DRAM window | `PE_ATU` returned success for base `c020000000h` and size `48GiB-512MiB` | `Stage::ProgramPeWindow` |
| PE submission/completion | BAR2 SQ and pinned host CQ exchanged boot and task IPC; output matched exactly | `Stage::OpenSubmissionPath` |
| PE retirement | `NPU_DEINIT` released PE0; the subsequent official-driver VM executed the same task | `VirtState::drop` |
| BAR4 translation and bridge reset values | These register families require separate VM probes for their complete inventory | §3, §5, §6 |

<a id="section-10"></a>

## 10. Provenance of Every Fact

| Fact | Source | Method |
| --- | --- | --- |
| `1ed2:0001`, header type 0 | [CONTROL.md](CONTROL.md) §2, `src/arch/furiosa/mod.rs` | The RNGD 2026.3.1 driver's PCI identity table, recorded by the analysis [METHODS.md](METHODS.md) §1 identifies, and reread from the endpoint's own configuration header at run time |
| 64-byte unprivileged config span | Linux `sysfs-bus-pci` ABI | The kernel serves the header to any reader of `config`; the crate reads exactly that span |
| `resource` table format | Linux `sysfs-bus-pci` ABI | One line per BAR, `start end flags` in hexadecimal, six standard BARs first |
| BAR0 `40000000h` bridge base, `40020000h` MSI-X base | [CONTROL.md](CONTROL.md) §10.2, §10.5, `src/arch/furiosa/rngd/pcie.rs` | The driver's bridge base and its `MSIX_INTF_OFFSET` declaration |
| PLDA register offsets `400h`..`428h`, `180h`..`19ch`, `18h`, `0h` | [CONTROL.md](CONTROL.md) §10.2 | The driver's `plda_*` register structures, with each field's bit position read from its shift and mask |
| Product identity `511h` at bits 23:12 | `plda_bridge_ver_t` | The driver's `PLDA_BRIDGE_PRODUCT_ID` constant and the version word's field widths |
| Eight channels, `40h` stride, `ff h` reservation | `PLDA_DMA_CH_NUM`, `PLDA_DMA_CH_OFFSET`, `DMA_CH_ALL` | Driver constants |
| 47-bit DMA mask | `dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(47))` | The driver's probe path |
| Control word `23a1h`, SG words `01/02/030023a9h` | [CONTROL.md](CONTROL.md) §10.3 | The driver's control-word composition, recomputed field by field by `pcie::Control::encode` |
| Descriptor layout, `1000000h` maximum, 32-byte alignment | [CONTROL.md](CONTROL.md) §10.4 | `plda_pcie_dma_desc2_t` field widths and `PLDA_PAGE_SHIFT` |
| BAR2 stride `512MiB`, base `400000h`, window `401000h`, tail `400800h`, head `400900h` | `src/arch/furiosa/rngd/queue.rs`, [CONTROL.md](CONTROL.md) §13.2 | The public `furiosa-opt-rt` `device/engine/mmio.rs` mapping ABI, pinned at the revision [METHODS.md](METHODS.md) §1 identifies |
| PE DRAM window `c020000000h`, `48GiB-512MiB` | `src/arch/furiosa/rngd/runtime.rs`, [CONTROL.md](CONTROL.md) §3 | The argument the vendor window ioctl carries on the path this document replaces |
| PDMA/PE displacement `10000000h` | [CONTROL.md](CONTROL.md) §3 | The difference between the two address tables of the same buffers |
| BAR4 carries a usable window | [CONTROL.md](CONTROL.md) §2 | The public runtime requests it through its own ioctl; the geometry itself stays undetermined |
| VFIO container, group, device fd and `VFIO_IOMMU_MAP_DMA` sequence | `crates/wasm-direct-core/src/sys/bus/pci/vfio.rs` | The Linux VFIO ABI, implemented in the core this crate links |
| `driver_override` and `bind` binding sequence | `crates/wasm-direct-core/src/sys/bus/pci/driver.rs` | The Linux PCI driver-binding ABI |
| Bus Master bit 2, Interrupt Disable bit 10 of config `04h` | `crates/wasm-direct-core/src/sys/bus/pci/device.rs` | The PCI configuration command register, as the core writes it |

The register names and layouts were recovered from the pinned public runtime
and installed kernel source under the method in [METHODS.md](METHODS.md), then
rechecked through the VFIO/KVM execution in §9. The live PF assignment
readback, signed-image DMA round trip, PE reset order and exact numeric task
output distinguish the executed contracts from source-only facts. Host VFIO
calls follow the published Linux ABI. Remaining BAR4 and bridge reset details
retain their explicit hardware-validation rows above.

<a id="section-11"></a>

## 11. Implementation and Check Index

| Item | Location |
| --- | --- |
| Driverless handle, windows, stages, plans | [src/arch/furiosa/rngd/virt.rs](../../../src/arch/furiosa/rngd/virt.rs) |
| PLDA register contracts | [src/arch/furiosa/rngd/pcie.rs](../../../src/arch/furiosa/rngd/pcie.rs) |
| Bridge transport, file and function backings | [src/arch/furiosa/rngd/pcie_mapping.rs](../../../src/arch/furiosa/rngd/pcie_mapping.rs) |
| BAR2 queue geometry | [src/arch/furiosa/rngd/queue.rs](../../../src/arch/furiosa/rngd/queue.rs) |
| `Session::open_virt` | [src/arch/furiosa/rngd/runtime.rs](../../../src/arch/furiosa/rngd/runtime.rs) |
| Checks that need no device | [tests/virt_pci.rs](../../../tests/virt_pci.rs) |

`tests/virt_pci.rs` checks the identity match and its refusals, the resource
table decode and its refusals, both BAR0 windows against the bridge
transport's own offsets, the BAR2 stride across all eight processing
elements, the PDMA translation and its window bounds, the eight-write plan
with START last for every channel, the channel and address refusals, the
stage order, and the implemented stage contracts. It runs with:

```sh
cargo build --offline -p polytime-machine-npu --all-features
cargo test --offline -p polytime-machine-npu --all-features --test virt_pci
```
