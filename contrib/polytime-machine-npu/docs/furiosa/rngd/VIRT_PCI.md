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

`wasm_direct_core::sys::bus::pci::PciDevice::open` performs the remaining
steps inside the process: it writes `vfio-pci` to the endpoint's
`driver_override`, writes the address to `/sys/bus/pci/drivers/vfio-pci/bind`,
opens the VFIO container, checks the API version and the Type-1 IOMMU
extension, attaches the group to the container, obtains the device fd, maps
the BAR0 and configuration regions from that fd, and sets the configuration
command register.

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
PE-visible address is `c010100000h`.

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

| # | Stage | Contract | State |
| --- | --- | --- | --- |
| 0 | `OpenFunction` | vfio-pci ownership through `PciDevice` | carried |
| 1 | `MatchIdentity` | `1ed2:0001` in the configuration header | carried |
| 2 | `ReadBridgeVersion` | BAR0 `40000000h`, product `511h` | carried |
| 3 | `ReadLinkStatus` | BAR0 `40000018h` | carried |
| 4 | `QuiesceChannels` | BAR0 `4000041ch`, `4000018ch` | carried |
| 5 | `StageBootloader` | bootloader staging destination address in BAR0 | awaits hardware |
| 6 | `ReleasePeReset` | PE reset-release register in BAR0 | awaits hardware |
| 7 | `ProgramPeWindow` | PE DRAM window base and size register block in BAR0 | awaits hardware |
| 8 | `StageFirmware` | staging address `c020100000h` in the programmed window | carried |
| 9 | `OpenSubmissionPath` | PE completion region location inside BAR2 | awaits hardware |

The opener performs stages 0 through 4 against the device, then answers with
`virt::pending_refusal()`, whose text is `virt::PENDING.contract()` —
stage 5's contract name. Each performed stage answers with its own error value
on a device that declines it: an endpoint that is not RNGD, a BAR0 that omits
a window, a BAR2 smaller than the PE0 submission window, a bridge version that
does not read `511h`, and a link status that reports no lane each name
themselves.

`open_virt` validates its inputs before it touches PCI state: the bootloader
and firmware SHALL hash to the pinned digests `BOOTLOADER_SHA256` and
`FIRMWARE_SHA256`, and the timeout SHALL fall in `(0, 60]` seconds.

The opener writes no register whose contract this document does not carry. A
stage that awaits hardware answers with its contract name; it SHALL NOT guess
a register offset or a value.

<a id="section-9"></a>

## 9. Contracts Hardware Establishes

Each entry below names exactly what a run on RNGD determines, and what the
crate does with the answer.

| Contract | What the run determines | Where it lands |
| --- | --- | --- |
| BAR extents | The byte size of BAR0, BAR2 and BAR4 from the resource table | §3 table |
| Bootloader staging destination | The device address the boot path expects the bootloader at, and the BAR0 register that names it | `Stage::StageBootloader` |
| PE reset release | The BAR0 register and value that starts a processing element on the staged bootloader | `Stage::ReleasePeReset` |
| PE DRAM window | The BAR0 register block that carries base `c020000000h` and size `48GiB-512MiB`, and its programming order | `Stage::ProgramPeWindow` |
| PE completion region | The BAR2 offset of the completion ring the vendor path reaches through a separate mapping at `10000h` | `Stage::OpenSubmissionPath` |
| BAR4 translation | The mapping between a device address and a BAR4 offset, which the PE DRAM window programming fixes | §3 BAR4 row |
| Bridge reset values | The reset value of each PLDA channel register, which [CONTROL.md](CONTROL.md) §10.2 marks undetermined | §5, §6 |

Until a run establishes them, the crate answers with the contract name. The
established stages need no rework when they land: each pending contract adds
register writes to §5 or §6 and flips one `Stage::established` arm.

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

No new reverse engineering produced this document. Every device fact it states
is already recorded in [CONTROL.md](CONTROL.md), [REGISTERS.md](REGISTERS.md)
or the crate's encoders, under the method [METHODS.md](METHODS.md) defines;
every host fact is a published Linux ABI. What this document adds is the
driverless assembly of those facts and the exact list of contracts that a run
on hardware closes.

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
stage order, and the pending contract names. It runs with:

```sh
cargo build --offline -p polytime-machine-npu --all-features
cargo test --offline -p polytime-machine-npu --all-features --test virt_pci
```
