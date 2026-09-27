# RNGD driver interface reconstruction

## Scope and evidence

This document records how the example reconstructs the management queue,
management and PDMA ioctl layouts, and the PCI DMA completion path. The
reference is the installed Furiosa RNGD 2026.3.1 source under
`/tmp/polytime-rngd-driver-2026.3.1`, the released `libfuriosa_smi.so`, and
readings made inside a Linux KVM guest with an RNGD function passed through
by VFIO. The original source files carry a proprietary banner. This example
derives numeric layouts and behavior from them; it carries its own Rust code.
The [Furiosa prerequisite guide](https://developer.furiosa.ai/latest/en/get_started/prerequisites.html)
documents the `furiosa-driver-rngd`, `furiosa-smi` and `furiosa-smi info`
workflow, and the [SMI CLI guide](https://developer.furiosa.ai/latest/en/device_management/system_management_interface/furiosa_smi_cli.html)
shows the identity, temperature, power and PCI fields that a successful
`info` call renders.

The reference files are identified by SHA-256:

| Reference file | SHA-256 |
| --- | --- |
| `src/doorbell_device.c` | `372ce4e5f9de44164ca8c7dce981fb3deb28f43977ac6f72344d0090bb22a03d` |
| `src/doorbell_address_map.h` | `4f437a769b322cac9964a6b31a4a8df2f14e2fb105d77e50213a31c2b5b82dc6` |
| `src/npu_fn_config.h` | `127f1e85a7687e07d85eafddbd77232cadb1773f3356a23331a8e631b2c3feba` |
| `src/npu_address_map.h` | `6737b9ac72f92eebfe08beac92807ff03513bb94411d0f9257d26fa5125ef975` |
| `src/npu_mgmt.c` | `0fd39c25e07c2aca9f147e41f75c6f9ebc6f4e3fbf9af2be198a2801321c7d48` |
| `src/npu_mgmt_ncdev.c` | `dd95fe9c69b0593dcfc5d6f1831042fa200129094fd5e935f139d86fa7037cd8` |
| `src/npu_mgmt_hwmon.c` | `e7c576ec4f4173216ae7c8950aad8f81040241ba147d391cffb81199b383fa05` |
| `src/npu_pe_ncdev.c` | `aa648ba54d18d121b675fd0d14049416c22a98c9d8da25fdd09565be78dcaece` |
| `src/npu_pdma_ioctl.c` | `8392cac7b151a793f5f41651e230e5aff91da95d764c789c7f6c97ae1fe23fa1` |
| `src/npu_pdma_pci.c` | `7888590fb56e7c5d94224e02c49486301f9791172eaee25197d651fccf983ad3` |
| `src/npu_dmar_ncdev.c` | `3361e8474ac7cdce9804db5c9110627d600e08526b08b40511b907b0b40fbae6` |
| `src/npu_pdma_remote.c` | `4bbdf05a6c78034ff603839f0fffb1f45c6a57af717f602d2c4a949df0c3d8f0` |
| `src/npu_p2pmem_ncdev.c` | `654210baf0e4138274209d361024e33c8e225b85442d667c872a687fd52c80ee` |
| `src/pe_ipc.c` | `115b3853806cb6363a685c36d683c8845e1885cc4f78dd62db6c302867dd14e3` |
| `src/pe_ipc_address_map.h` | `80b189e1db7a24799ae39725a8733687884f736f128cd39713f00454de7c0063` |
| `src/pe_pdma.c` | `662cb8a56cd170063f25ccc032cff813c5ce1e9887ef5a0a8684ccb0b9c0adf4` |
| `src/pe_pdma.h` | `6fb4905f5cb75b79fce23e1374c06018faabdaf87f1fa732c62a8741ff876358` |
| `include/npu_mgmt_adm_uapi.h` | `cc21496cb452c9d4ca7134496aed257b90738e22c6c737dd015f0e2aad9bd83c` |
| `include/npu_mgmt_uapi.h` | `20222ecc7709849e419e578c068a7fc659a4aaee4d40cdd7c26566713fe9fb12` |
| `include/npu_pdma_uapi.h` | `5fa4e0a9104ac7ed0ba5969811b53b7e774f5ec10550e15abd0baaba57344733` |
| `include/npu_p2pmem_uapi.h` | `1ade8a12f560488d68fbdfe15b9320a3899cb0c70754166d9c608ddac9946870` |
| released `libfuriosa_smi.so` | `c70ecac69a035a2151ca55316fd89ffe2094f8fdc4462e467769d4ed371e4f50` |

## Method

1. Inspect the reference C declarations for PCI BAR offsets, doorbell
   register layout, queue framing, command IDs and ioctl structure sizes.
   Compile the `doorbell_address_map.h` expressions in a tiny
   userspace program, with `SZ_1K=1024`, and printed the resulting offsets.
   This checks the arithmetic before recording offsets in
   `guest/src/kmod/admin.rs`.
2. Extract printable strings and exported symbol names from the released
   `libfuriosa_smi.so` with `strings -tx` and `nm -D`. The names
   `device_uuid`, `device_sn`, `device_state`, `pe_occupancy`, `version` and
   `npu_clocks` occur beside the SMI read-error strings. This identifies the
   user-facing sysfs dependency, without assuming that an exit code of zero
   means a device row was rendered.
3. Inspect isolated KVM guests with one RNGD `1ed2:0001` function
   assigned through `vfio-pci`. The bound module, its sysfs attributes,
   `furiosa-smi info/ps`, and the independent ioctl/DMA probe were observed
   through the VM console. Record the management queue head and tail
   registers when an admin request timed out. The observations and exact
   outcome are listed in the validation table below.
4. Translate the reference contracts into Rust with explicit buffer
   lengths and bounds checks. The Linux module is built for kernel
   `7.0.0-30-generic`, loaded and unloaded only by the VM runner. The runner
   hashes the exact module it sends to the guest and records a receipt.
5. Trace PE open, PE release, `write_iter`, and `uring_cmd` from
   `npu_pe_ncdev.c` into `pe_ipc.c`, `pe_pdma.c` and the published UAPI.
   Compare queue sizes, header bit fields, firmware address translation and
   the CQ buffer lifetime with the 9e VFIO VM's ID 1/102/103 transcript.
   The kernel module implements the PE paths described below.
6. Compare `npu_dmar_ncdev.c` and `npu_pdma_remote.c` with the 24-byte peer
   descriptor and 8-byte dmar group header in `npu_mgmt_uapi.h`. Check the
   peer BAR offsets, 47.5 GiB range, 16-entry remote map, management ID 5
   payload and PE DMA address conversion before constructing `peer.rs`.
7. Run `strace -f -yy` on the installed `furiosa-smi info` inside the single
   card KVM guest. The trace at
   `/mnt/build/polytime-npu-work/driver-agent-vm-9e-smi-trace.log` shows a
   successful 13-byte `busname` read (`0000:01:00.0\n`) and an attempt to
   open `/sys/class/rngd_mgmt/rngd!npu0mgmt/dev` before the CLI reports its
   BDF error. Compare `npu_mgmt.c:262-288`, which sets a nonzero `devt`,
   `class`, groups and `cdev_device_add` on the same object. The previous
   example split sysfs attributes and the character node between classes;
   the corrected source shares `rngd_mgmt` and the management `devt`.
8. Compare `npu_mgmt_hwmon.c:186-193` against guest and host SMI power
   displays. The reference multiplies raw RMS and maximum power words by
   1000 before publishing hwmon microwatts. The first successful 9e guest
   row showed `0.04 W` while the host showed about `39 W`; the corrected
   source performs this conversion. The next reserved 9e VM read
   `HWMON_POWER_UW=38000000` and displayed `38.00 W` in both SMI formats.
9. Pack the pinned marker PolyASM, 12,797-byte signed bootloader, 53,248-byte
   firmware, 4 KiB input memory and expected 32-byte FP32 output beside
   `wasm-direct`. The archive-derived 1618 MiB VM exposed loader errors and
   a signal 11 with 182 MiB available at boot. CPIO held a regular
   `libfuriosa_smi.so` with released SHA; the same archive in a PCI-free
   2 GiB TCG VM loaded SMI and entered `wasm-direct` session discovery. An
   8 GiB TCG VM loaded SMI and `wasm-direct --help`; the 8 GiB 9e KVM/VFIO
   VM ran the PolyASM through the independent kernel module and matched all
   32 FP32 bytes. The controlled RAM increase resolved the loader and
   process failures in this workflow; the PE ioctl, firmware and IPC path
   passed together in the 8 GiB guest.

## Management queue

`npu_fn_config.h` places the 1 KiB doorbell memory at BAR0 + `0x100000` and
its SQ control at BAR0 + `0x100400`. The reference queue has 32 four-byte
words. A submission holds a four-byte command word, a four-byte payload
count, and up to 29 payload words. A completion uses the same size, with the
command ID in bits 0–15 and signed firmware status in bits 16–31.

| Location relative to BAR0 | Purpose |
| --- | --- |
| `0x100000 + 0x164` | CQ tail, written by device |
| `0x100000 + 0x168` | CQ head, written by host |
| `0x100000 + 0x16c` | SQ entry words |
| `0x100000 + 0x1ec` | CQ entry words |
| `0x100000 + 0x3fc` | hardware error word |
| `0x100400 + 0x000` | SQ tail, written by host |
| `0x100400 + 0x008` | SQ head, written by device |

The host accepts an idle SQ, writes the entry, then advances SQ tail modulo
32. It waits for CQ head and tail to differ, reads at most 29 response words,
advances CQ head modulo 32, checks the matching command ID and returns the
signed firmware status. `admin.rs` serializes this operation for each PCI
function and bounds the wait to 1000 sleep iterations. A timed-out or
malformed completion marks that function's admin queue faulted; the raw
hardware-error word is captured in the timeout diagnostic. The same lock
drains active commands during PCI removal before BAR0 is unmapped.

| Command ID | Input | Response use |
| --- | --- | --- |
| 108 | none | `device_state`: first word equals 1 for alive |
| 112 | none | first 16 bytes format `device_uuid` |
| 113 | none | NUL-terminated `fw_version` text |
| 116 | 0 for SN, 1 for PN | NUL-terminated `device_sn` or `device_pn` |
| 128 | 7 for PE firmware region | 64-bit region offset plus 32-bit length |
| 231 | cluster index and PE index | PE governor name, four text words |
| 0 | packed PE mask and HBM base/size | PE ATU programming |
| 1 | PE ID, host CQ IOVA and PF function ID | register completion queue |
| 5 | remote virtual ID, group size, ATS/OATU mode, BAR2 and BAR4 IOVAs | install peer memory |
| 102 | PE mask, virtual NPU ID, FW size and address | start PE group |
| 103 | PE mask | stop PE group |

The `npu_clocks` attribute reads eight PE frequency words at doorbell offsets
`0x2f0,0x2f4,0x2f8,0x2fc,0x304,0x308,0x30c,0x310`. The two NoC frequency
words separate the PE groups. These offsets were checked by evaluating the
reference header. Values outside 1 MHz through 2 GHz render as zero, matching
the reference driver's range check.
The `npu_governor` attribute queries command 231 for each of two clusters and
four PEs per cluster and renders `pe00:` through `pe13:` rows. These rows
support the Governor column of the documented `furiosa-smi info --format
full` output.

The management ioctl type is ASCII `N`. Command number 2 carries the
248-byte submission/completion pair, number 3 carries an 18-byte packed PE
ATU descriptor, and number 4 returns the NPU function ID directly. The
module checks the request's encoded size before copying user memory. The PE
ATU descriptor is converted to firmware's 12-byte layout: type and PE mask
followed by two 40-bit little-endian values. The address and size are
restricted to the device DRAM range and 4 KiB alignment before a write.

## PDMA and PE firmware

The local channel ioctl numbers are 2 (host to device), 3 (device to host),
and 4 (PE firmware upload). Their argument sizes are 24, 24 and 16 bytes.
The upload descriptor names a PE bitmap, a byte count and a userspace image
pointer. The reference uses management command 128 with type 7 to find the
shared PE firmware region, then falls back to offset `0x0e700000` and size
16 MiB when firmware provides no region. The region is divided over eight
PEs. The first selected PE fixes the destination at device address
`0xc000000000 + region offset + per-PE size * first PE`.

The module copies userspace bytes into coherent buffers in 64 KiB chunks,
encodes one 32-byte PLDA descriptor per chunk through the freestanding
`wasm-direct-core`-linked transfer stream, and starts the PLDA channel with
the descriptor's DMA address. The host waits for the controller's START bit
to clear and for the decoded status to show completion, with a 1000 ms
bound. On a transfer error it requests stop and waits for quiescence before
freeing DMA memory. A channel that cannot be quiesced keeps those mappings
allocated, preserving the memory the controller may still address.

## PE execution ABI

The reference `npu_pdma_copy_pe_fw` records the uploaded firmware address
and size for every PE selected by its bitmap. `npu_pe_ncdev_open` then
allocates a coherent host completion queue, sends command ID 1 to register
its IOVA, initializes PE IPC handling, sends command ID 102 with the PE
bitmap, virtual NPU ID, firmware size and address, and finally initializes
the PE submission queue. Its release path sends command ID 103, tears down
IPC and the host CQ, and clears the PE firmware and ATU state. These steps
are the runtime contract behind official model serving.

`guest/src/kmod/pe.rs` now records the firmware size and PE-visible address
only after upload finishes. For PFs, the PE address is the controller PDMA
destination plus `0x10000000`. Each PE open allocates a coherent 4 KiB host
CQ, registers its IOVA with ID 1, starts the group with ID 102 and reads its
BAR2 SQ indices. A firmware `-16` from ID 102 triggers one ID 103 deinit and
one ID 102 retry, matching the successful direct 9e recovery sequence. PE
release sends ID 103 before freeing the CQ. A command with an uncertain
completion reserves the CQ pages and closes the PE to further starts until a
confirmed reset. Firmware uploads and PE open/release share a per-function
lock, and upload invalidates metadata for every PE whose previous image
aliased the target range.

`guest/src/kmod/peer.rs::program_atu` holds that PE lock while requiring an
empty intersection between the requested PE mask and open PEs. Vendor
`npu_mgmt_ncdev.c:214-228,258-297` sends the selected `pe_ids` in ID 0 and
updates only the selected `pe_data` records after completion. The official
four-card SDK opens PE0-3 before setting the disjoint PE4-7 ATU, so a
function-wide occupancy gate returned `EBUSY` despite the disjoint masks.
The corrected gate serializes the ID 0 exchange and checks the selected mask.
It submits ID 0 once and, for status `-16`, sends ID
103 once and retries ID 0 once. The separate
9e direct VFIO VM established this sequence in `recovery-9e.log`. A failed
recovery marks the local peer state uncertain. The exact independent module
containing this recovery is SHA-256
`eb94ac0f71ced626f40ff3aac51a534e17f780dc819e4639a4eba96eb0856284`;
130 local tests, source-manifest verification and a TCG VM load/unload pass
are recorded in `VALIDATION.md`. The 8 GiB 9e marker VM exercised this
module's PE-bearing path and matched the device output exactly.

The PE IPC SQ resides at BAR2 PE segment + `0x400000 + q_id*1024`, with
127 eight-byte entries. Its tail and head are at segment + `0x800800 +
q_id*4` and `0x800900 + q_id*4`. The vendor computes `q_id = 8 * npu_vid +
pe_vid`, so the peer group's virtual ID changes both the SQ and its
doorbells. Host CQ words at offset 0 and 4 are tail
and head; its first 255 eight-byte entries begin at offset 8. The IPC header
uses ID bits 0–31, payload count bits 48–55 and opcode bits 56–63.
`write_iter` submits a bounded synchronous opcode 0 request and waits for a
matching header plus signed 64-bit completion. `uring_cmd` accepts the
published 16-byte `npu_pe_ipc_desc`, asks Linux io-wq to reissue inline
submissions in sleepable context, sends opcode 1, copies up to 2032 response
bytes, and returns a direct io_uring result. Linux v7.0
[`io_uring/uring_cmd.c`](https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/uring_cmd.c)
lines 223–269 specify the `-EAGAIN` reissue and direct completion behavior.
`NPU_PE_GET_CAPS` answers bit 1 (`NPU_PE_CAPS_URING_CMD`) for the implemented
opcode-1 path. The module runs these commands synchronously on io-wq and
returns through Linux's direct completion branch. Opcode `0x80` carries a
three-word PE PDMA request; the
host validates its source window and remote map, transfers through PLDA,
and submits the signed result using the same IPC ID. A per-PE kernel worker
starts after CQ registration and before ID 102, matching `npu_pe_ncdev.c`;
it polls unsolicited PE DMA requests between host operations. PE close joins
the worker before ID 103 and coherent CQ release. The compiled module
contains all three opcode paths. Opcode 1 passed the 8 GiB marker VM;
opcode 0 and opcode `0x80` have separate hardware gates.

## Peer group and remote DMA

`NPU_DMAR_SET_GROUP` is `_IOWR('N', 5, struct npu_dmar_group_desc)` with an
8-byte packed header and up to seven 24-byte remote descriptors.
The installed C UAPI uses a flexible descriptor tail, so `_IOWR` encodes
eight bytes. The official 2026.3.0 model SDK instead encodes a 200-byte
capacity: the same header plus eight 24-byte descriptor slots. A four-card
104 GiB VM trace observed ioctl word `0xc0c84e05` on all four `dmar` nodes.
The module accepts exactly these two encoded capacities and still copies
only `remote_num` descriptors after checking it is at most seven. Its first
strict eight-byte-only implementation returned `EINVAL` before group
dispatch for the SDK request, after eight signed bootloader uploads had
completed. The corrected request gate has 23/23 node tests.
The SDK then issues a second SET_GROUP on each card after its first PE group
is open. Vendor `npu_dmar_ncdev.c:260-270` reuses an existing
`p2p_map2[vid]` mapping and copies its BAR4 IOVA and size to the response.
The independent implementation reuses an active group only when ATS, local
file ID, remote count and every remote `(npu_id,file_id)` pair match. It
returns the existing IOVAs without changing firmware or DMA mappings;
changed groups retain the PE quiescence gate. On exact reuse, a prior
deferred UNSET is canceled while a dmar file holds the group. The earlier
always-quiescent implementation returned `EBUSY` on the second SDK call.
`NPU_DMAR_UNSET_GROUP` is `_IO('N', 6)`. The sorted `file_id` list sets each
card's virtual ID. Each local card maps each peer's BAR2 bytes `0..4 GiB`
and BAR4 bytes `256 MiB..48 GiB` through `dma_map_resource` with the vendor's
contiguous DMA attribute, or uses the BAR physical address in ATS mode.
Management command ID 5 receives virtual ID, group count, OATU mode and the
two 64-bit DMA addresses. The returned descriptors expose the mapped BAR4
IOVA and its 47.5 GiB extent.

The vendor divides sixteen remote map entries into ranges beginning at
`nnpu + ((16 - nnpu) / nnpu) * virtual_id`. A PE's opcode `0x80` destination
uses its high 4 GiB selector to choose one of these entries and its low
32 bits as an offset in that mapped BAR4. The source uses the PE ATU base,
the `0xc000000000` PE HBM origin, the 512 MiB firmware offset and the
256 MiB PCI inward displacement from `npu_address_map.h`. The module checks
the programmed ATU size, local HBM range, mapped peer IOVA span and 47-bit
DMA limit before programming PLDA. Peer maps remain pinned after an
ambiguous ID 5 completion, preserving any IOVA firmware may hold. A group
replacement runs with no open PE, and the final dmar file close releases a
confirmed group after PE deinit.

## VM evidence and acceptance state

### Peer memory provider

The vendor P2PMEM UAPI defines `_IOWR('N',0,packed 32-byte info)` and
`_IOWR('N',1,16-byte BDF)` (`npu_p2pmem_uapi.h:23-36`). GET_INFO returns
the provider BDF, BAR4 physical start plus 256 MiB, and pool size.
GET_DISTANCE resolves the supplied BDF, calls `pci_p2pdma_distance_many`,
releases its PCI reference, and returns the signed distance as the ioctl
result (`npu_p2pmem_ncdev.c:66-109`). Provider initialization registers
BAR4 P2PDMA pages and allocates `min(BAR4 length,48 GiB)-512 MiB` from a
PF offset of 256 MiB (`npu_p2pmem_ncdev.c:240-268`). Provider failure is
local to P2PMEM; management probing continues (`npu_mgmt.c:1039-1044`).

The independent module implements provider registration, allocation,
GET_INFO and GET_DISTANCE. Allocation failure returns explicit `-ENOMEM`;
the vendor's allocation-null branch can return zero. P2PMEM `mmap` returns
`-EOPNOTSUPP` pending a VMA reference that retains provider pages through
PCI unbind. The vendor frees the allocation at teardown
(`npu_p2pmem_ncdev.c:299-309`), so this bound keeps existing page mappings
out of the removal path. P2PMEM and DMAR group ioctl number 5 have separate
roles: the latter establishes each card's remote BAR mappings and firmware
topology. Node tests pass 23/23, and the combined 7.0 module has source
stamp `9c2e776a411cb3782df1f1f41c66b762845c504ad5a4b4c1c55ccb20210ef3b4`.
The subsequent four-card VFIO guest logged peer-to-peer BAR4 provider
registration on PCI functions `01:00.0` through `04:00.0`, each with a
47.5 GiB extent. The official server trace exposed DMAR ioctl activity;
GET_INFO, GET_DISTANCE and P2PMEM mmap remain distinct runtime gates.

### Four-card probe and management contract

The installed vendor source at
`/usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c:617-636`
returns `-EIO` for PLL lock and HBM training bits 0 and 1. Power-sense bit
2 prints a diagnostic and probe returns zero. In the first four-card own
driver VM, the guest's first function read raw hardware error `0x00000004`;
the old implementation treated that bit as fatal and bound only three cards.
A two-second re-read returned the same value, establishing that a timing
retry was not the right correction. The revised `boot_failure` value contract
admits bit 2 and keeps bits 0 and 1 fatal.

The vendor admin gate at `npu_mgmt.c:96-105` calls `npu_hw_is_err`, defined
by `npu_trace.h:81-87` as a software `dev_error` counter. The vendor's
power-sense diagnostic uses `dev_err`, which does not increment that counter.
The earlier own admin path compared the raw hardware word with zero, so
`device_sn` ID 116 returned `-EIO` before submitting on the first card.
The revised path uses its software queue fault state to refuse uncertain
completions and lets the warning bit pass to firmware. This distinction is
covered by the installed `furiosa-smi info` four-row VM result below.

The official stable GPT-OSS-120B serving log selects `pe0-3` and `pe4-7`
on each of four cards. This module publishes a `pe4-7` node with mask `0xf0`
in addition to the observed vendor default 32 nodes. This 33rd node is a
serving compatibility extension; the original vendor default list lacks it.

The 7.0.0-30-generic own-driver VM carries four matching 9p modules, the
reviewed `furiosa_rngd.ko`, and a prebuilt 2026.3.0 TP32 FXB from the
official Furiosa model package. A PCI-free KVM smoke passed 7.0 kernel boot,
9p host-root chroot and Harmony vocabulary loading. The 16 GiB four-card
KVM/VFIO gate then bound all four functions, printed all four populated
`furiosa-smi info` rows and `OFFICIAL_VM_DRIVER_READY`, powered down and
restored host `furiosa_rngd` on 9d, 9e, e3 and e4. The module SHA-256 is
`e65040b8583b5f558f97388e9b48a4f899e29b71722625b3138d37abe57c3106`;
initramfs SHA-256 is
`4abdc78d503978e4f71f6b9d17bb9090b0f2a5fd1efe864f25f1926f001c152f`.
Guest log: `/mnt/build/polytime-npu-work/driver-agent-4card-driver-admin-gate-guest.log`.
This gate covers PCI bind, management serial and SMI rows. Model loading,
P2P mappings and HTTP responses have their own observed results below.

| Gate | Observed evidence | Result |
| --- | --- | --- |
| Own 9e module bind, probe and teardown | The isolated 9e:00.0 KVM/VFIO guest bound the exact module SHA `7513340a371be8b7e0b6c559a18cbc6dc1739390bd32a6a90a4deef7cafebe9c`, printed `RNGD_BOUND ... 1`, passed the independent management and DMA probe, and printed `MODULE_UNLOADED`. | Passed in `/mnt/build/polytime-npu-work/driver-agent-vm-9e-peer-lifetime.log`. |
| Own 9e management, peer group and firmware ioctl | The probe read `busname=0000:01:00.0`, serial, UUID, firmware version, state, occupancy, clock and governor attributes; its markers were `SMI_FIELDS=1`, `ADMIN_IOCTL=1`, `DMAR_GROUP_IOCTL=1`, `DMA_ROUNDTRIP=1`, `FIRMWARE_UPLOAD_IOCTL=1`. The DMA test saved, wrote, read and restored 4 KiB; the PE firmware ioctl uploaded and read back 64 bytes before restoration. | Passed on one assigned card. The local dmar group ioctl passed; multi-card P2P transfer remains a separate gate. |
| Own 9e existing `furiosa-smi` | `furiosa-smi ps` printed its empty header and returned zero. `info` and `info --format full` each reported `IoError: couldn't read device bdf` and rendered zero `rngd` rows despite the probe's earlier `busname` read. Final BAR0 snapshot: SQ head/tail 12/12, CQ head/tail 25/25, hardware error 0. A second VM syscall trace confirmed a successful `busname` read and an attempt to open `dev`. | `ps` passed; both identity views failed the required row gate on the old module. The later shared-class module passed the required hardware row. |
| Own 9e host return | The wrapper printed `HOST_DRIVER_RESTORED 0000:9e:00.0`; separate host reads found `furiosa_rngd`, `(null)` override, singleton IOMMU group 136, no QEMU and four populated host SMI rows. | Host restoration passed. |
| Own 9e corrected SMI ABI | Module SHA `d5305ff6586cc76ec6d99190485cc1ab63eaae1874bdfe7a787582494e630a45` published management `dev=240:16`. All eight guest commands returned zero. Installed `furiosa-smi info` and full each rendered one `rngd npu0` row with BDF `0000:01:00.0`, serial `RNG26300100389Q` and firmware `2026.2.2, c96cc0d`; `ps` returned zero. The independent probe repeated management, dmar, 4 KiB DMA readback and 64-byte firmware upload. | SMI row and ioctl/DMA gates passed in `/mnt/build/polytime-npu-work/driver-agent-vm-9e-smi-layout.log`. Its `0.04 W` power row exposed the unit conversion corrected in the next local module. |
| Own 9e corrected hwmon power | Module SHA `eb94ac0f71ced626f40ff3aac51a534e17f780dc819e4639a4eba96eb0856284` passed nine guest commands. `furiosa-smi info` and full both displayed `38.00 W`; direct hwmon read gave `38000000` µW. Management devt `240:16`, installed SMI `ps`, the independent admin/dmar/DMA/firmware probe and BAR0 queue snapshot also returned zero. | Power scale and prior ABI gates passed in `/mnt/build/polytime-npu-work/driver-agent-vm-9e-power-atu.log`. The wrapper and separate host reads confirmed original `furiosa_rngd`, override `(null)`, QEMU absent and four SMI rows. |
| Own 9e PE/PolyASM marker | The 8 GiB KVM/VFIO guest with the same module SHA passed all 11 commands. `wasm-direct run --machine rngd --machine-record 7810 --machine-npu-chip 0` staged the signed bootloader and firmware through this driver, opened PE0, exchanged firmware IPC and produced a 32-byte FP32 result exactly matching `expected-fp32.bin` (`CUSTOM_DRIVER_MARKER_EXACT=1`). Final BAR0 SQ/CQ heads equalled tails, `HW_ERROR=0`. | PE lifecycle, opcode-1 IPC and native PolyASM output passed in `/mnt/build/polytime-npu-work/driver-agent-vm-9e-marker-7810-8g.log`. Wrapper and separate host reads confirmed original `furiosa_rngd`, override `(null)`, no QEMU and four official SMI rows. |
| Own module bind and teardown | The e4:00.0 VFIO/KVM guest printed `RNGD_BOUND ... 1`, published `npu0mgmt`, and unloaded the module. | Passed in the VM. |
| Existing `furiosa-smi ps` | The guest printed the PID/NPU core/CMD header and returned zero. | Passed in the VM; the table was empty. |
| SMI identity and management ioctl | The guest's first `device_sn` command ID 116 timed out. In the diagnostic run, SQ head and tail both reached 27 while CQ head and tail stayed at 20, with hardware-error word zero. A later request reached SQ head and tail 30 with CQ still 20. `furiosa-smi info` and `info --format full` rendered headers and zero device rows. | Failed in the e4 trial; the later 9e module passed these gates. |
| Local PDMA and firmware upload ioctl | The independent probe stopped at its first `device_sn` read before reaching DMA and firmware stages. | Stopped early in the e4 trial; the later 9e DMA and upload probe passed. |
| Separate 9e direct VFIO path | The sibling `wasm-direct run` KVM workflow used PLDA channel 4 for host-to-device transfer and channel 0 for device-to-host transfer. Its 12,797-byte signed bootloader readback matched exactly in `readback-9e.log`. After a firmware `-16`, one ID 103 deinit and retry enabled affine PolyASM execution and exact comparison of 32 output bytes in `recovery-9e.log`; guest commands 7 and 8 each returned zero and the host original driver was restored. | PCI/DMA, PE restart and affine execution passed on 9e, independently of this Linux module. |
| Separate 9e BF16 native task | The sibling KVM workflow executed an 8×16 BF16 matrix-vector native task with `wasm-direct run`; guest commands 7 and 8 returned zero after comparing all 32 FP32 output bytes, and its wrapper printed `HOST_DRIVER_RESTORED`. Transcript: `/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/bf16-9e.log`. | Native BF16 execution passed on 9e, independently of this Linux module. |
| Host restoration and cold cycle | The first e4 run restored `furiosa_rngd` and `(null)` `driver_override`. After the diagnostic run the official driver rejected the stale SQ, the PCIe link briefly re-enumerated, and its next probe reported `max pe num is zero`. A later BMC cold chassis power cycle restored 9d, 9e, e3 and e4 as bound, healthy functions. | Four functions returned after the cold cycle; healthy reserved 9e later passed management and SMI gates. |

The VM transcript is
`/mnt/build/polytime-npu-work/driver-agent-vfio-diagnostic.log`. Read-only
host snapshots are `driver-agent-e4-pci-readonly.txt`,
`driver-agent-e4-dmesg-readonly.txt`, and
`driver-agent-e4-state-readonly.txt` in the same directory. The host snapshots
show 9d, 9e and e3 bound to `furiosa_rngd` at the time. The official driver also
logged e4 admin completion timeouts before its failed rebind. The observed
SQ progression proves that the device consumed the submitted words; it does
not identify why firmware left CQ unchanged. The Linux PCI capability
advertises FLR and sysfs lists `flr bus` reset methods. Those fields establish
PCI reset support, while the recorded post-reenumeration PE configuration
provides no evidence that an FLR restores this card's management firmware.
The [Furiosa upgrade guide](https://developer.furiosa.ai/latest/en/get_started/upgrade_guide.html)
requires a cold reboot to apply firmware changes. The recorded BMC cold
cycle restored all four PCI functions. All further driver hardware trials
use a separately reserved function in a Linux KVM/VFIO guest.

The 9e custom VM series established the independent driver's management
completions, PLDA readback, PE firmware upload, populated SMI rows, corrected
power units, PE open, opcode-1 IPC and exact native PolyASM output. The CLI's
BDF lookup rejected the old split class layout after a direct `busname` read;
the shared class/device-number layout produced the required row. The
8 GiB marker VM passed with the current module SHA in [VALIDATION.md](VALIDATION.md).
Multi-card peer DMA and official model serving retain separate VM gates. The
driver ioctl evidence covers its own PCI, queue, local DMA and PE contracts;
the sibling compiler workflow measures RNGD instruction behavior.

### PE opcode-1 completion and four-card EDF boundary

The 2026.3.1 vendor `npu_pe_ncdev.c:713-742` submits PE IPC from an
`io_uring` command and completes it asynchronously. The vendor `pe_ipc.c`
copies the firmware response to the user buffer before completing the CQE
with `ipc_ctx->ret` (`:234-249,324-345,400-432`). Linux v7.0
`io_uring/uring_cmd.c:283-287` also gives a successful synchronous callback
a zero CQE result. The independent module's nonblocking `-EAGAIN` fallback
is reissued in the io-wq blocking path by Linux v7.0
`io_uring/io_uring.c:1518-1537,1602-1641`.

The fifth four-card, 104 GiB KVM/VFIO run logged eight PE opcode-1
submissions with 222-byte input/output buffers. Each returned four firmware
words (32 bytes), first word zero, and a successful kernel CQE. The official
DP group loader then returned an internal EDF error naming
`edfs/last_tokenwise_moe_with_lm_head_tw4.edf`. This establishes an
observed boundary after the first eight IPC responses. The three remaining
firmware words and the SDK's internal EDF error were not decoded, so no
instruction or execution claim follows from that response. See the fifth
run receipt and SHA-256 hashes in [VALIDATION.md](VALIDATION.md). Host reads
after QEMU shutdown confirmed 9d, 9e, e3 and e4 rebound to `furiosa_rngd`
with null overrides and no QEMU owner.

The vendor `pe_pdma.c:138-203` handles firmware opcode `0x80` as three
64-bit words `(source, destination, size)`. Its source rule at lines 155-159
is `atu_base + source - 0xc000000000 - 512 MiB` when the PE ATU is active;
otherwise it uses `source` verbatim. The earlier independent implementation
added 256 MiB to both source paths. That 256 MiB is the BAR4 offset used
for remote peer mapping; it does not belong to the local PLDA source. The
source rule now matches the vendor. The fifth VM did not log opcode `0x80`
requests, so its EDF error remains a separate observed result. The next VM
logs the full four-word opcode-1 completion and each opcode-`0x80` DMA
request, translated address and result.

### PLDA channel command and lifetime contract

The installed vendor 2026.3.1 `npu_pdma_uring_cmd.c:629-679` accepts
local PLDA channel `io_uring_cmd` opcode 0 for scatter read, 1 for scatter
write, 2 for local HBM copy, and 3/4 for DMA-BUF transfer. The local
scatter command embeds a 16-byte header at SQE offset 48, followed by
24-byte scatter descriptors addressed by that header. A successful command
completes its CQE with result zero. `npu_pdma_remote.c:499-543` accepts
remote opcode 0, using the peer mapping established through DMAR N/5.
The independent module implements local 0–2 and remote 0. Its DMA-BUF 3/4
dispatch returns `EOPNOTSUPP`, preserving the ownership boundary until the
vendor mapping lifetime can be mirrored.

The vendor `npu_pdma.c:747-851` also publishes local `read_iter`,
`write_iter` and `llseek` file operations, which the current module
implements through coherent chunks. Each file offset is an HBM address
relative to the usable 47.5 GiB range. The remote iterator operations
have a separate peer IOVA contract and remain an explicit compatibility
gate. The 47.5 GiB bound comes from 48 GiB HBM minus the 512 MiB reserved
region; the PF BAR4 physical aperture begins 256 MiB into the BAR
(`npu_address_map.h:43-59`).

The seventh four-card KVM/VFIO loader exposed a performance and admission
contract. Its first 64 local opcode-1 transfers succeeded concurrently on
channels 0–3 of all four cards, followed by about 390 `EBUSY` results with
the earlier card-wide bridge lock. The post-run read-only BAR0 snapshot
showed START=0 on all 32 channels and STATUS=1 on 31. The remaining
npu1/ch4 STATUS=`0x40` is `stop_by_usr` according to vendor
`plda_regs.h:395-418`; the value records a STOP request. This evidence
locates the EBUSY admission in software. The current module holds a short
management lock to acquire a BAR lifetime reference, then serializes only
requests targeting the same physical PLDA channel. Different channels
progress together. PCI removal withdraws the published bridge and waits
for all acquired and queued transfer references before unmapping BAR0;
reactivation is refused while references from the old bridge remain.

An error after writing PLDA START can leave DMA active even when the final
register read failed. `copy_user`, `copy_device`, `copy_local` and
`copy_iter` therefore request STOP and wait for START to clear before
releasing coherent data and descriptors. An uncertain STOP retains those
allocations and returns `EIO`, maintaining DMA memory ownership. The
observed seventh-run SHA receipts and current module build/tests are in
[VALIDATION.md](VALIDATION.md). Full official GPT-OSS-120B HTTP token
generation remains its own four-card VM gate.

The eighth four-card VM with these channel leases completed the first 64
logged local opcode-1 writes. The kernel log limits successful channel
prints to 64, while a later successful `mmap` in the syscall trace proves
continued guest user-code activity. No traced `EBUSY` or `EIO` identifies
the earlier two-second card-wide admission as a failure in this run.
Host QEMU logical reads advanced at 1.94 MB/s over one 25-second sample;
that host metric measures neither PLDA throughput nor model completion.
The trace omits `read` and `write`, and the guest lacks uncapped aggregate
PDMA counters, so it cannot locate the dominant time among PLDA transfer,
coherent allocation, user code and 9p reads.
The VM ended within its timeout and restored all four official host bindings.
The exact throughput sample and SHA receipts are in
[VALIDATION.md](VALIDATION.md). A source and guest-profile comparison is
required before changing the DMA path again.

## Parallel channel admission

The official TP32 loader submits hundreds of concurrent local channel
`io_uring_cmd` requests. A stack census inside its four-card KVM guest found
240 workers in `node_uring_cmd+0x1f7`, the one-millisecond retry in the
former per-node gate, and 16 workers in `Bridge::copy_user+0x23a`, the PLDA
completion poll. The census read `/proc/<model-pid>/task/*/stack` through the
guest SSH bridge and grouped the first `furiosa_rngd` frame for every task.
The 32 channel control/status words, read through the guest's `devmem`
applet at `BAR0 + 0x4000041c + channel * 0x40`, carried idle START bits and
completion status 1 in the sampled frame. These observations locate the
worker backlog at the software admission gate while hardware completions
continue.

The node now holds one kernel mutex per published character device. Probe
initializes `bindings::mutex` through `mutex_init_generic` before `cdev`
publication. `mutex_lock` parks waiting workers, and the guard invokes
`mutex_unlock` after the request. The device allocation remains in the
retired list through module exit, preserving mutex lifetime across PCI
withdrawal. The kernel `Module.symvers` exports all three mutex functions;
the generated Rust bindings declare their exact C signatures.

| Artifact | Output |
| --- | --- |
| Mutex module SHA-256 | `a14a0f7f3a07eff369b893d38e8cbf044dbdb47aa9564a539271c8becedf9f0b` |
| Source stamp | `d1be4b78668938df160db41642fd8620ad07ae114a11e002726734dbbe7d6401` |
| Local Linux TCG VM | `/mnt/build/polytime-npu-work/driver-agent-mutex-open-tcg-20260924.log`: module load, management node open/close through the mutex, `MUTEX_GATE_OPEN_OK`, command rc=0, unload |
| Four-card staging | `/mnt/build/custom-gpt-oss-vm/initramfs.cpio.gz`, SHA-256 `34de51d9851d1e6ac1d9093c29c150b53ba4fea799170e568864d79068ed1863` |

The guest's ext4 model path also separates model reads from the 9p host-root
view. The 80 GiB read-only image contains 65 GiB of checkpoint files and
mounts as `/dev/vda` over
`/mnt/build/models/furiosa-ai/gpt-oss-120b`. The official server process
read 42.6 GB and reached 91 GB RSS within 2.5 minutes on this path. The
same run completed the 1 GiB four-channel DMA readback at 1,565.567 MiB/s
before serving, and the host wrapper restored 9d, 9e, e3 and e4 to
`furiosa_rngd` at exit. Raw guest output is
`/mnt/build/custom-gpt-oss-vm/serve-ext4-spin-20260924.log`.
