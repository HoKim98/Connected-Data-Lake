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
GET_INFO, GET_DISTANCE and shared mmap. Allocation failure returns explicit
`-ENOMEM`; the vendor's allocation-null branch can return zero. The vendor
inserts provider `struct page` pointers with `vm_insert_page` and frees the
allocation at teardown (`npu_p2pmem_ncdev.c:149-189,299-309`). The first
own Linux 7.0 VM returned `-EINVAL` from `vm_insert_page` on a fresh
P2PDMA page. A temporary page-insertion helper printed
`vm_insert_page result=-22 address=7d0503a87000 flags=100000fb`
from module SHA-256
`24c29f1e918863bdefe07dd49e852d486a987d8d57f9fe5f0b9a532f11d6ba80`.
The [Linux PCI P2PDMA mmap implementation](https://github.com/torvalds/linux/blob/master/drivers/pci/p2pdma.c)
initializes a freshly allocated page's reference count before insertion.
The zero-reference-count explanation is an inference from that source and
the observed `-EINVAL`. The independent path maps the allocated BAR4 physical
frames with the same uncached `remap_pfn_range` method as its BAR nodes.
This preserves the pool's page ownership and yields an exact shared 4 KiB
write/read/restore in the e3 Linux VM. P2PMEM and DMAR group ioctl number
5 have separate roles: the latter establishes each card's remote BAR
mappings and firmware topology. Node self-checks pass 23/23.
The subsequent four-card VFIO guest logged peer-to-peer BAR4 provider
registration on PCI functions `01:00.0` through `04:00.0`, each with a
47.5 GiB extent. The official server trace exposed DMAR ioctl activity;
GET_INFO, GET_DISTANCE with the provider's own BDF, and shared P2PMEM
mmap completed on e3. The self-distance result was `0`.

The e3 guest reported provider physical address `0x380010000000`, size
`51,002,736,640` bytes, a 4 KiB shared map, exact pattern readback and
original-byte restoration. Module SHA-256:
`1258021f6cd94b53fc6d61d508c85d0b4e9d4b140bbd9c7c3ee086f82b4935c7`;
console SHA-256:
`cfdbd38ea1bfd947622d11bd787d46353d6801863d35ab2f494ec4895b3e3cab`.
The combined GET_DISTANCE and mmap guest used module SHA-256
`c3a1bf22fe73937bcdf46f9ec1dba18f282cc520bed8e30c536fda10097b56c8`;
its console SHA-256 is
`fd6635e2d171cf3a5703c8d35b662b146d985819298e508bcd062ef6a155a4b8`.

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
| Own 9e management, peer group and firmware ioctl | The probe read `busname=0000:01:00.0`, serial, UUID, firmware version, state, occupancy, clock and governor attributes; its markers were `SMI_FIELDS=1`, `ADMIN_IOCTL=1`, `DMAR_GROUP_IOCTL=1`, `DMA_ROUNDTRIP=1`, `FIRMWARE_UPLOAD_IOCTL=1`. The DMA probe saved, wrote, read and restored 4 KiB; the PE firmware ioctl uploaded and read back 64 bytes before restoration. | Completed on one assigned card. The later 9d/e3 VM moved exact 4 KiB payloads in both remote iterator directions and restored both HBM spans. |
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
The independent module implements local 0–4 and remote 0. DMA-BUF opcodes
3 and 4 acquire the exported buffer, attach it to the RNGD PCI function,
map its SG table for the transfer direction, complete each PLDA request,
then unmap, detach and release in reverse order. An uncertain PLDA stop
retains the mapped DMA pages. The synchronous io-wq path returns CQE result
zero for an exact transfer. On an IOPOLL ring, the io-wq transfer returns
`-EIOCBQUEUED`, and `uring_cmd_iopoll` completes the stored result when
the ring polls its request.

The DMA-BUF path follows installed `npu_pdma_uring_cmd.c:285-445` for its
16-byte command header, HBM address and DMA-BUF offset checks, attachment
direction, SG-table walk and release order. The vendor source SHA-256 is
`0bb623902f1ec8bb8b5ed879a84b929c30be21972d84950c9611b701d782a92e`.
Linux 7.0 exposes the attachment symbols in namespace `DMA_BUF`; the own
module emits `import_ns=DMA_BUF` in `.modinfo`. The independent e3 Linux
KVM/VFIO run used a 4,096-byte system DMA heap buffer and produced exact
opcode-4 host-to-HBM and opcode-3 HBM-to-host comparisons with CQE result
zero. It restored HBM and the host PCI binding. Module SHA-256:
`75ad450069db1949f74e75ae08d13aee66dd94ac6a31cc18bd31e48a4cc8a2d0`;
console SHA-256:
`6da1d9c9cd7894d969254793bdfa261904bb1da32995e3c28c9d90b72da418eb`.

The independent e3 IOPOLL guest used the same 4,096-byte system DMA heap
buffer with an `IORING_SETUP_IOPOLL` ring. Its first single-call
submit-and-wait loop completed PLDA while the ring's CQE wait continued;
the Linux io_uring core registers the request on its IOPOLL list after
submission returns. Splitting SQE submission and the following poll call
gave that registration room to complete. The second guest emitted one
`uring_cmd_iopoll` callback per opcode, CQE result zero twice, exact HBM
comparisons twice and HBM restoration. Module SHA-256:
`c3a1bf22fe73937bcdf46f9ec1dba18f282cc520bed8e30c536fda10097b56c8`;
console SHA-256:
`afe91ab1e47d3ded7f4c28a47c9b7a2a081061ad89486b4f55f4128b2fdd0ed1`.

The vendor `npu_pdma.c:747-851` also publishes local `read_iter`,
`write_iter` and `llseek` file operations, which the current module
implements through coherent chunks. Each file offset is an HBM address
relative to the usable 47.5 GiB range. The 47.5 GiB bound comes from 48 GiB
HBM minus the 512 MiB reserved region; the PF BAR4 physical aperture begins
256 MiB into the BAR (`npu_address_map.h:43-59`).

The remote ABI was recovered from the installed 2026.3.1 source as one
set: `include/npu_pdma_uapi.h:57` defines `_IOWR('R', 1, unsigned long)`;
`src/npu_pdma_remote.c:367-439` defines `write_iter` as peer IOVA to local
HBM, `read_iter` as local HBM to peer IOVA, and the ATS values 0 and 1;
`src/npu_pdma_pci.c:249-270` sets translated TLP type on the PCIe side;
`src/plda_regs.h:152-205` assigns translated type 5 to bits 18:16.
The source SHA-256 digests, in that order, are
`5fa4e0a9104ac7ed0ba5969811b53b7e774f5ec10550e15abd0baaba57344733`,
`4bbdf05a6c78034ff603839f0fffb1f45c6a57af717f602d2c4a949df0c3d8f0`,
`7888590fb56e7c5d94224e02c49486301f9791172eaee25197d651fccf983ad3`,
and `b879e137605efba6901567d910adad440762494aa921344e5f51b79e22b659ac`.
The independent module now carries that ioctl and both iterator directions.
It validates each remote IOVA against an active DMAR BAR4 map and preserves
the local HBM bound before PLDA receives a descriptor. Its separate Linux
TCG guest printed `REMOTE_ATS_IOCTL_1_2_0_OK` with module SHA-256
`cd2ce6d5c5deb61d1fe3c5b1b9baf4cf65e01903e2d38547d25b08340bc4bd7c`.
The raw guest console is
[`evidence/remote-ats-tcg-20260924/ioctl-boot.log`](evidence/remote-ats-tcg-20260924/ioctl-boot.log).
The 9d/e3 Linux KVM/VFIO run then installed the two-card DMAR group with
ATS value zero and obtained BAR4 peer IOVA `0x380010000000`. Its local-to-peer
`read_iter` and peer-to-local `write_iter` each moved 4,096 bytes; reads
through the destination card's local PDMA matched the source patterns byte
for byte. The probe restored both saved HBM spans and printed
`PEER_FORWARD_EXACT=1`, `PEER_REVERSE_EXACT=1`, `PEER_HBM_RESTORED=1` and
`PEER_PROBE_RC=0`. The VM exit returned 9d and e3 to their host driver.
The exact console SHA-256 is
`6d5dc5ca8caa220b3948bba145067fe02165fe11d66b980b178877c3c613f81e`;
its executable probe SHA-256 is
`d08ec9c3c9cd66e9a97eb2ff6c09088fb9ac7b34aa0c19bb9a229f0bcff39162`.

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
register read failed. `copy_user`, `copy_remote_device`, `copy_local` and
`copy_iter` therefore request STOP and wait for START to clear before
releasing coherent data and descriptors. An uncertain STOP retains those
allocations and returns `EIO`, maintaining DMA memory ownership. The
observed seventh-run SHA receipts and current module build/tests are in
[VALIDATION.md](VALIDATION.md). Official GPT-OSS-120B HTTP token
generation on four cards gives token ids equal to the official module.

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

## Completion timing and model-load workers

The four-card mutex run recorded the model process through installed
`furiosa-smi ps`, loaded 42.6 GB of checkpoint input, and advanced completed
local opcode-1 DMA to 1.13 GB on card 3 by guest second 563. The 1 GiB
four-channel readback took 0.654558 seconds in the same guest. The full raw
console is `/mnt/build/custom-gpt-oss-vm/serve-ext4-mutex-20260924.log`,
SHA-256 `b71460de2fb519b0236e4588c6f46991413d24a2cd146289d4170ec76b3d56a1`.

The Linux task-stack census placed 240 model workers at the character-node
mutex and 16 workers in `Bridge::copy_user` during model loading. One kernel
stack captured `msleep` inside the descriptor completion loop. The bridge's
per-channel lease keeps DMA programming serial for each physical channel.
The timed-poll revision keeps that lease, reads the same PLDA control and
status registers, and uses `ktime_get_mono_fast_ns` for a one-second deadline
with `usleep_range_state(100, 200, TASK_UNINTERRUPTIBLE)` between reads.
Both symbols appear as exported kernel symbols in Ubuntu 7.0's
`Module.symvers`; the module's unresolved-symbol table names those exact
entries. The serving VM now schedules 64 vCPUs on the 128-thread host.

| Artifact | Observed output |
| --- | --- |
| Timed-poll module | SHA-256 `900500fb79eb5b7aad5a176ca8a1a1763d72f73c550d26911c48c367fa1b5d79`; `.modinfo` source stamp `ce393eda0a39f4ffdc0be93c7616b888f1812d1b578732a722b8a210975c97fd` |
| Local Linux TCG VM | `/mnt/build/polytime-npu-work/driver-agent-fastpoll-tcg-20260924.log`: module loaded, `FAST_POLL_MODULE_OPEN`, command `rc=0`, module unloaded |
| Four-card staged image | `/mnt/build/custom-gpt-oss-vm/initramfs.cpio.gz`, SHA-256 `b406feb410eca156f8d9ecccb97dd8a8fab062799a1864d847dd03accc1b3a67` |
| e3 Linux KVM/VFIO | `/tmp/furiosa-rngd-driver-agent-fastpoll-vm-20260924/boot-fastpoll-20260924.log`, SHA-256 `3feb13ab038db93c207869c077f48b67613f4054d9257fe968ac9ea376369acf`: installed SMI info/full/ps, 1 GiB exact four-channel DMA at 1,007.013 MiB/s, host driver restored |

## Qwen PE IPC reconstruction and HTTP output

The published `furiosa-ai/Qwen2.5-0.5B-Instruct` bundle provides a compact
FXB workload for a complete driver-to-HTTP path. The procedure used the
installed 2026.3.1 driver source, Linux 7.0's `io_uring` source and a
single e3:00.0 Linux KVM/VFIO guest:

1. `src/npu_pe_ncdev.c` and `src/pe_ipc.c` identify opcode-1 PE IPC as an
   asynchronous `io_uring_cmd`: the PE completion queue supplies the reply,
   and task-context completion copies reply bytes before posting the CQE.
2. `guest/src/kmod/pe.rs` maps one 4 KiB coherent CQ for each opened PE
   group. A CQ header encodes the request ID in bits 0–31, word count in
   bits 48–55 and opcode in bits 56–63. The SQ resides in the PE BAR window
   at `0x400000 + queue*1024`; its tail and head registers reside at
   `0x800800 + queue*4` and `0x800900 + queue*4`. The driver publishes the
   request by writing the words and then the SQ tail.
3. A pending table associates each request ID with its `io_uring_cmd`, reply
   capacity and deadline. The PE worker routes opcode 0 and 1 replies to
   the matching pending entry. For opcode `0x80`, it reads three 64-bit
   transfer words, executes the peer-DMA operation and posts a status reply.
   A user reply runs `__io_uring_cmd_do_in_task`, copies the CQ words and
   calls `__io_uring_cmd_done`. The submission path returns
   `-EIOCBQUEUED`, so the same PE group admits further requests while
   firmware executes earlier work.
4. The e3 guest loaded the published FXB through `furiosa-llm serve`, then
   received the exact 14-token request in
   [`tools/qwen-one-token-14-request.json`](tools/qwen-one-token-14-request.json).
   One initial response and three common cURL responses returned HTTP 200,
   `prompt_tokens=14`, `completion_tokens=1` and content `Hello`.

The earlier synchronous e3 execution reached PE IPC request ID 6 while the
HTTP request waited. The asynchronous queue execution produced a first
HTTP body in 0.053021 seconds and three later bodies in 0.025721,
0.027315 and 0.031757 seconds. The observed change is the admission and
completion path above; this record attributes the HTTP result to the
measured module and guest image. The measured module SHA-256 is
`8fd3e1ea0317a9796509532718a07cf6c09b76b9d360238e485e53a6e15e43ff`,
the initramfs SHA-256 is
`57984d916591a9832f65bffa1f41b0a2758837837522fc602e04b4029da03e54`,
and the saved server console SHA-256 is
`ddfd20772d7a2653ac0d103eb7dd0c5de5692e39b7b5fa4bc70bbcbc9918dfb8`.
[`evidence/qwen-own/curl.csv`](evidence/qwen-own/curl.csv) has SHA-256
`53b209de93eaafbcf35e28fde30667343e02217a77aed8ed5b204ea9f6486cc0`;
the three saved JSON bodies carry the per-response digests in that CSV.
The VM wrapper returned e3:00.0 to the host `furiosa_rngd` binding.

## Vendor-source VM branch provenance

The 9d:00.0 VM uses a separate vendor-source module. The installed
2026.3.1 `src/npu_pdma_pci.c` has SHA-256
`7888590fb56e7c5d94224e02c49486301f9791172eaee25197d651fccf983ad3`.
The VM branch adds a 12-line condition inside `npu_dma_completion_poll`:
after a successful status read, it polls `PLDA_DMA_CONTROL.start` with
one-microsecond delays until the bit clears or the existing jiffies deadline
expires. Its source-file SHA-256 is
`fbfe27eb90771d51014c2a424e6bbff461c2ee61e458098174e7a5faee7bd51d`;
its module SHA-256 is
`0d2ed5fbd0cd61abe78d235d6ebb7d6f69a3b939ab582faf5d25b9f471dca8da`.
The guest image SHA-256 is
`eb85c520059def31746921518777c74a9deba50828e652a37e5bd9d37ba59408`.
The added VM-source branch is the following block immediately after
`ret = npu_dma_process_status(pdma)` in `npu_dma_completion_poll`:

```c
if (ret > 0) {
    plda_dma_control_t control;
    do {
        control.raw = pdma_readl(pdma->hw_chan, PLDA_DMA_CONTROL);
        if (!control.start)
            break;
        udelay(1);
    } while (!time_after(jiffies, timeout));
    if (control.start)
        ret = -ETIMEDOUT;
}
```

The complete unified patch is
[`tools/official-2026.3.1-plda-vm.patch`](tools/official-2026.3.1-plda-vm.patch),
SHA-256 `6669a8e4ad9efbe0ba0a27e898194337313e2825c46a48dbd71885cdd078476c`.

The observed unmodified channel-2 completion reported status zero while
the control word retained START (`0x30023a9`). The conditional above lets
the existing jiffies deadline cover the final START transition. It changes
only the VM copy of the 2026.3.1 vendor source; module and source digests
identify every measurement on that branch.

The initial vendor-source 9d VM reported PE ATU command `-16` during
Qwen engine startup. The next 9d VM first loaded the independent driver,
sent management command ID 103 with masks `0x0f` and `0xf0`, received
status zero for both, unloaded the independent module and loaded the
vendor-source module. That branch served the same 14-token request with
HTTP 200, one completion token and `Hello`; the saved response SHA-256 is
`0c02085a55276393a1b3e88b392fa0577f43c340f6d2bb5848d56ce265d5e195`.
These observations belong to `official_source_vm_patch_preflight`.
The unmodified vendor module has its own SHA-256,
`bfbc44a1b0046412ee5b2ef8408804ca240a0ea20103ecfbcc18200f606eb8c4`.
The isolated three-request cURL loop for the patched branch returned HTTP
200 for all three 14-to-1-token requests. Total times were 0.025225,
0.022789 and 0.022553 seconds; first-byte times were 0.025189, 0.022755
and 0.022500 seconds. The CSV SHA-256 is
`0d5441854f6d9856b7214b1d00057ef2a0865b1767f55c6047445adc5f296015`,
and the frozen server console SHA-256 is
`28f1f8afc729db1b1e253fda9af256782faef160cfb73c065ab41a5ae86891cc`.
The three raw bodies and CSV are in
[`evidence/qwen-official-patch`](evidence/qwen-official-patch).

The separate 9d VM with the unmodified 2026.3.1 module used the same
PE-retirement preflight and model files. It reported status zero for both
ID 103 masks, then reached the model's first firmware transfer. Its
`npu_dma_transfer_stop` log recorded channel 2 status `0x0`, control
`0x30023a9` with START set, and result zero; the following STOP write
produced control `0x30023a8`. The SDK surfaced PE group error `-5` and
the server process exited during model loading. The original module SHA-256
is `bfbc44a1b0046412ee5b2ef8408804ca240a0ea20103ecfbcc18200f606eb8c4`,
the guest image SHA-256 is
`eb4d7555d437ad3e40bf614f1609127d61ec7c30a60f5000943c79368b827037`,
and the raw console SHA-256 is
`8e0f7f38eaa8d5447721d355e4789ca3a1654508c16c2c28d56ed0a9a1b8f6fc`.
Its saved console is
[`evidence/qwen-official-original/serve.log`](evidence/qwen-official-original/serve.log).
The two VM branches therefore have distinct module and HTTP outcomes.

## BAR4 DMA-BUF export procedure and 0.1.0 interface

The installed 2026.3.1 UAPI file `include/npu_bar_uapi.h` and BAR node
implementation `src/npu_bar_ncdev.c` provided the BAR export contract. I
read the UAPI type, command numbers and packed layout, then traced the
installed dispatch from ioctl 1 through region admission, DMA-BUF creation,
attachment mapping and fd lifetime. The independent implementation lives in
`guest/src/kmod/bar_dmabuf.c`, with dispatch and source stamping in
`guest/src/kmod/node.rs` and `runner/src/{kbuild,provenance}.rs`. This document
records the observed interface and implementation decisions; source text
stays in the installed driver tree.

| Call | Input | Result | Example |
| --- | --- | --- | --- |
| BAR GET_INFO, `_IOWR('N',0,16B)` | BAR node fd, packed two u64 fields | BAR physical start and byte size | BAR4 returns `0x380000000000`, `68719476736` bytes in e3 VM |
| BAR EXPORT_DMABUF, `_IOWR('N',1,20B)` | BAR4 fd, packed offset u64, size u64, fd i32 | nonnegative fd in the same packed record | offset `268443648`, size `4096` returned fd `4` |
| DMA-BUF mmap | exported fd, shared mapping, page-aligned offset | uncached view of the admitted HBM bytes | 4 KiB byte pattern readback and original-byte restoration |
| DMA-BUF attach/map/unmap | exported fd and PCI consumer | one DMA-mapped SG element, released after completion | local PLDA opcode 4/3 uses this exported fd |

The implementation admits BAR4 alone, page-aligned nonzero sizes, offset
at least 256 MiB, the BAR resource bound, and up to one SG element's u32
length. It acquires a PCI function reference per exported buffer, maps the
physical BAR span with `dma_map_resource`, and releases the DMA mapping and
PCI reference through the DMA-BUF lifetime callbacks. It reserves the fd,
copies the packed result to the caller, then installs the file. A failed copy
returns the fd slot and DMA-BUF reference.

The first e3 Linux VM loaded module SHA-256
`55ff0155c514870f54401050088cd9849a43b3a90ad87cc529c501dfdda38547`,
exported and mapped the 4 KiB region, completed exact byte readback and
restoration, and returned e3 to the host driver. The source stamp is
`3ad699043c9f2ffbaa3deb6524114159398017f100bac79f8d414ad79700b9f1`.
Raw console SHA-256:
`2fa29545b3157cb480264d6875c86ff73b69cbf2afa4f49fe3a963807fb549ab`.

The second e3 Linux VM exercised the PCI attachment side using the exported
BAR4 fd. The exporter presented one DMA-mapped SG entry for each direction.
Local PLDA opcode 4 copied 4 KiB from the exported HBM page to a distinct
HBM page, and opcode 3 copied 4 KiB back. Each io_uring CQE was zero and
both byte comparisons were exact. The probe restored the two saved pages,
closed the fd, and the wrapper restored e3 to the host driver. Module SHA-256
remained `55ff0155c514870f54401050088cd9849a43b3a90ad87cc529c501dfdda38547`.
Raw console SHA-256:
`080bc74a86af3dae08354f3a5c1c7cb7cd8f92ce8a6dec65a136c6c7adb8b41e`.

## PE completion polling reconstruction and Qwen latency

The installed 2026.3.1 `src/pe_ipc.c` supplied the scheduling reference.
I followed `pe_ipc_handler` from its outstanding-request counter through
`pe_ipc_cq_read`, the PE-originated PDMA poll, completion dispatch and
timeout scan. The handler reads the coherent CQ continuously while an IPC
request is outstanding. Its PE PDMA branch uses a 1–5 microsecond sleep
after the task poll. The source file's SHA-256 is
`115b3853806cb6363a685c36d683c8845e1885cc4f78dd62db6c302867dd14e3`.
The [Furiosa SMI CLI guide](https://developer.furiosa.ai/latest/en/device_management/system_management_interface/furiosa_smi_cli.html)
defines the installed management interface used alongside this execution
path. The [Furiosa TCP architecture paper](https://furiosa.ai/download/FuriosaAI-tensor-contraction-processor-isca24)
describes the PE and PCIe context; the installed driver source determines
the host CQ scheduling contract here.

The independent `guest/src/kmod/pe.rs` worker previously slept 2 ms after
every empty CQ read and scanned 256 pending slots on every turn. Its
three warm Qwen 14-prompt-token, one-completion-token HTTP calls took
25.721, 27.315 and 31.757 ms on e3. The revised worker increments an
outstanding counter before each SQ doorbell and wakes the PE thread after
submission. While the counter is positive, the thread polls the CQ with a
processor spin hint. An idle thread sleeps for 20–50 microseconds while it
continues to receive unsolicited PE PDMA work. It scans the pending table
once per millisecond, and completion, expiration, failed submission and
synchronous deadline paths each release one outstanding count. The PE
serialization lock uses a 20–50 microsecond scheduler delay with the same
60-second monotonic deadline. The PE UAPI, CQ framing and DMA ownership
remain the layouts recorded above.

The 0.1.0 module carrying this reconstruction has SHA-256
`ac50ac96646ad99b0b9016eaae3a9be25bb34bb50c543f99ea308bd36ead26f3`;
`guest/src/kmod/pe.rs` has SHA-256
`1bfaa1f6b4b6d723953413ab4d90f0c8b60191c549890e12d46641e43f58349e`.
The one-card e3 Linux KVM/VFIO initramfs has SHA-256
`afee13ecb5f3af3f470162740b1b45d267393a4fa9362de2f0fb5e1022b97961`.
The VM loaded the official published
`furiosa-ai/Qwen2.5-0.5B-Instruct` FXB through `furiosa-llm serve`,
accepted one functional warmup request, then served the same 14-to-1-token
JSON through the shared host cURL loop. All three responses returned HTTP
200, 608 bytes, one completion token and `Hello`:

| Request | Total ms | First byte ms | Response SHA-256 |
| --- | ---: | ---: | --- |
| 1 | 21.979 | 21.935 | `d2ea0710158f90edf6047475ac99340173bbe2735116c9bf4ea0f37c89872a0f` |
| 2 | 21.860 | 21.827 | `521154ca4beb7523fbd926fa9471584e902e69e462d874c53a61d9e04f3f54a5` |
| 3 | 21.811 | 21.785 | `9736307f25bb4390d91e7fcc2e1e580252d085a5fd246c076f120ac58457c0fe` |

The median total is 21.860 ms. The preceding e3 module's median was
27.315 ms. The existing patched vendor-source 9d VM rows in `bench.csv`
record 25.225, 22.789 and 22.553 ms; these rows use a different PCI
function and an isolated host workload. During the current e3 run, a 9d
gateway VM also occupied the host. The exact measurement conditions stay
attached to each CSV row. The request SHA-256 is
`25b674ef09bc14dcf6f3da926d836c3d6abcaaffcffcbb3c584325bffdab55ea`,
the saved cURL CSV SHA-256 is
`8af55512d8988376b956cba4746d06cf065b173f73e72136d0e82bbbd4e5e3f5`,
and the [VM console](evidence/qwen-fastpoll-e3-20260924/serve.log) SHA-256 is
`46ec0fd084085961bd3d2c00a26da5d29bbb82dc8e531752ad4fbfde4f0e1616`.
The [request and response files](evidence/qwen-fastpoll-e3-20260924) and
three `bench.csv` rows preserve the raw output. The VM wrapper restored e3
to host `furiosa_rngd` with PCI `driver_override` set to `(null)`.

The preserved [measurement script](evidence/qwen-fastpoll-e3-20260924/measure-common-curl.sh)
has SHA-256 `3c050d6a890e2c3e98d413ae921476b2cfd7c1b5387a4c7972760cd5ca031620`.
The measured invocation passed the VM host forwarding URL
`http://127.0.0.1:18082/v1/chat/completions`, a fresh output directory,
and [request-used.json](evidence/qwen-fastpoll-e3-20260924/request-used.json)
as its three arguments. The script ran three sequential cURL POST requests
with `--silent --show-error --fail --max-time 600`,
`Content-Type: application/json`, `--data-binary @request-used.json`,
and `--write-out '%{http_code},%{time_total},%{time_starttransfer},%{size_download}'`.
One matching POST supplied the functional warmup before those three calls.

## Same-start Qwen measurement with the wasm-direct path

The e3 Linux KVM/VFIO guest loaded the same fastpoll module SHA-256
`ac50ac96646ad99b0b9016eaae3a9be25bb34bb50c543f99ea308bd36ead26f3`
from a two-hour service initramfs SHA-256
`168f72ba0b2594dd79b83945811399ae5f0ae1e44e760eb59fb792923ec1efd4`.
The official Qwen FXB server answered `/v1/models` with HTTP 200; the
guest's `furiosa-smi ps` reported PID 275 on `npu0:[0, 7]` with exit code
zero. A matching functional POST returned HTTP 200, 608 bytes and `Hello`
for 14 prompt tokens and one completion token in 38.509 ms. Its
[saved response](evidence/qwen-dual-path-e3-20260924/warmup-second-vm.json)
has SHA-256 `4564d7c393a2c977a5960210927e8cb0bf7703c92c60ab16f135bced49bb4dbe`.

Both the e3 own-driver loop and the 9d wasm-direct loop observed the shared
`/tmp/qwen-dual-path-start-20260924` start marker. The e3 loop recorded
`2026-09-24T18:07:25Z` in
[`start_utc.txt`](evidence/qwen-dual-path-e3-20260924/start_utc.txt)
and sent the same request SHA-256
`25b674ef09bc14dcf6f3da926d836c3d6abcaaffcffcbb3c584325bffdab55ea`
through the preserved three-call cURL script. Its raw
[`curl.csv`](evidence/qwen-dual-path-e3-20260924/curl.csv) has SHA-256
`a3965d5e853551fa0d106bf1579314113a5b0733c6b486e69471cd9b31567133`:

| Request | HTTP | Total ms | First byte ms | Bytes | Output |
| --- | ---: | ---: | ---: | ---: | --- |
| 1 | 200 | 24.004 | 23.920 | 608 | `Hello`, 14→1 tokens |
| 2 | 200 | 22.124 | 22.094 | 608 | `Hello`, 14→1 tokens |
| 3 | 200 | 21.894 | 21.863 | 608 | `Hello`, 14→1 tokens |

The e3 total-time median is 22.124 ms. The
[server snapshot](evidence/qwen-dual-path-e3-20260924/serve-at-measure.log)
has SHA-256 `a6a87812202cafe58d8966232edd45c88abcc751ca1aa4b0ef5a95c5a6003347`.
The same-start 9d wasm-direct gateway returned HTTP 200 and `Hello` with
the same 14 prompt and one completion token in 39.189251, 39.219872 and
39.218045 seconds. Its
[raw CSV](../../contrib/polytime-machine-npu/evidence/qwen-large-batch-9d-20260924/curl.csv)
has SHA-256 `e7ae838b548324f629a2f4c1fd87d532f0a4751dd559751de0f42fc67cbe097f`.
The 9d median of 39.218045 seconds is 1,772.65 times the e3 median for
this request. The 9d gateway serialized a 308-byte completion response;
the official e3 server serialized a 608-byte completion response. Both
responses carried `Hello`, `finish_reason=length`, prompt tokens 14,
completion tokens 1 and total tokens 15.

## Official process-management CLI on the independent driver

The official `furiosa-smi ps` guide names PID, NPU core and process command
as the management output. I ran the published `/usr/bin/furiosa-smi` through
`sudo -n` inside a one-card e3 KVM/VFIO Linux guest, with the independent
0.1.0 `furiosa_rngd.ko` loaded. The guest launched the official published
Qwen2.5-0.5B-Instruct FXB through `furiosa-llm serve`. The initial process
query returned an empty process table and code 0. The query during service
returned code 0 and this row:

```text
| PID | NPU core    | CMD |
| 276 | npu0:[0, 7] | /mnt/build/venvs/furiosa-llm-2026.3.0/bin/python /mnt/build/venvs/furiosa-llm-2026.3.0/bin/furiosa-llm serve /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct --served-model-name furiosa-ai/Qwen2.5-0.5B-Instruct --host 0.0.0.0 --port 8000 --no-enable-jit-compilation |
CUSTOM_QWEN_SUDO_SMI_PS_ACTIVE_RC=0
```

The guest loopback GET `/v1/models` returned HTTP 200 and emitted
`CUSTOM_QWEN_HTTP_READY`. The host-forwarded GET returned HTTP 200 in
0.001316 seconds. The guest shut down the server and powered off; the host
restored e3 to `furiosa_rngd` with `(null)` PCI override. The [raw console](evidence/smi-ps-fastpoll-e3-20260924/serve.log)
has SHA-256 `68632f8b3c51bc9fa738e338d885a2a5df2f8077f6c693695725c0669d5ace4d`.
The initramfs has SHA-256
`ab8083638d4a70ef31f00282d7e639c82f42fe8661c3d6f9b9cdf5a8625cc03f`,
the driver module has SHA-256
`ac50ac96646ad99b0b9016eaae3a9be25bb34bb50c543f99ea308bd36ead26f3`,
and the reproducible [VM script](tools/run-custom-qwen-bar-dmabuf-vm.sh)
has SHA-256 `c63ec4d67fed54bff63fffaba12122fa04ebd8928aa1b2249358459ed105cef4`.

## User-page scatter DMA for official model placement

The earlier four-card GPT-OSS run completed 17,885,888,128 bytes of local
HBM placement by guest uptime 425.48 seconds. A thread snapshot showed
io_uring workers waiting in the local PDMA path. I traced local scatter
opcodes 0 and 1 from the official userspace ABI to `channel_uring_cmd`,
then to `Bridge::copy_user`. That method allocated a coherent 1 MiB bounce
buffer for every chunk and copied user bytes into or out of it. The installed
2026.3.1 `src/npu_pdma.c` instead pins userspace pages, creates an SG table,
maps it for PCI DMA and publishes linked PLDA descriptors. The installed
source supplied the algorithmic reference; `guest/src/transfer.rs` supplies
the independent 32-byte descriptor packing and link semantics.

The 0.1.0 implementation now pins at most 4 MiB with
`pin_user_pages_fast`, forms an SG table with
`sg_alloc_table_from_pages_segment`, and maps it with `dma_map_sgtable`.
It admits at most 128 mapped segments and the same 47-bit PCI DMA address
bound as the PLDA contract. Each segment receives one freestanding
`rngd_transfer_describe` result. The coherent descriptor array carries
next-bus-address links; the final descriptor requests end/error completion.
The transfer keeps all pages mapped through hardware completion, then
unmaps and unpins them, marking device-written pages dirty. A mapping
resource refusal selects the existing coherent copy path. A failed
hardware completion invokes channel STOP before releasing DMA ownership.

The C adapter [pdma_user.c](guest/src/kmod/pdma_user.c) has SHA-256
`177b7f1b828ef2ad44ee97acece49502dadfd983ad06e4cf7d0a1f439186eb95`;
the Rust [transfer stream](guest/src/kmod/transfer.rs) has SHA-256
`1672d77a25798786418c40811cdd78dbaf4f70c140b1e7bcc282d669e724ca78`.
The rebuilt module has SHA-256
`a5d0e3aed5fd61ecea3d89f1a3b439a943bd0cdc44478e341d3b205496688d02`
and source stamp
`ee6c665c6934c5de8c5fb1bcd00f8016c5a031e1d06c325bbf3180c769f994ae`.

An e3 KVM/VFIO guest loaded that module and the official Qwen FXB. Its
console recorded direct transfers of 298,501 bytes over two mapped
segments, 591,872 bytes over 24 segments and 2,164,736 bytes over one
segment. Local placement reached 1,881,927,936 bytes by guest uptime
40.03 seconds. The official server returned HTTP 200, 608 response bytes,
one completion token and `Hello` in 33.782 ms for a 14-token prompt.
`sudo furiosa-smi ps` returned code 0 during service, and the guest GET
`/v1/models` returned HTTP 200. The [raw console](evidence/qwen-sg-e3-20260924/serve.log)
has SHA-256 `5346b5df1ccbbd0ae205044b1d4a7f5b2a7924dbaf58389ad7c04028dd3c8b9e`;
the [response JSON](evidence/qwen-sg-e3-20260924/response.json) has SHA-256
`117a84e249cd5f832f924569248614801cd93290fa706bbf664dd9d15350c5ce`.
The VM initramfs has SHA-256
`77e5437a55203dca5290b1bad18bcd4660ad87979aec20b7a1ec071329a3c7e8`.
The wrapper returned e3 to host `furiosa_rngd` and cleared its PCI override.
The one functional HTTP measurement is recorded in `bench.csv` with
`measurement_phase=functional_sg_direct_e3`.

## Qwen FXB task format for a direct TensorDma and Time encoder

The published Qwen2.5-0.5B-Instruct FXB supplies reference task shapes for
the independent `wasm-direct` PE emitter. The model artifact maps 49 stages
onto 23 EDF blobs. The one-token bucket-128 tokenwise task at stage 0 uses
`7482236ed330efa3c9df12377cc7f3a5.edf`; stages 2 onward reuse
`b0377e65585f5c0f9658b0978b5ddf50.edf`. I copied the published FXB
bundle for local read-only analysis. The ZIP SHA-256 is
`b4f7583f66ebbb563f8ca8e8fb2e408343f50eb8e95efb21e5e69345625eb897`;
the artifact JSON SHA-256 is
`60143d7999eaa4655ae97dcb95ca7f4ae3a7f676ee4759cee7b77299057f117a`.

The [EDF inspector](tools/inspect-qwen-edf.py) reads the little-endian
eight-byte CBOR payload length, decodes the CBOR `Edf.nodes` structure and
extracts `Npu.task_binaries_map.binaries`. I disassembled the AArch64 task
with `aarch64-linux-gnu-objdump -D -b binary -m aarch64`, followed the
`ADRP`/`ADD` addresses to static data, and traced writes to the TUC register
bank at `0x0c000200` and queue at `0x0c000100`. The stage-2 raw task is
86,992 bytes with SHA-256
`74e0d7e1ec86fd2edc435897176e68095ab440f49898a0c5dcfa3609b496f6db`.
The small [reference manifest](evidence/qwen-edf-stage2-20260924/manifest.json)
records the extracted SFR maps, the geometry and reconstructed DMA
descriptors with file hashes. Their HBM base is zero; the PE emitter adds
the runtime HBM allocation address.

### Four-way weight placement

Stage-2 task code at `0x3718` computes raw task offset `0xb690`; the call
at `0x3784` enters the four-descriptor builder at `0x15b4`. That builder
writes 256 bytes per TensorDma descriptor and copies the 96-byte geometry
block at `0xb690` into each descriptor at byte `+32`. Each descriptor uses
the source and destination addresses at byte `+16` and `+24` respectively.
Its first sixteen bytes and the unused indirect-index area initialize to
zero. The four source addresses are runtime HBM base plus
`0xc000000000 + {0, 0xe000, 0x7000, 0x15000}`; each destination starts at
SRAM `0x1001dc00`. The builder places the descriptors at device-visible
scratch offsets `0`, `0x100`, `0x200`, `0x300`, cleans their cache lines,
and publishes one four-register TUC `DMA_W` command.

| Geometry field | Eight values |
| --- | --- |
| Source limits | `1, 2, 2, 2, 4, 2, 2, 7` |
| Source strides in bytes | `448, 14336, 3584, 802816, 448, 7168, 1792, 114688` |
| Destination limits | `1, 2, 32, 14, 1, 1, 1, 1` |
| Destination strides in bytes | `448, 134217728, 4194304, 448, 0, 0, 0, 0` |

Each descriptor covers `2 × 32 × 14 = 896` 32-byte packets, or 28,672
bytes. Four descriptors cover 114,688 bytes, matching 64 rows of 896 BF16
values. The geometry file SHA-256 is
`ca5eee143fdeb672c1dc1462d16455184924ad93ce4c73cd555c129de14739e2`.
The reconstructed 256-byte descriptor SHA-256 values, in source-offset
order, are `77ce337ab3098d7841a455eb3d32e8f3e9767942e73905f4eaeda4477dc9e3b1`,
`1d69ef876fc3973f177ebd778378b1e6e5ae9a976f57b9d4864a374096cbf888`,
`af6df1a96a18634ef91812c3b6cf8413fafb46a6caff0d58cb18ca53ae1697d6`,
and `4f4f7cb99209f27703adfc2b157ec70145a44d79f3747d3b11fd0269874d48a1`.

### Contraction maps and register-file loads

The code computes task base `0xbaf0` at `0x3640–0x3650` and loads the
1320-byte map at offset `0xbc70` through the queue builder call at
`0x38fc`. The preceding four-way weight DMA call is `0x3784`. The map's
fetch limits are `[1,2,7,8,14,1,1,1]`, contraction limits are
`[2,7,4,2,14,1,1,1]`, and commit limits are `[2,2,14,1,1,1,1,1]`.
Its SHA-256 is
`c662ec7dd0445c1ebd27b8dd230dae41930f30abe2e712f9213b474a60c9419f`.
The first stage-2 tensor register-file load queues opcode 12 at `0x3484`
after writing three 64-bit operands:

| Operand | First load at `0x3484` | Later load at `0x6cb4` | Following load at `0x6da8` |
| --- | --- | --- | --- |
| Arg0 | `0x0000000700008c00` | `0x0010000080019200` | `0x0000000080008000` |
| Arg1 | `0x0000010107030802` | `0x0000010100000800` | `0x0000010100000800` |
| Arg2 | `0x0001000180700000` | `0x0001000120020000` | `0x0001000120020000` |
| Arg3 | `0` | `0` | `0` |

The first load selects fetch base `0x8c00`, seven receive flits, packet
layout `0x07030802` and a 112-row register-file window. The later load
selects fetch base `0x19200`, a 128-unit fetch window and a two-row
register-file window. The following load selects fetch base `0x8000`.
All three use the three-register opcode-12 form. Their concatenated
four-operand byte sequences appear in
[trf-arguments.bin](evidence/qwen-edf-stage2-20260924/trf-arguments.bin),
whose SHA-256 is
`e62ee00c47b530c656b0bdac6a6265035ebcce3cb9811e1f47d08f6dd8c43e86`.

The later task base `0x131f0` leads to the context-1 map at offset
`0x13790`. Code `0x67f8–0x681c` forms the 64-bit SFR load operand
`0x00ff1800a5013790`: source task offset `0x13790`, destination SFR
`0x1800`, count `0xa5 × 8 = 1320` bytes. Its fetch limits are
`[1,4,7,4,1,1,1,1]`, contraction limits are `[4,2,7,4,1,1,1,1]`, and
commit limits are `[8,1,1,1,1,1,1,1]`. The SHA-256 is
`682250ff6f9dc4b2f79eb9d773bd9399e7a7a1237335ffe759213de6d476f4b7`.
The queue builder at `0x6854` publishes a sequence that starts with
`WAIT 0x22000000`, `EXEC 0x20010023`, then loads SFR operands and
publishes another `WAIT 0x22000000`, `EXEC 0x20000023`, followed by the
context-1 map load. This allows the next Time configuration to enter
the queue while the previous contraction finishes.

The next 1320-byte map sits at task offset `0x140d8`. Code
`0x6af4–0x6b28` forms the SFR load operand `0x00ff1000a50140d8`
for SFR `0x1000`. It has fetch limits `[1,4,7,14,1,1,1,1]`, contraction
limits `[4,2,2,7,14,1,1,1]`, and commit limits
`[2,2,14,1,1,1,1,1]`; its SHA-256 is
`ac0e79731e3c0d268dd81b1952275e860126c12876178a495d52ff443d8fc436`.
The later TRF load at `0x6cb4` follows this SFR publication, and code
`0x6d00–0x6d08` queues `EXEC 0x20010023` and `WAIT 0x23000000`.
The encoder can construct the 256-byte DMA descriptors, patch the
1320-byte SFR fields for the selected Time geometry, write TRF Arg0–2,
and queue the same command order with runtime HBM addresses.

The stage-2 task also publishes a 128-position activation through the
four-descriptor builder at `0x3bf0`. Its 96-byte geometry lives at task
offset `0xc798`. The source is SRAM `0x10018500`; the four HBM destinations
use runtime arg-16 base plus `0xc000000000 + {0, 0x7000, 0x3800, 0xa800}`.
The source limits `[1,2,16,7,1,1,1,1]` and destination limits
`[1,2,4,4,7,1,1,1]` each multiply to 224. At 256 bytes per packet, the
four descriptors publish 229,376 bytes, or `128 × 896 × 2` bytes. The
`0xbc70` map's commit access width is 16 bytes with 56 iterations per
slice. The task combines slice outputs into the bucket-128 activation.
These byte counts identify the bucket-128 placement represented in this
EDF and give the direct emitter a concrete source/destination contract.

The earlier call at `0x5918` prepares the `0x8c00` SRAM window through
four HBM-to-SRAM descriptors using geometry at task offset `0x110c8`.
Their HBM source offsets are `{0, 0x1c000, 0xe000, 0xa000}` and their
destination is SRAM `0x10008c00`. The following activation-output call
at `0x6e70` uses geometry `0x148c0`, SRAM source `0x10018400`, and HBM
offsets `{0, 0x2000, 0x1000, 0x3000}`. Each four-way transfer covers
229,376 bytes. The reference manifest stores reconstructed 256-byte
descriptors for all three calls, as well as the `0xb690` weight placement.

The earlier four-way input builder at code `0x3578` supplies the contraction
that uses map `0xbc70`. Its 96-byte geometry begins at task offset `0xb1b0`.
The source limits are `[1,2,8,1,1,1,1,1]`, with strides
`[224,0,224,0,0,0,0,0]`; the destination limits match, with strides
`[224,134217728,16777216,0,0,0,0,0]`. Each descriptor schedules
`2 × 8 × 32 = 512` bytes. All four descriptors read HBM argument 40 plus
`0xc000000000` and write SRAM `0x10019a00` on their respective PE. The
zero source stride repeats one logical dimension. The
[`vector-input-geometry.bin`](evidence/qwen-edf-stage2-20260924/vector-input-geometry.bin)
SHA-256 is
`9938b0deff22bfa76d0a03df04712bffdbf9e4629ed83674104fb89338b2f22a`.
The manifest records four reconstructed 256-byte descriptors with a zero
runtime HBM base. The paired weight builder at code `0x3784` reads HBM
argument 56 at offsets `{0, 0xe000, 0x7000, 0x15000}` and writes SRAM
`0x1001dc00`; the `0xb690` geometry schedules 28,672 bytes per PE. These
two DMA calls, the queue builder at `0x3818`, and the `0xbc70` SFR map
published through the builder at `0x38fc` form one contiguous input,
weight, contraction sequence.

The final token-selection path begins with a 229,376-byte four-way
HBM-to-SRAM transfer at code `0x7040` using geometry `0x14ac0`. Code
`0x71cc` transfers four blocks of 1,024 bytes using geometry `0x14de0`.
Code `0x7360` writes four blocks of 1,024 bytes from SRAM `0x10018900`
using geometry `0x14fa0`, for a 4,096-byte BF16 output. The associated
SFR maps start at `0x14b20`, `0x14c80`, and `0x14e40`. This path selects
one 2,048-element result after bucket-128 work. The `0xbc70` input and
weight DMA geometry supplies the direct emitter's contraction pattern;
the 4,096-byte final write supplies its token-selection pattern.
The three selection maps occupy 352 bytes each. Code `0x70a0` loads
`0x14b20` into context 1 through SFR operand `0x00ff18002c014b20`;
code `0x7168` loads `0x14c80` into context 0 through SFR `0x1000`;
code `0x72c0` loads `0x14e40` into context 1 through SFR `0x1800`.
The TRF load at code `0x6da8` precedes this selection sequence.
The evidence manifest preserves each 352-byte selection SFR map and each
96-byte DMA geometry as separate `token-selection-*` files. The raw ranges
`0x14b20..0x14c80` and `0x14c80..0x14de0` align exactly with the two
adjacent context maps, and `0x14e40..0x14fa0` ends at the final output
DMA geometry.

## Qwen full-fused same-start measurement on the own-driver VM

The e3 KVM/VFIO VM served the official `furiosa-ai/Qwen2.5-0.5B-Instruct`
FXB through its own RNGD kernel module. The request body SHA-256 was
`25b674ef09bc14dcf6f3da926d836c3d6abcaaffcffcbb3c584325bffdab55ea`.
The measurement script SHA-256 was
`3c050d6a890e2c3e98d413ae921476b2cfd7c1b5387a4c7972760cd5ca031620`.
The 9d full-fused wasm-direct warmup opened a shared barrier file on the
remote host; both machines then sent the same request with three sequential
`curl --silent --show-error --fail --max-time 600` POST calls. The e3 URL
was `http://127.0.0.1:18082/v1/chat/completions`. Its responses each
returned HTTP 200, `Hello`, 14 prompt tokens, and one completion token.
The response times were 24.297, 22.873, and 22.374 ms, giving a median
of 22.873 ms. The preserved
[`curl.csv`](evidence/qwen-full-fused-same-start-e3-20260924/curl.csv)
SHA-256 is
`910ab60a1f39da73195b0b110133636aa3272da5916c0d2aadd90adc9e961c2f`.
The directory also contains all three response bodies, the exact request,
and the service log captured at measurement time. The source module SHA-256
was `ac50ac96646ad99b0b9016eaae3a9be25bb34bb50c543f99ea308bd36ead26f3`.

The e3 VM completed its initial service run and restored the host
`furiosa_rngd` binding with a null driver override. A new VM started during
18:50 UTC with the same module bytes and an eight-hour service loop. Its
script SHA-256 is
`00e6e1a3f6a5b6da0b52549e91516f911b92069c0701d4db0c47b1115294e598`,
and its initramfs SHA-256 is
`0d0ad42b7e30a118602ad182cd26ee3cf08fc1a6e840417628cef11237f8cb27`.
The new VM reported `CUSTOM_QWEN_HTTP_READY` and active `furiosa-smi ps`
return code zero. The same request returned HTTP 200, `Hello`, 14 prompt
tokens and one completion token in 35.091 ms on its first call and
23.669 ms on its next warm call. The
[`status.json`](evidence/qwen-e3-8h-restart-20260924/status.json)
and two response bodies preserve the restart check.

## Standalone 64 × 896 temporal GEMV reference for direct bytecode generation

The independent `furiosa-opt 0.8.1` reference kernels use one BF16 matrix
with 64 rows and 896 columns, one BF16 input vector with 896 values, and
one result per row. The
[`kernel-bf16.rs`](evidence/gemv64x896-reference-20260924/kernel-bf16.rs)
casts the result to BF16. The
[`kernel-f32.rs`](evidence/gemv64x896-reference-20260924/kernel-f32.rs)
commits FP32 directly. Both source files declare `Time = J / 32 = 28`
and `Packet = J % 32`. This isolated reference gives the direct encoder
a clear single-token projection contract. Our analysis reads task bytes,
reconstructs descriptor fields, and decodes the ARM64 queue writes. The
direct encoder constructs its own instructions and replaces runtime HBM
argument addresses.

The
[`manifest.json`](evidence/gemv64x896-reference-20260924/manifest.json)
records the source SHA-256 values, first-cluster task images, byte ranges,
three 256-byte descriptor examples per variant, raw SFR maps, TRF operands,
and decoded DMA geometry. Its SHA-256 is
`c0e854d4df4e9c92362ef99efd2f7432fd8decdd0ae4bf0c482ad91c899c352f`.
The BF16 extraction SHA-256 is
`e5db4b1e84e7abedf8699fb988326fd592beeff89c9f6c71d5fac33c733f81af`;
the FP32 extraction SHA-256 is
`78810b9ce56aa7844cab83a824ad089005ee6cfff70f02cc4c36d00a091a1cd6`.
The FP32 extraction contains 17,408 bytes of its first cluster followed
by 1,024 bytes of the next cluster. The evidence preserves exactly the
first 17,408 bytes as its FP32 task image.

### HBM and SRAM placement

The main task takes runtime HBM addresses at task argument slots
`[x25, #40]` for the vector, `[x25, #32]` for the matrix, and
`[x25, #48]` for the output. Its descriptor builder adds
`0xc000000000` to each HBM argument. Each DMA uses one active descriptor
and puts `0xffffffff` in the other three PE operand registers. The
descriptor address is allocated dynamically; the evidence's 256-byte
examples use an HBM base of zero.

| Transfer | Code builder / DMA_W | Geometry offset BF16 / FP32 | Source → destination | Key limits and byte strides |
| --- | --- | --- | --- | --- |
| Vector | `0x184 / 0x29c` | `0x3f30 / 0x3f30` | HBM arg 40 → SRAM `0x10000000` | Source limits `[1,64,7]`, strides `[256,0,256]`; destination limits `[1,2,32,7]`, strides `[256,134217728,4194304,256]` |
| Matrix | `0x46c / 0x590` | `0x44b8 / 0x40f0` | HBM arg 32 → SRAM `0x10000700` | Limits `[1,2,32,7]`; source strides `[256,57344,1792,256]`; destination strides `[256,134217728,4194304,256]` |
| Result | `0x668 / 0x76c` | `0x4518 / 0x4150` | SRAM `0x10000600` → HBM arg 48 | Limits `[1,2,32]`; BF16 source strides `[2,134217728,4194304]`, destination `[2,64,2]`; FP32 source `[4,134217728,4194304]`, destination `[4,128,4]` |

The vector source's zero row stride broadcasts seven consecutive 256-byte
blocks, 1,792 unique HBM bytes, across 64 slice positions. The matrix
source's 57,344-byte outer stride selects the second 32-row group; its
1,792-byte row stride and 256-byte block stride address all 64 rows of
896 BF16 values. The result descriptor writes 64 positions with 2-byte
BF16 or 4-byte FP32 spacing, yielding 128 or 256 unique output bytes.
The vector geometry SHA-256 is
`b89b087a9528e41be9691cb7136c100b2012af80900872529c547cfec9436d0f`;
the shared matrix geometry SHA-256 is
`9e04ca4f2e1a4fe4040d82c22fe0e31c6e7e9ace9c4cc6101700e16fdf981274`.

### TRF operands, Time map, and FP32 variant

Both tasks submit `LOAD_REGISTER_FILE` opcode 12 at code `0x430`.
The builder writes Arg0 at `0x408`, Arg1 at `0x410`, and Arg2 at
`0x428`; Arg3 is zero:

| Operand | Raw 64-bit word | Decoded fields |
| --- | --- | --- |
| Arg0 | `0x0000000700000000` | fetch base 0, fetch size 0, receive flit count 7 |
| Arg1 | `0x0000013800000800` | topology 0, slice dimension 8, 56 flits per packet, dimension-0 chunk size 1 |
| Arg2 | `0x0001000110380000` | row base 0, row count 56, MAC rows 1, flits per period 1, valid flits per period 1 |
| Arg3 | `0x0000000000000000` | zero |

The main SFR map starts at task offset `0x3f90` in both variants.
The BF16 task loads 165 eight-byte words, or 1,320 bytes, to SFR
`0x1000` through operand `0x00ff1000a5003f90`. The FP32 task loads
44 eight-byte words, or 352 bytes, through
`0x00ff10002c003f90`. In both maps, fetch limits begin
`[56,1,1,1,1,1,1,1]` with 32-byte step and contraction limits begin
`[28,1,1,1,1,1,1,1]` with the same step. This pairs 56 BF16 vector
flits into 28 temporal contraction packets and emits one value per
active slice.

The first 352 SFR bytes differ in exactly three positions:

| Relative offset | BF16 | FP32 | Encoder action |
| --- | --- | --- | --- |
| `0x80` | `0x0b` | `0x09` | Select contraction path without output conversion |
| `0x10c` | `0x08` | `0x10` | Set commit input access width to 16 |
| `0x10d` | `0x08` | `0x10` | Set commit output access width to 16 |

The BF16 map continues through the output-conversion block from
`+0x160`. The FP32 map ends at `+0x160`; its matrix DMA geometry
begins at task offset `0x40f0`. The BF16 matrix geometry begins at
`0x44b8` after the complete map. The BF16 `EXEC` command is
`0x2000002f`; the FP32 `EXEC` command is `0x20000027`. The
`0x08` bitmap change matches the missing vector conversion stage.
The encoder can generate FP32 output by writing the three changed SFR
bytes, uploading 352 bytes, emitting `EXEC 0x20000027`, and using
4-byte output strides.

### TUC publication order

The ARM64 disassembly places the following commands in one task. The
[`control-flow.json`](evidence/gemv64x896-reference-20260924/control-flow.json)
preserves code offsets and the raw command words.

1. Code `0x118` uploads a 128-byte `0x80` setup block at task
   offset `0x3eb0` to SFR `0x200`.
2. Code `0x29c` publishes vector `DMA_W`; `0x2a4` and `0x2ac`
   queue context-0 and context-1 tensor waits.
3. Code `0x300` uploads the main SFR map. Code `0x33c` and
   `0x37c` publish two `SET_SFR_FROM_REGISTER` commands. Code
   `0x398` conditionally publishes DMA tag-0 wait.
4. Code `0x430` publishes the TRF load. Code `0x590` publishes
   matrix `DMA_W`; `0x598` waits for context 1.
5. Code `0x5f8` publishes one main-context `EXEC` for the full
   64-row × 896-column contraction; `0x604` waits for context 0.
6. Code `0x76c` publishes result `DMA_W`; `0x788`
   conditionally waits for DMA tag 0. The task then writes completion
   metadata and interrupt/profile commands.

The same order holds in BF16 and FP32 tasks. The direct bytecode
emitter can use one temporal execution per 64-row projection block.

### Extended 64 × 4864 FP32 projection

An isolated copy of the same reference source changed `J` from 896 to
4864 while keeping `I=64`, BF16 inputs and FP32 output. The compiler
produced a 41,161-byte EDF with SHA-256
`44dd96277013134d7b55a9e72c5e00497d35bad72e92eaae1adb2d9e7fa9164a`.
The first cluster has 17,664 bytes, with SHA-256
`adb196c1985c69c1e8a4826fc3e82c06dbbec0747d1e663565931f0711ebfde8`.
The
[`J=4864 manifest`](evidence/gemv64x4864-reference-20260924/manifest.json)
preserves the EDF, source, task image, three DMA geometries, main SFR map,
four sub SFR blocks, schedule, and direct-device run; its SHA-256 is
`d9d1b87eb0d9fac402d0deba92e5d947e7c9239a305c466bfe8c0d50a9500768`.
The reference compiler generated these bytes in a separate project.
The product emitter writes its own geometry and command bytes.

The 352-byte main map begins at task offset `0x4010` and loads through
operand `0x00ff10002c004010`. Compared with the 896-column FP32 map,
exactly six bytes change:

| Map offset | J=896 | J=4864 | Field |
| --- | --- | --- | --- |
| `+0x20,+0x21` | `38 00` | `30 01` | Fetch limit 56 → 304 BF16 flits |
| `+0x50,+0x51` | `38 00` | `30 01` | Fetch/network flit count 56 → 304 |
| `+0xa0` | `1c` | `98` | Contraction Time 28 → 152 packets |
| `+0xe0` | `1c` | `98` | Temporal reducer count 28 → 152 |

The matrix geometry at `0x4170` sets source and destination limits
`[1,2,32,38]`. Source byte strides are
`[256,311296,9728,256]`: 9,728 bytes select one 4,864-value BF16 row,
and 311,296 bytes select the second 32-row group. Destination strides
remain `[256,134217728,4194304,256]`. The vector geometry at
`0x3eb0` sets source limits `[1,64,38]`, source strides
`[256,0,256]`, destination limits `[1,2,32,38]` and the same
destination strides as the matrix. The zero vector row stride
broadcasts 38 contiguous 256-byte blocks, or 9,728 unique HBM bytes.
The output geometry at `0x41d0` matches the 896-column FP32 output
geometry byte for byte. Runtime descriptors place the vector at SRAM
`0x10000000`, the matrix at `0x10002600`, and the FP32 result at
`0x10002500`.

The extended task configures the sub path with four 64-byte
`LOAD_SFR_FROM_MEMORY` commands:

| Source task offset | Destination SFR | Operand |
| --- | --- | --- |
| `0x3f10` | `0x100` | `0x00ff010008003f10` |
| `0x3f50` | `0x140` | `0x00ff014008003f50` |
| `0x3f90` | `0x180` | `0x00ff018008003f90` |
| `0x3fd0` | `0x1c0` | `0x00ff01c008003fd0` |

The first block holds `u16 1216 = 4 × 304` at `+0x10`, seven
consecutive `u16 1` values at `+0x12..+0x1e`, and `u8 8` at `+0x20`.
The second holds `u32 304` at `+0`, `u32 1216` at `+4`, `u32 0x800`
at `+8`, `u32 1` at `+0xc`, and `u32 16` at `+0x30`. The third holds
`u32 4` at `+0` and `u32 0x00100113` at `+4`. The fourth holds 64
zero bytes. These offsets come from byte comparison of the four raw
blocks in the linked manifest.
This four-block configuration supplies the extended register-file
stream. The 896-column task instead writes the three opcode-12 TRF
operands listed above. The 4864-column task uses the four direct SFR
loads in its first cluster. Its main `EXEC` word remains
`0x20000027`, and its output descriptor retains the 256-byte FP32
result layout.

The first cluster publishes vector `DMA_W` through helper `0x4` at
code `0x2f8`, then waits at `0x318`, `0x32c`, and `0x338`. It loads the
four sub SFR blocks at `0x380`, `0x3cc`, `0x414`, and `0x450`, and
conditionally waits on DMA at `0x468`. Code `0x4d4` publishes
`EXEC 0x21000141` to run the sub context's 304-flit vector-to-TRF
stream. It loads the 352-byte main map
at `0x524`, publishes `SET_SFR_FROM_REGISTER` at `0x564` and `0x5b8`,
publishes matrix `DMA_W` through helper `0x4` at `0x618`, and waits at
`0x634`. It publishes `EXEC 0x20000027` at `0x68c`, waits at `0x698`,
and publishes result `DMA_W` through helper `0x4` at `0x730`.

The initial setup precedes the vector DMA. Code `0x218` publishes
`IMM_TO_SFR 0x02000001` with operand `0x0000000100ff0030`, writing
literal 1 to SFR `0xff0030`. Code `0x258` publishes
`LOAD_SFR_FROM_MEMORY 0x08000000` with operand
`0x00ff020010003e30`. This loads the 128 bytes at task offset
`0x3e30` into SFR `0xff0200`; the source bytes are all `0x80`.
Code `0x2a0` publishes `IMM_TO_SFR 0x02000080` with operand
`0x0000000100ff0200`, writing literal `0x80` to SFR `0xff0200`.
The main-map address commands write `0x2600` to SFR `0xff1018`
using operand `0x0000000400ff1018` at code `0x564`, then write
`0x2500` to SFR `0xff1108` using operand
`0x0000000400ff1108` at code `0x5b8`. The two writes precede the
matrix DMA and select the SRAM matrix and result addresses.
The direct encoder publishes the same sub-context EXEC after its four
generated SFR loads. Its vector and matrix DMA geometry blocks match
the reference's 96 bytes each; its four generated TRF SFR blocks match
the reference's 64 bytes each. The resulting queue runs setup gate,
128-byte setup SFR load, `0x80` immediate, vector DMA, four TRF SFR
loads, sub-context EXEC, main SFR load, matrix DMA, main-context EXEC,
then output DMA. The 9d NPU returned exact values for all 64 rows
of separate FP32 and BF16 64×4,864 tasks and all 896 rows of separate
FP32 and BF16 896×4,864 loop tasks. Warm 896-row launches took
3.250 ms (FP32) and 3.238 ms (BF16). The raw [9d run log](evidence/gemv64x4864-reference-20260924/gemv-direct-9d.log)
has SHA-256
`d4a1181f2d6736b0df4925b60fd38acdd8d8feebc704e12c8011bb344bc8dac5`.

### Raw token-ID boundary of the resident Qwen graph

The e3 guest loads the published Qwen checkpoint and its 49-stage
artifact pipeline at service startup. The copied
[artifact JSON](evidence/qwen-e3-token-executor-20260924/qwen-artifact.json)
has SHA-256
`60143d7999eaa4655ae97dcb95ca7f4ae3a7f676ee4759cee7b77299057f117a`,
artifact ID `826297c5-4b8d-4fff-b99c-8963783947db`, 23 compiled
blobs, one parameter file, 24 layers, hidden size 896, and intermediate
size 4864. A one-token request publishes
seven PE IPCs. The critical PE window measured 20.534, 21.010,
and 20.755 ms with the timing module; the longest child IPC occupied
17.739, 17.438, and 17.445 ms. The command stream therefore keeps
the compiled model resident across requests. The [token-ID evidence](evidence/qwen-e3-token-executor-20260924/manifest.json)
contains complete JSON request and response bodies for both chat and
completion endpoints.

The 14-token chat request exposes prompt IDs
`[151644,8948,198,151645,198,151644,872,198,13048,151645,198,151644,77091,198]`.
Submitting those IDs directly to `/v1/completions` with
`max_tokens=1`, `stream=false`, and `return_token_ids=true` produces
`token_ids=[9707]`, text `Hello`, `finish_reason=length`, and usage
14 prompt tokens plus one completion token. The first completion
request returned HTTP 200 in 21.729 ms. A repeat at 19:49 UTC
returned HTTP 200 in 21.639 ms, with first byte at 21.576 ms.
Three further identical raw-ID completion requests returned HTTP 200
in 21.582, 19.738, and 19.941 ms, with median 19.941 ms. Each
response echoed all 14 prompt IDs and generated ID `9707` with text
`Hello`. Their [cURL timing and response hashes](evidence/qwen-e3-token-executor-20260924/curl.csv)
appear in the linked manifest and in `bench.csv` as own-driver rows.

The host bridge calls
`FusedQwenExecutor::generate_tokens(&[usize], max_new)` from the
`full_request_generate` marker. It validates the echoed model and
prompt IDs, then returns generated IDs and stop status to the guest.
Its current endpoint setting is
`POLYTIME_NPU_FUSED_QWEN_ENDPOINT=http://10.0.2.2:18082/v1/completions`.
The e3 service executes the model on its reserved NPU; the 9e AOT
guest sends token IDs across the QEMU host gateway. This callback
boundary also supports a future in-process PE executor with the same
token-ID contract.

### Own-driver Qwen request timing and PE submission

The e3 KVM guest ran the official Qwen FXB under the independent
driver. A one-request warmup preceded three identical host cURL POSTs
to `127.0.0.1:18082/v1/chat/completions`. The request body SHA-256 was
`25b674ef09bc14dcf6f3da926d836c3d6abcaaffcffcbb3c584325bffdab55ea`.
The [timing evidence](evidence/qwen-e3-pe-timing-20260924/manifest.json)
preserves the exact module, source, cURL script, request, responses,
kernel console, and derived [latency table](evidence/qwen-e3-pe-timing-20260924/latency-breakdown.csv).

The timing module stored `ktime_get_mono_fast_ns()` immediately before
PE queue publication and sampled the same clock after each matching
completion ring entry. Each HTTP request published seven PE IPCs.
The first submission through last completion formed a critical IPC
window. The longest child IPC marks the dominant firmware work within
that window; its interval includes queue and completion processing.
The HTTP remainder includes host request handling, networking,
submission preparation, and response construction.

| Request | HTTP total | IPC window | Longest child IPC | HTTP remainder |
| --- | ---: | ---: | ---: | ---: |
| 1 | 23.428 ms | 20.534 ms | 17.739 ms | 2.894 ms |
| 2 | 24.282 ms | 21.010 ms | 17.438 ms | 3.272 ms |
| 3 | 24.093 ms | 20.755 ms | 17.445 ms | 3.338 ms |

The normal PE io_uring submission path emitted seven console lines per
HTTP request. Their timestamps advanced by roughly 0.5–0.7 ms per
line. Removing that `pr_info` and the temporary timing output produced
the [quiet-module evidence](evidence/qwen-e3-pe-quiet-20260924/manifest.json).
With the same request and one warmup, the three HTTP totals became
20.485, 20.274, and 19.988 ms; the median became 20.274 ms. The
earlier uninstrumented module produced a 22.477 ms median under the
same request. The 2.203 ms median reduction matches the removed hot
path console work. All six measured responses returned HTTP 200,
`Hello`, 14 prompt tokens, and one completion token. The e3 service
ran in the KVM guest during these measurements with module SHA-256
`0d59dba5c7fa38de29c8a3c730110b942f86fb9b3d259b0c9d28059c89398755`.

### Four-card GPT-OSS token-ID execution boundary

The isolated Linux KVM guest binds 9d:00.0, 9e:00.0, e3:00.0, and
e4:00.0 to its own `furiosa_rngd` module. Its module SHA-256 is
`a5d0e3aed5fd61ecea3d89f1a3b439a943bd0cdc44478e341d3b205496688d02`;
the prepared initramfs SHA-256 is
`ab90e4ad9b033792d4f4d26caebf456b5a0a7e80a629a9890564eebecad2f9cf`.
The [VM runner](tools/run-custom-gpt-token-vm.sh) forwards guest port
8000 to host port 18083 and keeps the model resident for token-ID
requests. The published [FXB manifest](evidence/gpt-e3-own-token-executor-20260925/fxb-manifest.json)
identifies `GptOssForCausalLM`, 36 layers, hidden width 2880, 128
experts with four selected per token, MXFP4 weights, and tensor
parallel width 32. The service uses the same GPT-OSS checkpoint as the
AOT gateway and reports model name `furiosa-ai/gpt-oss-120b`.

The guest `full_request_generate` marker accepts numeric prompt IDs,
`max_new`, and output storage. The host
`FusedGptExecutor::generate_tokens(&[usize], max_new)` sends those IDs
to the resident NPU graph through `/v1/completions` with
`temperature=0.0`, `stream=false`, and `return_token_ids=true`. It
checks the returned model and echoed prompt IDs, returns generated IDs
with the finish status, and removes terminal Harmony stop IDs
`200002`, `199999`, and `200012` from a stopped response. The AOT
gateway supplies endpoint
`POLYTIME_NPU_FUSED_GPT_ENDPOINT=http://10.0.2.2:18083/v1/completions`.
The installed server implementation converts a numeric `prompt` into
`TokensPrompt(prompt_token_ids=...)`; its nonstreaming response includes
`prompt_token_ids`, `token_ids`, and `finish_reason` when
`return_token_ids=true` (`furiosa_llm/server/serving_completions.py`,
lines 80-99 and 265-292, release 2026.3.0).

The gateway's first France question yielded the 80 IDs in
[gateway-capture-source.json](evidence/gpt-e3-own-token-executor-20260925/gateway-capture-source.json),
with canonical input SHA-256
`f662208177ee4503dce097a652265ec3b336650dc8e289a97c76e9180020a621`.
The prepared numeric [64-token request](evidence/gpt-e3-own-token-executor-20260925/completion-request-max64.json)
and [one-token request](evidence/gpt-e3-own-token-executor-20260925/completion-request-max1.json)
carry that same array. Their SHA-256 values are
`03fda28eff0ba90c221ecc861a4e58503d783d04211172a12851ae68e50b457a`
and
`965aa623127fcaf6ebfbe8081c6d0465d01ffebdcfd9b596d7d57143ce4ffef3`.

The loader submitted 1,426 high-volume io_uring commands per card.
Reading the guest server's `/proc/714/fdinfo` associated four active
ring files with the kernel driver's per-card completed-command records:
FD59 for npu0, FD53 for npu1, FD54 for npu2, and FD56 for npu3.
The [04:49 queue snapshot](evidence/gpt-e3-own-token-executor-20260925/upload-queue-0449.txt)
captures the SQ and CQ heads while npu0/npu2 had completed and
npu1/npu3 were finishing. All four CQ heads reached their 1,426-command
tails at 04:55 UTC. The server then opened `/v1/models` with HTTP 200.
`furiosa-smi ps` reported PID 714 using PE 0-7 on all four cards; the
full [ready log](evidence/gpt-e3-own-token-executor-20260925/serve-at-ready.log)
also records `--no-enable-jit-compilation` and the published FXB path.

The 80-ID France request was measured as three alternating gateway and
own-driver pairs after one warmup at each endpoint. Both services used
the same resident four-card NPU graph. The [64-token-cap series](evidence/gpt-e3-own-token-executor-20260925/measured-64/comparison.json)
generated twelve guest-visible token IDs plus one service stop ID; the
[one-token-cap series](evidence/gpt-e3-own-token-executor-20260925/measured-1/comparison.json)
generated one ID. Each of the three paired runs had matching generated
IDs after terminal stop-ID removal. The guest Chat response for the
64-token cap contained `Paris`.

| Cap | Own-driver direct times | Own median | Gateway median | Gateway overhead |
| --- | --- | ---: | ---: | ---: |
| 64 | 416.128, 424.976, 421.250 ms | 421.250 ms | 428.635 ms | 1.75% |
| 1 | 96.705, 97.114, 96.077 ms | 96.705 ms | 98.140 ms | 1.48% |

The recorded [server metrics](evidence/gpt-e3-own-token-executor-20260925/metrics-after.txt)
advanced from zero to 16 successful requests, 1,280 prompt tokens,
and 112 service-generated tokens across warmups and paired runs.
The prefix cache recorded 1,185 hits across 1,265 queries. The
[serial-log delta](evidence/gpt-e3-own-token-executor-20260925/serve-paired-delta.log)
contains 16 HTTP 200 completion responses and 4,928 PE io_uring
submissions, exactly 1,232 on each card. The guest IRQ counters stayed
at zero while the kernel driver polled its completion rings. The source
[cURL files](evidence/gpt-e3-own-token-executor-20260925/measured-64/driver-curl.csv)
and [one-token files](evidence/gpt-e3-own-token-executor-20260925/measured-1/driver-curl.csv)
retain every direct response, timing, and request body.

The own-driver service also accepted the staged
[GPT chat request](evidence/gpt-e3-own-token-executor-20260925/chat-request.json)
at `/v1/chat/completions`. Its [SSE response](evidence/gpt-e3-own-token-executor-20260925/chat-response.sse)
returned HTTP 200 in 7.099349 seconds, included the integer list from
1 through 81 under the 256-token cap, and reported 89 prompt tokens,
256 completion tokens, and `finish_reason=length`. The parsed
[chat result](evidence/gpt-e3-own-token-executor-20260925/chat-result.json)
records the complete emitted text and cURL timing.

### Exact 84-ID Harmony Chat comparison

The official Chat template inserts an empty developer turn before the
France user turn. That turn adds four IDs to the original gateway's
80-ID record. The revised AOT guest emits the same 84-ID prompt as the
own-driver Chat endpoint. The
[final 64-cap report](evidence/gpt-e3-own-token-executor-20260925/chat-chat-final-64/comparison.json)
and [final one-cap report](evidence/gpt-e3-own-token-executor-20260925/chat-chat-final-1/comparison.json)
show three alternating pairs each, after one warmup per endpoint.
Every pair matched all 84 prompt IDs, every generated ID after terminal
stop removal, and the response content. The 64-cap response contained
`Paris` with finish reason `stop`; the one-cap response carried the
same first Harmony token with finish reason `length`.

| Cap | Own-driver Chat times | Own median | AOT gateway median | Paired identity |
| --- | --- | ---: | ---: | --- |
| 64 | 495.978, 486.374, 490.359 ms | 490.359 ms | 477.798 ms | 3/3 prompt, IDs, content |
| 1 | 97.697, 102.607, 107.118 ms | 102.607 ms | 98.997 ms | 3/3 prompt, IDs, content |

The [final service-log window](evidence/gpt-e3-own-token-executor-20260925/serve-final-paired-delta.log)
covers the sixteen own-service requests in those two series. It
records eight raw completions, eight Chat completions, and 1,408 PE
io_uring command entries on each of the four cards, 5,632 in total.
The [post-run metrics](evidence/gpt-e3-own-token-executor-20260925/metrics-after-final-chat.txt)
report 51 successful service requests across the full resident-server
session; the earlier paired snapshot recorded 16. The complete
[post-run serial log](evidence/gpt-e3-own-token-executor-20260925/serve-after-final-chat.log)
preserves the model process and card activity. The guest PCI interrupt
counters stayed at zero through the polling execution path.
