# RNGD driver transfer

This document specifies the DMA and interrupt path an independent RNGD driver
carries: the eight PLDA channels and the registers that drive them, the
thirty-two-byte descriptor field by field, the submission and completion
protocol, the thirty-two-vector MSI-X table, and every refusal the path
answers.

The implementation of this specification is
`examples/furiosa-npu-driver-rngd/guest/src/transfer.rs`, the freestanding
half built for `x86_64-unknown-none`, and
`examples/furiosa-npu-driver-rngd/guest/src/kmod/transfer.rs`, the
Rust-for-Linux half that calls it. The contract itself is restated from
`contrib/polytime-machine-npu/src/arch/furiosa/rngd/pcie.rs` and
`contrib/polytime-machine-npu/src/arch/furiosa/rngd/pcie_mapping.rs`, whose
header states they are derived from the RNGD 2026.3.1 driver source. Those two
files are `std` sources of a crate a kernel module cannot link, so the driver
restates the contract rather than depending on it, and every constant below
names the line it restates.

## 1. Evidence classes

Every statement carries one mark.

| Mark | Meaning |
| --- | --- |
| O | Observed. A recorded fact of the pinned RNGD 2026.3.1 contract in this tree, always with its file and line. |
| D | Derived. A conclusion that follows from observed facts, with the inference named. |
| U | Unknown. Nothing in this tree establishes it. |

A reference of the form `pcie.rs:601` names a line of
`contrib/polytime-machine-npu/src/arch/furiosa/rngd/pcie.rs`, and one of the
form `pcie_mapping.rs:201` names a line of the file beside it.

## 2. The channel map

### 2.1 The block geometry

| Fact | Value | Mark | Source |
| --- | --- | --- | --- |
| BAR0 offset of the PLDA bridge | `0x4000_0000` | O | `pcie.rs:7` |
| BAR0 offset of the RNGD MSI-X block | `0x4002_0000` | O | `pcie.rs:10` |
| Physical DMA channels one function owns | 8 | O | `pcie.rs:12` |
| Byte stride between two channel blocks | `0x40` | O | `pcie.rs:18` |
| Address bits the coherent DMA mask supplies | 47 | O | `pcie.rs:21` |
| Bytes one packed descriptor occupies | 32 | O | `pcie.rs:23` |
| Byte alignment a descriptor-list address starts | 32 | O | `pcie.rs:25` |
| Bytes one descriptor moves at its widest | 16 MiB | O | `pcie.rs:28` |
| Bytes the channel length register accepts | 4 GiB | O | `pcie.rs:31` |
| Bridge product identity | `0x511` | O | `pcie.rs:34` |
| Host status and mask bits the channels own | `0x0000_ffff` | O | `pcie.rs:37` |

The MSI-X block is a namespace of its own and not part of the PLDA bridge
(`pcie.rs:8-10`).

### 2.2 The register offsets this driver programs

Every offset below is a BAR0 offset, computed as the bridge base plus the
register's own offset plus the channel index times the stride. That formula is
`pcie.rs:178-179`; the register numbers of the eight the start plan publishes
are `pcie.rs:601`, in exactly that order.

| Register | Offset in the DMA block | Channel 0 | Channel 7 | Mark | Source |
| --- | --- | --- | --- | --- | --- |
| Source parameters | `0x400` | `0x4000_0400` | `0x4000_05c0` | O | `pcie.rs:601` |
| Destination parameters | `0x404` | `0x4000_0404` | `0x4000_05c4` | O | `pcie.rs:601` |
| Source address, low half | `0x408` | `0x4000_0408` | `0x4000_05c8` | O | `pcie.rs:601` |
| Source address, high half | `0x40c` | `0x4000_040c` | `0x4000_05cc` | O | `pcie.rs:601` |
| Destination address, low half | `0x410` | `0x4000_0410` | `0x4000_05d0` | O | `pcie.rs:601` |
| Destination address, high half | `0x414` | `0x4000_0414` | `0x4000_05d4` | O | `pcie.rs:601` |
| Length | `0x418` | `0x4000_0418` | `0x4000_05d8` | O | `pcie.rs:601` |
| Control, whose bit zero is `START` | `0x41c` | `0x4000_041c` | `0x4000_05dc` | O | `pcie_mapping.rs:201`, `pcie_mapping.rs:237` |
| Status | `0x420` | `0x4000_0420` | `0x4000_05e0` | O | `pcie_mapping.rs:218` |
| Processed length | `0x424` | `0x4000_0424` | `0x4000_05e4` | O | `pcie_mapping.rs:250` |

The admitted register range is `0x400` through `0x428` inclusive, in steps of
four (`pcie.rs:173`). The word at `0x428` is inside that range and carries no
name in this tree (U); this driver programs no register there.

The physical function subtracts no displacement from a DMA register offset and
adds none to an interrupt register offset; a virtual function subtracts `0x400`
from the first and adds `0x3000` to the second (`pcie.rs:156-169`). This driver
serves the physical function alone, so every offset above and below is the
physical function's.

### 2.3 The interrupt registers

| Register | BAR0 offset | Mark | Source |
| --- | --- | --- | --- |
| Bridge version | `0x4000_0000` | O | `pcie.rs:183-185` |
| PCIe link status | `0x4000_0018` | O | `pcie.rs:188-190` |
| Local interrupt mask | `0x4000_0180` | O | `pcie.rs:211-213` |
| Local interrupt status | `0x4000_0184` | O | `pcie.rs:205-207` |
| Host interrupt mask | `0x4000_0188` | O | `pcie.rs:198-200` |
| Host interrupt status | `0x4000_018c` | O | `pcie.rs:193-195` |
| MSI target address | `0x4000_0190` | O | `pcie.rs:216-218` |
| MSI interrupt status | `0x4000_0194` | O | `pcie.rs:221-223` |
| Power-management status | `0x4000_019c` | O | `pcie.rs:226-228` |
| MSI-X source status | `0x4002_2000` | O | `pcie.rs:728` |
| MSI-X source write-one-to-clear | `0x4002_2010` | O | `pcie.rs:730` |

This driver reads the bridge version, reads and writes the host interrupt
status and mask, writes the local interrupt mask, and reads and writes the
MSI-X source words. It programs the MSI target address through the kernel's own
MSI-X allocation and never writes that register itself.

### 2.4 Recognizing the bridge

The bridge version word carries the revision in bits 0-11, the product identity
in bits 12-23 and the DMA engine count in bits 24-27 (`pcie.rs:696-700`). A
function whose product identity is not `0x511` is refused before any channel is
programmed (`pcie.rs:703`).

## 3. The descriptor, field by field

A descriptor occupies thirty-two bytes, little-endian, packed as
`pcie.rs:127-137` packs it. The host fills the descriptor with zeroes and
writes from byte four on (`pcie.rs:133-134`), which is what leaves the status
word zero.

| Bytes | Field | Position | Mark | Source |
| --- | --- | --- | --- | --- |
| 0-3 | Status word the controller writes back | Whole word | O | `pcie.rs:133-134` |
| 4-7 | Status write-back request | Control bit 0 | O | `pcie.rs:89-90`, `pcie.rs:127` |
| 4-7 | Descriptor type | Control bits 1-3 | O | `pcie.rs:91-92`, `pcie.rs:128` |
| 4-7 | Interrupt condition | Control bits 4-7 | O | `pcie.rs:93-94`, `pcie.rs:129` |
| 4-7 | Bytes this descriptor moves | Control bits 8-31 | O | `pcie.rs:95-96`, `pcie.rs:130` |
| 8-15 | Stop condition | Link bits 0-3 | O | `pcie.rs:97-98`, `pcie.rs:132` |
| 8-15 | Next-descriptor readiness | Link bit 4 | O | `pcie.rs:99-100`, `pcie.rs:131` |
| 8-15 | Address of the next descriptor | Link bits 5-63 | O | `pcie.rs:101-102`, `pcie.rs:131` |
| 16-23 | Address this descriptor reads | Whole word | O | `pcie.rs:103-104`, `pcie.rs:136` |
| 24-31 | Address this descriptor writes | Whole word | O | `pcie.rs:105-106`, `pcie.rs:137` |

### 3.1 The length encoding

The length field is twenty-four bits and the zero encoding denotes exactly
16 MiB, which is the extent the 24-bit page-size field with `PLDA_PAGE_SHIFT`
of 24 carries (`pcie.rs:26-28`, `pcie.rs:126`). A descriptor of zero bytes is
therefore refused while a descriptor of exactly 16 MiB is admitted and packs a
zero length field.

### 3.2 The two condition nibbles

The stop condition and the interrupt condition each hold four bits. The channel
control word carries the same two nibbles at bits 4-7 and 8-11, and names their
bit meanings (`pcie.rs:424-435`):

| Nibble bit | Value | Meaning in the stop nibble | Meaning in the interrupt nibble |
| --- | --- | --- | --- |
| 0 | 1 | U | Interrupt at end (`pcie.rs:430-431`) |
| 1 | 2 | Stop at length (`pcie.rs:424-425`) | Interrupt on error (`pcie.rs:432-433`) |
| 2 | 4 | Enable end of packet (`pcie.rs:426-427`) | Interrupt at end of packet (`pcie.rs:434-435`) |
| 3 | 8 | Stop at error (`pcie.rs:428-429`) | U |

That the descriptor's own two nibbles share this vocabulary with the channel
control word is D, from the two fields holding the same width in the same
roles. The bit-zero meaning of the stop nibble and the bit-three meaning of the
interrupt nibble are U in both places.

### 3.3 The policy this driver writes

| Field | Last descriptor of a chain | Earlier descriptor | Mark |
| --- | --- | --- | --- |
| Status write-back request | Set | Set | D |
| Descriptor type | 0 | 0 | D |
| Interrupt condition | Interrupt at end and on error, `0b0011` | Interrupt on error, `0b0010` | D |
| Stop condition | Stop at length and at error, `0b1010` | Stop at error, `0b1000` | D |
| Next-descriptor readiness | Clear | Set | D |
| Next address | 0 | The next slot's bus address | D |

The last descriptor's policy is the channel control word's own policy, which
stops at length and at error and interrupts at end and on error
(`pcie.rs:456-458`). An earlier descriptor drops the length stop so it does not
end the chain, and drops the end interrupt so a completed middle descriptor
does not raise one; it keeps the error stop and the error interrupt so a fault
in the middle of a chain reaches the handler at once.

The status write-back stands on every descriptor, which is what makes the
in-memory completion observation of section 5.2 available. The descriptor type
is zero because the record establishes the field and its three-bit width and
names no type vocabulary (U).

A worked example. A transfer to the device of `0x100` bytes, reading host
address `0x1000`, writing device address `0x2000`, ending its chain, packs:

| Bytes | Value | Why |
| --- | --- | --- |
| 0-3 | `0x0000_0000` | The host leaves the write-back word zero |
| 4-7 | `0x0001_0031` | Write-back requested, type 0, interrupt `0b0011`, length `0x100` |
| 8-15 | `0x0000_0000_0000_000a` | Stop `0b1010`, not ready, no successor |
| 16-23 | `0x0000_0000_0000_1000` | The host address, because the device is written |
| 24-31 | `0x0000_0000_0000_2000` | The device address |

### 3.4 The host side and the device side

The descriptor holds a source and a destination, so a complete descriptor needs
both the host bus address and the device address. A transfer to the device
reads the host and writes the device; a transfer from the device reverses them.

A caller that knows only the device side writes a host address of zero and
fills it in later. The host side stands at bytes 16-23 for a transfer to the
device and at bytes 24-31 for a transfer from it, which is the byte range
`attach` writes and `submittable` reads. A descriptor whose host side is still
zero is refused rather than published to a channel, because it would otherwise
move bytes to or from bus address zero.

## 4. The submission protocol

### 4.1 The mode

`npu_pdma_start_request` selects combined scatter/gather, type three, in which
one descriptor list serves both sides (`pcie.rs:497-499`, `pcie.rs:509`,
`pcie.rs:572`). Both address register pairs therefore hold the same
descriptor-list address, and both sides read their own field out of each
descriptor.

### 4.2 The eight ordered writes

The plan publishes eight registers in the order `pcie.rs:601` establishes, with
the control word last because its bit zero is `START`.

| Step | Register | Value for a transfer to the device | Value for a transfer from the device |
| --- | --- | --- | --- |
| 0 | Source parameters | `0x0000_0000` | `0x0000_0004` |
| 1 | Destination parameters | `0x0000_0004` | `0x0000_0000` |
| 2 | Source address, low half | The list's low half | The list's low half |
| 3 | Source address, high half | The list's high half | The list's high half |
| 4 | Destination address, low half | The list's low half | The list's low half |
| 5 | Destination address, high half | The list's high half | The list's high half |
| 6 | Length | The chain's total bytes | The chain's total bytes |
| 7 | Control | `0x0300_23a9` | `0x0300_23a9` |

The parameter words carry the interface identifier in bits 0-3
(`pcie.rs:353-354`, `pcie.rs:374`). Host memory reaches the PCIe interface,
whose identifier is zero (`pcie.rs:302`), and device memory reaches AXI4 master
zero, whose identifier is four (`pcie.rs:304`); the flow selects which side is
which (`pcie.rs:255-269`). Every other field of the parameter word stays zero:
the TLP type is memory (`pcie.rs:321`), no translation request stands, the
attributes and the traffic class are zero, and no ECRC forwarding is asked for.

The address halves are named rather than shifted: the driver takes the low and
high halves of the bus address through wasm-direct-core's `SplitPrimitive`,
which declares `u64` as two `u32` halves.

### 4.3 The control word

`0x0300_23a9` is the sum of the fields the record names, and nothing else:

| Bit | Value | Field | Source |
| --- | --- | --- | --- |
| 0 | `0x0000_0001` | `START` | `pcie.rs:420-421`, `pcie.rs:467` |
| 3 | `0x0000_0008` | Scatter/gather enable | `pcie.rs:444-445`, `pcie.rs:481` |
| 5 | `0x0000_0020` | Stop at length | `pcie.rs:424-425`, `pcie.rs:469` |
| 7 | `0x0000_0080` | Stop at error | `pcie.rs:428-429`, `pcie.rs:471` |
| 8 | `0x0000_0100` | Interrupt at end | `pcie.rs:430-431`, `pcie.rs:472` |
| 9 | `0x0000_0200` | Interrupt on error | `pcie.rs:432-433`, `pcie.rs:473` |
| 13 | `0x0000_2000` | Route interrupts to the host interface | `pcie.rs:439-441`, `pcie.rs:476` |
| 24-25 | `0x0300_0000` | Scatter/gather type three, combined | `pcie.rs:497-499`, `pcie.rs:481` |
| 26-28 | 0 | First descriptor interface, PCIe | `pcie.rs:446-447`, `pcie.rs:478` |
| 29-31 | 0 | Second descriptor interface, PCIe | `pcie.rs:448-449`, `pcie.rs:479` |

Every reserved bit stays zero. The driver asserts this equality at compile
time, so a change to any named field that did not change the word is a build
error.

### 4.4 The order of publication

The bridge carries no doorbell of its own: publishing the control word with
`START` set is the doorbell. The order is fixed
(`pcie_mapping.rs:197-211`):

1. Resolve the whole plan, so a refusal publishes no register at all.
2. Read the control register and refuse a channel whose `START` bit stands.
3. Publish steps 0 through 6.
4. Place a barrier, so every parameter write stands before the start bit
   reaches the controller.
5. Publish step 7.
6. Read the control register again, which drains the posted PCIe writes.

## 5. The completion protocol

A completion is observed two ways, and a driver may use either or both.

### 5.1 From the channel status register

The status register at `0x420` decodes as `pcie.rs:615-641` declares:

| Bit or field | Meaning | Source |
| --- | --- | --- |
| 0 | The transfer reached the requested length | `pcie.rs:617` |
| 1 | An end-of-packet observation | `pcie.rs:619` |
| 2 | The descriptor chain reached its end | `pcie.rs:621` |
| 3 | The controller's own error flag | `pcie.rs:632` |
| 4 | The transfer moved beyond the requested length | `pcie.rs:634` |
| 6 | A stop request ended the transfer | `pcie.rs:623` |
| 7 | The chain ended while its stop condition stays open | `pcie.rs:636` |
| 8-11 | Source error code | `pcie.rs:625` |
| 16-23 | Destination error code | `pcie.rs:627` |
| 24-29 | Descriptor error code | `pcie.rs:629` |

A word carrying any of bits 3, 4 or 7 or any of the three error codes is an
error (`pcie.rs:639`). A word carrying bit 0 or bit 2 and no error is a
completion. A word carrying neither is a transfer still running, and the driver
answers a finished count of zero rather than waiting.

The processed-length register at `0x424` snapshots the bytes the controller has
moved. That count alone supplies no completion and no interrupt
acknowledgement (`pcie_mapping.rs:246-247`), so this driver reads it for
progress and never for completion.

### 5.2 From the descriptor write-back

Every descriptor this driver writes requests a status write-back, so the
controller owns bytes 0-3 of each slot once the transfer starts. The host left
those bytes zero, so a nonzero word there is the controller's own report that
the descriptor finished. The driver reads that word volatile, because the
writer is the device and no compiler-visible store stands between the two.

This is what lets an interrupt handler drain exactly the descriptors that
finished, in order, without reading a register per descriptor.

The bit layout inside that write-back word is U. This driver treats it as a
presence flag and decodes none of it.

### 5.3 The ring

The descriptor ring is wasm-direct-core's submission and completion queue, over
the DMA-coherent region the kernel half allocates:

| Concern | Where it is served |
| --- | --- |
| Tail index, mask and advance | `wasm_direct_core::ring::SubmissionQueueRef` and `SubmissionQueueTxRef` |
| Slot write and tail advance in one step | `wasm_direct_core::ring::SubmissionQueueTxExt::sq_push` |
| Slot storage over a raw DMA pointer | `wasm_direct_core::buf::ChunkedBufMut for *mut MaybeUninit<T>` |
| Head index, mask and advance | `wasm_direct_core::ring::CompletionQueueRef` and `CompletionQueueRxRef` |
| Readiness of one slot | `wasm_direct_core::ring::CompletionQueueRx::cq_ready`, which this driver implements as the volatile read of section 5.2 |
| Draining the ready slots | `wasm_direct_core::ring::CompletionQueueRxExt::cq_next` with `try_poll` |
| Page arithmetic behind the ring's capacity | `wasm_direct_core::page`, through the driver crate's root |

The asynchronous half of that module is not reached. `CompletionQueueRxNext`
also carries a `poll`, a `Future` and a `Stream`, and all three need a
`core::task::Context`; `poll` busy-polls by waking the context's own waker. A
kernel interrupt handler has no executor and no waker — the driver's build
resolves wasm-direct-core's runtime imports to inert definitions — so the
driver uses `try_poll`, which is a plain function over `cq_ready` and
`advance_head` and needs no context at all.

The ring's capacity is a power of two, because the mask the queue traits apply
is the capacity less one. Its ceiling is one page of descriptors, which is
wasm-direct-core's page size for the target divided by thirty-two.

The drain is bounded by the outstanding count, so a slot the ring never
submitted is never consumed, and it stops at the first slot the controller has
not written back.

### 5.4 The deadline

This driver holds no reverse-engineered PDMA deadline. The vendor's management
surface names `pe_ipc_timeout_ms` for the processing-element IPC path alone,
and no recorded attribute carries a PDMA timeout (U). The caller therefore owns
the limit: the driver answers a finished count of zero for as long as the
transfer runs, and refuses with a timeout only once the caller's own attempt
count reaches the caller's own limit. A limit of zero waits without one.

## 6. The vector table

### 6.1 What the record establishes

| Fact | Value | Mark | Source |
| --- | --- | --- | --- |
| MSI-X vectors the driver requests at most | 32 | O | `pcie.rs:40` |
| First vector the local interrupt sources occupy | 24 | O | `pcie.rs:43` |
| Local interrupt vectors | 8 | O | `pcie.rs:45` |
| Processing-element sources, at MSI-X status bits 0-7 | 8 | O | `pcie.rs:48`, `pcie.rs:740` |
| Management doorbells, at MSI-X status bits 8-23 | 16 | O | `pcie.rs:51`, `pcie.rs:742` |
| DMA channels | 8 | O | `pcie.rs:12` |
| Host interrupt mask after setup | 0 | O | `pcie.rs:54` |

### 6.2 The partition

| Vectors | Source | Count | Mark |
| --- | --- | --- | --- |
| 0-7 | Processing elements 0-7 | 8 | D |
| 8-23 | Management doorbells 0-15 | 16 | D |
| 24-31 | PLDA DMA channels 0-7 | 8 | D |

The placement is D and rests on arithmetic that is exact in both directions:
eight processing elements plus sixteen management doorbells is twenty-four,
which is exactly the first local vector; twenty-four plus the eight local
vectors is thirty-two, which is exactly the vector count; and the local block's
eight vectors is exactly the channel count. The source lines record every
block's size and every status bit position and record no vector number, so the
sizes are O and the placement is D. The driver asserts the three equalities at
compile time.

The channels' own interrupts are routed to the host interface by the control
word's bit 13 (`pcie.rs:476`), so they are observed in the PLDA host interrupt
status word rather than in the MSI-X source word.

### 6.3 What each vector acknowledges

| Vector | Register written | Mask | Source |
| --- | --- | --- | --- |
| 0-7, a processing element *e* | MSI-X source clear, `0x4002_2010` | `1 << e` | `pcie.rs:766-767`, `pcie.rs:730` |
| 8-23, a management doorbell *d* | MSI-X source clear, `0x4002_2010` | `1 << (8 + d)` | `pcie.rs:755-756`, `pcie.rs:730` |
| 24-31, a DMA channel *c* | Host interrupt status, `0x4000_018c` | `(1 << c) \| (1 << (c + 8))` | `pcie.rs:648-649` |

A channel owns two bits of the host word, its end bit at the channel index and
its error bit eight above it. The acknowledgement is a write-one-to-clear of
exactly the bits the source owns, intersected with the bits the driver actually
observed, so an acknowledgement never clears a source another reader has not
yet seen.

### 6.4 A vector with no contract

The widest bit any acknowledgement above reaches is bit 23. Bits 24-31 of the
MSI-X source word read zero on a bridge that obeys the declared layout
(`pcie.rs:743-745`), so a nonzero value there names a source the reverse
engineering never reached.

The driver's behaviour is fixed and is two things at once:

- A vector index at or above thirty-two is refused with `-ENXIO`, named
  `msi-x source has no driver contract`. No mask and no offset is produced for
  it, so nothing is written on its behalf.
- A standing bit in the reserved field of the MSI-X source word is reported and
  left standing. Clearing a bit whose meaning is unknown would acknowledge an
  event no handler served, which the driver refuses to do. By construction no
  acknowledgement it produces can reach those bits.

### 6.5 The mask register

One channel's end and error interrupt-enable bits move while every other bit of
a fresh snapshot stands (`pcie.rs:774-785`). The read, the modify and the write
are one transaction that the caller serializes against every other writer of
that register; this driver produces the word and performs no locking of its
own.

## 7. Every refusal

Each refusal carries one errno, so a caller reads the condition rather than one
collapsed code, and one contract text, which a log line prints.

| Condition | Errno | Contract text | Raised by |
| --- | --- | --- | --- |
| A channel index at or above eight | `-EINVAL` | `pdma channel index outside the bridge` | The channel offset, a register offset, an admission, an idle check, a descriptor, a start plan, a completion and an interrupt mask |
| A vector index above the count its source carries | `-EINVAL` | `msi-x vector outside the requested block` | The vector lookup |
| A descriptor field wider than the bits its position holds | `-EINVAL` | `pdma descriptor field wider than its position` | The descriptor encoding, a start plan step above seven, and a ring capacity that is not a power of two |
| A transfer of zero bytes, or wider than one descriptor moves | `-EINVAL` | `pdma transfer length outside the descriptor` | The descriptor encoding, the start plan, an admission of no descriptors and an empty chain |
| An address that does not start a thirty-two byte boundary | `-EINVAL` | `pdma descriptor list is not 32-byte aligned` | The descriptor's next address, the start plan's list address, and a ring's slot pointer or bus address |
| A descriptor whose host side no caller has filled in | `-EINVAL` | `pdma descriptor carries no host address` | The submission admission of a packed descriptor, and an attachment of address zero |
| An address, or an address plus its extent, at or above 2^47 | `-EOVERFLOW` | `pdma address beyond forty-seven bits` | The descriptor encoding, the start plan, an attachment and a ring's extent |
| A descriptor buffer shorter than thirty-two bytes, or a ring with no free slot | `-ENOSPC` | `pdma descriptor buffer or ring holds no room` | The descriptor write, the admission of more descriptors than a ring holds, a slot index at or above the capacity, and a chain longer than the free slots |
| A null or misaligned pointer the caller supplied | `-EFAULT` | `pdma caller pointer is null or misaligned` | The ring construction and every kernel-boundary call taking a pointer |
| A channel whose `START` bit stands | `-EBUSY` | `pdma channel holds a running transfer` | The idle check, before the start plan publishes any register |
| A channel status word carrying an error flag | `-EIO` | `pdma channel status carries an error` | The completion |
| A channel that stopped before the transfer completed | `-ECANCELED` | `pdma channel stopped before completion` | The completion, on a status carrying the stop-request bit |
| A completion that did not arrive within the caller's limit | `-ETIMEDOUT` | `pdma completion did not arrive` | The deadline check of section 5.4 |
| An interrupt source this driver holds no contract for | `-ENXIO` | `msi-x source has no driver contract` | The vector decode, and through it the acknowledgement mask and offset |

No path in the transfer module ends in a panic. A refusal is a value at every
level: the freestanding half answers a refusal, the kernel boundary answers its
errno, and the kernel half prints the contract text that errno names.

Two refusals leave no partial state behind. A start plan resolves every one of
its eight writes before publishing the first, so a refused plan publishes
nothing. A chain resolves every one of its descriptors before writing the first
slot, so a refused chain is admitted whole or not at all and the ring's tail
stands where it stood.

## 8. What is unknown

| Subject | Why it is unknown |
| --- | --- |
| The word at DMA block offset `0x428` | It stands inside the admitted register range (`pcie.rs:173`) and carries no name in this tree |
| The bit layout of the descriptor write-back status word | Bytes 0-3 are named as the status the controller writes; no field inside them is recorded |
| The descriptor type vocabulary | `pcie.rs:91-92` names the field and its three-bit width and no value |
| Bit zero of the stop nibble and bit three of the interrupt nibble | `pcie.rs:424-435` names the other three bits of each |
| The PDMA completion deadline | No recorded attribute carries one; `pe_ipc_timeout_ms` governs the processing-element IPC path instead |
| Which MSI-X vector number each source block actually occupies | The record carries every block's size and every status bit position and no vector number; section 6.2 derives the placement |
| The meaning of MSI-X source status bits 24-31 | `pcie.rs:743-745` declares them reserved and reading zero |
| The remote channel family and the address-translation flow | `PeerToDevice` and `DeviceToPeer` with their translated variants (`pcie.rs:240-248`) select TLP type five; this driver serves the host and device flows alone |
| The virtual-function DMA and interrupt blocks | `pcie.rs:156-169` records both displacements; this driver serves the physical function alone |

## 9. The level this specification stands at

The implementation compiles for both halves. `cargo` builds the freestanding
half for `x86_64-unknown-none`, `ld -r` folds it with no undefined symbol, and
Ubuntu's `rustc 1.91.1` builds the Rust-for-Linux half against the
7.0.0-30-generic module tree into a module `modinfo` reads.

No function of this specification is claimed to load or to work until a guest
run records it. The functions whose contract is arithmetic or a memory protocol
— the channel map, the register offsets, the descriptor encoding, the start
plan values, the vector table, the acknowledgement masks, the status decode and
the ring — can each be checked inside a guest with no device present, and the
kernel half prints one marker per function that passes. The functions whose
contract needs a mapped RNGD function — the BAR mapping, the MSI-X allocation,
the interrupt handler and the register publication — cannot be checked until a
device model presents vendor `0x1ed2` device `0x0001`, and they print no
marker.

The freestanding half is built for `x86_64-unknown-none`, which carries no
return thunks, so `objtool` reports a naked return in every folded symbol
against a `MITIGATION_RETHUNK` kernel. The module links and loads, and it stays
a speculation hazard until the freestanding half becomes a `-Zbuild-std` build
carrying `-Zretpoline` and `-Zretpoline-external-thunk` through `core`,
`compiler_builtins` and every dependency. This is a standing defect of the
build and not of this specification.
