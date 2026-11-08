# RNGD driver interface: PE groups and peer DMA

The own module's PE and peer paths follow the installed Furiosa RNGD
2026.3.1 source (`/usr/src/furiosa-driver-rngd-2026.3.1/src` on the NPU
node). Sources: `examples/furiosa-npu-driver-rngd/guest/src/kmod/{pe,node,peer,peer_pdma,p2pmem}.rs`.
Management commands and firmware upload are in
[DRIVER_INTERFACE](DRIVER_INTERFACE.md); channel transfers are in
[DRIVER_CHANNELS](DRIVER_CHANNELS.md).

## PE group lifecycle

The vendor `npu_pdma_copy_pe_fw` records the uploaded firmware address and
size for every PE its bitmap selects. `npu_pe_ncdev_open` allocates a
coherent host completion queue, sends management ID 1 to register its IOVA,
starts PE IPC handling, sends ID 102 with the PE bitmap, virtual NPU ID,
firmware size and address, and initializes the PE submission queue. Release
sends ID 103, tears down IPC and the host CQ, and clears the PE firmware and
ATU state. These steps carry official model serving.

`pe.rs` records the firmware size and PE-visible address when the upload
completes. For PFs the PE address is the controller PDMA destination plus
`0x10000000`. Each PE open allocates a coherent 4 KiB host CQ, registers its
IOVA with ID 1, starts the worker, starts the group with ID 102 and reads its
BAR2 SQ indices. A firmware `-16` from ID 102 triggers one ID 103 and one
ID 102 retry, the recovery sequence of a VFIO function whose PE group
another owner left started. PE release joins the worker, sends ID 103 and
frees the CQ. A command with an uncertain completion keeps the CQ pages
reserved and holds the PE closed to further starts until a confirmed reset.
Firmware uploads and PE open and release share a per-function lock, and an
upload clears the metadata of every PE whose image aliased the target range.

`peer.rs::program_atu` holds that PE lock and requires an empty intersection
between the requested PE mask and the open PEs. Vendor
`npu_mgmt_ncdev.c:214-228,258-297` sends the selected `pe_ids` in ID 0 and
updates the selected `pe_data` records after completion. The official
four-card SDK opens PE0-3 and then sets the disjoint PE4-7 ATU, so the gate
serializes the ID 0 exchange and checks the selected mask alone. It submits
ID 0 once and, for status `-16`, sends ID 103 once and retries ID 0 once. A
failed recovery marks the local peer state uncertain. The module publishes a
`pe4-7` node with mask `0xf0` beside the vendor's 32 element nodes; the
official GPT-OSS-120B serve selects `pe0-3` and `pe4-7` on each of four
cards.

## PE IPC queues

| Item          | Location and encoding                                                           |
| ------------- | ------------------------------------------------------------------------------- |
| queue ID      | `8 * npu_vid + pe_vid`; the peer group's virtual ID moves SQ and doorbells      |
| SQ            | BAR2 PE segment + `0x400000 + queue * 1024`, 127 eight-byte entries             |
| SQ tail, head | segment + `0x800800 + queue * 4`, `0x800900 + queue * 4`                        |
| host CQ       | tail u32 at byte 0, head u32 at byte 4, 255 eight-byte entries from byte 8      |
| header        | request ID bits 0–31, payload count bits 48–55, opcode bits 56–63               |
| opcode 0      | `write_iter` request; reply is one signed 64-bit status                         |
| opcode 1      | `io_uring_cmd` request with a 16-byte `npu_pe_ipc_desc`; reply up to 2032 bytes |
| opcode `0x80` | PE-issued DMA: three words `(source, destination, size)`, signed status reply   |

`node.rs::node_uring_cmd` takes PE requests in the submitter's context,
nonblocking entries included: it copies the request bytes, and
`pe.rs::enqueue` records a pending entry (ID, command, user buffer, capacity,
deadline), writes the words and then the SQ tail, and returns
`-EIOCBQUEUED`, so one PE group admits further requests while firmware runs
the queued ones. `NPU_PE_GET_CAPS` answers bit 1 (`NPU_PE_CAPS_URING_CMD`).
The vendor `npu_pe_ncdev.c:641-745` and `pe_ipc.c:234-249,324-345,400-432`
follow the same shape: the PE completion queue supplies the reply, and
task-context completion copies the reply bytes before posting the CQE.

The worker routes opcode 0 and 1 replies to their pending entries. A user
reply runs `__io_uring_cmd_do_in_task`; the callback copies the CQ words to
the user buffer and calls `__io_uring_cmd_done` with the deferred-completion
flag. For opcode `0x80` the worker reads the three words, runs the transfer
across its polls and posts the signed status under the same IPC ID.
Capacity overflow answers `-90`, a user copy fault `-14`, an expired pending
entry `-110`.

## PE worker pacing

The vendor `pe_ipc_handler` starts its outstanding count at one when the PE
opens, so it reads the coherent CQ for the whole open lifetime: an empty
read runs the PE PDMA task poll and sleeps 1–5 µs while that task table is
empty, and loops at once while a PE DMA task waits on a channel. The own
worker (`pe.rs::poll_pe_tasks`) paces the same way.

| CQ and task state                          | Worker step                       |
| ------------------------------------------ | --------------------------------- |
| CQ entries or PE DMA tasks present         | process under the IPC lock, yield |
| empty, PE DMA task waiting on a channel    | yield and poll again              |
| empty, SQ ready or requests outstanding    | `usleep_range_state(1, 5)`        |
| empty, SQ before readiness                 | `usleep_range_state(20, 50)`      |
| one millisecond since the last expiry scan | scan pending deadlines            |

The module parameter `pe_idle` picks the idle policy. `pe_idle=0` (the
default) is the table above. `pe_idle=1` polls every 1–5 µs only while
requests stand outstanding, rests 20–50 µs per empty read otherwise, and the
submitter wakes the resting worker right after it rings the SQ doorbell. The
runner passes it to the own arm as `--own-parameter pe_idle=1`.

The per-function and per-PE locks spin `LOCK_SPINS` polls and then sleep
20–50 µs between attempts, under a 60-second monotonic deadline. A holder's
section is a few register writes or one CQ pass.

## Peer group and remote DMA

`NPU_DMAR_SET_GROUP` is `_IOWR('N', 5, struct npu_dmar_group_desc)`: an
8-byte packed header and up to seven 24-byte remote descriptors. The C UAPI
uses a flexible tail, so `_IOWR` encodes eight bytes; the official 2026.3.0
model SDK encodes a 200-byte capacity (the header plus eight descriptor
slots, ioctl word `0xc0c84e05` on every `dmar` node). The module accepts
exactly these two encoded capacities and copies `remote_num` descriptors
after checking it is at most seven.

The SDK issues a second SET_GROUP on each card when its first PE group is
open. Vendor `npu_dmar_ncdev.c:260-270` reuses an existing `p2p_map2[vid]`
mapping and copies its BAR4 IOVA and size to the response. The own module
reuses an active group when ATS, the local file ID, the remote count and
every remote `(npu_id, file_id)` pair match, and returns the existing IOVAs
with firmware and DMA mappings as they stand; a changed group passes the PE
quiescence gate. On exact reuse a deferred UNSET is canceled while a dmar
file holds the group. `NPU_DMAR_UNSET_GROUP` is `_IO('N', 6)`.

The sorted `file_id` list sets each card's virtual ID. Each local card maps
each peer's BAR2 bytes `0..4 GiB` and BAR4 bytes `256 MiB..48 GiB` through
`dma_map_resource` with the vendor's contiguous DMA attribute, or takes the
BAR physical address in ATS mode. Management ID 5 receives the virtual ID,
group count, OATU mode and the two 64-bit DMA addresses. The returned
descriptors carry the mapped BAR4 IOVA and its 47.5 GiB extent.

The vendor divides sixteen remote map entries into ranges beginning at
`nnpu + ((16 - nnpu) / nnpu) * virtual_id`. A PE's opcode `0x80` destination
uses its high 4 GiB selector to choose one entry and its low 32 bits as the
offset in that mapped BAR4. The source rule (`pe_pdma.c:155-159`) is
`atu_base + source - 0xc000000000 - 512 MiB` while the PE ATU is active and
`source` verbatim otherwise; the 256 MiB BAR4 offset belongs to remote peer
mapping alone. The module checks the programmed ATU size, the local HBM
range, the mapped peer IOVA span and the 47-bit DMA limit before programming
PLDA. Peer maps stay pinned after an ambiguous ID 5 completion, keeping every
IOVA firmware holds. A group replacement runs with every PE closed, and the
last dmar file close releases a confirmed group after PE deinit.

## Peer memory provider

The vendor P2PMEM UAPI defines `_IOWR('N', 0, packed 32-byte info)` and
`_IOWR('N', 1, 16-byte BDF)` (`npu_p2pmem_uapi.h:23-36`). GET_INFO returns
the provider BDF, the BAR4 physical start plus 256 MiB and the pool size.
GET_DISTANCE resolves the supplied BDF, calls `pci_p2pdma_distance_many`,
drops its PCI reference and returns the signed distance as the ioctl result
(`npu_p2pmem_ncdev.c:66-109`). Provider setup registers BAR4 P2PDMA pages
and allocates `min(BAR4 length, 48 GiB) - 512 MiB` from a PF offset of
256 MiB (`npu_p2pmem_ncdev.c:240-268`); a provider failure stays local to
P2PMEM and management probing continues (`npu_mgmt.c:1039-1044`).

`p2pmem.rs` carries provider registration, allocation, GET_INFO,
GET_DISTANCE and shared mmap. An allocation failure answers `-ENOMEM`. The
vendor inserts provider `struct page` pointers with `vm_insert_page`
(`npu_p2pmem_ncdev.c:149-189,299-309`); on Linux 7.0 `vm_insert_page`
answers `-EINVAL` for a fresh P2PDMA page, whose reference count the
[Linux P2PDMA mmap path](https://github.com/torvalds/linux/blob/master/drivers/pci/p2pdma.c)
initializes at allocation. The own path maps the allocated BAR4 physical
frames with the uncached `remap_pfn_range` its BAR nodes use, which keeps
the pool's page ownership. Each function registers a 47.5 GiB provider, and
GET_DISTANCE with the provider's own BDF answers `0`.
