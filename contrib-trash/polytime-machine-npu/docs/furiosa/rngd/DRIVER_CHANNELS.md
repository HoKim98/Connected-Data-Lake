# RNGD driver interface: PLDA channels and memory export

The own module's channel, DMA-BUF and scatter paths follow the installed
Furiosa RNGD 2026.3.1 source (`/usr/src/furiosa-driver-rngd-2026.3.1/src` on
the NPU node). Sources: `examples/furiosa-npu-driver-rngd/guest/src/kmod/{node,transfer,bar_dmabuf.c,pdma_user.c}`
and the freestanding `guest/src/transfer.rs`. The SQE wire and CQE flags
are in [IO_URING_CMD](IO_URING_CMD.md); management commands are in
[DRIVER_INTERFACE](DRIVER_INTERFACE.md); PE queues are in
[DRIVER_PE_PEER](DRIVER_PE_PEER.md).

## Channel commands

| Node and `cmd_op` | Vendor source                       | Transfer                                         |
| ----------------- | ----------------------------------- | ------------------------------------------------ |
| local 0           | `npu_pdma_uring_cmd.c:629-679`      | scatter device to host                           |
| local 1           | same                                | scatter host to device                           |
| local 2           | same                                | HBM to HBM copy                                  |
| local 3, 4        | `npu_pdma_uring_cmd.c:285-445`      | HBM and an attached DMA-BUF, direction 0 and 1   |
| remote 0          | `npu_pdma_remote.c:499-543`         | peer IOVA through the DMAR N/5 mapping           |

A local scatter command carries a 16-byte header at SQE offset 48 that
addresses 24-byte `{source, destination, length}` descriptors; a successful
command completes its CQE with result zero.

The vendor runs local 0, 1 and 2 on io-wq: a nonblocking entry answers
`-EAGAIN`, and the io-wq worker pins the pages, maps the SG table, queues
the channel's work item and sleeps in `wait_for_completion_io`
(`npu_pdma.c:414-438,700-720`); the work item starts the channel, polls
STATUS and completes, and the io-wq worker unmaps and returns the result, so
io-wq posts the CQE. DMA-BUF 3 and 4 run inline when a channel lock is free
and queue their completion on the controller's work queue, which posts the
CQE through task work.

The own `node_uring_cmd` runs a nonblocking local 0 or 1 of at most
`INLINE_BYTES` (1 MiB) start to end on the submitting thread, the ring's
SQPOLL thread: it takes the node gate by `mutex_trylock` and a free channel
by `try_bridge`, pins and maps the pages, starts the chain, polls STATUS
for the few tens of microseconds the transfer takes, stops the channel,
releases everything and returns the result, and the core posts the CQE at
once. A held gate, a busy channel set, a larger transfer and every other
nonblocking channel entry answer `-EAGAIN`, and io-wq issues the command
again. The io-wq entry (`UNLOCKED|IOWQ`) and the IOPOLL entry both go to
`channel_dma_async`: it snapshots the descriptors, leases the first free
channel, pins user pages or maps the DMA-BUF, starts the SG chain and
returns `-EIOCBQUEUED`. io-wq then issues the ring's next command, which
leases the next free channel. A transfer of `STRIPE_BYTES` (16 MiB) or more
also takes the channels standing free at its admission, up to `STRIPES`
(4) in all, and splits its parts into contiguous runs of about equal bytes,
one chain per channel; the transfer completes when every run has, so one
large device-to-host read (the prefill logits of a long prompt) moves at the
summed rate of its channels. The module work item polls STATUS on the
`rngd-pdma` queue, whose unbound workers run at high priority as the
vendor's `npu_pdma_wq%d` and `npu_pdma_ctrl_wq` queues do
(`npu_pdma.c:1021,1038`). The work item stops the channel, releases the
chain, the user regions and the lease, and publishes the result:
`__io_uring_cmd_done` with the stored issue mask for an io-wq request, or
the PDU ready word (byte 28) for an IOPOLL request, which `uring_cmd_iopoll`
completes when the ring polls.

DMA-BUF 3 and 4 acquire the exported buffer, attach it to the RNGD PCI
function, map its SG table for the transfer direction, run the PLDA
request, then unmap, detach and release in reverse order. Linux 7.0 exposes
the attachment symbols in namespace `DMA_BUF`, and the module emits
`import_ns=DMA_BUF` in `.modinfo`. An uncertain PLDA stop keeps the mapped
DMA pages.

## File operations and remote ABI

The vendor `npu_pdma.c:747-851` publishes local `read_iter`, `write_iter`
and `llseek`, which the module carries through coherent chunks. Each file
offset is an HBM address in the usable 47.5 GiB range: 48 GiB HBM minus the
512 MiB reserved region; the PF BAR4 physical aperture begins 256 MiB into
the BAR (`npu_address_map.h:43-59`).

The remote ABI comes from the installed source as one set:
`include/npu_pdma_uapi.h:57` defines `_IOWR('R', 1, unsigned long)`;
`src/npu_pdma_remote.c:367-439` defines `write_iter` as peer IOVA to local
HBM, `read_iter` as local HBM to peer IOVA, and the ATS values 0 and 1;
`src/npu_pdma_pci.c:249-270` sets the translated TLP type on the PCIe side;
`src/plda_regs.h:152-205` places translated type 5 in bits 18:16. The module
carries the ioctl and both iterator directions, checks each remote IOVA
against an active DMAR BAR4 map and keeps the local HBM bound before PLDA
receives a descriptor.

## Channel ownership

The 32 channel control and status words sit at
`BAR0 + 0x4000041c + channel * 0x40`. The official TP32 loader submits
hundreds of concurrent local channel commands. The node holds one kernel
mutex per published character device: probe initializes `bindings::mutex`
through `mutex_init_generic` before `cdev` publication, `mutex_lock` parks
waiting workers, and the guard calls `mutex_unlock` after the request. The
device allocation stays on the retired list through module exit, which keeps
the mutex alive across PCI withdrawal.

The vendor's admin queue mutex and its per-channel `xfer_lock`s stand
apart, so a DMA request proceeds while a management command waits on
firmware. A transfer takes a reference on the function's published bridge
beside the management lock: the sequentially consistent reference count
rises before the bridge read, and removal withdraws the bridge before it
reads the count, so a transfer either reads the withdrawn bridge and leaves
or holds a reference removal joins. Requests serialize per physical PLDA
channel alone, so different channels progress together. STATUS `0x40` is
`stop_by_usr` (`plda_regs.h:395-418`) and records a STOP request.

DMA stays active after a PLDA START even when the final register read
fails. `copy_user`, `copy_remote_device`, `copy_local` and `copy_iter`
request STOP and wait for START to clear before releasing coherent data and
descriptors. An uncertain STOP keeps those allocations and returns `EIO`,
which holds DMA memory ownership. PCI removal withdraws the published bridge
and waits for every acquired and queued transfer reference before unmapping
BAR0; reactivation waits until every reference of the old bridge is gone.

## User-page scatter DMA

The vendor `src/npu_pdma.c` pins user pages, builds an SG table, maps it for
PCI DMA and links PLDA descriptors for local scatter opcodes 0 and 1.
`guest/src/transfer.rs` supplies the 32-byte descriptor packing and link
semantics. The module pins with `pin_user_pages_fast`, forms the SG table
with `sg_alloc_table_from_pages_segment` and maps it with
`dma_map_sgtable`, within the 47-bit PCI DMA address bound of the PLDA
interface. Each segment receives one freestanding `rngd_transfer_describe`
result; the coherent descriptor array carries next-bus-address links, and
the final descriptor requests end and error completion. Each descriptor
observes the controller's 24-bit length cap. The transfer keeps every page
mapped through hardware completion. A region of `REGION_REUSE_BYTES`
(4 MiB) or more pins long-term behind an mmu interval notifier, and a
completed transfer returns it to the function's `REGION_SLOTS` (32) kept
regions: the same process's next request over the same range, size and
direction takes it pinned and mapped and syncs it for the device, so a
buffer the serve reuses (the prefill logits) pins once. The pin itself
raises range events (a page a fork left shared unshares, a device write
breaks copy-on-write), and each page the pin answers is the page the range
maps once it returns, so a new region matches its range from there. A
protection change (mprotect, NUMA hinting, the write protection fork puts on
a private range, soft-dirty) keeps the region; every other range event
retires it, and a kept region gives its slot to a newer one once its range
leaves the map. A fresh map syncs for the device whatever its range saw
during the pin: under a range check at that sync, GPT-OSS-120B on four
cards answers `-EINVAL` at its first 5.6 MiB and 32 MiB host-to-device pins
and its engine stops at init. A released region unmaps and unpins its
pages; device-written anonymous folios take the dirty flag atomically and
file-backed folios take it under the folio lock, as
`unpin_user_pages_dirty_lock` does. A mapping resource shortage selects the
coherent copy path, and a failed hardware completion requests channel STOP
before DMA ownership returns.

## BAR4 DMA-BUF export

The installed UAPI `include/npu_bar_uapi.h` and BAR node `src/npu_bar_ncdev.c`
define the BAR export interface. The own implementation is
`guest/src/kmod/bar_dmabuf.c`, with dispatch in `guest/src/kmod/node.rs`.

| Call                                  | Input                                            | Result                                               |
| ------------------------------------- | ------------------------------------------------ | ---------------------------------------------------- |
| BAR GET_INFO, `_IOWR('N',0,16B)`      | BAR node fd, packed two u64 fields               | BAR physical start and byte size                     |
| BAR EXPORT_DMABUF, `_IOWR('N',1,20B)` | BAR4 fd, packed offset u64, size u64, fd i32     | nonnegative fd in the same packed record             |
| DMA-BUF mmap                          | exported fd, shared mapping, page-aligned offset | uncached view of the admitted HBM bytes              |
| DMA-BUF attach, map, unmap            | exported fd and PCI consumer                     | one DMA-mapped SG element, released after completion |

The export admits BAR4 alone, page-aligned nonzero sizes, offsets of at
least 256 MiB, the BAR resource bound and one SG element's u32 length. It
takes a PCI function reference per exported buffer, maps the physical BAR
span with `dma_map_resource`, and releases the DMA mapping and the PCI
reference through the DMA-BUF lifetime callbacks. It reserves the fd, copies
the packed result to the caller and then installs the file; a failed copy
returns the fd slot and the DMA-BUF reference.
