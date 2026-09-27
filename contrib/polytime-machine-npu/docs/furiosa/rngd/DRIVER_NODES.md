# RNGD character devices

The character devices an RNGD driver publishes under `/dev/rngd`, the
operations each one carries, the extent each mapping admits and the source
of that extent, and what a second opener of each one sees.

This is the specification `examples/furiosa-npu-driver-rngd` implements in
`guest/src/node.rs` and `guest/src/kmod/node.rs`. Every rule below is a rule
one of those two files applies.

Evidence classes: **O** is observed, from the live accelerator host or from
the pinned index of the RNGD 2026.3.1 driver source at
`contrib/polytime-machine-npu/tests/reference/rngd-control-source.json`;
**D** is derived from an **O** fact and stated as derived; **U** is unknown
and named as unknown.

## 1 What the tree opens, and what the vendor publishes

The two are different sets, and the difference is the point of this
document.

`src/arch/furiosa/rngd/runtime.rs` opens **five** nodes. It enumerates
none, and it carries no table of node names. The opener is one closure:

| Line | Source | Node |
| --- | --- | --- |
| 277 | `PathBuf::from(format!("/dev/rngd/npu{chip}{suffix}"))` | the name rule |
| 280 | `let open = \|suffix: &str\| { ... OpenOptions::new().read(true).write(true).open(&path) }` | the opener |
| 288 | `let reservation = open("dmar")?;` | `npu{N}dmar` |
| 304 | `let upload = open("ch0")?;` | `npu{N}ch0` |
| 314 | `let mgmt = open("mgmt")?;` | `npu{N}mgmt` |
| 325 | `let pe = open("pe0")?;` | `npu{N}pe0` |
| 326 | `let download = open("ch4")?;` | `npu{N}ch4` |

Three further lines name a node without opening one: line 291 names
`dmar` in the lock refusal, line 312 names `ch0` in the firmware ioctl
refusal, and lines 323, 328 and 335 name `mgmt` and `pe0`. Line 292 reads
`/sys/class/rngd_mgmt/rngd!npu{chip}mgmt/pe_occupancy`, which is sysfs and
not a node.

`contrib/polytime-machine-npu/examples/rngd-boot.rs` opens the same five,
at lines 90, 103, 118, 132 and 147, and reopens `ch4` at line 941.

The full set of **thirty-two** nodes per function is not in `runtime.rs`.
It comes from the accelerator-host capture recorded in
[VENDOR_TOOLING.md](VENDOR_TOOLING.md) §12.3 and from the source index,
which names the creator of each family. The recorded list
`bar0 bar2 bar4 ch0..ch7 ch0r..ch7r dmar mgmt p2pmem pe0..pe7 pe0-1 pe0-3`
is correct and complete for a physical function, and this driver publishes
exactly it. The correction this document makes is to the attribution: the
list is a capture, not a reading of `runtime.rs`.

## 2 The directory and the naming rule

A node is `/dev/rngd/npu{N}{suffix}`. The driver creates no directory. It
names each device `rngd!npu{N}{suffix}`, and the device model spells `!` as
a path separator when it writes the node, so the first such device creates
`/dev/rngd`. The same name reaches sysfs unchanged, which is why the
management attributes sit at `/sys/class/rngd_mgmt/rngd!npu0mgmt` while the
node sits at `/dev/rngd/npu0mgmt`. The sysfs path is **O**; the format
string `rngd!npu%u%s` is **D** from it.

`furiosa-smi info` opens the directory itself and issues no ioctl on it
(**O**), so the directory is part of the contract and not only its
contents.

`N` is the `npu_id`, and `npu_id` is the rank of the function among the
FuriosaAI functions of the host, in ascending `(pci_domain_nr, pci_dev_id)`
order. `npu_pdma_id_alloc` (`npu_pdma.c:1087`) counts the FuriosaAI
functions that sort before this one into `id_counter`, calls
`ida_alloc_min(&npu_ida, id_counter, GFP_ATOMIC)`, and warns
`bdf order (%d) and ida alloc id (%d) mismatch` when the allocator answers
anything else (**O**).

For the four functions the accelerator host carries, the rule assigns:

| BDF | `npu_id` | Node prefix |
| --- | --- | --- |
| `0000:9d:00.0` | 0 | `/dev/rngd/npu0…` |
| `0000:9e:00.0` | 1 | `/dev/rngd/npu1…` |
| `0000:e3:00.0` | 2 | `/dev/rngd/npu2…` |
| `0000:e4:00.0` | 3 | `/dev/rngd/npu3…` |

The second, third and fourth function therefore repeat the same
thirty-two suffixes under `npu1`, `npu2` and `npu3`. Nothing in the suffix
depends on the function; only the index does.

## 3 Classes and character-device regions

Two classes carry the thirty-two devices, and each class owns its own
character-device region (**O**).

| Class | Constant | Region | Minors | Devices |
| --- | --- | --- | --- | --- |
| `rngd_mgmt` | `NPU_MGMT_CLASS_NAME`, `npu_mgmt.h:56` | `mgmt_devt` | `MGMT_MINOR_MAX_NUM` = 1024 | mgmt, bar0, bar2, bar4, dmar, p2pmem, pe0..pe7, pe0-1, pe0-3 |
| `rngd_pdma` | `NPU_PDMA_CLASS_NAME`, `npu_pdma.h:51` | `pdma_devt` | `PDMA_MINOR_MAX_NUM` = 1024 | ch0..ch7, ch0r..ch7r |

`npu_mgmt_module_init:1132` creates the first class and allocates the first
region; `npu_pdma_init:1187` creates the second and allocates the second.
Minors come from one global `idr` per class, so the minor a node holds is
not a function of its index (**O**). This driver allocates minors from a
per-class counter instead, which is a different assignment with the same
observable: a node's identity is its name, never its minor.

The virtual-function build renames both classes to `rngd_mgmt_vf` and
`rngd_pdma_vf` (`npu_mgmt.h:54`, `npu_pdma.h:48`). This driver publishes the
physical-function names only.

## 4 The node table

Thirty-two devices per function, in this driver's publication order.

| Index | Suffix | Class | Role | Created by |
| --- | --- | --- | --- | --- |
| 0 | `mgmt` | `rngd_mgmt` | management | `npu_mgmt_ncdev_init:1553` |
| 1–3 | `bar0`, `bar2`, `bar4` | `rngd_mgmt` | window | `npu_bar_ncdev_init:453` |
| 4–11 | `ch0`…`ch7` | `rngd_pdma` | channel | `npu_pdma_cdev_init:937` |
| 12–19 | `ch0r`…`ch7r` | `rngd_pdma` | remote channel | `npu_pdma_remote_cdev_init:545` |
| 20 | `dmar` | `rngd_mgmt` | mapping | `npu_dmar_ncdev_init:387` |
| 21 | `p2pmem` | `rngd_mgmt` | peer memory | `npu_p2pmem_ncdev_init:221` |
| 22–29 | `pe0`…`pe7` | `rngd_mgmt` | element | `npu_pe_ncdev_init:1067` |
| 30–31 | `pe0-1`, `pe0-3` | `rngd_mgmt` | element | `npu_pe_ncdev_init:1067` |

Every creator above is **O**. The `r` suffix meaning *remote* is **D**,
from `npu_remote_devname_fmt` and the second ioctl table beside it.

`npu_bar_ncdev_init` creates one BAR node for each index whose
`npu_pci_resource_start` is non-zero, which is why the set is `bar0`,
`bar2` and `bar4` and not six nodes: BAR1, BAR3 and BAR5 are the upper
halves of three 64-bit BARs and start at zero (**O** for the loop, **D**
for the reason).

`pe0-1` and `pe0-3` are fusion nodes built from `build_pe_ids_string`, and
`new_pe_ids` creates more at run time through `npu_pe_new_devname_fmt`
(**O**). This driver publishes the two the boot-time string produces and
treats a node's element bitmap as the node's own fact.

## 5 Open and release

Four exclusion rules cover the seven roles.

| Role | Rule | Second opener sees |
| --- | --- | --- |
| management, window, peer memory | shared | success |
| channel, remote channel | blocking | success, unless `O_NONBLOCK` |
| mapping | counted | success, and the count rises |
| element | exclusive over the elements the node covers | `EBUSY` |

**Management, BAR and peer memory.** `npu_mgmt_ncdev_open:120`,
`npu_bar_ncdev_open:45` and `npu_p2pmem_ncdev_open:38` resolve the device
from `inode->i_cdev` and return. They refuse nobody (**O**).

**Channels.** `npu_pdma_open:83` and `npu_pdma_remote_open:73` refuse an
opener that passed `O_NONBLOCK`, printing `O_NONBLOCK is not supported`,
and otherwise `atomic_inc(&pdma->ref_cnt)` (**O**). The error number the
refusal answers is **U**; this driver answers `EINVAL`, which is the number
this class of refusal carries elsewhere in the kernel. Release is
`atomic_dec_and_test(&pdma->ref_cnt)` followed by
`flush_workqueue(pdma->async_wq)` on the last close (**O**).

**Mapping.** `npu_dmar_ncdev_open:52` is `atomic_inc(&dmar->open_count)`
and nothing else. `npu_dmar_ncdev_release:62` is
`atomic_dec_return(&dmar->open_count)`, and on zero it takes
`dmar->p2p_map_lock` and calls `__unset_group(dmar)` (**O**). The node
admits unlimited concurrent openers. See §8.

**Elements.** `npu_pe_ncdev_open:190` takes `mctrl->pe_data_lock`, runs
`for_each_set_bit(pe_id, &ncdev->pe_ids, pe_num)` to test every element the
node covers, refuses the whole open with `PE(%u) already in use` when any
is held, then iterates again to mark them all, and only then initialises
the allocation status, the completion queue, the IPC handler, the element
firmware and the submission queue. `npu_pe_ncdev_release:292` reverses it
and clears the same bits under the same lock at line 321 (**O**). The error
number is **U**; this driver answers `EBUSY`.

This driver replaces the mutex with one compare-and-swap on the element
bitmap. The rule is identical — every covered element or none — and the
bitmap is the same one `pe_occupancy` publishes one line per bit of.

**Release on abnormal exit.** The kernel calls the release handler when the
last reference to the open file description goes, which a process that
exits without closing reaches too. An element a crashed process held is
therefore freed by the same path that frees one a well-behaved process
released. This is the vendor's mechanism, not a substitute for it (**O**
for the handler, **D** for the abnormal-exit consequence).

## 6 Memory mapping

| Role | Extent | Where the extent comes from | Offset rule |
| --- | --- | --- | --- |
| window | `pci_resource_len(pdev, bar)` | the function's own PCI BAR | any offset inside the BAR |
| element | `PAGE_ALIGN(ALLOC_STATUS_SIZE)` | the driver's allocation-status buffer | page offset zero alone |
| peer memory | `min(pci_resource_len(BAR4), NPU_DRAM_SIZE) - NPU_FW_SIZE` = 47.5 GiB for a 64-GiB BAR4 | `npu_p2pmem_ncdev.c:240–245` and `npu_address_map.h:44–59` | any offset inside the pool, starting at BAR4 `NPU_DRAM_BASE` = 256 MiB |
| management | the BAR a page offset selects | `__npu_vma_to_bar_index` | **U** |
| channel, remote channel, mapping | none | — | `ENODEV` |

**Window.** `__npu_bar_ncdev_mmap:64` reads `npu_pci_resource_start` and
`npu_pci_resource_end`, so the extent is `end - start + 1` and no constant
in this tree or in the driver states a BAR size. It then, in order:
computes `offset` from `vm_pgoff << PAGE_SHIFT` with
`check_shl_overflow`; refuses an offset past the BAR size with
`offset 0x%lx exceeds BAR size 0x%lx`; computes `psize` as the bytes left
after the offset; refuses `vsize > psize` with `vsize=0x%lx > psize=0x%lx`;
sets `pgprot_noncached` on the page protection; sets
`VM_IO | VM_DONTEXPAND | VM_DONTDUMP`; and calls `io_remap_pfn_range`
(**O**). This driver applies the same five steps in the same order.

`io_remap_pfn_range`, `pgprot_noncached` and `vm_flags_set` are macros and
inline functions, and this kernel's Rust bindings expose none of them.
This driver reaches the same result from the bindings it does have:
`remap_pfn_range`, `cachemode2protval(_PAGE_CACHE_MODE_UC_MINUS)` disjoined
into `vm_page_prot`, which is the whole of `pgprot_noncached` on this
architecture, and a direct write of the three flag bits.

The BAR sizes the RNGD contract requires the function to carry, which a
mapping is bounded by rather than defined by:

| BAR | Lower bound | Source |
| --- | --- | --- |
| 0 | `0x4002_3000` | `pcie.rs` puts the PLDA bridge at `0x4000_0000` and the MSI-X block at `0x4002_0000`, and `virt.rs` maps `0x3000` bytes of the second |
| 2 | 4 GiB | `npu_dmar_ncdev_set_group:282` maps a peer's BAR2 from 0 for `SZ_4G` |
| 4 | `NPU_DRAM_BASE` + 48 GiB − 512 MiB | `npu_dmar_ncdev_set_group:294` maps a peer's BAR4 from `NPU_DRAM_BASE` for `NPU_DRAM_SIZE - NPU_FW_SIZE` |

**Element.** `npu_pe_ncdev_mmap:593` permits page offset zero alone and a
length of exactly `PAGE_ALIGN(ALLOC_STATUS_SIZE)`, sets
`VM_DONTEXPAND | VM_DONTDUMP` and `pgprot_noncached`, and maps the
allocation-status buffer with `remap_vmalloc_range` (**O**).
`ALLOC_STATUS_SIZE` is referenced by the source index and defined nowhere
in it, so its value is **U**. This driver states its own: the twelve `u64`
values `alloc_status_show:939` prints, plus the magic word and the sequence
counter that guard them, is fourteen `u64` values. The admitted length is
insensitive to the choice — every value in `(0, 4096]` page-aligns to one
page — so a vendor client that maps one page is admitted whichever value
the vendor chose.

`remap_vmalloc_range` is not in this kernel's bindings either. This driver
allocates one zeroed page at open and maps it with `vm_insert_page`, which
presents the same one-page window. The content of that window is the
allocation status, which the `manage` stream owns; until it writes, the
page reads as zero.

**Peer memory.** `npu_p2pmem_alloc_mmap:135` refuses `offset + len` past
`p2pmem->p2pmem_size`, refuses a private mapping with
`%s: fail, attempted private mapping`, and inserts one page at a time with
`vm_insert_page` (**O**). The pinned 2026.3.1
`npu_p2pmem_ncdev.c:240–245` sets `p2pmem_size` to
`min(mctrl->hbm_size, NPU_DRAM_SIZE) - NPU_FW_SIZE` and the PF BAR4 offset
to `NPU_DRAM_BASE` (256 MiB). `NPU_FW_SIZE` is 512 MiB in
`npu_address_map.h:44–59`. The official four-card VM registered 47.5 GiB
per card (`serve-tokenid-final.log:541,550,559,568`). This replaces the
earlier 48 GiB pool inference. `hbm_size` comes from the PCI BAR4 length in
`npu_mgmt.c:588`. Until a page-backed P2PDMA pool is registered, the
peer-memory mapping remains unavailable.

The pinned source SHA-256 values are
`654210baf0e4138274209d361024e33c8e225b85442d667c872a687fd52c80ee`
for `npu_p2pmem_ncdev.c` and
`6737b9ac72f92eebfe08beac92807ff03513bb94411d0f9257d26fa5125ef975`
for `npu_address_map.h`.

**Management.** `npu_mgmt_ncdev_mmap:163` resolves a BAR index from the
page offset through `__npu_vma_to_bar_index:143` and then calls the BAR
mapping with that index. The only recorded step of the resolution is the
`check_shl_overflow` that computes `vaddr` from `vm_pgoff << PAGE_SHIFT`;
the mapping from `vaddr` to a BAR index is **U**. This driver refuses every
management mapping with `EINVAL`, which is what the vendor answers for a
page offset its resolution does not recognise (`invalid bar: %d`). No
observed vendor client maps this node: the `furiosa-smi info` capture shows
no mmap at all.

**Nodes with no mapping.** `npu_pdma`, `npu_pdma_remote` and `npu_dmar`
define open, release and ioctl and no mmap (**O**). This driver answers
`ENODEV`.

## 7 Ioctl framing

Every node's dispatcher takes `_IOC_NR(cmd)`, checks `_IOC_TYPE(cmd)`,
bounds the number between a per-file `START_NR` and `END_NR`, and
dispatches through a table built by `NPU_IOCTL_DEFINE`. Rejection logs
`Invalid IOCTL cmd. NR(%u), TYPE(%d)` (**O**, at `npu_mgmt_ncdev.c:323`,
`npu_pdma_ioctl.c:158`, `npu_pdma_remote.c:445`, `npu_pe_ncdev.c:795`,
`npu_bar_ncdev.c:408`, `npu_dmar_ncdev.c:356`, `npu_p2pmem_ncdev.c:119`).

The type letter is `'N'`, and the request word is
`0xc000_4e00 | (size << 16) | number`, which is `_IOWR('N', number, T)`
(**D**, from `runtime.rs::ioctl`).

Each family's `START_NR` is `_IOC_NR` of its first command macro, and the
numeric value of every one of those macros is **U** — the source index
records the dispatch structure and each table's first name, not the
`_IOWR` expansions. This driver therefore answers only the numbers a
working call against vendor hardware establishes, and answers `ENOTTY`
everywhere else.

| Node | Number | Argument | Bytes | Served by |
| --- | --- | --- | --- | --- |
| `bar0`, `bar2`, `bar4` | 0 | resource start and end | 16 | this stream |
| `mgmt` | 3 | `kind`, `pes`, `base`, `size`, packed | 18 | the `serve` stream |
| `ch0`…`ch7` | 2 | host-to-device transfer descriptor | 24 | the `transfer` stream |
| `ch0`…`ch7` | 3 | device-to-host transfer descriptor | 24 | the `transfer` stream |
| `ch0`…`ch7` | 4 | firmware descriptor | 16 | the `transfer` stream |

`ch0r`…`ch7r`, `dmar`, `p2pmem`, `pe0`…`pe7`, `pe0-1` and `pe0-3` answer
`ENOTTY` for every number, because no recorded call establishes any number
for them.

Number 0 on a BAR node is **O**: the installed driver dispatches `'N'`
number zero as BAR info, which [CONTROL.md](CONTROL.md) §2 records against
a public runtime that expects something else at the same number. This
driver serves the installed driver's meaning, because that is the meaning
the hardware answered to. The two-`u64` layout of the answer is **D**.

Numbers 2, 3 and 4 on a channel and number 3 on the management node are
**D**, from the calls `runtime.rs` and `rngd-boot.rs` issue. The three
handlers `npu_pdma_ioctl.c` defines — `npu_pdma_dma_to_device`,
`npu_pdma_dma_from_device` and `npu_pdma_copy_pe_fw` — match 2, 3 and 4 in
role and in count.

This driver adds one check the vendor does not make: the argument size the
request word carries must equal the size this driver's descriptor holds.
A caller whose descriptor layout differs is refused with `EINVAL` rather
than read past.

## 8 The exclusion a vendor client relies on

`src/arch/furiosa/rngd/runtime.rs:289` calls `File::try_lock()` on the
handle it opened for `/dev/rngd/npu{chip}dmar`. On Linux that is
`flock(fd, LOCK_EX | LOCK_NB)`, and a lock another open file description
holds answers `EWOULDBLOCK`, which the standard library reports as
`TryLockError::WouldBlock` and this tree prints as
`/dev/rngd/npu2dmar: operation would block` (EVIDENCE_STATUS.md:305).

So the exclusion is a **non-blocking exclusive advisory BSD file lock on
the mapping node's inode**, taken by the caller. It is not a driver
mechanism. The vendor driver supplies no `flock` file operation and never
consults one: its open is `atomic_inc` and its release is
`atomic_dec_return` plus a group teardown.

A second opener therefore sees, against the vendor driver:

| Step | Result |
| --- | --- |
| `open("/dev/rngd/npu0dmar", O_RDWR)` | succeeds; `open_count` becomes 2 |
| `flock(fd, LOCK_EX \| LOCK_NB)` | fails with `EWOULDBLOCK` |
| `close(fd)` | `open_count` returns to 1; no group teardown |

This driver reproduces all three, and it reproduces the second by omission:
its file operations leave `flock` unset, so the generic file-locking layer
answers, exactly as it does for the vendor driver. A driver that installed
its own `flock` would change what a second opener sees and would break the
only reservation this tree takes.

The tree's reservation is whole-chip, because one lock on one inode cannot
express the vendor's eight-way per-element tenancy, and it is invisible to
a vendor client, which reserves by opening an element node instead. Both
facts stand; neither is a defect in this driver, which serves both
mechanisms at once: the element nodes carry the vendor exclusion, and the
mapping node carries the generic lock the tree takes.

## 9 What this driver does not serve, and who owes it

| Contract | Owed by |
| --- | --- |
| the `mgmt` window program, number 3 | the `serve` stream |
| the channel transfers, numbers 2, 3 and 4 | the `transfer` stream |
| the content of the allocation-status page | the `manage` stream |
| `hbm_size`, which gives the peer-memory pool its extent | the `identity` stream |
| the bound `pci_dev` each node addresses | the `identity` stream, through `node::publish(chip, pdev)` |
| `pe_occupancy` as a sysfs attribute | the `manage` stream, over the bitmap `node::occupancy` answers |

A node whose function is not bound answers `ENXIO` on every operation that
needs a resource, and admits open, release and the framing checks
unchanged. That state is not a stub: it is the state between module load
and the first successful probe, and a vendor client meets it whenever a
function is unbound.

Unrecorded contracts this driver answers `ENOTTY` or `EINVAL` for, and
which stay unserved until a number or a rule is recorded: every ioctl of
`ch0r`…`ch7r`, `dmar`, `p2pmem` and the element nodes, and the management
mapping's BAR selector.

## 10 Sources

| Fact | Source |
| --- | --- |
| the five nodes this tree opens | `src/arch/furiosa/rngd/runtime.rs:288`, `:304`, `:314`, `:325`, `:326` |
| the thirty-two node names | [VENDOR_TOOLING.md](VENDOR_TOOLING.md) §12.3, from the accelerator host |
| every creator, open, release, mmap and dispatcher | `tests/reference/rngd-control-source.json`, RNGD 2026.3.1 |
| the class names and the minor counts | `npu_mgmt.h:56`, `npu_pdma.h:51`, `npu_mgmt.c:42`, `npu_pdma.c:56` |
| the `npu_id` rule | `npu_pdma.c:1087` |
| the sysfs name that proves the `!` spelling | `/sys/class/rngd_mgmt/rngd!npu0mgmt`, accelerator host |
| the file lock the tree takes | `library/std/src/sys/fs/unix.rs`, `File::try_lock` |
| the BAR2 and BAR4 lower bounds | `npu_dmar_ncdev.c:282`, `:294`, `npu_address_map.h:44`, `:45` |
