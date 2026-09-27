# The serve path of an independent RNGD driver

This document specifies the driver surface beneath
`furiosa-llm serve furiosa-ai/gpt-oss-120b`: the claim protocol that turns
four PCI functions into one tensor-parallel span, the firmware staging that
precedes it, the window programming that gives the span its memory, the
submission path that carries weights, and the peer group that lets each card
address the other three.

Every row carries an evidence class. **O** is observed, either on the live
accelerator host or as a recorded fact of the pinned driver-source index at
`contrib/polytime-machine-npu/tests/reference/rngd-control-source.json`,
always with a file and a line. **D** is derived, with the derivation stated.
**U** is unknown, with the missing record named.

The implementation this document specifies is
`examples/furiosa-npu-driver-rngd/guest/src/serve.rs` and its kernel half
`examples/furiosa-npu-driver-rngd/guest/src/kmod/serve.rs`.

## 1. The command the serve path runs

| Item | Value | Class |
| --- | --- | --- |
| Command | `furiosa-llm serve furiosa-ai/gpt-oss-120b` | O |
| Listening port | 8000, OpenAI-compatible | O |
| Tensor-parallel size | 32 processing elements | O |
| Card mapping | four RNGD cards at eight elements each | O |
| Expert weight format | MXFP4, with attention, router and embedding above it | O |
| Local checkpoint | `/mnt/build/models/furiosa-ai/gpt-oss-120b`, fifteen shards, `config.json`, tokenizer | O |

`NPU_PE_NUM = 8` (`npu_fn_config.h:76`, O) times four healthy functions is
the 32-element claim, so the serve path holds every element of every card it
reaches.

## 2. What the serve path asks of the driver

This tree already drives one element of one card through the vendor driver.
`contrib/polytime-machine-npu/src/arch/furiosa/rngd/runtime.rs` is that
path, and every line below is checked against it.

| # | Request | Where this tree makes it | Class |
| --- | --- | --- | --- |
| 1 | Confirm a healthy function | `runtime.rs:272-276`, `Device::probe` over `/sys` | O |
| 2 | Name the device nodes | `runtime.rs:277-279`, `/dev/rngd/npu{chip}{suffix}` | O |
| 3 | Reserve the chip | `runtime.rs:288-291`, an advisory lock on `dmar` | O |
| 4 | Confirm every element is idle | `runtime.rs:292-303`, eight whitespace fields of `pe_occupancy`, all `0` | O |
| 5 | Stage the bootloader | `runtime.rs:304-313`, ioctl 4 on `ch0` with `Firmware { pes: 1, size, data }` | O |
| 6 | Program the element window | `runtime.rs:314-324`, ioctl 3 on `mgmt` with `Window { kind: 0, pes: 1, base: 0xc020000000, size: (48 << 30) - (512 << 20) }` | O |
| 7 | Open the element | `runtime.rs:325`, `open("pe0")` | O |
| 8 | Open the transfer channels | `runtime.rs:304` and `runtime.rs:326`, `ch0` for upload and `ch4` for download | O |
| 9 | Write device memory | `runtime.rs:643-655`, ioctl 2 on the upload channel with `Dma { source, destination, size, flags }` | O |
| 10 | Read device memory | `runtime.rs:657-669`, ioctl 3 on the download channel | O |
| 11 | Translate an element address | `runtime.rs:742-746`, `+ 0x10000000` | O |
| 12 | Frame every ioctl | `runtime.rs:760-767`, `0xc0004e00 \| (size << 16) \| number`, which is `_IOWR('N', number, T)` | O |
| 13 | Submit element work | `runtime.rs:671-717`, `io_uring` `URING_CMD` on the element node | O |

The four descriptors the requests carry are `runtime.rs:36-55`:

```rust
#[repr(C, packed)] struct Firmware { pes: u32, size: u32, data: u64 }
#[repr(C, packed)] struct Window { kind: u8, pes: u8, base: u64, size: u64 }
#[repr(C, packed)] struct Dma { source: u64, destination: u64,
                                size: u32, flags: u32 }
```

`contrib/polytime-machine-npu/src/arch/furiosa/rngd/transport.rs` fixes the
element command path and the multi-card addressing the same span needs:

| # | Contract | Where | Class |
| --- | --- | --- | --- |
| 14 | Submission ring of 127 entries, payload of 125 words | `transport.rs:8-10` | O |
| 15 | An element command refuses an input above 1000 bytes | `transport.rs:21-42`, `input > 125 * 8` | O |
| 16 | The bulk transfer opcodes, pageable and dma-buf, each direction | `transport.rs:115-149` | D |
| 17 | Eight elements per chip, four per cluster, two clusters | `transport.rs:173-177` | O |
| 18 | A fused request carries at most four descriptor slots | `transport.rs:178-180`, `FUSION_LIMIT` | O |
| 19 | One element's window inside the remote aperture | `transport.rs:408-413` | O |
| 20 | The aperture entry a card's memory occupies in a partition of `chips` cards | `transport.rs:422-427` | O |
| 21 | The role each of the sixteen aperture entries carries | `transport.rs:502-518` | O |
| 22 | The memory address one aperture address names | `transport.rs:559-568` | O |

Rows 19 through 22 are the reason a 32-element span is a driver matter and
not a runtime matter: the aperture that lets one element address another
card's memory is programmed per card, and the partition it is programmed
for is the card count of the image.

## 3. Discovery and the card table

| Step | Contract | Class |
| --- | --- | --- |
| Enumerate management instances | `/sys/class/rngd_mgmt`, one per bound function | O |
| Confirm the platform | `platform_type` is `FuriosaAI`, `device_type` is `RNGD` | O |
| Read each index | `npu_id` | O |
| Confirm health | `device_state` is `0` | O |
| Resolve to a function | `busname` is `pci_name(pdev)` | O |
| Read the free elements | `pe_occupancy`, eight lines of `0` or `1` | O |

An independent driver publishes those attributes rather than reading them,
so its discovery is its own probe order. `serve::register(chip, elements)`
records one bound function, and `serve::cards`, `serve::card` and
`serve::free` answer the table. The table holds sixteen slots, which is the
sixteen entries the remote data aperture carries (`transport.rs:171`, O);
one group reaches at most eight peers (`npu_dmar_ncdev.c:43`,
`MAX_NPU_IN_GROUP = 8`, O).

## 4. The claim protocol

### 4.1 What the vendor does

A processing element is reserved by **exclusively opening its character
device**, and the reservation is a bitmap the driver holds.

| Step | Line | Contract | Class |
| --- | --- | --- | --- |
| Take the per-device lock | `npu_pe_ncdev.c:204` | `mutex_lock(&mctrl->pe_data_lock)` | O |
| Test every element the node covers | `npu_pe_ncdev.c:205` | `for_each_set_bit(pe_id, &ncdev->pe_ids, mctrl->fn_conf->pe_num)` | O |
| Refuse an element in use | `npu_pe_ncdev.c:208` | `"PE(%u) already in use"` | O |
| Mark every element the node covers | `npu_pe_ncdev.c:212` | the same iteration | O |
| Boot each element | `npu_pe_ncdev.c:234` | `_npu_init(ncdev, mctrl->pe_data[ncdev->pe_vid].pe_fw_addr, …pe_fw_size)` | O |
| Clear the bits on release | `npu_pe_ncdev.c:263-269` | the same lock and iteration | O |
| Publish the bitmap | `npu_mgmt_ncdev.c:838` | `sysfs_emit_at(buf, len, "%d\n", (pe_state_bitmap >> pe_id) & 0x1)` | O |

Two consequences follow, and both shape this driver. The reservation
precedes the boot, so a claim does not require a staged image to succeed;
and the release runs from the file's release handler, so a process that dies
holding elements frees them.

The `dmar` node is not a reservation node: its open is
`atomic_inc(&dmar->open_count)` and nothing else (`npu_dmar_ncdev.c:56`, O),
and its release calls `__unset_group` (`npu_dmar_ncdev.c:68`, O). The
advisory lock `runtime.rs:288-291` takes on it is invisible to every vendor
client. An independent driver reserves by element, not by chip.

### 4.2 What a caller asks for, and what it gets back

A caller names the cards it wants reached and the elements it needs:

```rust
serve::claim_span(&[0, 1, 2, 3], 32, process) -> Served<Span>
Span { cards: 4, groups: 20, elements: 32 }
```

| Item | Rule | Class |
| --- | --- | --- |
| Request | a card list and an element count | D |
| Grant | the cards reached, the groups opened, the elements held | D |
| Atomicity | all or nothing; a span that cannot complete takes nothing | D |
| Refusal | `Refusal::Busy(free)`, naming the elements free at that moment | D |
| Holder | one process per element, recorded beside the bitmap | O as a mechanism, D as this shape |
| Release | `serve::release_span(process)` clears every element that process holds | O |

The groups are the nodes a caller opens. The vendor presents `pe0` through
`pe7`, `pe0-1` and `pe0-3` per card (O, the observed node list), built at
probe from `build_pe_ids_string(mctrl->fn_conf)`
(`npu_pe_ncdev.c:1067`, O). The ring side admits a group of one, two or four
aligned elements (`queue.rs:20-31`, O), so a fused node never covers more
than four, and the default set fuses only from element zero.

Therefore a full card is five groups, not one:

| Group | Node | Elements |
| --- | --- | --- |
| 1 | `pe0-3` | 0, 1, 2, 3 |
| 2 | `pe4` | 4 |
| 3 | `pe5` | 5 |
| 4 | `pe6` | 6 |
| 5 | `pe7` | 7 |

Four cards is twenty groups for thirty-two elements. **D**, from the
observed node set and the observed range rule. A node covering elements four
through seven is admissible to `PeRange` and absent from the default set; it
exists only if `new_pe_ids` creates it, and the id grammar
`npu_mgmt_pl.c` parses is **U**.

### 4.3 What a second caller sees

While one process holds a span, a second caller of the same cards reads a
refusal and never a partial grant.

| Case | Answer | Class |
| --- | --- | --- |
| Every element held | `Busy(0)` | D |
| Some elements free, fewer than requested | `Busy(n)`, `n` free | D |
| Enough elements free | a span of its own on the elements the first left | D |
| The same card named twice | `Invalid` | D |
| Process zero | `Invalid`, because the idle task claims nothing | D |

`serve::span_mask(chip, process)` answers the elements that process holds on
one card, and answers zero for a process holding none, so a refused caller
reads that it holds nothing. This matches the vendor observable: a second
opener of any covered element fails, and `pe_occupancy` shows the element
held without naming its holder (`npu_mgmt_ncdev.c:838`, O).

## 5. Firmware staging

### 5.1 The recorded contract

The channel ioctl `runtime.rs:312` issues with number 4 is
`npu_pdma_copy_pe_fw` (`npu_pdma_ioctl.c:76-147`). The PDMA table bases at
`NPU_PDMA_TO_DEVICE` (`npu_pdma_ioctl.c:154`, O) and the file defines
exactly three handlers besides the dispatcher, whose roles match this tree's
numbers 2, 3 and 4 (**D**).

| Step | Line | Contract | Class |
| --- | --- | --- | --- |
| Copy the descriptor | 89 | `copy_from_user(&desc, user_desc, sizeof(desc))` | O |
| Refuse the mask | 95 | `"invalid pe_ids(%u)"` | O |
| Read the firmware region | 101 | `npu_mgmt_get_shmem_info(…, RENEGADE_SHMEM_TYPE_PE_FW, &pe_fw_region_base, &pe_fw_region_size)` | O |
| Fall back | 103 | `"get pe_fw_region_base failed(%zd). use default value"` | O |
| Refuse the size | 112 | `"invalid fw size(%u)"`, `desc.pe_fw_size` | O |
| Select the slot | 116 | `find_first_bit((unsigned long *)&desc.pe_ids, NPU_PE_NUM)` | O |
| Refuse a held element | 123-127 | `renegade_npu_pe_data_in_use(npu_handle, desc.pe_ids)`, `"PE(0%x) is in use"` | O |
| Copy the image | 133 | `npu_pdma_dma_io(pdma, &dma_desc, 1, NPU_PDMA_WRITE_DEVICE, …)` | O |
| Record the image | 141 | `renegade_npu_pe_data_set_pe_fw(npu_handle, desc.pe_ids, dma_desc.dst + NPU_DRAM_BASE, desc.pe_fw_size)` | O |

`renegade_npu_pe_data_set_pe_fw` writes one address and one size to every
element the mask names (`npu_pe_ncdev.c:103`,
`for_each_set_bit(pe_id, &pe_ids, mctrl->fn_conf->pe_num)`, O), and
`struct npu_pe_data` carries `pe_fw_addr` and `pe_fw_size` per element
(`npu_mgmt.h:195`, O). The element open then boots from exactly those two
fields (`npu_pe_ncdev.c:234`, O).

`find_first_bit` at line 116 and `for_each_set_bit` at line 103 together
settle the field: **`pes` is a mask over the card's elements**, the lowest
element of the mask selects where the image lands, and every element of the
mask boots from that one image. The `%u` of line 95 and the `0%x` of line
127 print the same field.

### 5.2 What this driver does

| Step | Rule | Class |
| --- | --- | --- |
| Region | `serve::firmware_region(chip, base, size)` records what the management shared memory answers for the element firmware | O |
| Slot | the region divides evenly among the card's elements, and the lowest element of the mask selects the slot | D |
| Refusals | an empty mask, a mask naming an element the card does not carry, an empty image, an image past one slot, and a held element | O |
| Record | one address and one size for every element the mask names | O |
| Read back | `serve::staged(chip, element)` answers what the claim would boot | O |

The even division is this driver's choice. The record fixes the region and
fixes that the lowest element selects the slot; it does not fix the
interior, because `npu_mgmt_get_shmem_info` answers one base and one size
(`npu_mgmt.c:455-495`, O) and the index carries call expressions rather than
arithmetic. The default the driver falls back to when the device declines
the query is **U**, so this driver refuses to stage rather than invent one.

### 5.3 The order

Staging refuses a held element, and the open boots from the record, so the
order is fixed and this driver keeps it:

```text
stage firmware  ->  program window  ->  claim the span
```

`runtime.rs` performs exactly that order at lines 312, 323 and 325. **O**

## 6. Window programming, and what changes at eight elements

### 6.1 The descriptor

The management ioctl `runtime.rs:323` issues with number 3 is
`npu_mgmt_ncdev_pe_atu` (`npu_mgmt_ncdev.c:252-297`). The management table
bases at `NPU_MGMT_ADMIN_CMD` (`npu_mgmt_ncdev.c:319`, O).

| Step | Line | Contract | Class |
| --- | --- | --- | --- |
| Copy the descriptor | 265 | `copy_from_user(&usr_desc, arg, sizeof(usr_desc))` | O |
| Refuse the kind | 271 | `"invalid npu_pe_atu_desc type(%u)"` | O |
| Translate for the firmware | 275 | `pe_atu_desc_hbm_copy(mctrl, &usr_desc, (struct pe_atu_desc_hbm *)sqe->data)` | O |
| Issue the command | 282 | `npu_mgmt_admin_cmd(mctrl, &admin_cmd)` | O |
| Record per element | 290 | `for_each_set_bit(pe_id, &pe_ids, mctrl->fn_conf->pe_num)` | O |

The firmware-side descriptor is recorded in full
(`npu_mgmt_ncdev.c:97`, O):

```c
struct pe_atu_desc_hbm {
        uint8_t type;
        uint8_t pe_ids;
        uint64_t base : 40;
        uint64_t size : 40;
};
```

That is `runtime.rs:42-48`'s `Window { kind: u8, pes: u8, base: u64,
size: u64 }` field for field and in order. The correspondence is **D**, and
it is the strongest kind available: four fields, same order, same widths at
the user boundary, and the only recorded management handler that takes such
a descriptor.

Its validation is recorded as well (`pe_atu_desc_hbm_copy`,
`npu_mgmt_ncdev.c:212-250`):

| Check | Line | Contract | Class |
| --- | --- | --- | --- |
| Population count of the mask | 218 | `hweight_long((unsigned long)(usr_desc->pe_ids))` | O |
| Refuse the mask | 223 | `"invalid pe_ids(0x%x)"` | O |
| Refuse the geometry | 232 | `"invalid dram base(0x%llx) or size(0x%llx)"` | O |
| Base alignment | 236-237 | `IS_ALIGNED(dram_base, SZ_4K)` | O |
| Size alignment | 241-242 | `IS_ALIGNED(dram_size, SZ_4K)` | O |

### 6.2 The geometry at one element

`serve::window(chip, 0b0000_0001)` answers exactly what `runtime.rs:315-320`
sends:

| Field | Value | Class |
| --- | --- | --- |
| `kind` | `0` | O |
| `pes` | `1`, the mask naming element zero | O |
| `base` | `0xc020000000` | O |
| `size` | `(48 << 30) - (512 << 20)` | O |

The driver side confirms the geometry (`npu_address_map.h`, O):
`NPU_DRAM_INWARD_ADDR = 0xc000000000` (line 42),
`NPU_DRAM_SIZE = SZ_48G` (line 44), `NPU_FW_SIZE = SZ_512M` (line 45). So

```text
base = NPU_DRAM_INWARD_ADDR + NPU_FW_SIZE
size = NPU_DRAM_SIZE - NPU_FW_SIZE
base + size = NPU_DRAM_INWARD_ADDR + NPU_DRAM_SIZE
```

The window is the whole memory aperture above the firmware reservation, and
it ends exactly at the top of the aperture. **D**, and the identity is
arithmetic on observed constants. `virt.rs:55-58` carries the same two
values as `PE_WINDOW_BASE` and `PE_WINDOW_SIZE` (O).

Both values satisfy every recorded check: `0xc020000000` and
`0x0b_e000_0000` are multiples of four kibibytes, and both fit the forty
bits the firmware descriptor carries.

### 6.3 What changes at eight elements

**The field is a mask, so eight elements are named by `0xff` and never by
`8`.** A literal `8` is `0b0000_1000`, which names element three alone.

| Question | Answer | Class |
| --- | --- | --- |
| Is `pes` a count? | No. `for_each_set_bit(pe_id, &pe_ids, …pe_num)` at `npu_mgmt_ncdev.c:290` iterates set bits, and line 223 prints the field as `0x%x`. | O |
| What names eight elements? | `0xff` | D from the above |
| Does the base change? | The record carries one base per request and no per-element base. | O that the descriptor carries one base; **U** whether the driver divides it |
| Does the size change? | The same. | O for the field; **U** for the division |
| What else changes? | The recording loop at line 290 runs eight times instead of once, so eight elements carry the window instead of one. | O |

This driver answers one geometry for any nonzero mask: every element the
mask names reaches the same window, and `serve::window(chip, 0xff)` answers
the same base and size as `serve::window(chip, 1)`.

**What is missing, precisely.** `pe_atu_desc_hbm_copy` computes local
`dram_base` and `dram_size` between line 218 and line 232, and the pinned
index records call expressions rather than assignments — its
`semantic_completion` field is `false`. So the record does not say whether
those locals are the user's values unchanged or the user's values divided by
`hweight_long(usr_desc->pe_ids)`. Two readings survive:

1. **One window shared.** The base and size pass through, every element the
   mask names maps the same memory, and the population count at line 218 is
   a validity check.
2. **One window divided.** The size divides by the population count and each
   element takes a consecutive slice, which is what a population count would
   be needed for.

The single fact that would decide it is not in this tree: the body of
`pe_atu_desc_hbm_copy` between lines 218 and 232, or one observation of a
device programmed with a multi-element mask. The uapi header carrying
`struct npu_pe_atu_desc` and the `NPU_MGMT_*` command macros is not among the
44 files of the index, so the numeric ioctl values are **U** as well.

This driver implements reading 1 and states it. A driver that wants reading
2 changes one function, `serve::window`, and nothing else.

## 7. Submission and completion

A span's groups spread over the channels the bridge carries. The bridge
carries eight channels at a stride of `0x40`, descriptors of thirty-two
bytes and forty-seven address bits (`pcie.rs:12-23`, O).

| Step | Rule | Class |
| --- | --- | --- |
| Group to channel | `position % channels` | D, this driver's rule |
| Address translation | a device address reaches its transfer address by adding 256 MiB | O |
| Window check | the transfer address and its last byte lie inside the programmed window | O |
| Descriptor | written by the transfer module | O |
| Doorbell | rung by the transfer module | O |
| Completion | read by the transfer module from the channel status | O |

`serve::submit` performs the span lookup, the address translation and the
channel choice, and calls `transfer::describe` and `transfer::submit` for
everything else. `serve::complete` calls `transfer::complete`. No channel
register is touched here.

The translation is `runtime.rs:742-746`, `address + 0x10000000`, and
`virt.rs:233-246` adds the range check this driver keeps: the translated
address lies inside `[PE_WINDOW_BASE, PE_WINDOW_BASE + PE_WINDOW_SIZE)`. The
256 MiB is the physical function's `NPU_DRAM_BASE = SZ_256M`
(`npu_address_map.h:59`, O); the virtual function's is `0`
(`npu_address_map.h:57`, O).

The rule that assigns a vendor channel to a transfer is **U**: this tree
pairs `ch0` with upload and `ch4` with download (`runtime.rs:304`, `326`)
out of eight, and no record names a rule. This driver spreads a span's
groups over every channel and states that as its own choice.

## 8. The peer group

Four cards become one addressable group through the mapping node.

| Step | Line | Contract | Class |
| --- | --- | --- | --- |
| Copy the group request | `npu_dmar_ncdev.c:240` | `struct npu_dmar_group_desc` | O |
| Refuse too many peers | 246 | `"too many remote_npu(%u)"`, `MAX_NPU_IN_GROUP = 8` | O |
| Copy the peer list | 250 | `remote_num` entries of `struct npu_dmar_npu_desc` | O |
| Sort local and peers | 258 | `__sort_remote_list`, which sorts `remote_num + 1` entries | O |
| Resolve each peer | 273 | `npu_get_pci_dev_by_npu_id` | O |
| Map the ring bar | 282 | `__dma_map_by_bar(dmar, remote_pdev, 2, 0, SZ_4G, ats)` | O |
| Map the memory bar | 294 | `__dma_map_by_bar(dmar, remote_pdev, 4, NPU_DRAM_BASE, NPU_DRAM_SIZE - NPU_FW_SIZE, ats)` | O |
| Publish to the firmware | 309 | `db_set_npu_device_memory2(mctrl, vid, bar2_dma_addr, bar4_dma_addr, remote_num + 1, ats)` | O |
| Return the assigned list | 326 | `copy_to_user(udesc->remote_list, …)` | O |
| Tear down | `npu_dmar_ncdev.c:68` | `__unset_group` on the last close | O |

So a four-card group is one request per card, each naming the other three,
and each peer contributes two regions:

| Region | Bar | Offset | Size | Class |
| --- | --- | --- | --- | --- |
| Submission rings | 2 | 0 | 4 GiB | O |
| Device memory | 4 | 256 MiB | 48 GiB − 512 MiB | O |

`serve::form_group(chip, peers)` records the peers, sorts the local card
together with them, and gives each member its place. The sort is **O**; its
comparator is **U**, because `__compare` is named at
`npu_dmar_ncdev.c:219` and its body is not recorded. This driver sorts by
card index ascending, which makes the place assignment deterministic and
identical on every card of a group, and states that as its own choice.

The count published to the firmware is `remote_num + 1`
(`npu_dmar_ncdev.c:309`, O), so the group always counts itself.
`serve::group_members` answers that count and `serve::local_place` answers
the local card's place in it.

## 9. The one table this driver keeps, and who renders it

The element bitmap lives in the serve module: `serve::claim_span` sets it,
`serve::release_span` clears it, and `serve::span_mask` reads it. The vendor
publishes the same bitmap as `pe_occupancy`, one line per element, each `0`
or `1` (`npu_mgmt_ncdev.c:838`, O). The management stream owns that
rendering, so the management stream reads this bitmap rather than keeping a
second one. Two bitmaps would let `furiosa-smi ps` disagree with the driver
that refused the claim.

## 10. What this driver states as its own

| Choice | Why the record does not fix it |
| --- | --- |
| One window for every element a mask names | `pe_atu_desc_hbm_copy`'s arithmetic is not recorded, §6.3 |
| The firmware region divides evenly among the elements | `npu_mgmt_get_shmem_info` answers one base and one size |
| A span's groups spread over every channel | no record names a channel assignment rule |
| A group sorts by card index ascending | `__compare` is named and not recorded |
| A card's upper half is claimed one element at a time | the default node set fuses only from element zero |

## 11. What remains unknown

| # | Item | What would settle it |
| --- | --- | --- |
| 1 | The numeric value of every `NPU_MGMT_*`, `NPU_PDMA_*` and `NPU_PE_*` command macro | the uapi header, which is not among the 44 indexed files |
| 2 | Whether a multi-element window divides | the body of `pe_atu_desc_hbm_copy` between lines 218 and 232 |
| 3 | The admissible values of the window `type` field | the enum line 271 validates against |
| 4 | The interior of the element firmware region and the default the driver falls back to | the shared-memory reply and the fallback constant |
| 5 | The id grammar `new_pe_ids` accepts | `npu_mgmt_pl.c`'s `fusion_pe_parse` |
| 6 | The comparator that assigns group places | `__compare` in `npu_dmar_ncdev.c` |
| 7 | The channel a transfer belongs on | no recorded rule |
| 8 | How the serve path partitions fifteen shards across four cards | the runtime, not the driver |
| 9 | Whether the element mapping is allocation status or a completion queue | `npu_pe_ncdev_mmap` admits offset zero alone, and the public runtime expects a `0x10000` completion region |
| 10 | The layout the device expects of MXFP4 expert weights | the contraction that consumes them |

Items 1, 5 and 9 stand between this driver and an unmodified
`furiosa-llm serve`. Items 2, 3, 4, 6 and 7 are choices this driver makes
and states; a record that contradicts one of them changes one function.
