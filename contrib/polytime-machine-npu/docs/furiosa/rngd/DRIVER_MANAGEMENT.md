# The RNGD management surface this driver publishes

`furiosa-smi ps` and `furiosa-smi status` read the management surface. This
document specifies every management path
`examples/furiosa-npu-driver-rngd` publishes: the class, the device, each
attribute, the format each one carries, the reader each format serves, and the
answer each one gives when the function is idle, busy, faulted or absent. It
also names the vendor paths this driver does not publish, and why each one
stays unpublished.

Evidence classes follow `VENDOR_TOOLING.md`. **O** is observed, from the live
accelerator host or from a recorded fact of
`contrib/polytime-machine-npu/tests/reference/rngd-control-source.json`, the
pinned index of the RNGD 2026.3.1 driver source, always with `file:line`. **D**
is derived. **U** is unknown, and an unknown is never published.

A level is stated for every claim. `compiles` means the code built.
`loads in the guest` means a guest accepted the module. `works in the guest`
means a guest read the path and the value it carried was the value specified
here. §13 carries the five checks that raise a level, each of them one command
inside a QEMU guest; §13.1 carries the run that performed them, the module it
booted and what each check answered; and §13.2 carries the level every section
stands at, with the check that raises it.

Every count stated here is recounted in §15 from the thing it counts, each
with the command that recounts it and the answer that command gave.

## 1. What the driver owes

| Reader | What it needs | Where this document specifies it |
| --- | --- | --- |
| `furiosa-smi ps` | which core is held, by which process, running what | §4, §5, §6 |
| `furiosa-smi status` | whether the device is healthy | §7, §8 |
| `runtime.rs` session open | eight fields, all `0`, before it claims a chip | §4 |
| `furiosa-smi info` | `Arch` and `Device` columns | §9 |

## 2. The class

The class is `rngd_mgmt` (**O**, `npu_mgmt.h:56`, `NPU_MGMT_CLASS_NAME`; the
same string stands in `contrib/polytime-machine-npu/src/arch/furiosa/rngd.rs:54`
as `MANAGEMENT_CLASS`). The driver registers it once, through `class_create`,
and destroys it in `stop`. `report` asks for it as the module loads, so
`/sys/class/rngd_mgmt` is a directory a reader can enumerate from the moment
the module is in, empty while no function has attached, and `attach` takes the
class that registration made.

The name is asked for from one place. `class()` in
`examples/furiosa-npu-driver-rngd/guest/src/kmod/manage.rs` calls
`class_create` and publishes the result with one `compare_exchange` from null,
so a second attaching function takes the class the first one made. A kernel
that already carries a class of this name answers `-EEXIST`, which this stream
records and reports, and it then publishes no attribute rather than a second
surface of the same name. The node stream asks for `rngd_ncdev` and
`rngd_pdma` and for no name this stream asks for.

The class carries no attribute of its own. Every attribute belongs to a device
inside it, published through the group list `device_create_with_groups` reads,
so an attribute exists from the moment its device exists and never after.

## 3. The management device and its path

One management device per RNGD function. The name the driver passes is

```
rngd/npu{N}mgmt
```

and the kernel replaces every `/` inside a kobject name with `!`, so the
directory the class publishes is

```
/sys/class/rngd_mgmt/rngd!npu{N}mgmt/
```

which is the path
`contrib/polytime-machine-npu/src/arch/furiosa/rngd/runtime.rs:293` reads
(**O**).

The device number is zero: `device_create_with_groups` is called with `0` as
its `devt`. A device with no device number publishes sysfs and no node, so
`/dev/rngd/npu{N}mgmt` is not created here: that character device belongs to
the node stream, which may attach it to this same device. Nothing in the
management surface depends on the node existing.

A device is created by `attach(chip, parent)`, where `parent` is the PCI device
the function sits behind. `parent` may be null, and a device with a null parent
publishes every attribute, because one group list serves every device:
`busname` stands in the directory and answers `-ENODEV`, because it has no bus
device to name.

## 4. `pe_occupancy`

| Field | Value |
| --- | --- |
| Path | `/sys/class/rngd_mgmt/rngd!npu{N}mgmt/pe_occupancy` |
| Mode | `0444` |
| Format | `NPU_PE_NUM` lines, each one digit and one newline |
| Digit | `0` for a free element, `1` for a held element |
| Idle | `0\n0\n0\n0\n0\n0\n0\n0\n`, 16 bytes |
| Busy | the same 16 bytes with a `1` at each held element |
| Faulted | unchanged: the bitmap answers tenancy, never health |
| Absent | the file does not exist, because the device does not |

`NPU_PE_NUM` is 8 (**O**, `npu_fn_config.h:76`). The vendor renders it with
`sysfs_emit_at(buf, len, "%d\n", (pe_state_bitmap >> pe_id) & 0x1)` per element
(**O**, `pe_occupancy_show:838`, inside the function that begins at
`npu_mgmt_ncdev.c:824`), which is exactly the digit-and-newline shape above.

The reader this format serves is
`contrib/polytime-machine-npu/src/arch/furiosa/rngd/runtime.rs:297-298`:

```rust
        if occupied.split_whitespace().count() != 8
            || occupied.split_whitespace().any(|v| v != "0")
```

Sixteen bytes of `0\n` repeated eight times split into exactly eight
whitespace fields, and every field is the one-character string `0`, so both
halves of that condition are false and the session proceeds. One held element
turns one field into `1`, the second half becomes true, and the session is
refused with `inference session requires an idle RNGD chip`. The field count
never changes, so the first half is false for every state of the function.

The attribute is eight fields and not one token, and every reader in this
driver goes through `occupancy_fields`, which answers the eight flags in
element order and answers them only for a text of exactly `OCCUPANCY_BYTES`
bytes whose every pair is a `0` or a `1` followed by a newline. A text one
field short, a text one field long, a text separated some other way and a text
carrying any other digit are each refused whole rather than answered with the
part of them that parsed, so a reader that takes one line takes one eighth of
the attribute and is told so.

The bitmap is the holder table, read live. `pe_occupancy` never caches, its
`show` frees every element whose holder left before it renders, and a release
that happens between two reads shows in the second.

The test `an_idle_function_renders_eight_zero_fields`, in
`examples/furiosa-npu-driver-rngd/guest/tests/manage.rs`, asserts the 16 bytes
and both halves of that condition. It reads one value once; it never pairs two
samples of one live reading.

## 5. The holder table

The table is `[[Slot; 8]; 8]`, eight functions of eight elements, in
`examples/furiosa-npu-driver-rngd/guest/src/manage.rs`. One slot carries four
fields:

| Field | Meaning |
| --- | --- |
| `state` | one 64-bit word: the holder in the low half, a generation in the high half |
| `writer` | the process that owns the fields below while it writes them, `0` while nothing does |
| `token` | the holder's incarnation, `UNIDENTIFIED`, which is `0`, when the claim named none |
| `command` | sixteen bytes, the width of `task_struct::comm` |

The holder is zero while the element is free, because process zero is the idle
task and never opens a device. The generation counts every claim and every
release the slot has seen. Both halves move in one exchange, so a reader reads
a holder and the generation it belongs to in one load, and an exchange against
a word a caller read earlier moves the state that caller read rather than a
state that came back to the same holder under it.

A claim is `claim_identified(chip, element, process, token, command)`, and it
is six steps rather than one exchange:

1. Read `state`. A nonzero holder answers `-EBUSY` naming it.
2. Take `writer` with one `compare_exchange` from `0` to the claiming process.
   A claimant that meets another owner looks again while `ATTEMPTS`, which is
   1024, permits, and then answers `-EBUSY` naming that claimant, because the
   claimant that owns the fields publishes itself as the holder after a
   bounded run of stores.
3. Read `state` again. A holder that appeared in between answers `-EBUSY` and
   gives `writer` back.
4. Store `token`, then the sixteen bytes of `command`.
5. Store the advanced `state` word, carrying this process as the holder, with
   release ordering.
6. Store `writer` back to zero.

The fields are therefore written before the holder is published, and a reader
that arrives between the stores and the publication sees a free element rather
than one held under an empty or borrowed name. Two processes racing for one
element produce exactly one holder, and the loser is answered `-EBUSY` naming
the winner. That is the vendor refusal: `npu_pe_ncdev_open:204` takes
`pe_data_lock`, `:205` tests every element the node covers, and `:208` refuses
with `PE(%u) already in use` (**O**).

`claim(chip, element, process)` and
`claim_named(chip, element, process, command)` are the same call with
`UNIDENTIFIED` as the token.

**A release clears nothing.** `release_identified(chip, element, process,
token)` turns a `compare_exchange` of `state` alone, from the word the caller
read to that word with the generation advanced and the holder set to zero. It
writes no field and takes no field area. The exchange is a loop and not a
single attempt: a turn whose exchange finds the state word moved follows
another writer's finished transition, so the next turn reads the word that
writer left and answers from it, and every turn either answers or gives way to
a transition that completed. The loop never answers `-EAGAIN`, because turning
is how it reaches an answer rather than a refusal it gives up with.

It has three answers, not two, and §15.7 recounts them. The exchange it made
is the first. `-EINVAL` is
the second, for a caller the state word does not name as the holder, and for a
caller naming a token that is not the recorded incarnation. `-ENODEV` is the
third, for a function or an element the table does not carry, which the slot
lookup gives before any state word is read. The `token` and the `command` the
released holder left stand in the slot until the next claimant writes its own,
and no reader reaches them, because every reader answers `-EINVAL` from the
state word before it reads a field. Process zero holds nothing, so a release
in its name is `-EINVAL` rather than the release of a free element.

**What the token is for.** The kernel recycles a thread-group number and does
not recycle an incarnation, so the number alone names a holder only until that
number is given out again. The token is that incarnation, and the pair names
one holder for as long as the holder exists. A release carrying a token frees
the element only while the recorded incarnation is the one the caller names,
so a number the kernel gave to a new task frees nothing the old task held: the
element stays with the record that names it, and the caller is told it holds
nothing. `UNIDENTIFIED` names the number alone. A claim carrying it records no
incarnation, a release carrying it frees whichever incarnation holds the
element, and a holder recorded with no incarnation answers to every token.

A reader takes the state word, reads `token` and `command`, and takes the
state word again with an acquire fence between the two. A slot whose state
word did not move carried one holder for the whole read, and the fields of a
held slot are written by nobody, so the pair the reader answers is the pair one
claimant wrote. A slot that moved under the reader answers `-EAGAIN`.

The table needs no kernel lock and no allocation. It is the freestanding half
of the driver, which depends on `wasm-direct-core` with no feature at all. The
runner builds that half as a `staticlib` for `x86_64-unknown-none` and folds
the archive into one relocatable object with `ld -r`.

## 6. `pe_holders`, and how `furiosa-smi ps` reads a holder

**This driver's own attribute, not a vendor attribute.** RNGD 2026.3.1
publishes no process identifier anywhere: the driver knows its caller —
`npu_mgmt_ncdev_ioctl:330` and `npu_mgmt_ncdev_mmap:170` both call
`task_pid_nr(current)`, each inside a `pr_debug_id` — and every such use is a
trace, not a value (**O**). The vendor publishes thirty-two attributes of its
own under `/sys/class/rngd_mgmt/rngd!npu0mgmt/`, in a directory that lists
thirty-six, and `pe_holders` is among neither: the four names the listing
carries beyond the thirty-two are `dev`, `power`, `subsystem` and `uevent`,
which sysfs adds. The owner read the card and recorded the listing at
`/mnt/build/polytime-npu-work/receipt-facts/RECEIPT_FACTS.md`, and §15 carries
the command that counts both numbers out of it.

`furiosa-smi ps` therefore resolves a holder from the file-descriptor graph
(**D**, `VENDOR_TOOLING.md`): a process holding element *k* of function *N*
holds an open descriptor on that element's character device, so the holder is
whichever process has a `/proc/<pid>/fd/*` symbolic link resolving to a
`/dev/rngd` processing-element node. The core index comes from the node name,
the command from `/proc/<pid>/cmdline`, and the table is empty when no
descriptor resolves to such a node. This is why `ps` needs `sudo`: another
user's `/proc/<pid>/fd` is root-only.

`pe_holders` publishes the same pairing from the driver's own record, so the
pairing is readable in a guest that carries no `libfuriosa_smi.so`.

| Field | Value |
| --- | --- |
| Path | `/sys/class/rngd_mgmt/rngd!npu{N}mgmt/pe_holders` |
| Mode | `0644`, because the attribute is written as well as read |
| Read format | one line per held element, `<element> <process> <command>` |
| Write format | one line, `claim <element>` or `release <element>` |
| Idle | empty, zero bytes |
| Busy | one line per held element, in element order |
| Faulted | unchanged: the table answers tenancy, never health |

The command is written to sixteen bytes, the kernel's own width, and every
byte outside printable ASCII, which is `0x20` through `0x7e`, is replaced by
`?`, so one holder is always one line and a name carrying a newline cannot
forge a row.

An idle function answers zero bytes, which is the empty table `ps` prints when
nothing holds a core (**O**, the captured `furiosa-smi ps` output).

The write is the claim this driver can reach today. `store_holders` reads one
verb and one element from the line and carries the request to the table on
behalf of the writing process: the process number and the command name come
from `current`, so a writer names itself and cannot name another process or
another name. A write answers the byte count it consumed, or `-ENODEV` for a
device or element that does not exist, `-EBUSY` for an element another process
holds, and `-EINVAL` for a line that is neither verb or for a caller releasing
an element it does not hold. Four calls in the kernel half free every element
whose holder left before they answer: the `pe_occupancy` handler, both
`pe_holders` handlers, and `claim_current`, which the write's claim goes
through. §15.8 recounts them.

`furiosa-smi` does not read `pe_holders`. Nothing in this driver requires it
to. It is a window onto the record `ps` reaches by another route, and it is a
surface the vendor does not carry.

## 7. `device_state`

| Field | Value |
| --- | --- |
| Path | `/sys/class/rngd_mgmt/rngd!npu{N}mgmt/device_state` |
| Mode | `0444` |
| Format | one digit and one newline |
| Healthy | `0\n` |
| Faulted | `1\n` |
| Unread | `1\n` |
| Absent | the file does not exist, because the device does not |

`device_state` is `HEALTH_ATTRIBUTE` in
`contrib/polytime-machine-npu/src/arch/furiosa/rngd.rs:55`. The vendor rule is
`1` when `npu_hw_is_err` reports a hardware error, and otherwise the negated
response of a device-alive admin command, so `0` is healthy and the RNGD
polarity is the negation of Warboy's (**O**, `device_state_show:541`, which
emits `sysfs_emit(buf, "%d\n", 1)` at `:551` and
`sysfs_emit(buf, "%d\n", ret)` at `:566`).

This driver serves the first half exactly: a nonzero hardware-error word
answers `1`.

The installed 2026.3.1 source defines the admin command IDs and SQ/CQ layout;
[REVERSE_ENGINEERING.md](../../../REVERSE_ENGINEERING.md) pins its source hashes.
The current module uses the heartbeat word at doorbell `0x270` as its live
observation (**O**, `doorbell_address_map.h:87`, `HEARTBEAT_ADDR`). Its PCI
identity probe reads the hardware-error word and two heartbeat samples 1.1
seconds apart, then calls
`rngd_manage_establish_doorbell(chip, hardware, first, second)`.
This reading establishes `0` for a clear error word and advancing heartbeat.
The 2026-09-24 VFIO VM sample read `0x0` and `175676 -> 175678`; the next
`wasm-direct run` passed its management readiness and occupancy checks.

A synthetic management device and a function awaiting its first live reading
answer `1`. The identity stream establishes the record after attaching its
PCI function and the removal path forgets the record. The vendor's
`GET_DEVICE_ALIVE` admin response remains the exact equivalence gate for
devices whose heartbeat liveness and admin liveness differ.

A guest that carries no RNGD function therefore answers `1` here, and
`contrib/polytime-machine-npu/src/arch/furiosa/device.rs:47-54` refuses such a
device with `Furiosa device is not ready`. That refusal is the truthful
outcome of a guest with no function behind the device, and it is not a
statement about the card, which answers `0` when its firmware is alive.

## 8. What `status` reads that this driver does not publish

`furiosa-smi status`'s exact column set is **U**. The table below carries
every attribute the vendor driver publishes of its own that this driver does
not, each with the reason it stays unpublished, and three more that stand
elsewhere: `alloc_status` and `metrics` belong to the element devices, and
`is_rngd_max_secondary` stands in no listing of the card. Twenty-five of the
vendor's thirty-two are here and the other seven are published, in §4, §6, §7
and §9; twenty-five and seven are the thirty-two. §15 carries the command that
recounts all three numbers against the card's own listing. None of the
twenty-five is published, because publishing an unknown format invents one.

| Path | Why it is not published |
| --- | --- |
| `hw_error` | the format is a `<HW ERR STATUS>` header and then one `%-20s = %4s` line per `HW_ERROR_LIST` entry (**O**, `hw_error_show:1148` and `:1156`, `HW_ERROR_LIST` at `npu_mgmt_ncdev.c:65`), and the entry names are read from `hw_error_names[i]`, which is **U**; a bit index is not a name |
| `throttle_reason` | the value arrives through the admin command, whose ABI is **U** |
| `throttle_reason_list` | the same admin command |
| `heartbeat` | the word is at doorbell `0x270` (**O**, `doorbell_address_map.h:87`) and its print format is **U**; the doorbell window is the transfer stream's |
| `reboot_reason` | `COLD_RESET`, `WARM_RESET` or `0x%08x` of word `0x26c` (**O**), and which value selects which name is **U** |
| `coldboot_required` | the word is at doorbell `0x48` (**O**) and its print format is **U** |
| `fw_version` | the string arrives through the admin command, whose ABI is **U** |
| `npu_governor`, `npu_governor_list`, `npu_clocks` | the admin command, and the governor name strings are **U** |
| `cur_pe_ids`, `new_pe_ids`, `remove_pe_ids` | fusion-node creation belongs to the node stream |
| `indicator_led`, `pe_ipc_timeout_ms`, `pe_timer_onoff`, `pe_timer_period_ms`, `npu_timezone`, `vf_num` | each is a control surface reached through the admin command |
| `board_revision`, `soc_id`, `device_uuid`, `device_sn`, `device_pn`, `pert_version`, `is_rngd_max_secondary` | device identity beyond the PCI header, read through the admin command |
| `alloc_status`, `metrics` | processing-element attributes, on the node stream's devices |

`drain` has no management path at all: RNGD 2026.3.1 defines no attribute of
that name, and a search of all 456 recorded function contracts finds only
`pe_ipc_cq_drain` at `pe_ipc.c:208`, an internal completion-queue drain (**O**).
This driver publishes nothing for it and invents nothing.

## 9. The attributes that carry a recorded constant

| Attribute | Value | Evidence |
| --- | --- | --- |
| `platform_type` | `FuriosaAI\n` | **O**, `npu_mgmt.h:48` |
| `device_type` | `RNGD\n` | **O**, `npu_mgmt.h:50` |
| `npu_id` | the function index and a newline | **O**, `npu_id_show:1009`, which emits `sysfs_emit(buf, "%u\n", mctrl->npu_id)` at `:1013` |
| `version` | `0.1.0, wasm-direct\n` | format **O**, `version_show:569`; values are this driver's |
| `busname` | the bus device's name and a newline | **O**, `busname_show:462`, which emits `snprintf(buf, PAGE_SIZE, "%s\n", pci_name(mctrl->pdev))` at `:467` |

`version` deserves its own sentence. The vendor's `version_show` is one
statement, `sysfs_emit(buf, "%s, %s\n", NPU_MOD_VERSION, NPU_COMMIT_NUMBER)` at
`:571`, and `version.h` defines those as `2026.3.1` and `e28c5c0`, which is
exactly the `device driver 2026.3.1, e28c5c0` line `furiosa-smi version` prints
(**O**). This driver publishes the vendor's **format** and its own **values**.
`furiosa-smi version` therefore prints `device driver 0.1.0, wasm-direct`
against this driver. Publishing `2026.3.1, e28c5c0` would name a driver this is
not, and no acceptance is worth that.

`busname` reads the name of the parent device and copies it, stopping at the
terminator the kernel wrote. A management device with no parent answers
`-ENODEV`.

## 10. Release without a release call

A holder that exits without releasing must lose its elements with nobody
calling anything. That happens in one place, and this is the whole path:

1. A process opens `/dev/rngd/npu{N}pe{k}`. The node stream's open handler
   calls `claim_current(chip, element)` in
   `examples/furiosa-npu-driver-rngd/guest/src/kmod/manage.rs`, which reads the
   caller's thread-group identifier, its incarnation and its command name from
   `task_struct` and claims the element.
2. The process dies, by any route: a signal, a fault, `exit_group`, or the OOM
   killer.
3. The kernel runs `exit_files` for the dying task, which drops every file
   descriptor it holds.
4. The last reference on that open file drops, and the kernel runs `__fput`,
   which calls the file's `release` operation.
5. The node stream's release handler calls `release_element(chip, element)` in
   `examples/furiosa-npu-driver-rngd/guest/src/kmod/manage.rs`, which reads the
   slot's holder and clears the holder out of the state word.
6. `pe_occupancy` reads `0` at that element on the next read, and `pe_holders`
   loses its line.

Nothing in that chain is a timer, a poll or a watchdog. Steps 3 and 4 are the
kernel's own accounting for a dying task, and step 5 is a file operation the
kernel invokes. This is the same mechanism the vendor uses:
`npu_pe_ncdev_release:292` takes `pe_data_lock` at `:320` and clears the same
bits at `:321`, from the file's release handler, which is why an abnormal exit
frees a vendor core too (**O**).

`release_element` takes the element and not a process **because** of step 4:
`__fput` may run on a worker rather than on the holder, so `current` is not the
holder there. The file being released is the file that claimed the element, so
the element is freed without naming a process, and the answer is correct on
either path.

Two further entry points exist for callers that do know the process.
`release_process(process)` frees every element that process holds across every
function, which is what a management node does when a process that opened it
exits. `rngd_manage_release(chip, element, process)` frees one element and
refuses with `-EINVAL` when the caller is not its holder.

**The level of this section is `compiles`.** The chain above is the kernel's
documented behaviour and this driver's code, and no guest has run it, because
steps 1 and 5 need the processing-element character devices, which are the node
stream's and do not exist yet. This stream's own `pe_holders` write calls
`claim_current` and `release_current`, and nothing else calls either, so a
claim and a release are reachable in a guest today and the descriptor that
would make them automatic is not. `release_element` is the call step 5 names,
and no caller in this tree makes it. §13 carries the check that raises the
level.

## 11. The answer of every path, by state

| Path | Idle | Busy | Faulted | No device |
| --- | --- | --- | --- | --- |
| `pe_occupancy` | `0\n` ×8 | `1\n` at each held element | unchanged | absent |
| `pe_holders` | empty | one line per holder | unchanged | absent |
| `device_state` | `0\n` when read, `1\n` when not | same as idle | `1\n` | absent |
| `npu_id` | the index | the index | the index | absent |
| `platform_type` | `FuriosaAI\n` | same | same | absent |
| `device_type` | `RNGD\n` | same | same | absent |
| `version` | `0.1.0, wasm-direct\n` | same | same | absent |
| `busname` | the bus name, or `-ENODEV` | same | same | absent |

"Busy" is a function at least one of whose elements is held. "Faulted" is a
function whose hardware-error word is nonzero. The two are independent: a
faulted function can be busy, and a healthy one can be idle.

## 12. The codes the kernel boundary carries

| Code | Name | When |
| --- | --- | --- |
| `-19` | `ENODEV` | no device carries that function, or no element that index |
| `-16` | `EBUSY` | another process holds the element |
| `-22` | `EINVAL` | the caller holds no such element, or a claim names process zero |
| `-11` | `EAGAIN` | the holder moved while a reader was reading it |
| `-28` | `ENOSPC` | the buffer holds fewer bytes than the attribute needs |

`EAGAIN` is a reader's answer alone. A claim answers what
`npu_pe_ncdev_open` answers, which is the reservation it made or `-EBUSY`
naming the holder, and a release answers the exchange it made or `-EINVAL`.
Both answer `-ENODEV` for a function or an element the table does not carry,
and a claim answers `-EINVAL` for process zero. Neither carries `EAGAIN`: a
claim's look at an owned field area ends in `-EBUSY`, and a release's turn on
a moved state word ends in whatever the word it reads next says.

A sysfs `show` answers a byte count or one of these codes in the same width,
which is why the rendering answers both through one value. No path in this
driver panics, and no path allocates.

## 13. The checks that raise a level

Every one runs inside a QEMU guest. A result obtained on the build host is void
even when it is correct. Each check is one guest command, and the check that
reads an element while its writer holds it is one command for that reason: the
process the driver records as a holder is the shell that ran the write, and a
shell that exits with its command leaves its elements to the next reader's
`reap`.

1. **The attribute publishes and carries its format.**

   ```
   rmmod furiosa_rngd 2>/dev/null
   insmod /furiosa_rngd.ko functions=1; echo rc=$?
   B=/sys/class/rngd_mgmt/rngd!npu0mgmt
   ls -d /sys/class/rngd_mgmt
   ls /sys/class/rngd_mgmt
   ls $B/ | sort
   ls $B/ | wc -l
   ```

   The module parameter creates a management device with no function behind
   it, which proves the class, the device, the attribute and the format, and
   proves nothing about hardware. The directory owes eleven names and this
   driver owes eight of them: sysfs adds `power`, `subsystem` and `uevent` to
   every device it publishes, and this device carries no `dev` because its
   device number is zero (§3). Eight is this driver's count and eleven is the
   directory's, and they are two statements rather than one.

2. **The rendering answers in kernel context.**

   ```
   dmesg | grep "manage:"
   ```

   The self-exercise prints the idle rendering, a claim, the held rendering
   and a release. It is a self-exercise and not a test: it proves the code
   runs in kernel context and proves nothing about a reader.

3. **The table's contracts hold.** Build
   `examples/furiosa-npu-driver-rngd/guest/tests/manage.rs` on the host with
   `cargo build --tests`, carry the test executable into the guest image and
   run it there:

   ```
   /tests/manage --test-threads=1
   ```

   It takes no argument and touches no device.

4. **A claim and a release survive the kernel boundary**, in one guest command
   and therefore in one shell:

   ```
   B=/sys/class/rngd_mgmt/rngd!npu0mgmt
   echo "claim 3" > $B/pe_holders
   cat $B/pe_occupancy | tr "\n" ","; echo
   cat $B/pe_holders
   echo "release 3" > $B/pe_holders
   cat $B/pe_occupancy | tr "\n" ","; echo
   cat $B/pe_holders | wc -c
   ```

   `echo` is a shell builtin, so the process the driver records as the holder
   is the shell running this command, and that shell stands for every line
   below the write. `claim 3` names element 3, which is the fourth field of
   `pe_occupancy`, so the answer owed is `0,0,0,1,0,0,0,0,`, then one row
   naming that shell, then the eight zeroes again and an empty table. This
   needs no character device and no hardware.

   **Why one command.** Every read of `pe_occupancy` and of `pe_holders` frees
   the elements of holders that have left, before it renders (§4, §6). A check
   that writes in one guest command and reads in the next hands the element to
   a shell that exits with the command, so the next reader reaps it, the table
   is empty and the `release` that follows answers `-EINVAL`. §13.1 carries
   both readings, the two-command one and this one.

5. **The release frees an element with nobody calling anything.** This one
   waits for the node stream's processing-element nodes:

   ```
   B=/sys/class/rngd_mgmt/rngd!npu0mgmt
   sh -c 'exec 9<> /dev/rngd/npu0pe0; sleep 5' &
   holder=$!
   sleep 1
   cat $B/pe_occupancy | tr "\n" ","; echo
   cat $B/pe_holders
   kill -9 $holder
   sleep 2
   cat $B/pe_occupancy | tr "\n" ","; echo
   cat $B/pe_holders | wc -c
   ```

   The answer owed is `1,0,0,0,0,0,0,0,` and one row while the holder stands,
   and the eight zeroes and an empty table once it is killed. The open handler
   that would make the first half true is §14's, and until it calls
   `claim_current` this check answers the second half twice.

### 13.1 The guest run that performed them

One boot of one initramfs, made by
`examples/furiosa-npu-driver-rngd/runner` with `--no-module`, so every load in
it is a command's own. The module it carried is the one this tree builds:

```
$ cd /mnt/build/polytime-npu-work/09bf-a5-module
$ sha256sum furiosa_rngd.ko | cut -d' ' -f1
76e931387ef028be456371bf16231f406ecbfbe9a0b2212cfc7885c3d8efd856
$ wc -c furiosa_rngd.ko | cut -d' ' -f1
1307952
```

The run stands at `/mnt/build/polytime-npu-work/09bf-a5-guest2/`, one file per
command under `guest/`, and the commands it ran stand in
`guest/commands.txt` word for word as §13 spells them. Every reading below
runs from that directory:

```
$ cd /mnt/build/polytime-npu-work/09bf-a5-guest2
```

**Check 1 answered**, `guest/command-1.log`, after the module's own load
lines:

```
$ tail -15 guest/command-1.log
rc=0
/sys/class/rngd_mgmt
rngd!npu0mgmt
busname
device_state
device_type
npu_id
pe_holders
pe_occupancy
platform_type
power
subsystem
uevent
version
11
```

Eight names are this driver's, three are sysfs's own, and eleven is what the
directory answers.

**Check 2 answered**, `guest/command-2.log`. Each line carries the kernel's
timestamp and `furiosa_rngd:` ahead of the module's own text, which this
reading strips, and the module's lines run wider than eighty columns, which
this reading folds:

```
$ sed 's/^.*furiosa_rngd: //' guest/command-2.log | fold -w 76
manage: elements=8 functions=8 device_state=1 health=unestablished occupancy
_fields=8
manage: self-exercise idle=0,0,0,0,0,0,0,0 claim=0 held=1,0,0,0,0,0,0,0 rele
ase=0
manage: attach npu0mgmt=0
manage: 1 of 1 management devices attached
```

The four lines are the idle rendering, a claim, the held rendering and a
release, and then the attach this parameter asked for.

**Check 3 answered**, `guest/command-3.log`, fifteen cases and this result
line:

```
$ grep 'test result' guest/command-3.log | fold -w 76
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;
 finished in 0.07s
```

**Check 4 as two commands fails, and it is right to.** The writing shell exits
with command 4, so command 5 reaps element 3 before it renders anything:

```
$ cat guest/command-4.log
[    4.762523] furiosa_rngd: FUNCTION rngd_manage_claim_identified OK
rc=0
$ cat guest/command-5.log
[    4.788323] furiosa_rngd: manage: npu0 element 3 freed, holder 117 left
[    4.788625] furiosa_rngd: FUNCTION rngd_manage_release_identified OK
[    4.788862] furiosa_rngd: FUNCTION rngd_manage_occupancy OK
0,0,0,0,0,0,0,0,
[    4.800489] furiosa_rngd: FUNCTION rngd_manage_holders OK
sh: write error: Invalid argument
rc=1
```

The driver says what it did: it freed element 3 because holder 117 had left.
The eight zeroes, the empty table and the `-EINVAL` of the release are the
correct answers to a claim whose holder is gone.

**Check 4 as one command passes as written**:

```
$ cat guest/command-6.log
0,0,0,1,0,0,0,0,
3 126 sh
0,0,0,0,0,0,0,0,
0
```

The fourth field is `1` while the writer holds it, the row names element 3,
process 126 and the command `sh`, and both answers return after the release.

**Check 5 answers the second half twice**:

```
$ cat guest/command-7.log
0,0,0,0,0,0,0,0,
0,0,0,0,0,0,0,0,
0
```

The holder held an open descriptor on `/dev/rngd/npu0pe0` for the first
reading, and the bitmap did not follow it, because the node stream's open
handler calls nothing in this table yet (§10, §14). The check is written to
fail here rather than to agree with what this driver happens to do.

### 13.2 The level each section stands at

| Section | Level | What raised it |
| --- | --- | --- |
| §2 the class | works in the guest | check 1: `/sys/class/rngd_mgmt` answered |
| §3 the device and its path | works in the guest | check 1: `rngd!npu0mgmt` listed in that class |
| §4 `pe_occupancy` | works in the guest | check 4: eight fields, the fourth `1` under a held element |
| §5 the holder table | works in the guest | checks 3 and 4: fifteen host cases in the guest, and one claim and one release through the kernel boundary |
| §6 `pe_holders` | works in the guest | check 4: the row `3 126 sh` |
| §7 `device_state` | works in the guest | the harness check 75 read `1`, which §7 specifies for a function with no liveness reading behind it |
| §8 what `status` reads | none | nothing is published, so nothing rises |
| §9 the recorded constants | works in the guest | the harness check 75 read `0`, `FuriosaAI`, `RNGD`, `0.1.0, wasm-direct`, and check 76 read `busname`'s `ENODEV` |
| §10 release without a release call | compiles | check 5 answered idle under a held descriptor |

The harness readings named here are checks 75 and 76 of
`hack/polytime/furiosa-npu/validate-rngd-driver-vm.py`, in the run at
`/mnt/build/polytime-npu-work/09bf-a5-before/rngd-driver-vm.json`, where both
are recorded as passed with the bytes they read.

## 14. One change this stream needs in a file it does not own

**The node stream owns the two calls that make a claim a descriptor.** Its
processing-element open handler calls `manage::claim_current(chip, element)`
and answers its code to userspace unchanged; its release handler calls
`manage::release_element(chip, element)`. Both are `pub(crate)` in
`examples/furiosa-npu-driver-rngd/guest/src/kmod/manage.rs`. This stream's own
`pe_holders` write is the only caller of `claim_current` today, and
`release_element` has no caller at all: that write releases through
`release_current`, which names the writing process. Until the node stream
calls them, a held element and an open descriptor are two facts rather than
one, which is the whole of what §10 step 1 and step 5 wait for.

The module root needs nothing from this stream any more. `Drop for
FuriosaRngd` in `examples/furiosa-npu-driver-rngd/guest/src/kmod/main.rs` runs
`teardown`, which calls `identity::furiosa_rngd_unregister`, `node::stop` and
`manage::stop` in that order, so the class this stream registered is destroyed
before the module's text is freed and `rmmod` needs no module reference held
against it.

## 15. Every count above, and the command that recounts it

Each count stated above is recounted here from the thing it counts.
The commands run from the repository root, and every answer below is the
answer the command gave. Two shell variables stand for two sources:

```
$ INDEX=contrib/polytime-machine-npu/tests/reference/rngd-control-source.json
$ DOC=contrib/polytime-machine-npu/docs/furiosa/rngd/DRIVER_MANAGEMENT.md
```

### 15.1 Eight elements, and therefore eight fields (§4, §5, §11)

```
$ jq -r '.definitions[] | select(.name == "NPU_PE_NUM")
>    | "\(.name) \(.expression) \(.file):\(.line)"' "$INDEX"
NPU_PE_NUM 8 npu_fn_config.h:76
```

### 15.2 The vendor's thirty-two attributes, and where each one stands (§6, §8)

The card's own listing is the count, and the sections above account for every
name in it:

```
$ python3 - <<'EOF'
> import re
> facts = '/mnt/build/polytime-npu-work/receipt-facts/RECEIPT_FACTS.md'
> lines = open(facts).read().split('\n')
> first = next(i for i, l in enumerate(lines)
>              if l.startswith('  board_revision'))
> last = next(i for i, l in enumerate(lines[first:], first) if not l.strip())
> listed = set(' '.join(lines[first:last]).split())
> kernel = {'dev', 'power', 'subsystem', 'uevent'}
> published = {'busname', 'device_state', 'device_type', 'npu_id',
>              'pe_occupancy', 'platform_type', 'version', 'pe_holders'}
> doc = open('contrib/polytime-machine-npu/docs/furiosa/rngd/'
>            'DRIVER_MANAGEMENT.md').read().split('\n')
> start = next(i for i, l in enumerate(doc) if l.startswith('## 8. '))
> end = next(i for i, l in enumerate(doc) if l.startswith('## 9. '))
> skipped = set()
> for line in doc[start:end]:
>     if line.startswith('| `'):
>         skipped |= set(re.findall(r'`([a-z0-9_]+)`', line.split('|')[1]))
> own = listed - kernel
> print('listed', len(listed), 'kernel', len(kernel), 'own', len(own))
> print('published of the own', len(published & own),
>       'not published by the vendor', ' '.join(sorted(published - own)))
> print('section 8 names', len(skipped), 'of the own', len(skipped & own))
> print('elsewhere', ' '.join(sorted(skipped - own)))
> print('own accounted for', len((published | skipped) & own))
> print('unaccounted', len(own - published - skipped))
> EOF
listed 36 kernel 4 own 32
published of the own 7 not published by the vendor pe_holders
section 8 names 28 of the own 25
elsewhere alloc_status is_rngd_max_secondary metrics
own accounted for 32
unaccounted 0
```

Seven and twenty-five are the thirty-two, nothing of the thirty-two is
unaccounted for, and `pe_holders` is this driver's own surface rather than
one of the vendor's, which is what §6 states.

### 15.3 A claim is six steps (§5)

```
$ sed -n '/^1\. Read `state`/,/^6\./p' "$DOC" | grep -c '^[0-9]\.'
6
```

### 15.4 A claimant looks 1024 times (§5)

```
$ grep -n 'const ATTEMPTS' \
>   examples/furiosa-npu-driver-rngd/guest/src/manage.rs
626:const ATTEMPTS: usize = 1024;
```

### 15.5 The 456 contracts searched for `drain` (§8)

```
$ jq -r '.counts.functions' "$INDEX"
456
$ jq -r '[.function_contracts[] | select(.name | test("drain"))
>    | "\(.name) \(.file):\(.line)"] | .[]' "$INDEX"
pe_ipc_cq_drain pe_ipc.c:208
```

One name in 456 carries `drain`, and it is an internal completion-queue
drain, so no management attribute of that name exists to publish.

### 15.6 Eleven names in the directory, eight of them this driver's (§3, §13)

Read out of the guest run of §13.1, where `LOG` is that run's first command:

```
$ LOG=/mnt/build/polytime-npu-work/09bf-a5-guest2/guest/command-1.log
$ tail -12 "$LOG" | head -11 | wc -l
11
$ tail -12 "$LOG" | head -11 | grep -vxE 'power|subsystem|uevent' | wc -l
8
```

### 15.7 A release has three answers (§5, §12)

```
$ awk '/^pub fn release_identified\(/,/^}/' \
>   examples/furiosa-npu-driver-rngd/guest/src/manage.rs \
>   | grep -oE 'Refusal::[A-Za-z]+|Ok\(\(\)\)' | sort | uniq -c
      1 Ok(())
      1 Refusal::Absent
      3 Refusal::NotHeld
```

Three answers leave that function: the exchange it made, `Refusal::Absent`,
which is `-ENODEV`, and `Refusal::NotHeld`, which is `-EINVAL` and is reached
from three places.

### 15.8 Four calls reap before they answer (§6)

```
$ awk '/^[^ ].* fn [a-z_]+\(/ { name = $0 }
>      /^ +reap\(chip\);$/ { print FNR, name }' \
>   examples/furiosa-npu-driver-rngd/guest/src/kmod/manage.rs
769 unsafe extern "C" fn show_occupancy(
795 unsafe extern "C" fn show_holders(
837 unsafe extern "C" fn store_holders(
1076 pub(crate) fn claim_current(chip: u32, element: usize) -> c_int {
```
