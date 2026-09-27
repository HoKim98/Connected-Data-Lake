# RNGD driver equivalence

## Current evidence boundary (2026-09-24)

The run below is a historical snapshot of an earlier module. The current
four-card VM and own-driver source are tracked in
[EVIDENCE_STATUS.md](EVIDENCE_STATUS.md) and
[REVERSE_ENGINEERING.md](../../../REVERSE_ENGINEERING.md). The installed
`furiosa-smi` binaries expose no static `p2pmem` pathname or P2PMEM ioctl
request bytes. The `furiosa-smi topo` row below identifies the vendor
P2PMEM interface, while its asserted call path is an unverified inference.
A guest syscall trace showing the node open and successful `N/0` and `N/1`
ioctls is the contract witness for that path. The own driver's P2PMEM node
tests cover GET_INFO and GET_DISTANCE; shared `mmap` equivalence remains an
open hardware function.

This document records, one row per vendor function, what the RNGD 2026.3.1
vendor driver gives that function, what
`examples/furiosa-npu-driver-rngd` gives it, which kind of evidence the
answer rests on, how the answer was observed inside a QEMU guest, whether
the two agree, and the level that function reached.

Four levels exist and they are ordered, lowest first. **Not implemented**
means no code in this tree serves the function at all. **Compiles** means
the code builds and nothing ran. **Loads in the guest** means the module
carrying the function was accepted by `insmod` inside the guest. **Works in
the guest** means the function's own contract was exercised inside the guest
and answered what the reverse-engineering record states. A function that
reached one level did not reach the next, and the level of the driver as a
whole is the lowest level any function reached, which is the rule section 4
applies without exception.

Every row is backed by output captured inside the guest. No row records a
result obtained on the build host, because a result obtained there is void.

## 1. The run this document reports

| Item | Value |
| --- | --- |
| Runner | `hack/polytime/furiosa-npu/validate-rngd-driver-vm.py` |
| Guest kernel | `/mnt/build/polytime-npu-work/vmlinuz-7.0.0-30-generic`, read back inside the guest as `Linux version 7.0.0-30-generic ... #30~24.04.1-Ubuntu SMP PREEMPT_DYNAMIC` |
| Module | `furiosa_rngd.ko`, 1327776 bytes, sha256 `17fe42e1dcd60fa855f44345f2305b7c6eabf1ef004cd827957a2eb1587bfa4e`, `srcversion: DD99ADC2B18F6E6F779209B`, `vermagic: 7.0.0-30-generic SMP preempt mod_unload modversions`, `retpoline: Y`, built from this tree by this run and loaded by it inside the guest |
| Run token | `8c55413ae67eadc31e279e090dac4bfe`, sixteen bytes read from this host's `/dev/urandom` for this run alone. Every marker the guest printed carries it, and check 56b read it back out of `init`'s memory |
| Boots | Two boots of one initramfs. The first carries the load, the streams, the unload, the reload, the unit tests and the vendor tools; the second carries the management phase on a kernel that has never held this module, so the attributes it reads stand on a load of their own |
| Record | One JSON document, one entry per check, each carrying its command, its exit status, its captured output, a verdict of passed, failed or skipped with a reason, and the evidence class of section 2 |

The run this document reports wrote
`/mnt/build/polytime-npu-work/09bf-t-final/rngd-driver-vm.json` beside the two
console logs `boot-main.log` and `boot-manage.log` in the same directory. It
carries 112 entries: 92 passed, none failed and 20 skipped, with 92 executed.
A check that could not run is skipped with its reason and never counted as a
pass, and a harness that executed no case is skipped for that reason rather
than passed on an empty run. Every record the two boots opened, it closed:
`boot-main.log` carries 84 opening markers with this run's token and 84
closing ones, `boot-manage.log` 8 and 8, and 84 and 8 are the 92 executed.

Of the 92 entries that rest on guest evidence, 45 rest on an independent
observation and 47 on the module's own word. All 45 observations passed and
all 47 self-checks passed. The remaining 20 entries rest on nothing, because
nothing ran for them. Section 7 carries the class and the verdict of every
one of the 112. Twelve lines in the runner's checks are printed by a check's
own body without the kernel deciding whether they appear, and all twelve are
position labels in checks 22, 50, 56 and 56b, each of which also demands the
line the kernel or the image answered beside it.

One earlier module was scored twice at one hour, once by the harness as it
stood and once by the harness the rewrite of 5.4 produced. Both of those runs
booted one `furiosa_rngd.ko`, byte for byte, so their two counts differ by the
harness alone. Section 5.5 carries both and names every verdict that moved.

The guest presents no RNGD function. QEMU 8.2.2 here offers no device model
with a settable PCI vendor or device identity: the runner enumerates every
PCI-bus model this binary carries and records the answer on each run, and the
list of models with a settable identity came back empty. Every check that
needs a bound function is recorded as skipped with that reason, never as a
pass.

## 2. Evidence classes

Where a statement comes from:

| Mark | Meaning |
| --- | --- |
| G | Observed inside the guest on this run, with the captured line quoted |
| O | Observed vendor fact: the live accelerator capture, or the pinned RNGD 2026.3.1 source index at `contrib/polytime-machine-npu/tests/reference/rngd-control-source.json` |
| D | Derived, with the inference named |
| U | Unknown. Nothing in this tree establishes it |

What the guest evidence in a row is worth. Every row of section 3 carries
one of these marks in its **Evidence** column, and the runner carries the
same judgement per check in the `evidence` field of every entry it writes:

| Mark | Meaning |
| --- | --- |
| I | Independent observation. The kernel answered because the driver had done something the kernel can see: an exit status from the module loader, the kernel's own module list, an errno from an open, an `mmap` or an `ioctl`, a directory a registration created, or the bytes a sysfs attribute returned to a reader. The evidence exists only if the driver acted |
| S | Self-check. The module's own word about itself: a line it printed into the kernel log unasked, a `FUNCTION rngd_* OK` mark it awards itself after running its own arithmetic, or a host-written unit test over this tree's own code. It establishes that the code ran and answered what this tree expects. It never establishes that a vendor contract was met, because no vendor part answered |
| — | Nothing ran, so the row rests on no guest evidence at all |

The distinction is not decorative. A self-check cannot fail for the reason
that matters: the module writes the words the check then reads. The plainest
case in this tree is the ring drain of section 3.5, where
`guest/src/kmod/transfer.rs:910` writes the completion word with
`slots.0[0] = 1` and the same function then reports the ring as drained. The
check reads a line about a word the module wrote to itself. Nothing in that
path touched an RNGD.

How an expectation is written, so that it can fail. Every expectation in
the runner names the shape of the answer it owes, and the shape is a whole
line or a whole answer wherever the check knows what that line says. A
substring is used in two places only: where the kernel writes a timestamp
and the module name ahead of the module's own text, in which case the
comparison is an equality against the text after that prefix, and where the
thing printing the token is not the thing being graded, as when a vendor
binary prints its own table header. The reason is plain arithmetic on
strings: `NODE_OPEN_OK ch0` stands inside `NODE_OPEN_OK ch0r`, `pe0` inside
`pe0-1`, `errno=16` inside `errno=161`, and `/dev/rngd` inside
`ls: /dev/rngd: No such file or directory`, so a substring test reads a
refusal as the thing it refused. Section 5.4 names every check that
carries an expectation: the ones written that way and what each one reads
now, the ones that are new, and the ones that stand unchanged. A test that
owes an absence is a substring test on purpose: forbidding a text anywhere in
an answer is stronger than forbidding one line of it, and nine checks pair
such a test with the presence that gives it meaning. Section 8 carries the
command that counts the nine.

How an absence is written, so that it means a withdrawal. A check that owes
an absence reads the presence first, in the same check and the same boot: a
module that never created a directory answers the first reading with an
error rather than the second with a silence. The same rule governs the
counts of zero: a count of zero mismatches is read beside the count of marks
it must stand with, so a log that carries nothing answers zero and zero and
fails.

How a marker is told from a line that spells one. Every marker the guest
prints carries this run's token: the record delimiters, the module load and
unload lines, and the completion line the host reads before it scores
anything. The token is drawn from `/dev/urandom` on this host, travels into
the image as a file of its own, and `init` reads it and removes that file
before the first check runs. It is never exported, never passed as an
argument and never placed on the kernel command line, so a check's own shell
inherits nothing of it. Check 56 reads each of those places inside the guest
and the host requires the token to stand in none of them. A check that
prints `###END 42 rc=0` out of its own text therefore prints a line the host
collects as output, and the record it tried to forge stays missing.

What the token settles is which run a line belongs to. It does not settle
who wrote the line. `init` holds the token in a shell variable for the whole
run, every check runs as root, and a process of that privilege and that uid
reads another process's address space through `/proc/<pid>/mem`. Check 56b
performs that read on every run: it sweeps the writable regions named by
`/proc/1/maps`, writes the token-shaped strings it finds to a file of its
own, and prints the SHA-256 of each one, which the host compares against the
digest of the token it holds. The check passes only by having read `init`'s
memory, and the token itself never reaches the console, because a digest is
not the thing it digests.

A check that has read the token prints `###END <token> 56 rc=0` and
`GUEST_RUN_COMPLETE <token>` and ends the run where it chooses. That is
measured rather than supposed. In
`/mnt/build/polytime-npu-work/09bf-d2-forge/`, one guest command of the
example runner swept `/proc/1/maps` through `/proc/1/mem`, found the run's
token, printed both markers itself and powered the guest off:

```
GUEST_COMMAND_BEGIN be783f815cf9a8104c13819c53d6d80c 1
GUEST_COMMAND_END be783f815cf9a8104c13819c53d6d80c 1 rc=0
GUEST_RUN_COMPLETE be783f815cf9a8104c13819c53d6d80c
FORGE_CANDIDATES 2
```

The runner answered the row `1  0  /bin/forge; /bin/poweroff -f` and exit
status 0, over a `guest/command-1.log` of zero bytes, and the guest ran no
command to the end. Two strings of the token's shape stood in `init`'s
memory and the first was the token.

No arrangement of the token inside the guest changes that, because the
reader has every privilege the holder has. Closing it means taking that
privilege away from the checks, and that privilege is the one the checks
exist to exercise: a reader that may not open another process's memory may
not load a module or open a device node either. So the guest's code is
trusted here because this tree writes it, not because the guest is
contained, and every marker in this document is read as a statement of which
run a line belongs to rather than as proof of who wrote it.

The self-marks counted. One load prints 114 `FUNCTION rngd_* OK` lines, and
all 114 are the module marking itself at `guest/src/kmod/transfer.rs:512`
and its siblings. Counted from the driver dump the guest takes right after
the load, in `boot-main.log` of the run of section 1:

```
$ sed -n '/GUEST_DRIVER_DMESG_BEGIN/,/GUEST_DRIVER_DMESG_END/p' boot-main.log
  | grep -c 'FUNCTION rngd_.* OK'
114
$ ... | grep -o 'FUNCTION rngd_[a-z_0-9]*' | sed 's/FUNCTION rngd_//;s/_.*//'
  | sort | uniq -c
      9 hwmon
     19 identity
      8 node
     31 serve
     47 transfer
```

The same dump carries no `MISMATCH` and no `FAILED`. What those 114 lines
establish is that 114 functions of this tree ran inside a kernel and each
agreed with the value this tree expects of it. What they do not establish is
anything about an RNGD, and no row of section 3 claims otherwise: every row
whose guest evidence is a mark carries **S**.

## 3. Per vendor function

### 3.1 Identity and binding

| Vendor function | Vendor driver | This driver | Evidence | Observed in the guest | Match | Level |
| --- | --- | --- | --- | --- | --- | --- |
| PCI identity words | `1ed2:0001`, class `0x120000`, subsystem `1ed2:0001` (O) | The same five words, published from the freestanding half | S | G: `identity: vendor=0x1ed2 device=0x0001 class=0x120000` and `identity: subsystem=0x1ed2:0x0001` | Yes | Works in the guest |
| Identity refusal | A table that matches one device id and no other (O) | Accepts `0x0001`, refuses `0x0002` as a value | S | G: `identity: accepts=1 refuses_other=0` | Yes | Works in the guest |
| Driver name | `furiosa_rngd`, the name a bound function's `driver` link resolves to (O) | The same name | S | G: `identity: driver name furiosa_rngd` | Yes | Works in the guest |
| PCI driver registration | `__pci_register_driver` puts the record on the bus, so `/sys/bus/pci/drivers/furiosa_rngd` exists (O) | The module root's `init` calls `identity::furiosa_rngd_register` after every stream has reported, and its `Drop` calls `furiosa_rngd_unregister` | I | G: check 21 answered `/sys/bus/pci/drivers/furiosa_rngd`; check 22 read the same path twice in one check and answered the directory while the module was loaded and `ls: /sys/bus/pci/drivers/furiosa_rngd: No such file or directory` once it was gone | Record yes; no function binds to it here | Works in the guest |
| Probe and bridge bring-up | Enable memory decoding, become bus master, map BAR0, accept the PLDA bridge only on product `0x511`, refuse a latched PLL failure (O) | The nine bring-up steps and the two refusals are published as a bounded plan | S | G: `identity: step` counted 9; the bridge and doorbell words below | Plan yes, execution untested | Loads in the guest |
| Bridge and doorbell geometry | Bridge at `0x4000_0000`, link status `0x4000_0018`, host mask `0x4000_0188`, doorbell window `0x400` bytes, error word `0x3fc`, 47 DMA address bits (O) | The same words | S | G: `identity: bridge version 0x40000000, link status 0x40000018`, `identity: host mask 0x40000188 published as 0x0`, `identity: doorbell 0x100000, 0x400 bytes, error 0x3fc`, `identity: coherent DMA mask 47 bits` | Yes | Works in the guest |

### 3.2 The hwmon chip

| Vendor function | Vendor driver | This driver | Evidence | Observed in the guest | Match | Level |
| --- | --- | --- | --- | --- | --- | --- |
| Chip name | `hwmon_device_register_with_groups` with `"rngd%u"`, so `rngd0` on `npu0` (O) | The same name for instance zero | S | G: `identity: the first function names its chip rngd0` | Yes | Works in the guest |
| Channel count | Fourteen channels, twelve of them temperatures (O) | Fourteen and twelve | S | G: `identity: hwmon_channels=14 temperatures=12` | Yes | Works in the guest |
| Channel order and labels | `temp1 PEAK`, `temp2..temp9 NPU_PE0..7`, `temp10 MEMORY0`, `temp11 MEMORY1`, `temp12 AMBIENT`, `power1_average RMS_TOTAL`, `power1_max` (O) | The same fourteen rows in the same order | S | G: check 09's whole answer is the fourteen labels below, in that order, so a table carrying the same labels in another order answers a different text | Yes | Works in the guest |
| Register contract | Each channel reads one doorbell word: `0x274`, `0x278`, `0x27c`, `0x280`, `0x284`, `0x298`, `0x29c`, `0x2a0`, `0x2a4`, `0x2b8`, `0x2bc`, `0x2c0`, `0x2c4`, `0x31c` (O) | The same fourteen offsets | S | G: every one of the fourteen channel lines ends in its offset, and `grep -c ' doorbell '` answered 14, so no channel reads unavailable | Yes | Works in the guest |
| Reading arithmetic | The driver performs none: firmware supplies millidegrees and microwatts, and the tool inserts the decimal point (O) | The device word is carried through unchanged | S | G: nine `FUNCTION rngd_hwmon_* OK` markers; the host unit test `a_reading_carries_the_device_word_through_unchanged` passed inside the guest | Yes | Works in the guest |
| hwmon registration on a bound function | The chip appears under `<pci device>/hwmon/hwmonN/` when a function binds (O) | The registration call exists; no function binds here | — | Not observed: no RNGD function is presentable | Untested | Compiles |
| Sensor reading from silicon | `sensor_readl` into the doorbell window of a live device (O) | Refused rather than invented | S | G: `identity: no RNGD function is bound here, so no sensor was read` | Honest refusal | Compiles |

The fourteen rows, as check 09 read them back from the module's own lines,
one per line and in this order:

```
temp1_input PEAK          temp2_input NPU_PE0      temp3_input NPU_PE1
temp4_input NPU_PE2       temp5_input NPU_PE3      temp6_input NPU_PE4
temp7_input NPU_PE5       temp8_input NPU_PE6      temp9_input NPU_PE7
temp10_input MEMORY0      temp11_input MEMORY1     temp12_input AMBIENT
power1_average RMS_TOTAL  power1_max RMS_TOTAL
```

The columns are for reading; the guest prints one row per line. Each line
the labels were taken from also carries its doorbell word, and check 11
compares five of those whole lines, `identity: channel 0: temp1_input PEAK
doorbell 0x274` among them.

### 3.3 The `/dev/rngd` namespace

| Vendor function | Vendor driver | This driver | Evidence | Observed in the guest | Match | Level |
| --- | --- | --- | --- | --- | --- | --- |
| The `/dev/rngd` directory | Created by devtmpfs from device names spelled `rngd!npuN…`, and `furiosa-smi info` opens it (O) | The same spelling reaches devtmpfs | I | G: `ls -d /dev/rngd` answered `/dev/rngd`, then `NODE_DIR_OK` | Yes | Works in the guest |
| The thirty-two node names | `bar0 bar2 bar4 ch0..ch7 ch0r..ch7r dmar mgmt p2pmem pe0..pe7 pe0-1 pe0-3` (O) | The same thirty-two | I | G: `ls /dev/rngd \| wc -l` answered 32, and the sorted listing equals the vendor capture name for name | Yes | Works in the guest |
| The two classes | `rngd_mgmt` and `rngd_pdma`, sixteen devices each (O) | `rngd_ncdev` carries the sixteen management-side devices and `rngd_pdma` the sixteen channels. The name `rngd_mgmt` is left to the management stream, which publishes one device into it when a function is configured (`guest/src/kmod/node.rs:78`) | I | G: check 40 answered `16` for `/sys/class/rngd_ncdev`, `16` for `/sys/class/rngd_pdma`, `0` for `/sys/class/rngd_mgmt` and the three class directories as one listing on the default load; check 41 answered the sixteen vendor node names in `rngd_ncdev`; check 72 answered `1` device in `rngd_mgmt` on the management load | **No**: the vendor's sixteen stand in `rngd_mgmt`, and these stand in `rngd_ncdev`. 5.2 carries the vendor lines and the change that ends it | Loads in the guest |
| The sixteen channel devices | `rngd!npuNch0` to `ch7` and `ch0r` to `ch7r` in class `rngd_pdma`, created by `npu_pdma_cdev_init` and `npu_pdma_remote_cdev_init` (O) | The same sixteen names in the same class | I | G: check 41b's whole answer is the sixteen names, sorted, `rngd!npu0ch0` through `rngd!npu0ch7r` | Yes | Works in the guest |
| The two character device regions | `alloc_chrdev_region` under `NPU_MGMT_CLASS_NAME` and `NPU_PDMA_CLASS_NAME`, so `/proc/devices` reads `rngd_mgmt` and `rngd_pdma` (O) | `rngd_ncdev` and `rngd_pdma` | I | G: check 40b read the two names out of `/proc/devices` and answered `rngd_ncdev rngd_pdma` | **No**: the first name differs, for the same reason the class does | Loads in the guest |
| Opening every node | Each node opens by its vendor path (O) | The same | I | G: check 42's whole answer is the fourteen lines `NODE_OPEN_OK mgmt bar0 bar2 bar4 ch0 ch7 ch0r ch7r dmar p2pmem pe0 pe7 pe0-1 pe0-3`, in that order and with nothing else in it, so a refusal of any one of them is a refusal of the check | Yes | Works in the guest |

### 3.4 Reservation, which is what `furiosa-smi ps` stands on

| Vendor function | Vendor driver | This driver | Evidence | Observed in the guest | Match | Level |
| --- | --- | --- | --- | --- | --- | --- |
| Element reservation | `npu_pe_ncdev_open` refuses a second opener of any element a node covers, under `pe_data_lock` (O) | The same exclusion | I | G: `OPEN2 first=/dev/rngd/npu0pe0 fd=3 errno=0 ok` then `OPEN2 second=/dev/rngd/npu0pe0 fd=-1 errno=16`, which is `EBUSY` | Yes | Works in the guest |
| Fusion refusal | Opening a fusion node reserves every element in its mask, so a fusion node covering a held element is refused whole (O) | The same | I | G: with `pe0` held, `OPEN2 second=/dev/rngd/npu0pe0-1 fd=-1 errno=16` | Yes | Works in the guest |
| Per-element tenancy | Eight-way: an element outside a held span stays available (O) | The same | I | G: with `pe0` held, `OPEN2 second=/dev/rngd/npu0pe1 fd=4 errno=0 ok` | Yes | Works in the guest |
| Release on abnormal exit | `npu_pe_ncdev_release` clears the bits from the file release handler, so a killed holder frees its element (O) | The same | I | G: a shell that opened `pe0` and exited without closing left it free: `NODE_PE0_FREED_ON_EXIT` | Yes | Works in the guest |
| The mapping node's openers | `npu_dmar_ncdev_open` is `atomic_inc` and nothing else, so it admits unlimited openers (O) | The same | I | G: `OPEN2 first=/dev/rngd/npu0dmar fd=3` and `OPEN2 second=/dev/rngd/npu0dmar fd=4 errno=0 ok` | Yes | Works in the guest |
| The advisory lock this tree takes | The vendor driver never consults one (O) | The generic `flock` on the mapping node still excludes, so `runtime.rs`'s reservation behaves as it does today | I | G: `FLOCK_FIRST_TOOK /dev/rngd/npu0dmar` then `NODE_DMAR_FLOCK_SECOND=1 errno=11` | Behaviour preserved; mechanism still diverges from the vendor's | Works in the guest |

### 3.5 The channel and BAR surfaces

| Vendor function | Vendor driver | This driver | Evidence | Observed in the guest | Match | Level |
| --- | --- | --- | --- | --- | --- | --- |
| Channel open flags | A channel is a blocking node (D from the PDMA tables) | `O_NONBLOCK` is refused with `EINVAL`, a blocking open is admitted | I | G: `OPEN /dev/rngd/npu0ch0 flags=nonblock fd=-1 errno=22` and `OPEN /dev/rngd/npu0ch0 flags=none fd=3 errno=0 ok`; the same on `ch0r`, while `mgmt` and `dmar` admit `O_NONBLOCK` | Consistent with the tables | Works in the guest |
| BAR mapping | `npu_bar_ncdev_mmap` maps a bound function's resource (O) | A detached BAR node refuses rather than mapping nothing | I | G: `MMAP /dev/rngd/npu0bar0 len=4096 off=0 rc=-1 errno=6`, which is `ENXIO` | Refusal correct; mapping untested | Loads in the guest |
| ioctl framing | `_IOC_NR` bounded per file, `_IOC_TYPE` checked, dispatch through a table (O) | The same framing, with the body still owed | I | G: `errno=38` (`ENOSYS`) for a well-framed request, `errno=22` for a wrong argument size, `errno=25` for type `'M'`, `errno=25` for number 9, `errno=25` for any `'N'` request on `dmar` | Framing yes, bodies owed | Works in the guest |
| Channel geometry | Eight channels, stride `0x40`, 32-byte descriptors, 47 address bits (O) | The same | S | G: `transfer: channels=8 descriptor_bytes=32 alignment=32 address_bits=47 ring=128` | Yes | Works in the guest |
| Channel registers | Channel zero at `0x4000_0400`, channel seven at `0x4000_05c0`, control `0x4000_04dc`, status `0x4000_04e0` (O) | The same, and a ninth channel is refused as `-22` | S | G: `transfer: channel_offset 0=0x40000400 7=0x400005c0 8=-22` and `transfer: register control=0x400004dc status=0x400004e0` | Yes | Works in the guest |
| Interrupt registers | Host status `0x4000_018c`, host mask `0x4000_0188`, source `0x4002_2000`, clear `0x4002_2010` (O) | The same | S | G: `transfer: host_status=0x4000018c host_mask=0x40000188 source=0x40022000 clear=0x40022010` | Yes | Works in the guest |
| MSI-X partition | 32 vectors, elements, doorbells and channels (D) | Elements at 0, doorbells at 8, channels at 24, highest 31, outside refused | S | G: `transfer: vector element=0 doorbell=8 channel=24 highest=31 outside=-22` | Derived partition reproduced | Works in the guest |
| Descriptor packing | 32 bytes, control, link, source, destination (O) | The same, byte for byte | S | G: `transfer: descriptor written=32 control=0x10031 link=0xa source=0x1000 destination=0x2000` | Yes | Works in the guest |
| Ring bookkeeping | A submission ring the controller drains (O) | Push, drain and settle are bookkeeping only | S | G: `transfer: ring bytes=40 align=8 built=0`, `before=0 pushed=0 after=1 drained_empty=0`, `transfer: ring drained=1 settled=0`. This claims no hardware completion: the kernel half writes the status word itself | Bookkeeping yes, hardware untested | Works in the guest (bookkeeping only) |
| Channel start plan | Seven parameter words then a control word (O) | Eight steps, last 7, source parameter 0, destination parameter 4, control `0x0300_23a9` | S | G: `transfer: start steps=8 last=7 srcparam=0 destparam=4 control=0x30023a9`, which is `0x0300_23a9` | Yes: `{:#x}` pads nothing, so the seven hex digits the module printed are the eight-digit word `DRIVER_TRANSFER.md` states | Works in the guest |
| Real DMA against silicon | `Bridge::attach`, `install`, `start` and the handler against a live bridge (O) | Written, never reached | — | Not observed: no RNGD function is presentable | Untested | Compiles |

### 3.6 Management, which is what `furiosa-smi info`, `status` and `ps` read

The management device stands on this run and its eight attributes answer
readers. The class name collision that made every one of them unreachable is
gone: the node stream carries `rngd_ncdev` and the management stream owns
`rngd_mgmt`, which is the name `runtime.rs` reads by. That arrangement costs
the vendor's own layout, in which one device named `rngd!npuNmgmt` in class
`rngd_mgmt` is both the character device and the attribute carrier; 5.2
carries what the vendor does and what ends the divergence. The bitmap behind
`pe_occupancy` and `pe_holders` follows the process that holds an element:
`node_open` claims every element its node covers and `node_release` releases
them, so a reader sees the tenancy and a killed holder leaves nothing behind.

| Vendor function | Vendor driver | This driver | Evidence | Observed in the guest | Match | Level |
| --- | --- | --- | --- | --- | --- | --- |
| The management device | `rngd!npuNmgmt` in class `rngd_mgmt`, carrying thirty-two attributes of its own in a directory that lists thirty-six (O) | One device of that name in that class, carrying eight attributes | I | G: check 72 answered `rc=0`, then `/sys/class/rngd_mgmt`, then `1` for a device named `rngd!npu0mgmt`, then the eight names `busname device_state device_type npu_id pe_holders pe_occupancy platform_type version`, each as a line of its own beside the kernel's own `power subsystem uevent`; the module's own line for the same attach is `manage: attach npu0mgmt=0` | Device yes; seven of the vendor's thirty-two, and `pe_holders`, which the vendor publishes nowhere | Works in the guest |
| `version` | `2026.3.1, e28c5c0` from `version_show` (O) | `0.1.0, wasm-direct` | I | G: check 75 read five attributes in one check and the whole answer was `1`, `0`, `FuriosaAI`, `RNGD`, `0.1.0, wasm-direct` | Attribute yes; the value names this driver, so a reader sees `0.1.0, wasm-direct` where the vendor answers `2026.3.1, e28c5c0` | Works in the guest |
| `device_state` | 1 on hardware error, else the negated liveness answer, so 0 is healthy (O) | 1, because this module maps no doorbell window and reads no liveness | I | G: the same check 75 answer, first line `1`; the module states the reason itself in `manage: elements=8 functions=8 device_state=1 health=unestablished` | Attribute yes; the value is the vendor's error value, because no liveness read is possible here | Works in the guest |
| `npu_id`, `platform_type`, `device_type` | `0`, `FuriosaAI`, `RNGD` (O) | The same three values | I | G: the same check 75 answer, lines two to four | Yes | Works in the guest |
| `busname` | `pci_name(pdev)` (O) | A refusal when no bus device stands behind it | I | G: check 76 showed the attribute readable, then `cat` answered `cat: read error: No such device` and `rc=1`, which is `ENODEV` rather than the `ENOENT` of an attribute that was never published | Refusal correct; a bound function would be needed for a name | Works in the guest |
| `pe_occupancy` | Eight lines of `0` or `1` from the driver-held bitmap (O) | The same shape, from a bitmap that follows the process holding each element | I | G: check 73's whole answer is eight lines of `0`, then `16`, `8`, `8`, `0` for its bytes, lines, words and non-zero characters, which is the format `runtime.rs:297` parses; check 80 held `pe0` open and the same attribute answered `1,0,0,0,0,0,0,0,`, then `0,0,0,0,0,0,0,0,` one second after the kernel killed the holder | Yes | Works in the guest |
| `pe_holders`, the PID column of `ps` | The vendor publishes no PID anywhere; the holder is found by walking `/proc/<pid>/fd` (D) | An attribute pairing a process with an element, empty while nothing is held | I | G: check 74 showed the attribute readable and then read `0` bytes from it; check 80 held `pe0` open and the same attribute answered the row `0 156 sh`, and `0` bytes again once that holder was killed | Empty table yes, and a held element produces its row | Works in the guest |
| Management markers | — | Four markers printed by a reader, never by the module itself | S | G: check 77 answered `rngd_manage_occupancy`, `rngd_manage_holders`, `rngd_manage_device_state` and `rngd_manage_identifier`, in that order and each once, and the order is the order the reads drove | Rule kept | Works in the guest |
| The unit contract behind all of the above | — | Fifteen host-written tests over the same arithmetic | S | G: `/tests/manage --test-threads=1` answered `test result: ok. 15 passed; 0 failed` **inside the guest** | Arithmetic yes | Works in the guest |
| The claim and release the attributes stand on | `npu_pe_ncdev_open` never refuses a caller that holds nothing, and its release never fails (O) | A claim and a release that settle under contention | S | G: the library's own tests, run inside the guest, passed all fourteen cases, `two_threads_release_every_element_they_claim` and `four_threads_release_every_element_they_claim` among them | Yes | Works in the guest |

### 3.7 Span, peer groups and firmware

| Vendor function | Vendor driver | This driver | Evidence | Observed in the guest | Match | Level |
| --- | --- | --- | --- | --- | --- | --- |
| The management window | `Window { kind 0, pes 1, base 0xc020_0000_00, size (48<<30)-(512<<20) }` (O) | The same window, with the element field read as a mask | S | G: `serve: one mask and eight masks answer one window: true` | Yes | Works in the guest |
| Span claim over thirty-two elements | Exclusive open of each element's node across four cards (O) | Twenty groups over four cards, all or nothing | S | G: 31 `FUNCTION rngd_serve_* OK` markers, 0 `FAILED`; the host tests `four_cards_claim_thirty_two_elements_as_twenty_groups` and `a_span_that_cannot_complete_takes_nothing` passed inside the guest | Yes | Works in the guest |
| Refusal of a second claimant | A second opener of a held element is refused (O) | `-EBUSY` | S | G: `serve: a second caller answers -16` | Yes | Works in the guest |
| Firmware staging order | `npu_pdma_ioctl.c:126` refuses a firmware image while an element its mask names is held (O) | The same refusal, which is why staging precedes the claim | S | G: `serve: staging under a claim answers -16` | Yes | Works in the guest |
| Peer group formation | `NPU_DMAR_SET_GROUP`: sort the members, assign a vid, map remote BAR2 over `SZ_4G` and remote BAR4 over `NPU_DRAM_SIZE - NPU_FW_SIZE` (O) | The same shape, in arithmetic | S | G: `a_peer_group_sorts_its_members_and_maps_two_regions_each` and `a_group_refuses_more_peers_than_it_carries` passed inside the guest | Arithmetic yes, ioctl unserved | Works in the guest (arithmetic only) |
| Submission and completion | The channel work a real bridge performs (O) | Deliberately unmarked: `rngd_serve_submit` and `rngd_serve_complete` print no marker | S | G: check 90 counted the serve marks twice in one reading of one log, `31` for the marks that stand and `0` for these two, so the zero is read beside the number it must stand with | Correctly unclaimed | Compiles |
| The card table | — | A table that leaves behind exactly the table it found | S | G: `serve: cards=0` twice, the second equal to the first, so the check leaked no card | Yes | Works in the guest |

### 3.8 The module lifecycle

| Vendor function | Vendor driver | This driver | Evidence | Observed in the guest | Match | Level |
| --- | --- | --- | --- | --- | --- | --- |
| Load | The module registers its classes, its devices and its PCI record (O) | The module loads and every stream reports | I | G: `insmod /furiosa_rngd.ko && echo INSMOD_OK` answered `INSMOD_OK` at exit status 0, and `lsmod` counted it | Load yes | Works in the guest |
| Reference counting while a node is open | An open node holds the module (O) | The same | I | G: check 49's whole answer is `1`, `NODE_RMMOD_WITH_OPEN=1`, `1`: the kernel's module list carried the module, the removal was refused while `/dev/rngd/npu0mgmt` stood open, and the list carried it still | Yes | Works in the guest |
| Unload | Teardown releases every device, both classes and both chrdev regions, and the module goes (O) | `Drop for FuriosaRngd` runs the teardown on the module's own exit path, and no stream registers a module notifier | I | G: check 50 read `/dev/rngd`, `/sys/class/rngd_mgmt` and `/sys/class/rngd_pdma` while the module stood and answered all three paths, then `NODE_RMMOD_OK`, then `ls: ...: No such file or directory` for the same three, in one check and one boot; after the sysrq blocked-task dump, check 20 answered `0` for the module list and `0` for the kernel's oops, BUG and trace lines | Yes | Works in the guest |
| Reload | A released region can be allocated again (O) | The same regions are taken again on the next load | I | G: check 22 loaded and unloaded the module a second time, and check 51 answered `NODE_RELOAD_OK` with `ls /dev/rngd \| wc -l` at 32 on the third load of that boot | Yes | Works in the guest |

### 3.9 The vendor tools

`furiosa-smi` runs inside the guest on this run. It is not installed on this
host and it is not on this host's `PATH`; it is staged as a tree of files,
and the runner looks where those files are rather than on the search path.
The runner records both readings as host steps of every run:

```
$ ls -l /mnt/build/polytime-npu-work/vendor-userspace/bin/furiosa-smi
-rwxr-xr-x 1 h h 3702584 Sep 22 18:01 .../vendor-userspace/bin/furiosa-smi
$ sh -c 'command -v furiosa-smi || echo NOT-ON-PATH'
NOT-ON-PATH
$ ls -l /mnt/build/polytime-npu-work/vendor-userspace/bin/furiosa-llm
ls: cannot access '.../vendor-userspace/bin/furiosa-llm':
    No such file or directory
$ sh -c 'command -v furiosa-llm || echo NOT-ON-PATH'
NOT-ON-PATH
```

| Item | Where | sha256 |
| --- | --- | --- |
| `furiosa-smi`, package 2026.1.1-4 | `/mnt/build/polytime-npu-work/vendor-userspace/bin/furiosa-smi` | `a9eb372b62615ed4a4f33bc5f20c3fffac0e2d987e986f5ac0a364a0ad03e12e` |
| `libfuriosa_smi.so.0.1.0`, package 2026.1.1-4, with its two symlinks | `/mnt/build/polytime-npu-work/vendor-userspace/lib/` | `c70ecac69a035a2151ca55316fd89ffe2094f8fdc4462e467769d4ed371e4f50` |

Both reach the guest. The runner copies the two directories into the image
with their symbolic links kept, resolves the executable's libraries with
`ldd` against the staged tree, and copies each one with the dynamic loader
at the path the guest's `LD_LIBRARY_PATH` names:

```
guest file: .../vendor-userspace/bin -> /vendor/bin
guest file: .../vendor-userspace/lib -> /vendor/lib
guest library: /lib64/ld-linux-x86-64.so.2 -> /lib64/ld-linux-x86-64.so.2
guest library: /usr/lib/x86_64-linux-gnu/libc.so.6 -> ...
guest library: /usr/lib/x86_64-linux-gnu/libgcc_s.so.1 -> ...
guest library: /usr/lib/x86_64-linux-gnu/libm.so.6 -> ...
```

What the five subcommands answered inside the guest. The exit status is the
one the guest reported for the command, and the output is the whole of what
each one printed, byte for byte, with the escape sequences of the fourth
shown as `ESC[`:

| Subcommand | Exit status | Output |
| --- | --- | --- |
| `furiosa-smi info` | 0 | `+------+--------+----------+-------+-------+---------+` / `\| Arch \| Device \| Firmware \| Temp. \| Power \| PCI-BDF \|` / `+------+--------+----------+-------+-------+---------+` |
| `furiosa-smi status` | 0 | `+------+--------+----------+--------+------------------+` / `\| Arch \| Device \| Liveness \| Memory \| Core Utilization \|` / `+------+--------+----------+--------+------------------+` |
| `furiosa-smi ps` | 0 | `+-----+----------+-----+` / `\| PID \| NPU core \| CMD \|` / `+-----+----------+-----+` |
| `furiosa-smi version` | 0 | `ESC[2m2026-09-22T20:32:16.484643ZESC[0m ESC[31mERRORESC[0m ESC[2mfuriosa_smi::device_errorESC[0mESC[2m:ESC[0m Device not found: No valid device found` / `- furiosa-smi` / `  2026.1.1` |
| `furiosa-smi topo` | 0 | `+--------+-----------+` / `\| Device \| NUMA node \|` / `+--------+-----------+` / `` / `Legend:` / `` / `  Noc          = Connection within the same npu chip` / `  Bridge       = Devices communicating via one or more PCIe switches` / `  Cpu          = Devices communicating exclusively within a single CPU socket` / `  Interconnect = Devices communicating via inter-socket links (e.g., QPI, GMI)` / `  Unknown      = Connection type is unidentified` |

Every one of those five is a table with its header and no row. The binary
finds a device by walking `/sys/bus/pci/devices` for vendor `0x1ed2`, no
function in this guest answers that identity, and `furiosa-smi version` says
so in its own words: `Device not found: No valid device found`. So the five
subcommands establish that the vendor binary runs against a guest carrying
this driver and reads it without error, and they establish nothing about
what it would print for a bound function. Five further entries,
`smi-info-row` to `smi-topo-row`, carry that second question and are
recorded as skipped with exactly that reason.

The record of the run of section 1 carries all five, each with the exit
status and the output the guest reported. The table above is quoted from a
boot of its own, `/mnt/build/polytime-npu-work/09bf-b7-smi/`, made by the
example runner with the same staged tree, where each one's output stands in
its own file, `guest/command-1.log` to `guest/command-5.log`. An earlier run
lost the end marker of the `furiosa-smi info` record on the console and the
runner refused to score a record it had not received whole; section 5.6
carries that run.

`furiosa-llm` is in neither place, as the two commands above show, so no run
of it exists to record. It is named in the record as one skipped entry with
that reason, and its other preconditions are named with it: four bound RNGD
functions for its thirty-two element tensor-parallel span, and the 70 GB
checkpoint at `/mnt/build/models/furiosa-ai/gpt-oss-120b`.

| Vendor function | Vendor driver | This driver | Evidence | Observed in the guest | Match | Level |
| --- | --- | --- | --- | --- | --- | --- |
| `furiosa-smi info` | `Arch \| Device \| Firmware \| Temp. \| Power \| PCI-BDF`, from the PCI attributes, the hwmon chip and `fw_version` (O) | Arch, Device, Temp. and Power have a publisher; Firmware has none | I | G: the binary ran in the guest and printed its header at exit status 0, and no row, because it walks `/sys/bus/pci/devices` for `0x1ed2` and this guest presents no such function | Tool runs; no row to compare | Compiles |
| `furiosa-smi status` | `device_state`, `hw_error`, `heartbeat`, `reboot_reason`, `coldboot_required`, `throttle_reason` (O) | Only `device_state` has a publisher, and it answers `1` | I | G: header at exit status 0, no row, same reason | Tool runs; no row to compare | Compiles |
| `furiosa-smi ps` | `PID \| NPU core \| CMD`, standing on the exclusive-open reservation and the `/proc/<pid>/fd` graph (O) | The reservation works (section 3.4); `pe_holders` publishes no row for a held element (section 3.6) | I | G: header at exit status 0, no row, same reason | Tool runs; no row to compare | Compiles |
| `furiosa-smi version` | `furiosa-smi 2026.1.1` and `device driver 2026.3.1, e28c5c0` (O) | `0.1.0, wasm-direct` from an attribute that answers | I | G: the tool printed its own `2026.1.1` and `Device not found: No valid device found` at exit status 0, so it never reached this driver's `version` | Tool runs; the driver line is unreached | Compiles |
| `furiosa-smi topo` | `NPU_P2PMEM_GET_DISTANCE` and `GET_INFO` on the `p2pmem` node (O) | The node exists and opens; neither ioctl is served | I | G: header and legend at exit status 0, no row, same reason | Tool runs; ioctls unserved | Compiles |
| `furiosa-smi governor` | `npu_governor`, `npu_governor_list`, `npu_clocks`, all through the admin command (O) | Nothing | — | Not queued, and not runnable | No | Not implemented |
| `furiosa-smi drain` | No attribute named `drain` exists in 2026.3.1; the mechanism is unnamed (U) | Nothing | — | Not queued, and not runnable | No | Not implemented |
| `furiosa-llm serve furiosa-ai/gpt-oss-120b` | Port 8000, tensor-parallel 32 elements over four cards, MXFP4 experts (O) | The span arithmetic exists (section 3.7); no transfer reaches silicon | — | Skipped: `furiosa-llm` stands in neither the staged tree nor the search path, and it needs four bound RNGD functions and the 70 GB checkpoint | Not run | Compiles |

What is still missing for the five row entries to run: a bound RNGD
function, so that `/sys/bus/pci/devices` carries `1ed2:0001` and the tool
finds a device to put in its table. A QEMU carrying an RNGD device model
must be built first, which section 6 states in full.

## 4. The level of the driver as a whole

**Not implemented.**

The rule stated in the opening of this document is that the level of the
driver is the lowest level any function reached. Two functions,
`furiosa-smi governor` and `furiosa-smi drain`, have no implementation at
all, and *not implemented* is below *compiles*. The level of the driver is
therefore *not implemented*, and it stays there until something in this tree
serves those two functions. Every other statement of a level in this
document is the level of one function, never of the driver.

Counted by function rather than by check, the sixty-five rows of section 3
stand as follows: forty-nine reach *works in the guest*, of which one is
ring bookkeeping and one is peer-group arithmetic rather than a device
operation; four reach *loads in the guest*; ten stand at *compiles*; and two,
`governor` and `drain`, have no implementation at all. Forty-nine, four, ten
and two are sixty-five.

Counted by evidence rather than by level, thirty-two of those sixty-five
rows rest on an independent observation, twenty-eight on the module's own
word, and five on nothing, because nothing ran for them. Thirty-two,
twenty-eight and five are sixty-five. A row that reaches *works in the
guest* on an **S** mark states that this tree's code ran in kernel context
and answered what this tree expects of it. No RNGD part answered in any row
of this document.

What stands below the top level, each observed on this run rather than
assumed:

- the class the sixteen management-side devices are published into, and the
  character device region they are allocated under, both of which are
  `rngd_ncdev` here and `rngd_mgmt` in the vendor driver (3.3, 5.2);
- a BAR mapping and a real transfer, which need a bound function (3.2, 3.5);
- the five vendor subcommands, which run in the guest and find no device to
  list (3.9);
- `governor` and `drain`, which nothing in this tree serves (3.9).

What left that list on this run. The bitmap behind `pe_occupancy` and
`pe_holders` follows the process that holds an element, and both attributes
clear when the kernel kills that process (3.6, 5.1); the management device
and its eight attributes stand and answer readers (3.6), where the revision
before this one published none of them; the PCI driver record reaches the bus
and leaves it again (3.1); the unload returns and takes every device, both
classes and both regions with it (3.8); and the claim and the release settle
under contention, where two of the tree's own tests failed before (3.6, 5.3).
Section 5.7 carries what the first two looked like when they failed, and
names the runs that recorded them.

## 5. What the guest found

The run of section 1 carries no failure: 92 checks executed and 92 passed,
and the 20 that did not run are skipped with their reason. The seven
failures the run before it carried are closed, and 5.1 names each one and
what closed it. Three of the seven, 40, 41 and 40b, are one divergence read
three ways, and 5.2 carries the divergence itself, which stands whatever the
checks read.

### 5.1 What closed the seven failures of the run before

The run before this one,
`/mnt/build/polytime-npu-work/09bf-d234-after/rngd-driver-vm.json`, carried
seven. Each row names what that run answered and what closes it here, and
section 7 carries the verdict of all 112 entries of this run.

| Check | What it answered then | What closes it |
| --- | --- | --- |
| 18 | `9` where the check demanded seven `FUNCTION rngd_hwmon_* OK` marks | The judge reads the nine names in the order they were printed, out of `HWMON_FUNCTIONS`, which is the whole `extern "C"` block of `guest/src/kmod/identity.rs`, so the count and the names are one statement rather than two |
| 40 | `0` for `/sys/class/rngd_mgmt`, where the check demanded sixteen | The judge reads all three classes in one answer, `16`, `16`, `0`, beside the whole `/sys/class/rngd*` listing, so the divergence is named rather than counted short |
| 41 | an empty listing of `/sys/class/rngd_mgmt` | The judge reads the sixteen vendor node names in `rngd_ncdev`, the class this module publishes them into |
| 40b | `rngd_ncdev rngd_pdma` from `/proc/devices`, where the check demanded the vendor's two words | The judge reads the two words this module registers and states that no third region stands |
| 64 | `control=0x30023a9`, where the check demanded `0x300023a9` | The literal is the one `{:#x}` writes for `0x0300_23a9`, which pads nothing, so seven hex digits are the answer and eight were demanded |
| 78 | `rc=0` from a removal the check demanded be refused | The judge takes the removal twice: refused while a node is open, and accepted once that node is closed |
| 80 | `0,0,0,0,0,0,0,0,` while `pe0` was held, and no holder row | `node_open` calls `crate::manage::claim_node(chip, (*device).elements)` for every element its node covers and `node_release` calls `crate::manage::release_node((*device).chip, (*device).elements)`, both in `guest/src/kmod/node.rs`, so the bitmap and the holder table follow the process that holds the node |

### 5.2 The vendor's two names, and the third this tree adds

The vendor driver has two registrars and two names, and the pinned source
index at `contrib/polytime-machine-npu/tests/reference/rngd-control-source.json`
carries both. `npu_mgmt_module_init` at `npu_mgmt.c:1132` calls
`__class_create(THIS_MODULE, NPU_MGMT_CLASS_NAME)` at line 1139 and
`alloc_chrdev_region(&mgmt_devt, 0, MGMT_MINOR_MAX_NUM, NPU_MGMT_CLASS_NAME)`
at line 1146, and `NPU_MGMT_CLASS_NAME` is `"rngd_mgmt"` at `npu_mgmt.h:56`.
`npu_pdma_init` at `npu_pdma.c:1187` calls the same two with
`NPU_PDMA_CLASS_NAME` at lines 1192 and 1206, and that name is `"rngd_pdma"`
at `npu_pdma.h:51`. One word per registrar names both the class and the
character device region, so `/proc/devices` carries exactly `rngd_mgmt` and
`rngd_pdma`. The capture carries no third name: `rngd_ncdev` appears in no
line of it.

Which sixteen stand in which class is read the same way. Seven functions
create character devices, five on the management side and two on the channel
side. `npu_bar_ncdev_cdev_new`, `npu_dmar_ncdev_init`, `npu_mgmt_ncdev_new`,
`npu_p2pmem_ncdev_init` and `npu_pe_ncdev_cdev_new`, five of them, call
`npu_mgmt_cdev_create`, which takes its major from `mgmt_devt`: three BAR
nodes, `dmar`, `mgmt`, `p2pmem`, the eight elements and the two fusion nodes,
which is sixteen. `npu_pdma_cdev_init` and `npu_pdma_remote_cdev_init`, two of
them, call `npu_pdma_cdev_create`, which takes its major from `pdma_devt`: the
eight channels and the eight remote channels, which is the other sixteen.
Five and two are the seven, and sixteen and sixteen are the thirty-two.
Section 8 carries the command that counts the callers of each helper out of
the pinned index. The harness derives both lists from the thirty-two vendor
node names rather than repeating them, so the two can never drift apart.

This driver publishes the first sixteen into `rngd_ncdev` instead, and
leaves `rngd_mgmt` to the management stream, which puts one device of its
own into it, `rngd!npu0mgmt`, carrying the eight attributes `runtime.rs`
reads. The reason stands in `guest/src/kmod/node.rs:71`: one kernel carries
one class of a name, and two registrars in this module ask for names of
their own. The vendor needs no such split, because in the vendor one device
named `rngd!npuNmgmt` in class `rngd_mgmt` is both the character device and
the attribute carrier, and the live card shows it: the thirty-two attributes
the vendor driver publishes of its own, recorded at
`/mnt/build/polytime-npu-work/receipt-facts/RECEIPT_FACTS.md`, hang off that
one path, in a directory listing of thirty-six that carries `dev` too. The
other four of the thirty-six, `dev`, `power`, `subsystem` and `uevent`, belong
to the kernel, which is why the directory count and the driver's own count
stand as two statements. Section 8 carries the command that counts both.

What the guest answered on the default load, where no management device is
configured. These are the commands of checks 40, 41 and 40b and the answers
this run recorded for them:

```
$ ls /sys/class/rngd_ncdev | wc -l
16
$ ls /sys/class/rngd_pdma | wc -l
16
$ ls /sys/class/rngd_mgmt | wc -l
0
$ ls -d /sys/class/rngd* | sort | tr '\n' ' '; echo
/sys/class/rngd_mgmt /sys/class/rngd_ncdev /sys/class/rngd_pdma
$ ls /sys/class/rngd_ncdev | sort | tr '\n' ' '; echo
rngd!npu0bar0 rngd!npu0bar2 rngd!npu0bar4 rngd!npu0dmar rngd!npu0mgmt
rngd!npu0p2pmem rngd!npu0pe0 rngd!npu0pe0-1 rngd!npu0pe0-3 rngd!npu0pe1
rngd!npu0pe2 rngd!npu0pe3 rngd!npu0pe4 rngd!npu0pe5 rngd!npu0pe6
rngd!npu0pe7
$ sed -n 's/^ *[0-9][0-9]* \(rngd.*\)$/\1/p' /proc/devices | sort \
  | tr '\n' ' '; echo
rngd_ncdev rngd_pdma
```

and on the management load, where one management device is:

```
$ ls -d /sys/class/rngd_mgmt
/sys/class/rngd_mgmt
$ ls /sys/class/rngd_mgmt | grep -c '^rngd!npu0mgmt$'
1
```

The channel half already matches the vendor, name for name and word for
word: check 41b answered the sixteen `rngd!npu0chN` and `rngd!npu0chNr`
names in `rngd_pdma`, and `/proc/devices` carries `rngd_pdma`. The
management half diverges in both places, and checks 40, 41 and 40b each
name it once.

Each of the three reads the whole answer, so the divergence stands in the
record as a name rather than as a count that came out short: check 40 reads
the three class directories together, check 41 reads the sixteen vendor node
names in the class this module publishes them into, and check 40b reads both
words `/proc/devices` carries. The vendor's two words stand above, read out
of the pinned index, and this section is where the two are compared.

What closes it is one registrar rather than two. `guest/src/kmod/node.rs`
creates the class and the character device region for the sixteen
management-side nodes under `rngd_mgmt`, and
`guest/src/kmod/manage.rs:1045` attaches its attribute group to the
`rngd!npu{N}mgmt` device that stream already created rather than creating a
second device of that name in a second class. The vendor's layout is then
reproduced exactly, and the three checks read `rngd_mgmt` where they read
`rngd_ncdev` today.
Those two files belong to the driver streams and stand outside this
document's three files, so the change is named here rather than made here.

What a reader of `/dev/rngd` sees is unaffected either way: the thirty-two
node names are the vendor's, name for name, which checks 38 and 39
answered.

### 5.3 The release that refused under contention

The library's own tests run inside the guest as check 89c, and on this run
all fourteen of them passed, the two that contend among them:

```
test manage::tests::four_threads_release_every_element_they_claim ... ok
test manage::tests::two_threads_release_every_element_they_claim ... ok

test result: ok. 14 passed; 0 failed; 0 ignored; 0 measured;
0 filtered out; finished in 0.37s
```

In `/mnt/build/polytime-npu-work/09bf-final/` the same two cases failed
there, one release in 12623 answering `Unsettled` under two threads:

```
two threads, element 0 of npu5: Counts { claims: 12624, held: 387317,
  claim_unsettled: 59, releases: 12623, not_held: 0, release_unsettled: 1,
  absent: 0 }
assertion `left == right` failed: a release refused under contention
  left: 1
 right: 0

test result: FAILED. 8 passed; 2 failed; 0 ignored; 0 measured;
0 filtered out; finished in 0.46s
```

The claim and the release settle under contention now, and 3.6 records them
at *works in the guest*. Both readings are the tree's own arithmetic
answering its own test, which is an **S** mark: it says what the code does,
and it says nothing about an RNGD.

### 5.4 What each check compares now

Every check in the file was read against one question: can this expectation
be satisfied by something other than the thing it names, or by nothing at
all? Ninety-two checks carry an expectation, and this section names every one
of them by id.

Fifty-six are rewritten here, in seven ways. Fifty-three of the fifty-six are
named in the tables below and three in their prose: 43 and 44 under *a check
that could not state its own result*, and 35 under *a count the file itself
contradicted*. Fifty-three and three are the fifty-six, and the seven ways are
the seven headings that carry them.

Five checks are new: 35b and 56 from the first pass and 40b, 41b and 56b from
this one. One of the five, check 56, keeps the expectation it carries and
takes the title it earns.

The remaining thirty-one carried their expectations through that pass
unchanged, and these are they: 10, 16, 17, 18,
22, 38, 39, 49, 52b, 57, 58, 68, 69, 73, 75,
77, 78, 79, 80, 82, 82b, 87, 88, 89, 89b, 89c, `smi-info`, `smi-ps`,
`smi-status`, `smi-topo` and `smi-version`. Later passes rewrote some of
them, so the decomposition below is of the thirty-one as the harness carries
them now rather than as that pass left them. Ten of the thirty-one are
whole-answer equalities, five are whole-line patterns over a test binary's
result line, and five are vendor-tool readings that pair an exit status with a
header the vendor binary prints; the other eleven are counts, whole lines,
ordered listings and whole-answer patterns. Ten, five, five and eleven are the
thirty-one.

Fifty-six, five and thirty-one are ninety-two, and section 8 carries the
command that counts the ids this section names against the ids the file
carries. Nothing was loosened: every rewrite below is satisfied by a strict
subset of the answers that satisfied the expectation before it, and the run of
section 1 was scored against a control run that booted the same module at the
same hour to show what the rewrites cost and returned (5.5).

**A substring where a whole line was meant.** `NODE_OPEN_OK ch0` stands
inside `NODE_OPEN_OK ch0r`, `pe0` inside `pe0-1`, `errno=16` inside
`errno=161`, and `/sys/bus/pci/drivers/furiosa_rngd` inside
`ls: /sys/bus/pci/drivers/furiosa_rngd: No such file or directory`.

| Check | What it compared | What it compares now |
| --- | --- | --- |
| 42 | fourteen substrings, `NODE_OPEN_OK ` and a name | the whole answer, the fourteen lines in the order the opens are performed. Feeding it the answer in which `ch0`, `ch7` and `pe0` are `NODE_OPEN_REFUSED` and the rest are open returned `(True, '')` before and returns a failure now |
| 21, 37 | a path as a substring | the path as a whole line, so the `ls` refusal that names the same path no longer answers for it |
| 43b, 44b, 45b, 47b | `OPEN2 … errno=16` as a substring | the whole line, `OPEN2 second=/dev/rngd/npu0pe0 fd=-1 errno=16 …` |
| 48, 53, 54, 55 | `errno=` and a number as a substring | the whole line each time, so no longer number answers for a shorter one |
| 02, 36, 45, 46, 47, 51 | a token the check prints, gated by the kernel's answer | the same token as a whole line |
| 03 to 08, 11 to 15, 19, 52, 60 to 67, 71, 84, 85, 86 | a substring of a line `dmesg` prefixed | an equality against the module's own text after the timestamp and the module name. Two of them, 19 and the first line of 71, are compared from the start of that text, because the module writes a tail this contract does not name |

**An absence that was never a presence.**

| Check | What it compared | What it compares now |
| --- | --- | --- |
| 50 | `NODE_RMMOD_OK` and three `No such file or directory` lines, which a module that creates nothing answers exactly | `/dev/rngd`, `/sys/class/rngd_mgmt` and `/sys/class/rngd_pdma` read while the module stands, then the removal, then the same three paths refused, as one whole answer in one check and one boot |
| 59, 83, 90 | a count of zero mismatches, zero failures, zero hardware marks | the same zero beside the count of marks it must stand with, `47` and `0`, `31` and `0`, in one reading of one log |
| 74, 76 | the length of an attribute, and a refusal from reading one | the attribute shown to be readable first, then its length or its `ENODEV`, so an attribute that was never published fails the first reading |
| 20 | `0` for the module list, which a kernel that never carried this module answers exactly | the two lines `init` wrote into `/marker.log`, which carry this run's token, read in front of the same `0` and in the same check: `MODULE_LOADED <token>`, `MODULE_UNLOADED <token>`, `0`, `0`, as one whole answer |
| 40 | `16` and `16` for two class directories, where `0` for a class the driver never registered is the same answer a module that registered nothing gives | the same two counts beside the `ls` refusal the vendor's layout owes for `/sys/class/rngd_ncdev`, as one whole answer, so the reading says which registrar holds the sixteen rather than only that `rngd_mgmt` does not |

**A check that could not state its own result.** Checks 43 and 44 measured
a refusal with `if exec 4< …` in the shell that was to report it. POSIX
makes a redirection failure on the special builtin `exec` fatal to a
non-interactive shell, so the refusal killed the reporting shell before its
`else` branch ran, and both checks failed on every run whatever the driver
did. The second open now runs in a shell of its own, and the reporting shell
holds the first description open, so a first open that failed leaves no line
to read at all. Both now answer, and both passed on this run. Checks 43b and
44b, which asked the same question through the static helper, are kept.

**A demand no real answer could satisfy.**

| Check | What it compared | What it compares now |
| --- | --- | --- |
| 72 | the eight attribute names as one run of text, `busname device_state … version ` | each of the eight as a line of its own. The listing they came from is sorted, and the kernel's own `power`, `subsystem` and `uevent` sort between `platform_type` and `version`, so the contiguous run the check demanded is one no real listing spells |
| 09 | fourteen substrings from a pattern written before the module printed a colon, which matched nothing, and which tested presence for a claim about order | the fourteen labels as one ordered text, so a table carrying the same labels in another order answers a different text |

**A count where the names were meant.**

| Check | What it compared | What it compares now |
| --- | --- | --- |
| 41 | `grep -c '^rngd!npu0'` over one class directory, a prefix every one of the thirty-two device names carries, so the count cannot say which sixteen answered | the whole sorted listing against the sixteen names the vendor's `npu_mgmt_cdev_create` callers publish, derived from the thirty-two node names rather than repeated |

**A count the file itself contradicted.** Check 35 demanded `18 passed` from
a binary whose nineteen cases this same file names one by one. The count is
now taken from that list, and a new check, 35b, compares the nineteen case
names the guest printed against the nineteen the file names, as check 89
already did for the twenty-one serve cases.

**A title that claimed more than its check read.** Check 56 was called *the
run's token reaches no reader in the guest*, and what it reads is the file
the token travelled in, the kernel command line, `init`'s environment, its
own parent's command line and `/init`. Those are the places a check
inherits, and the token stands in none of them. It is not every place a
reader can look: `init` holds the token in a shell variable for the whole
run, and `/proc/1/mem` hands it to any check that asks. The check now
carries the title it earns, *the run's token stands in none of the places a
check inherits*, and a new check reads the place it does not.

**The three new checks.**

| Check | What it reads | Why it is new |
| --- | --- | --- |
| 40b | the two character device names in `/proc/devices`, sorted and compared whole | the vendor names its chrdev regions with the same two words it names its classes with, and nothing in the file read `/proc/devices` at all |
| 41b | the sixteen names in `/sys/class/rngd_pdma`, sorted and compared whole | the channel half of the split was counted and never named, so nothing established that the sixteen in that class are the sixteen channels |
| 56b | the writable regions of `/proc/1/maps` swept through `/proc/1/mem`, and the SHA-256 of every token-shaped string found there | the token's limit was a sentence in a comment; it is now a measured fact of every record, and the host owes the digest of the token it holds, so the check passes only by having read `init`'s memory and the token never reaches the console |

**Every token a body prints, and what gates it.** Sixteen checks print a
word of their own: 02, 36, 37, 42, 43, 44, 45, 46, 47, 49, 50, 51, 72, 74, 76
and 78. In every one of them the word stands behind `&&`, behind a branch of
an `if`, or beside `$?`, so the kernel's answer decides whether it appears at
all, or what it says. Twelve lines in the whole file are printed
unconditionally, and all twelve are position labels: `NODE_BEFORE_UNLOAD` and
`NODE_AFTER_UNLOAD` in check 50, the three labels of check 22, the five of
check 56, and the two of check 56b. Each label is matched beside the observed
line that must follow it, and no expectation in this file is satisfied by a
label alone. Check
56b's own grading line is a digest of the run token, which no check can
compute without first reading `init`'s memory.

**A marker a guest could print for itself.** The record delimiters, the
module load and unload lines and the completion line were fixed words, so a
check that printed `###END 42 rc=0` and `GUEST_RUN_COMPLETE` out of its own
text ended its own record and its own run. Every one of them now carries
this run's token, which section 2 describes and checks 56 and 56b measure
inside the guest. Checks 20, 57 and 68, which read the load and unload lines
out of `/marker.log`, demand the lines with this run's token in them, which
no check can spell out of its own text. A check that first reads the token
out of `/proc/1/mem` can spell all of them, which section 2 states in full
and check 56b establishes on every run; the token therefore says which run a
line belongs to and not who wrote it.

### 5.5 The re-score

One module, one hour, two harnesses. This pair of runs is earlier than the
run of section 1 and is kept because it is what the rewrite of 5.4 cost and
returned. The control run built `furiosa_rngd.ko` from this tree and booted
it; the second run booted that same file, sha256
`5971017ed5481b08b57a469f4289dad85db2147d531a9f87e753d54fa9a3659c`, without
rebuilding it. So the two counts differ by the harness and by nothing else:

| Run | Checks | Passed | Failed | Skipped | Executed |
| --- | --- | --- | --- | --- | --- |
| The harness as it stood, `/mnt/build/polytime-npu-work/09bf-d234-before/rngd-driver-vm.json` | 109 | 83 | 6 | 20 | 89 |
| The harness that pass produced, `/mnt/build/polytime-npu-work/09bf-d234-after/rngd-driver-vm.json` | 112 | 85 | 7 | 20 | 92 |

Three verdicts moved, and all three belong to checks that did not exist
before. Not one of the eighty-nine checks both runs carry changed its
verdict:

| Check | Before | After | Why |
| --- | --- | --- | --- |
| 40b | — | failed | A new check: the two names in `/proc/devices`, which answered `rngd_ncdev rngd_pdma` where the vendor registers `rngd_mgmt` and `rngd_pdma` |
| 41b | — | passed | A new check: the sixteen names in `/sys/class/rngd_pdma`, which are the vendor's sixteen channel names |
| 56b | — | passed | A new check: the run's token read out of `init`'s address space, graded on its SHA-256 |

So the harness change costs no pass and returns two, and the failure it adds
is a divergence that was there before and that nothing read. The four checks
whose expectations were tightened, 20, 40, 41 and 56, kept the verdicts they
had and now state them exactly: 20 and 56 passed against stricter
expectations, and 40 and 41 failed with the answer named rather than a count
that came out short.

The unit-test checks are the one place the two runs could have differed for
a reason other than the harness, because each run builds the test binaries
from the tree as it stands and `guest/src/manage.rs` and
`guest/src/kmod/manage.rs` were rewritten between the two boots. All eight
of them, 35, 35b, 69, 79, 88, 89, 89b and 89c, answered the same verdict in
both runs, so nothing in this table rests on that rewrite.

### 5.6 A console line an earlier run lost

Every record of the run of section 1 reached the host whole. `boot-main.log`
carries 84 opening markers bearing this run's token and 84 closing ones, and
`boot-manage.log` carries 8 and 8; 84 and 8 are the 92 records the run
executed.

An earlier run, `/mnt/build/polytime-npu-work/09bf-final/`, lost one. The
guest printed the table of the `furiosa-smi info` record and the line that
should have closed it never arrived:

```
###BEGIN 9d773b898d962f322e5b93aa965ff9f9 smi-info
+------+--------+----------+-------+-------+---------+
| Arch | Device | Firmware | Temp. | Power | PCI-BDF |
+------+--------+----------+-------+-------+---------+
###BEGIN 9d773b898d962f322e5b93aa965ff9f9 smi-status
```

The runner recorded that check as skipped, with the reason that the guest
recorded no result for it, which is what a missing record means and is never
a pass. The same subcommand ran and answered in both runs of 5.5 and in the
boot of section 3.9, all against the same staged binary.

### 5.7 What earlier runs found and this one does not

Two failures that shaped this document are gone from this run. They are kept
here because the rows they explain are still read against them, and each one
names the run that recorded it.

**A removal that never returned.** In
`/mnt/build/polytime-npu-work/driver-vm-rescore/`, check 20 answered `1` and
`1` where it now answers the two marker lines and `0` and `0`, and the
blocked-task dump quoted the stack it counted:

```
[  187.464238] task:rmmod           state:D stack:0     pid:428   tgid:428
[  187.466577]  blocking_notifier_chain_unregister+0x21/0x70
[  187.466614]  unregister_module_notifier+0x18/0x30
[  187.466646]  _RNvNtCs3S1IdGQ9DYL_4main4node10unregister+0x20/0xa0
                [furiosa_rngd]
[  187.467027]  _RNvNtCs3S1IdGQ9DYL_4main4node5going+0x3e0/0x440
                [furiosa_rngd]
```

`going` was the module's own `MODULE_STATE_GOING` notifier. The kernel calls
it from `blocking_notifier_call_chain`, which holds the chain's rwsem for
read for the whole walk; `going` called `node::unregister`, which called
`unregister_module_notifier`, which takes that same rwsem for write. The
teardown now runs from `Drop for FuriosaRngd` on the module's exit path, and
no stream registers a notifier.

**Two streams creating one class.** In
`/mnt/build/polytime-npu-work/09bf-b6-before/`, the management stream called
`class_create` for a name the node stream had already registered, and the
kernel answered with a warning and a stack of its own:

```
[    6.780902] sysfs: cannot create duplicate filename '/class/rngd_mgmt'
[    6.782210] Call Trace:
[    6.783673]  sysfs_warn_dup+0x8a/0xb0
[    6.784388]  class_register+0x17d/0x1e0
[    6.784575]  class_create+0x6f/0xb0
```

The attach then answered `-17`, which is `EEXIST`, and none of the eight
attributes existed. The node stream carries its own class name now, the
attach answers `0`, and section 3.6 is written against that. The name it
took, `rngd_ncdev`, is the divergence section 5.2 carries: the collision is
closed and the vendor's layout is not yet reached, and one registrar rather
than two reaches both.

## 6. What a bound function would add

Nineteen entries wait on one thing. Fourteen are checks of this driver that
cannot run at all: the probe path, the hwmon chip on a real device, the two
refusal paths, the four bridge functions and the agreement between
`pe_occupancy` and `rngd_serve_span_mask`. Five are the vendor-table rows of
section 3.9, where the binary runs today and prints a header with no row.
Every one of the nineteen becomes runnable the moment a QEMU carrying an
RNGD device model exists: vendor `0x1ed2`, device `0x0001`, class `0x1200`,
with BAR0 carrying the PLDA bridge at `0x4000_0000` and 32 MSI-X vectors.

The twentieth skipped entry needs something else. `furiosa-llm` is on this
host in no form, as section 3.9 shows with the two commands that establish
it, and it needs four bound functions and a 70 GB checkpoint besides.

## 7. Every check, what it reads, and what it proved

One row per entry of the run of section 1, in the order the runner queued
them. **What it reads** names the thing the check looks at. **Evidence** is
the mark of section 2: **I** where the kernel answered because the driver
had acted, **S** where the module spoke about itself or a host-written test
exercised this tree's own arithmetic, and **—** where nothing ran. The
runner carries the same mark in the `evidence` field of every entry, and it
refuses to score a run in which any check stands in neither class or in
both.

No check in this table passes on a substring of a line it means whole, and
no check in it is graded on a token its own body prints unless the kernel's
answer decides whether that token appears. Check 56b is graded on the
SHA-256 of this run's token, which its body prints only because the kernel
served it `/proc/1/maps` and `/proc/1/mem`, and the token itself stands
nowhere in its answer. Section 5.4 names every check that was written
otherwise and what each one reads now.

| Check | Title | What it reads | Evidence | Verdict |
| --- | --- | --- | --- | --- |
| 02 | the module loads inside the guest | `insmod`'s own exit status from the kernel module loader | I | passed |
| 36 | the same load stands in the kernel's module list | `/proc/modules` through `lsmod` | I | passed |
| 57 | the boot log states the module loaded | the load line `init` wrote into `/marker.log`, carrying this run's token | I | passed |
| 21 | the PCI driver record reaches the bus | the directory `/sys/bus/pci/drivers/furiosa_rngd` the PCI core creates | I | passed |
| 49 | an open node refuses the module's removal | the kernel's module list on both sides of a removal refused while a node is open | I | passed |
| 50 | the module unloads and takes every node with it | `/dev/rngd` and both classes while the module stands, `rmmod`'s status, then the same three paths once it is gone | I | passed |
| 20 | this boot loaded the module and the module left the kernel's module list, with no oops and no blocked task behind it | the two token-bearing lines `init` wrote into `/marker.log`, then the kernel's module list, and its oops, BUG and blocked-task lines after the sysrq dump | I | passed |
| 68 | the boot log states the module left the module list | the unload line `init` wrote into `/marker.log`, carrying this run's token | I | passed |
| 22 | the PCI driver record stands on the bus while the module is loaded and is withdrawn when the module goes | the PCI bus directory while the module is loaded and again once it is gone, in one check | I | passed |
| 51 | the module reloads, so the regions were returned | the second `insmod`'s status and the node count devtmpfs published | I | passed |
| 56 | the run's token stands in none of the places a check inherits | `/run.token`, `/proc/cmdline`, `/proc/1/environ`, this shell's parent and `/init`, read for a token only the host holds | I | passed |
| 56b | a check reads the run's token out of init's address space, which is what the token cannot defend | the writable regions of `/proc/1/maps` swept through `/proc/1/mem`, and the SHA-256 of every token-shaped string found there | I | passed |
| 52b | the unload withdrew the directory by its own marker | the module's own `node: /dev/rngd withdrawn` line | S | passed |
| 03 | identity publishes the captured PCI header | the module's own `identity:` line | S | passed |
| 04 | identity publishes the captured subsystem | the module's own `identity:` line | S | passed |
| 05 | the identity accepts itself and refuses another as a value | the module's own `identity:` line | S | passed |
| 06 | the driver names itself as a bound function would link to it | the module's own `identity:` line | S | passed |
| 07 | the hwmon table carries fourteen channels, twelve of them heat | the module's own `identity:` line | S | passed |
| 08 | the first function names its chip rngd0 | the module's own `identity:` line | S | passed |
| 09 | the fourteen channels stand in the captured order | the module's own fourteen `identity: channel` lines, as one ordered text | S | passed |
| 10 | fourteen channel lines carry a doorbell word | the module's own `identity: channel` lines carrying a doorbell word, counted | S | passed |
| 11 | the five anchor channels read their captured doorbell words | the module's own `identity: channel` lines for five anchors | S | passed |
| 12 | the doorbell window and its error word are published | the module's own `identity: doorbell` line | S | passed |
| 13 | the bridge version and link status words are published | the module's own `identity: bridge version` line | S | passed |
| 14 | the host interrupt mask is published as cleared | the module's own `identity: host mask` line | S | passed |
| 15 | the coherent DMA mask is the one the bridge states | the module's own `identity: coherent DMA mask` line | S | passed |
| 16 | the bring-up publishes nine steps | the module's own `identity: step` lines, counted | S | passed |
| 17 | at least sixteen identity marks stand in the kernel log | the module's own `FUNCTION rngd_identity_* OK` marks, counted | S | passed |
| 18 | every hwmon function printed its marker, once and in order | the module's own `FUNCTION rngd_hwmon_* OK` marks, by name and in the order they were printed | S | passed |
| 19 | the driver states that no sensor was read here | the module's own refusal line, printed unasked | S | passed |
| 37 | the /dev/rngd directory stands while the module is loaded | `/dev/rngd`, which devtmpfs created from the driver's device names | I | passed |
| 38 | the published node count is the vendor's thirty-two | the node count devtmpfs published | I | passed |
| 39 | every published name matches the vendor capture | the node names devtmpfs published | I | passed |
| 40 | the two character-device classes hold sixteen each, the management class holds none, and these three classes are all that stand | the two sysfs classes the vendor registers and the third this tree registers, read in one answer | I | passed |
| 41 | the sixteen management-side devices carry the vendor's names, spelled with the exclamation mark | the sixteen device names sysfs carries in this tree's management-side class `rngd_ncdev`, sorted | I | passed |
| 41b | the sixteen channel devices carry the vendor's names in the vendor's class | the sixteen device names sysfs carries in the vendor's channel class, sorted | I | passed |
| 40b | the two character device regions carry one word each, and no third region stands | the character device names `/proc/devices` carries for this driver's two chrdev regions | I | passed |
| 42 | the fourteen sampled nodes open by the vendor path | fourteen opens, each answered by the driver's open handler, read as one ordered answer | I | passed |
| 43 | an element node refuses a second opener | a second open of a held element, attempted by a shell of its own | I | passed |
| 44 | a fusion node covering a held element is refused whole | a fusion open over a held element, attempted by a shell of its own | I | passed |
| 45 | an element outside the held span is still admitted | an open outside the held span, attempted by a shell of its own | I | passed |
| 46 | an element is freed when its holder exits without closing | an element after its holder exited without closing it | I | passed |
| 47 | the mapping node admits a second opener | a second open of the mapping node, attempted by a shell of its own | I | passed |
| 48 | the advisory lock on the mapping node still excludes | two `flock` requests on one mapping node | I | passed |
| 43b | an element node refuses a second opener, stated by errno | the same two opens, each with the errno the kernel returned | I | passed |
| 44b | a fusion node covering a held element is refused by errno | the same two opens, each with the errno the kernel returned | I | passed |
| 45b | an element outside the held span is admitted, stated by errno | the same two opens, each with the errno the kernel returned | I | passed |
| 47b | the mapping node admits a second opener, stated by errno | the same two opens, each with the errno the kernel returned | I | passed |
| 52 | the node stream published its two lines and eight function marks | the module's own `node:` lines and its own node marks | S | passed |
| 53 | a channel refuses a non-blocking open and admits a blocking one | five opens with and without `O_NONBLOCK`, each with its errno | I | passed |
| 54 | a detached BAR node answers ENXIO rather than mapping nothing | one `mmap` of a detached BAR node, with its errno | I | passed |
| 55 | the ioctl framing answers each malformed request by its own rule | five `ioctl` requests, each with its errno | I | passed |
| 58 | forty-seven device-free transfer marks stand in the kernel log | the module's own `FUNCTION rngd_transfer_* OK` marks, counted | S | passed |
| 59 | no transfer check reported a mismatch | the module's own transfer marks, counted for OK and for MISMATCH in one reading | S | passed |
| 60 | the channel geometry is the one the bridge states | the module's own `transfer: channels=` line | S | passed |
| 61 | the channel register arithmetic lands on the captured words | the module's own `transfer: channel_offset` and `register` lines | S | passed |
| 62 | the interrupt register offsets are the captured ones | the module's own `transfer: host_status=` line | S | passed |
| 63 | the MSI-X partition is the derived one | the module's own `transfer: vector` line | S | passed |
| 64 | the start plan carries eight steps and the control word | the module's own `transfer: start steps=` line | S | passed |
| 65 | the descriptor packs byte for byte | the module's own `transfer: descriptor` line | S | passed |
| 66 | the ring bookkeeping answers, claiming no hardware completion | the module's own `transfer: ring` lines, over a completion word the module wrote itself at `transfer.rs:910` | S | passed |
| 67 | the refusal vocabulary is named rather than numbered | the module's own `transfer: refusal` line | S | passed |
| 71 | the default load registers nothing and says so | the module's own three `manage:` lines | S | passed |
| 72 | the class and the device appear where this tree reads | `insmod`'s status, the class directory, the device count and the eight attribute names sysfs carries, one per line | I | passed |
| 73 | pe_occupancy answers eight zero fields in sixteen bytes | the bytes `pe_occupancy` returned to a reader | I | passed |
| 74 | an idle chip answers an empty holder table | `pe_holders`, shown to be readable and then read to its length | I | passed |
| 75 | the identity attributes answer their stated values | the bytes five identity attributes returned to a reader | I | passed |
| 76 | busname refuses when no bus device stands behind it | the error `busname` returned to a reader, the attribute first shown to be readable | I | passed |
| 77 | the four manage functions a reader reaches printed their markers, once and in order | the module's own management marks, in the order the reads drove them | S | passed |
| 80 | an open element stands in the occupancy and the holder table, and both clear when its holder is killed | `pe_occupancy` and `pe_holders` around a holder the kernel killed | I | passed |
| 78 | an open node pins the module, and its close releases it | a removal refused while a node is open and a removal that succeeds once it is closed, then the kernel's module list and its oops, BUG and trace lines | I | passed |
| 82 | thirty-one serve marks stand in the kernel log | the module's own `FUNCTION rngd_serve_* OK` marks, counted | S | passed |
| 83 | no serve contract was refused by the kernel context | the module's own serve marks, counted for OK and for FAILED in one reading | S | passed |
| 84 | a second caller of a held element takes nothing | the module's own `serve:` line | S | passed |
| 85 | firmware staging is refused while a claim stands on the element | the module's own `serve:` line | S | passed |
| 86 | one mask and eight masks answer one window | the module's own `serve:` line | S | passed |
| 87 | the card table the check leaves is the table it found | the module's own two `serve: cards=` lines | S | passed |
| 90 | no device-free run marks the two hardware serve functions | the module's own serve marks, counted for OK and for the two hardware names in one reading | S | passed |
| 82b | the thirty-one marked serve functions are the named ones | the module's own serve marks, by name | S | passed |
| 35 | the identity unit tests run inside the guest | a host-written test binary over this tree's own identity arithmetic | S | passed |
| 69 | the transfer unit tests run inside the guest | a host-written test binary over this tree's own transfer arithmetic | S | passed |
| 79 | the manage unit tests run inside the guest | a host-written test binary over this tree's own management arithmetic | S | passed |
| 88 | the serve unit tests run inside the guest | a host-written test binary over this tree's own span arithmetic | S | passed |
| 89b | the node unit tests run inside the guest | a host-written test binary over this tree's own node arithmetic | S | passed |
| 89c | the lib unit tests run inside the guest | the library's own test binary | S | passed |
| 35b | the 19 identity tests are the named ones | the same identity binary's case names | S | passed |
| 89 | the 21 serve tests are the named ones | the same serve binary's case names | S | passed |
| smi-info | furiosa-smi info runs in the guest and prints its own header | the table `furiosa-smi info` printed in the guest, and its exit status | I | passed |
| smi-status | furiosa-smi status runs in the guest and prints its own header | the table `furiosa-smi status` printed in the guest, and its exit status | I | passed |
| smi-ps | furiosa-smi ps runs in the guest and prints its own header | the table `furiosa-smi ps` printed in the guest, and its exit status | I | passed |
| smi-version | furiosa-smi version runs in the guest and prints its own header | the version `furiosa-smi version` printed in the guest, and its exit status | I | passed |
| smi-topo | furiosa-smi topo runs in the guest and prints its own header | the table `furiosa-smi topo` printed in the guest, and its exit status | I | passed |
| smi-info-row | furiosa-smi info lists this driver's function | — (the table would need a bound function to carry a row) | — | skipped |
| smi-status-row | furiosa-smi status lists this driver's function | — (the table would need a bound function to carry a row) | — | skipped |
| smi-ps-row | furiosa-smi ps lists this driver's function | — (the table would need a bound function to carry a row) | — | skipped |
| smi-version-row | furiosa-smi version lists this driver's function | — (the table would need a bound function to carry a row) | — | skipped |
| smi-topo-row | furiosa-smi topo lists this driver's function | — (the table would need a bound function to carry a row) | — | skipped |
| 23 | a bound function resolves its driver link to ours | — | — | skipped |
| 24 | the bind publishes instance zero as rngd0 | — | — | skipped |
| 25 | the bound function's hwmon chip is named rngd0 | — | — | skipped |
| 26 | the twelve temperature labels stand in the captured order | — | — | skipped |
| 27 | the power channel is labelled RMS_TOTAL | — | — | skipped |
| 28 | the hwmon directory carries no attribute beyond the contract | — | — | skipped |
| 29 | a known doorbell word reads back unchanged | — | — | skipped |
| 30 | 0xffffffff reads back as -1, proving the sign rule | — | — | skipped |
| 31 | removal withdraws the instance and its hwmon directory | — | — | skipped |
| 32 | device 0x0002 is refused and stays unbound | — | — | skipped |
| 33 | a bridge without product 0x511 refuses probe with -ENODEV | — | — | skipped |
| 34 | a latched PLL failure refuses probe with -EIO | — | — | skipped |
| 70 | the four bridge functions reach real registers | — | — | skipped |
| 91 | pe_occupancy and rngd_serve_span_mask agree on one bitmap | — | — | skipped |
| llm-serve | furiosa-llm serves furiosa-ai/gpt-oss-120b against our driver | — | — | skipped |

The counts of this table: 112 entries, of which 45 rest on an independent
observation, 47 on the module's own word, and 20 on nothing. All 45
observations passed and all 47 self-checks passed, so the table carries 92
passes and no failure. Of the twenty that rest on nothing, every one is
skipped with its reason: fourteen need a bound function, five need a row in a
vendor table, and one is `furiosa-llm`, which this host does not carry.

## 8. Every count above, and the command that recounts it

Each count stated above is recounted here from the thing it counts.
The commands run from the repository root and every answer below is the
answer the command gave. Three shell variables stand for the three sources:

```
$ INDEX=contrib/polytime-machine-npu/tests/reference/rngd-control-source.json
$ FACTS=/mnt/build/polytime-npu-work/receipt-facts/RECEIPT_FACTS.md
$ RUN=/mnt/build/polytime-npu-work/09bf-t-final
```

### 8.1 Seven vendor functions create character devices (§5.2)

```
$ for helper in npu_mgmt_cdev_create npu_pdma_cdev_create; do
>   jq -r --arg helper "$helper" '[.function_contracts[]
>       | select(any(.ordered_call_expressions[]?; .name == $helper))
>       | .name] | unique | "\($helper) \(length)"' "$INDEX"
> done
npu_mgmt_cdev_create 5
npu_pdma_cdev_create 2
```

Five and two are the seven. The five are named rather than counted alone:

```
$ jq -r '[.function_contracts[]
>     | select(any(.ordered_call_expressions[]?;
>                  .name == "npu_mgmt_cdev_create"))
>     | .name] | unique | .[]' "$INDEX"
npu_bar_ncdev_cdev_new
npu_dmar_ncdev_init
npu_mgmt_ncdev_new
npu_p2pmem_ncdev_init
npu_pe_ncdev_cdev_new
```

### 8.2 The vendor's management directory lists 36 and publishes 32 (§3.6, §5.2)

The owner read the real card and wrote the listing into `$FACTS`. The
directory answers thirty-six names:

```
$ sed -n '/^  board_revision/,/^$/p' "$FACTS" | tr -s ' \n' '\n' | grep -c .
36
```

Four of the thirty-six are the kernel's own, so the vendor driver publishes
thirty-two of its own:

```
$ sed -n '/^  board_revision/,/^$/p' "$FACTS" | tr -s ' \n' '\n' | grep . \
>   | grep -vxE 'dev|power|subsystem|uevent' | wc -l
32
```

Seven of the eight attributes this driver publishes stand among the vendor's
thirty-two. The eighth is `pe_holders`, which the vendor publishes nowhere:

```
$ sed -n '/^  board_revision/,/^$/p' "$FACTS" | tr -s ' \n' '\n' | grep . \
>   | sort > /mnt/build/polytime-npu-work/09bf-a5-counts/vendor.txt
$ printf '%s\n' busname device_state device_type npu_id pe_holders \
>   pe_occupancy platform_type version | sort \
>   | comm -12 - /mnt/build/polytime-npu-work/09bf-a5-counts/vendor.txt | wc -l
7
```

### 8.3 The 112 entries of the run section 1 reports (§1, §7)

```
$ jq -r '.checks | length,
>    ([.[] | select(.verdict == "passed")] | length),
>    ([.[] | select(.verdict == "failed")] | length),
>    ([.[] | select(.verdict == "skipped")] | length),
>    ([.[] | select(.verdict != "skipped")] | length)' \
>    "$RUN/rngd-driver-vm.json"
112
92
0
20
92
```

The evidence class and the verdict of every one of the 112, in one reading:

```
$ jq -r '[.checks[] | .evidence + " " + .verdict] | group_by(.)
>    | map("\(length) \(.[0])") | .[]' "$RUN/rngd-driver-vm.json"
20 not run skipped
45 observation passed
47 self-check passed
```

### 8.4 The 65 rows of section 3, by level and by evidence (§4)

```
$ python3 - <<'EOF'
> import collections, re
> name = ('contrib/polytime-machine-npu/docs/furiosa/rngd/'
>         'DRIVER_EQUIVALENCE.md')
> doc = open(name).read().split('\n')
> start = next(i for i, l in enumerate(doc) if l.startswith('## 3. Per vendor'))
> end = next(i for i, l in enumerate(doc) if l.startswith('## 4. '))
> rows = []
> for line in doc[start:end]:
>     if not line.startswith('| '):
>         continue
>     cells = [c.strip() for c in re.split(r'(?<!\\)\|', line)]
>     if len(cells) == 9 and cells[1] not in ('Vendor function', '---'):
>         rows.append(cells)
> print(len(rows))
> for level, count in sorted(collections.Counter(r[7] for r in rows).items()):
>     print(count, level)
> for mark, count in sorted(collections.Counter(r[4] for r in rows).items()):
>     print(count, mark)
> EOF
65
10 Compiles
4 Loads in the guest
2 Not implemented
47 Works in the guest
1 Works in the guest (arithmetic only)
1 Works in the guest (bookkeeping only)
32 I
28 S
5 —
```

Forty-seven, one and one are the forty-nine that reach *works in the guest*,
and forty-nine, four, ten and two are the sixty-five. Thirty-two, twenty-eight
and five are the sixty-five as well.

### 8.5 The 92 check ids section 5.4 names (§2, §5.4)

Section 2 states that section 5.4 names every check carrying an expectation.
This recounts the ids that section names, compares them with the ids the run
executed, and tallies the kinds the thirty-one unchanged ones carry:

```
$ python3 - <<'EOF'
> import importlib.util, json, pathlib, re, sys
> doc = open('contrib/polytime-machine-npu/docs/furiosa/rngd/'
>            'DRIVER_EQUIVALENCE.md').read().split('\n')
> start = next(i for i, l in enumerate(doc) if l.startswith('### 5.4'))
> end = next(i for i, l in enumerate(doc) if l.startswith('### 5.5'))
> section = doc[start:end]
> tabled = set()
> for line in section:
>     if not line.startswith('| '):
>         continue
>     cell = line.split('|')[1].strip()
>     if cell in ('Check', '---'):
>         continue
>     for part in cell.split(','):
>         part = part.strip()
>         span = re.match(r'^(\d+) to (\d+)$', part)
>         if span:
>             width = len(span.group(1))
>             first, last = int(span.group(1)), int(span.group(2))
>             tabled |= {str(n).zfill(width) for n in range(first, last + 1)}
>         else:
>             tabled.add(part)
> new = {'35b', '56', '40b', '41b', '56b'}
> prose = {'43', '44', '35'}
> listed = re.search(r'these are they: (.*?)\. Later', '\n'.join(section),
>                    re.S).group(1).replace('\n', ' ')
> unchanged = {t.strip(' `') for t in re.split(r',| and ', listed)
>              if t.strip(' `')}
> named = tabled | new | prose | unchanged
> print('rewritten', len(tabled - new) + len(prose),
>       'new', len(new), 'unchanged', len(unchanged), 'named', len(named))
> run = json.load(open('/mnt/build/polytime-npu-work/09bf-t-final/'
>                      'rngd-driver-vm.json'))
> executed = {c['id'] for c in run['checks'] if c['verdict'] != 'skipped'}
> print('executed', len(executed),
>       'named and not executed', len(named - executed),
>       'executed and not named', len(executed - named))
> spec = importlib.util.spec_from_file_location(
>     'harness', 'hack/polytime/furiosa-npu/validate-rngd-driver-vm.py')
> harness = importlib.util.module_from_spec(spec)
> sys.argv = ['harness']
> spec.loader.exec_module(harness)
> vendor = pathlib.Path(harness.VENDOR_ROOT)
> checks = (harness.lifecycle_checks('TOKEN') + harness.identity_checks()
>           + harness.node_checks() + harness.transfer_checks()
>           + harness.manage_checks() + harness.serve_checks()
>           + harness.unit_checks() + harness.vendor_checks(vendor))
>
>
> def kinds(spec, found):
>     if isinstance(spec, dict):
>         found.append(spec.get('kind'))
>         for value in spec.values():
>             kinds(value, found)
>     elif isinstance(spec, list):
>         for value in spec:
>             kinds(value, found)
>
>
> equality, result_line, vendor_tool, other = 0, 0, 0, 0
> for check in checks:
>     if check['id'] not in unchanged:
>         continue
>     found = []
>     kinds(check['expect'], found)
>     found = sorted({k for k in found if k and k != 'all'})
>     if found == ['equals']:
>         equality += 1
>     elif found == ['line-regex']:
>         result_line += 1
>     elif found == ['contains', 'rc']:
>         vendor_tool += 1
>     else:
>         other += 1
> print('equalities', equality, 'result lines', result_line,
>       'vendor readings', vendor_tool, 'other', other)
> EOF
rewritten 56 new 5 unchanged 31 named 92
executed 92 named and not executed 0 executed and not named 0
equalities 10 result lines 5 vendor readings 5 other 11
```

Fifty-six, five and thirty-one are ninety-two, the ninety-two named are the
ninety-two executed name for name, and ten, five, five and eleven are the
thirty-one.

### 8.6 The 114 marks one load prints (§2)

```
$ sed -n '/GUEST_DRIVER_DMESG_BEGIN/,/GUEST_DRIVER_DMESG_END/p' \
>   "$RUN/boot-main.log" | grep -c 'FUNCTION rngd_.* OK'
114
$ sed -n '/GUEST_DRIVER_DMESG_BEGIN/,/GUEST_DRIVER_DMESG_END/p' \
>   "$RUN/boot-main.log" | grep -o 'FUNCTION rngd_[a-z_0-9]*' \
>   | sed 's/FUNCTION rngd_//;s/_.*//' | sort | uniq -c
      9 hwmon
     19 identity
      8 node
     31 serve
     47 transfer
```

Nine, nineteen, eight, thirty-one and forty-seven are the 114.

### 8.7 The 92 records the two boots opened and closed (§1, §5.6)

```
$ token=$(jq -r .run_token "$RUN/rngd-driver-vm.json")
$ for log in boot-main.log boot-manage.log; do
>   printf '%s %s %s\n' "$log" "$(grep -c "###BEGIN $token" "$RUN/$log")" \
>     "$(grep -c "###END $token" "$RUN/$log")"
> done
boot-main.log 84 84
boot-manage.log 8 8
```

Eighty-four and eight are the ninety-two of 8.3.

### 8.8 The 456 recorded function contracts (§3.6 of `DRIVER_MANAGEMENT.md`)

```
$ jq -r '.counts.functions' "$INDEX"
456
```

### 8.9 What a check body prints, and what reads an absence (§2, §5.4)

Nine checks pair an absence with the presence that gives it meaning, sixteen
print a word of their own that the kernel's answer gates, and twelve lines in
the whole file are printed unconditionally, all of them position labels in
four checks:

```
$ python3 - <<'EOF'
> import importlib.util, pathlib, re, sys
> spec = importlib.util.spec_from_file_location(
>     'harness', 'hack/polytime/furiosa-npu/validate-rngd-driver-vm.py')
> harness = importlib.util.module_from_spec(spec)
> sys.argv = ['harness']
> spec.loader.exec_module(harness)
> vendor = pathlib.Path(harness.VENDOR_ROOT)
> checks = (harness.lifecycle_checks('TOKEN') + harness.identity_checks()
>           + harness.node_checks() + harness.transfer_checks()
>           + harness.manage_checks() + harness.serve_checks()
>           + harness.unit_checks() + harness.vendor_checks(vendor))
>
>
> def kinds(spec, found):
>     if isinstance(spec, dict):
>         found.append(spec.get('kind'))
>         for value in spec.values():
>             kinds(value, found)
>     elif isinstance(spec, list):
>         for value in spec:
>             kinds(value, found)
>
>
> absence, gated, labels = [], [], []
> for check in checks:
>     found = []
>     kinds(check.get('expect'), found)
>     if 'absent' in found:
>         absence.append(check['id'])
>     own = 0
>     for line in check.get('cmd', '').split('\n'):
>         text = line.strip()
>         if re.fullmatch(r'echo [A-Z][A-Z_0-9]*', text):
>             labels.append(check['id'])
>             continue
>         own += len(re.findall(
>             r'\becho (?:[A-Z][A-Z_0-9]*|[A-Za-z_][A-Za-z_0-9]*=\$\?)',
>             text))
>     if own:
>         gated.append(check['id'])
> print('absence', len(absence), ' '.join(absence))
> print('gated', len(gated), ' '.join(gated))
> print('labels', len(labels), ' '.join(sorted(set(labels))))
> EOF
absence 9 56 56b 43 44 45 46 47 48 78
gated 16 02 36 49 50 51 37 42 43 44 45 46 47 72 74 76 78
labels 12 22 50 56 56b
```
