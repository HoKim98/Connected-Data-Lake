# RNGD run receipts

**목차**

- [1. Scope](#section-1)
- [2. Evidence classes](#section-2)
- [3. The two runs the present check calls the same](#section-3)
- [4. What a card answers](#section-4)
- [5. The receipt](#section-5)
- [6. The binding to the rows](#section-6)
- [7. The binding to the binary](#section-7)
- [8. The device echo](#section-8)
- [9. The witness the owner writes](#section-9)
- [10. What the receipt defeats](#section-10)
- [11. What the receipt leaves open](#section-11)
- [12. Migration: the fourteen probes](#section-12)
- [13. Migration: the fourteen verifiers](#section-13)
- [14. The assembler condition](#section-14)
- [15. The commands the owner runs](#section-15)

<a id="section-1"></a>

## 1. Scope

A run receipt is one line a probe appends to its own run file. It carries
the words a FuriosaAI RNGD card answers during that run, bound to the rows
the run published and to the binary that asked. Beside it stands one
witness file the owner writes with his own shell, because every byte of a
receipt is written by the probe and a probe-written record cannot, alone,
separate a run from a fabrication.

This specification fixes the receipt's fields and their encoding, the
device task that publishes the binding, the witness that stands beside it,
the threats the pair answers, the limits it keeps, and the migration for
the fourteen probes and fourteen verifiers that produce the hardware
evidence.

Paths are relative to `contrib/polytime-machine-npu/` unless stated.
A bare `*.rs` name reaches `src/arch/furiosa/rngd/`, so `benchmark.rs:942`
names a line of `src/arch/furiosa/rngd/benchmark.rs`. Four names stand
outside that directory and carry their own path under `src/`:
`arch/furiosa/mod.rs`, `arch/furiosa/device.rs`, `arch/furiosa/rngd.rs`
and `src/pci.rs`. `assembler:2908` names a line of
`hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py`, and a bare
`verify-rngd-*.py` or `EVIDENCE_GAPS.md` name reaches
`hack/polytime/furiosa-npu/` or this directory.

<a id="section-2"></a>

## 2. Evidence classes

Every statement below carries one mark.

| Mark | Meaning |
| --- | --- |
| O | Observed. A fact of this tree or of a recorded hardware capture, with its file and line or its command and output. |
| D | Derived. A conclusion from observed facts, with the inference named. |
| U | Unknown. Nothing in this tree establishes it. |

<a id="section-3"></a>

## 3. The two runs the present check calls the same

The assembler refuses a stream whose pin equals the digest of its own
evidence serialized (`self_serialized_pin`, assembler:2848, reached from
`pinned_run`, assembler:2919). Eight of fourteen streams stand refused, and
seven of those carry a run file byte-identical to that serialization:

```
$ python3 hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py \
  | python3 -c 'import json,sys
d = json.load(sys.stdin)
for k in ("requirements", "fully_verified", "fields_verified",
          "fields_total", "pins_refused_as_evidence_serialization",
          "run_files_identical_to_evidence_serialization"):
    print(k, json.dumps(d[k]))'
requirements 15
fully_verified 3
fields_verified 53
fields_total 105
pins_refused_as_evidence_serialization ["accumulators", "contraction",
  "fetch-modes", "indirect-dma", "pcie-transport", "register-file",
  "training", "vector-units"]
run_files_identical_to_evidence_serialization ["accumulators",
  "contraction", "fetch-modes", "pcie-transport", "register-file",
  "training", "vector-units"]
```

The two lists are wrapped to this column and carry no other change. The
eight refused streams and the seven whose run file equals their own
serialization stand in them. `indirect-dma` is the eighth: its
pin is the serialization and its run file is absent from the run tree.

The collision is structural (**D**, from the three digests below). A probe
prints compact key-sorted JSON lines; a verifier copies those lines verbatim
into `cases` (`verify-rngd-fetch-modes.py:393`); the assembler re-serializes
`cases` in that same form (`case_serialization`, assembler:2826). A faithful
pipeline therefore always produces a pin equal to its own serialization:

Run from `contrib/polytime-machine-npu/`:

```
$ python3 - <<'EOF'
import json, hashlib
d = json.load(open('tests/reference/rngd-vector-units.json'))
body = b''.join((json.dumps(c, separators=(',',':'), sort_keys=True)
                 + '\n').encode() for c in d['cases'])
raw = open('tests/reference/runs/vector-units.jsonl','rb').read()
print('pin ', d['run_sha256'])
print('ser ', hashlib.sha256(body).hexdigest())
print('file', hashlib.sha256(raw).hexdigest())
print('file equals ser', raw == body)
EOF
pin  b7b5c5f341db4191d973124d243229b1fed064996c7d34d23dbd11a30e0d31d4
ser  b7b5c5f341db4191d973124d243229b1fed064996c7d34d23dbd11a30e0d31d4
file b7b5c5f341db4191d973124d243229b1fed064996c7d34d23dbd11a30e0d31d4
file equals ser True
```

The two runs the check calls the same are these (**D**):

| Run | What it did | Shape it leaves |
| --- | --- | --- |
| Fabricated | A writer invented rows, wrote them into evidence, and pinned their digest. | Pin equals the serialization. |
| Faithful | A card answered, the probe printed the rows, the verifier carried them unchanged. | Pin equals the serialization. |

Two of the refused streams carry raw device output the owner installed
(**O**): `fetch-modes.jsonl` holds 184 lines and
`verify-rngd-fetch-modes.py` answered `verified true, missed []`, and
`vector-units.jsonl` holds 6125 lines, 6125 of 6125 matched, with the digest
above equal to the digest the evidence had pinned before that run. The
refusal is conservative rather than wrong, and 53 understates the tree.

The cure is provenance. A digest of the rows cannot separate the two runs,
because everyone holding the rows computes it. What a fabricator lacks is a
card.

<a id="section-4"></a>

## 4. What a card answers

The fourteen probes reach the card through `runtime::Session`
(`runtime.rs:260`), which opens the vendor driver's nodes. This section
inventories every register, counter and identity word a session on that path
reads, with the file and line that reaches it, and marks each one by class:

| Class | Meaning |
| --- | --- |
| Identity | Fixed for the life of the card. The same value every run. |
| Epoch | Fixed for one host boot or one card power-on. |
| Live | Advances with time whether or not work runs. |
| Work | Advances with the work this run performs. |

### 4.1 Identity words

| Word | Where a session reads it | Line | Differs between cards |
| --- | --- | --- | --- |
| PCI vendor `0x1ed2` | configuration header byte 0 | `arch/furiosa/device.rs:59-71`, `src/pci.rs:101`, `arch/furiosa/mod.rs:52` | No |
| PCI device `0x0001` | configuration header byte 2 | `src/pci.rs:107`, `virt.rs:35` | No |
| revision, class | configuration header bytes 8-11 | `src/pci.rs:108-109` | No |
| subsystem vendor, subsystem device | configuration header bytes 44-47 | `src/pci.rs:110-111` | No |
| `platform_type` = `FuriosaAI` | management class attribute | `arch/furiosa/device.rs:42` | No |
| management class `rngd_mgmt`, health attribute `device_state` | class and attribute names | `arch/furiosa/rngd.rs:52-53` | No |
| `busname` (the BDF) | management class attribute | `arch/furiosa/device.rs:55` | Yes |
| `npu_id` | management class attribute | `DRIVER_MANAGEMENT.md:252` | Yes |
| six BAR byte sizes | sysfs resource table | `virt.rs:93-120` | No |
| `physfn` presence | sysfs link | `arch/furiosa/device.rs:80-97` | No |
| bootloader digest `b415bd…`, firmware digest `f3220f…` | pinned image contract | `runtime.rs:23-26` | No |
| PLDA bridge version word: version `0x154`, product `0x511`, 8 channels | BAR0 `0x40000000` | `pcie_mapping.rs:167`, `pcie.rs:183`, `pcie.rs:692-703` | No |
| PCIe link status word: width, speed, payload, read request | BAR0 `0x40000018` | `pcie_mapping.rs:175`, `pcie.rs:188`, `pcie.rs:709-724` | No |
| `power1_max` = `225000000` microwatt | hwmon doorbell `0x31c` | `DRIVER_IDENTITY.md:339`, `:347-349` | No |

The owner's capture of the accelerator host holds the same values (**O**):
four cards at `0000:9d:00.0`, `0000:9e:00.0`, `0000:e3:00.0` and
`0000:e4:00.0`, vendor `0x1ed2`, device `0x0001`, `numa_node` 1, link
32.0 GT/s width 16, firmware `2026.2.2, c96cc0d` on every card, driver
`2026.3.1, e28c5c0`, and a driver probe line per card naming bridge version
`0x154`, `product_id 0x511`, `dma_num 8` and the PF configuration
`pe[8..7], dma_ch[8..7], db[0], fn[0]`.

An identity word proves the probe ran somewhere a card of this kind stood,
once. It is a value this tree already publishes, so a fabricator holding
this tree reproduces every one of them (**D**). Identity words are
consistency fields; they are not proof.

### 4.2 Epoch words

| Word | Where a session reads it | Line |
| --- | --- | --- |
| six BAR physical bases | sysfs resource table, the same file the sizes come from | `virt.rs:98` |
| IOMMU group | sysfs link of the function | **U** in the crate; sysfs path in §15 |
| `numa_node`, `current_link_speed`, `current_link_width` | sysfs attributes of the function | **U** in the crate; sysfs paths in §15 |
| host boot identifier | `/proc/sys/kernel/random/boot_id` | **U** in the crate |
| holder identity: PID and 16-byte command | `pe_holders`, the driver's holder table | `DRIVER_MANAGEMENT.md:113-122` |

An epoch word is unavailable on a host with no card bound, and it is
unpredictable to anyone off that host at that boot. It proves the receipt
was produced on the accelerator host during that boot. It does not prove any
card performed work (**D**).

### 4.3 Live words

| Word | Where a session reads it | Line |
| --- | --- | --- |
| `CNTFRQ_EL0`, the device counter rate | the timed task reads it into the record | `benchmark.rs:934`, decoded at `benchmark.rs:770` |
| `CNTVCT_EL0` at span open | `mrs x8, cntvct_el0` after an `isb` | `benchmark.rs:941-942`, decoded at `benchmark.rs:772` |
| `CNTVCT_EL0` at span close | `mrs x7, cntvct_el0` after an `isb` | `benchmark.rs:989-990`, decoded at `benchmark.rs:774` |
| twelve temperature words, millidegree Celsius | hwmon `temp1_input` … `temp12_input` | `DRIVER_IDENTITY.md:297-308` |
| `power1_average`, microwatt | hwmon doorbell `0x2c4` | `DRIVER_IDENTITY.md:338` |
| `device_state` | management class attribute | `arch/furiosa/device.rs:52` |

The device counter is the one 64-bit monotone word this path reaches. It
runs at 25 MHz, which is the rate the card reported in the pinned run (**O**,
`device_counter_frequency: 25000000` in
`tests/reference/runs/performance.jsonl`). It is monotone across one card
power-on, so two receipts of one epoch order by their counter readings at
the rate the same counter declares, and that order stands against the host
clocks beside them.

A live word proves a card answered at some moment. Alone it proves nothing
about which rows that moment carried (**D**).

### 4.4 Work words

| Word | Where a session reads it | Line | Width |
| --- | --- | --- | --- |
| retired Tensor DMA iterations | the task counts retirements and publishes word 3 | `benchmark.rs:776-777`, `benchmark.rs:983` | the planned count |
| task status: complete, occupied queue, exhausted budget | record word 4 | `benchmark.rs:778-780`, `benchmark.rs:796-799` | 3 values |
| TUC command queue head and tail | task loads from TUC base `+0x20` and `+0x28` | `benchmark.rs:936-937`, `benchmark.rs:974` | 6 bits, masked at `benchmark.rs:960` |
| `shared_field_t::dma_queue_head` | firmware mirror index in device DRAM, read back by DMA | `transport.rs:215-217` | modulo 32, `transport.rs:318-322` |
| `shared_field_t::dma_queue_tail` | task mirror index in device DRAM | `transport.rs:218-220` | modulo 32 |
| `shared_field_t::profile_count` | device DRAM word, read back by DMA | `transport.rs:239-240`, read at `examples/rngd-multi-pe-probe.rs:539-541` | **U** |
| `pe_occupancy`, eight flags | management class attribute | `runtime.rs:292-303` | 8 flags |
| firmware IPC answers | io_uring command responses | `runtime.rs:346-373`, `runtime.rs:636` | fixed words |
| device DRAM readback | PDMA download of any address the session owns | `runtime.rs:657-669` | any |
| PLDA channel processed length | BAR0 `0x424 + channel*0x40` | `pcie_mapping.rs:248-251` | 32 bits |
| PLDA channel status, host interrupt status | BAR0 `0x420 + channel*0x40`, `0x4000018c` | `pcie_mapping.rs:216-221`, `pcie_mapping.rs:254-262`, `pcie.rs:613-638` | 32 bits |

A work word ties a receipt to the work a run performed. Of these, the
device counter span and the retired iteration count are 64-bit and
32-bit; every other work word is a ring index of 5 or 6 bits or a flag,
which carries too few states to identify a run (**D**).

### 4.5 Two reach limits, stated

The BAR0 words of §4.1, §4.3 and §4.4 stand behind the driverless path.
No probe reads a real BAR0 today: the one probe that builds a `Bridge` maps
a private sparse file that stands in for BAR0 (**O**,
`examples/rngd-pcie-transport-probe.rs:1888-1906`), and the driverless
opener answers with the contract name of `Stage::StageBootloader` (**O**,
`virt.rs:405`, `virt.rs:314`, `virt.rs:362-365`). A receipt taken on the
vendor path carries these fields as null and names the path it took.

The hwmon words of §4.3 are read nowhere in this crate (**O**, the crate
holds no `hwmon` path). The receipt's sensor reader is new code, specified
in §12.

A card-unique serial stays out of reach: `device_uuid`, `device_sn`,
`soc_id`, `board_revision` and `pert_version` arrive through the admin
command, whose ABI this tree marks U (**O**,
`DRIVER_MANAGEMENT.md:238`). RNGD exposes no signing engine on any path
this tree reaches (**U**). The receipt therefore proves possession of a
card, never possession of a key.

<a id="section-5"></a>

## 5. The receipt

### 5.1 Placement and form

A run file holds its rows, one compact key-sorted JSON object per line, and
one receipt line last. The receipt line carries no `case` key, so the
assembler's row reader passes over it (**O**, `pinned_run` appends only rows
carrying `case`, assembler:2931-2932) and `len(rows) == len(cases)` stands
unchanged. A trailing line without `case` already stands in this tree:
`tests/reference/runs/nonlinear.jsonl:296` carries a summary line in exactly
that position (**O**).

The receipt line is UTF-8, compact (`,` and `:` with no spaces), key-sorted,
newline-terminated: the form every row line already carries. Key order in
the serialization is alphabetical and carries no meaning; the reading order
of §5.3 is this specification's, and the only load-bearing order is the
commitment preimage of §6.2.

### 5.2 Encoding rules

| Kind | Encoding |
| --- | --- |
| Digest | 64 lowercase hexadecimal characters, no prefix, as `run_sha256` already carries. |
| Device word of up to 64 bits | A `0x`-prefixed lowercase hexadecimal string with no padding, as the multi-pe rows already carry for device addresses. |
| Count the probe bounds below 2^53 | A JSON number. |
| Sensor word | A JSON number, the 32-bit word read as a signed integer, in the unit hwmon publishes, with no arithmetic applied (**O**, `DRIVER_IDENTITY.md:364-372`). |
| Absent value | JSON `null`, never a zero and never an omitted key. |

### 5.3 The fields

`receipt` — `"rngd-run-receipt/1"`. The probe writes it. Role: format.
It names the shape and proves nothing.

`stream` — the run's name, `vector-units` for
`tests/reference/runs/vector-units.jsonl`. The probe writes its own stream
name. Role: binding. It enters the commitment, so a receipt carried to
another stream answers a commitment that stream's rows do not produce.

`chip` — the chip index the session opened, the first argument of the probe.
Role: binding. It enters the commitment.

`bdf` — the bus address the management class answered for that chip
(`arch/furiosa/device.rs:55`). Role: identity and binding. It enters the
commitment, so a receipt moved to another card's stream fails its own
recomputation.

`rows` — the number of row lines this receipt covers, a JSON number. The
probe counts the lines it printed. Role: binding.

`rows_sha256` — SHA-256 over the row lines, byte for byte, from the first
byte of the file to the newline that closes the last row, excluding the
receipt line. The probe keeps a running hash as it prints. Role: binding.
Any edit to any row changes it.

`probe_sha256` — SHA-256 of `/proc/self/exe`, read by the probe at run time.
Role: binding to the binary. §7 states what it does and does not do.

`nonce` — 32 lowercase hexadecimal characters, 16 bytes, supplied to the
probe on its command line by the owner. Role: freshness. A receipt answers
exactly one challenge, so no stored receipt serves a later run.

`commitment` — the 32 bytes the card echoes, as 64 hexadecimal characters.
It is the digest of the preimage of §6.2 over the seven fields above. Role:
binding. It is the only field that both names the rows and passes through
the card.

`images` — `{"bootloader_sha256", "firmware_sha256"}`, the digests of the
two files the probe was handed, which `validate_firmware` already holds
against the pinned contract before any writable device access
(`runtime.rs:721-735`). Role: identity. It names the firmware that answered.

`device` — what the card and its function answer, read through the same chip
index the session opened:

| Key | Answered by | Role |
| --- | --- | --- |
| `config` | the 64-byte configuration header: `vendor`, `device`, `revision`, `class`, `subsystem_vendor`, `subsystem_device` (`arch/furiosa/device.rs:59-71`) | Identity |
| `platform_type`, `npu_id`, `device_state` | management class attributes (`arch/furiosa/device.rs:42`, `arch/furiosa/device.rs:52`) | Identity, Live |
| `bar_bytes` | six sizes from the sysfs resource table (`virt.rs:93-120`) | Identity |
| `bar_base` | six physical bases from the same table | Epoch |
| `numa_node`, `iommu_group`, `link_speed`, `link_width` | sysfs attributes of the function | Epoch |
| `path` | `"vendor-driver"` or `"vfio"`, the path the session took | Format |
| `bridge_version`, `link_status` | BAR0 `0x40000000` and `0x40000018` on the vfio path, `null` on the vendor path (`pcie_mapping.rs:167`, `:175`) | Identity |

`sensors` — `{"open", "close", "power1_max"}`, where `open` and `close` each
hold the twelve temperature words and `power1_average`, read before the
first row and after the last. Role: Live, and Work through the difference
between them. A card under this run's load answers a higher board power than
the same card idle; the receipt records both readings and states no
threshold, because the load profile of each stream is **U**.

`session` — what the host observed of its own process:

| Key | Answered by | Role |
| --- | --- | --- |
| `pid`, `comm` | the probe's own process identity, which the driver's holder table publishes while the probe holds a core (`DRIVER_MANAGEMENT.md:113-122`) | Epoch |
| `boot_id` | `/proc/sys/kernel/random/boot_id` | Epoch |
| `occupancy_open`, `occupancy_held` | `pe_occupancy`, eight numbers, read before the session opens and while it holds the chip (`runtime.rs:292-303`) | Work |
| `monotonic_open_nanos`, `monotonic_close_nanos` | `CLOCK_MONOTONIC` around the whole run | Live |
| `unix_open_seconds`, `unix_close_seconds` | `CLOCK_REALTIME` around the whole run | Live |

`open` and `close` — the two device records of §8, each carrying
`frequency`, `span_open`, `span_close`, `iterations`, `status`,
`queue_head_open`, `queue_head_close` and `echo`. Role: Live and Work, and
through `close.echo`, the binding.

### 5.4 The shape

The block below is a shape, not a record. Every value is a placeholder.

```
{"bdf":"<bdf>","chip":<n>,
 "close":{"echo":"<64 hex>","frequency":"0x<hex>","iterations":<n>,
          "queue_head_close":"0x<hex>","queue_head_open":"0x<hex>",
          "span_close":"0x<hex>","span_open":"0x<hex>","status":0},
 "commitment":"<64 hex>",
 "device":{"bar_base":["0x<hex>",…],"bar_bytes":["0x<hex>",…],
           "bridge_version":null,"config":{…},"device_state":"<text>",
           "iommu_group":"<n>","link_speed":"<text>","link_status":null,
           "link_width":"<n>","npu_id":<n>,"numa_node":<n>,
           "path":"vendor-driver","platform_type":"FuriosaAI"},
 "images":{"bootloader_sha256":"<64 hex>","firmware_sha256":"<64 hex>"},
 "nonce":"<32 hex>",
 "open":{…},
 "probe_sha256":"<64 hex>",
 "receipt":"rngd-run-receipt/1",
 "rows":<n>,"rows_sha256":"<64 hex>",
 "sensors":{"close":{…},"open":{…},"power1_max":<n>},
 "session":{…},
 "stream":"<stream>"}
```

<a id="section-6"></a>

## 6. The binding to the rows

### 6.1 The requirement

The receipt names the run it belongs to in a way that changes when a row
changes.

### 6.2 The preimage

The commitment preimage is these eight lines, in this order, each closed by
one `\n`, encoded UTF-8:

```
rngd-run-receipt/1
<stream>
<chip in decimal>
<bdf>
<rows in decimal>
<rows_sha256, 64 lowercase hex>
<probe_sha256, 64 lowercase hex>
<nonce, 32 lowercase hex>
```

`commitment = SHA-256(preimage)`, 32 bytes.

The opening commitment uses the same lines with the tag
`rngd-run-receipt/1/open` and without the `rows` and `rows_sha256` lines,
because no row exists when the run opens.

### 6.3 Why the binding holds

`rows_sha256` covers every byte of every row (§5.3), so a changed row
changes it. The commitment covers `rows_sha256`, `stream`, `chip`, `bdf`,
`probe_sha256` and the nonce, so a changed row, a moved receipt, a
different binary and a different challenge each change the commitment. A
run file whose rows changed after the run therefore carries a receipt whose
`close.echo` no longer equals the commitment its own fields recompute.

On the card, the echo is 32 bytes a task on a processing element loaded
from device DRAM and stored beside the counter readings it took (§8), so
a run that reached a card could not have chosen the echo after seeing the
rows: the rows came first and the card answered them. That sentence
describes a run that reached a card. It is not a reading of the file: the
file states the echo, and §9.1 and §11 carry what a file alone
establishes.

The binding states exactly this and no more. It holds the parts of one
record to each other: rows, binary, card, challenge and device reading
stand or fall together. It does not hold the record to the world, because
the probe writes every field of it; §9 carries the record that does. The
card does not attest that the bytes digest anything, it does not read the
rows, and the binding says nothing about whether a row is true.

<a id="section-7"></a>

## 7. The binding to the binary

The probe opens `/proc/self/exe` at run time, reads it whole, and publishes
its SHA-256 as `probe_sha256`. The commitment covers that digest, so the
receipt names the code that asked, and a receipt cannot be reused beside a
different binary's rows.

The verifier already takes `--binary`, the digest of the probe executable
the run used (**O**, `EVIDENCE_GAPS.md:522-525`, and
`verify-rngd-fetch-modes.py:395-397` writes it as `binary_sha256`). The
verifier requires `binary_sha256 == receipt.probe_sha256`. That comparison
is the whole value of the field: the owner hashes the binary he installed,
the probe reports the binary it executed, and a mismatch says the run did
not come from that binary.

A probe that lies reports any digest it likes, and a binary that re-execs
another image reports whichever of the two it reads. `probe_sha256` is
therefore a check against accident and against substitution by a third
party, and never a check against the probe itself (**D**).

<a id="section-8"></a>

## 8. The device echo

### 8.1 How the bytes travel

The probe uploads the 32 commitment bytes to the commitment address with
the session's PDMA upload (`runtime.rs:643-655`), launches the receipt task
(`runtime.rs:600-641`), and downloads the 128-byte record with the session's
PDMA download (`runtime.rs:657-669`). `Session::execute_task`
(`runtime.rs:524-536`) performs those three steps in one call, which is how
the performance probe already stages a task and reads back its timed record
(**O**, `examples/rngd-performance-probe.rs:247-268`).

The card therefore holds the commitment in its own DRAM, a task on its own
processing element loads those bytes, and the same task stores them beside
the counter readings it takes.

### 8.2 The record

The receipt task publishes a 128-byte record into caller-owned DRAM on a
128-byte boundary, as sixteen little-endian words:

| Word | Content |
| --- | --- |
| 0 | `CNTFRQ_EL0` |
| 1 | `CNTVCT_EL0` before the first queue submission |
| 2 | `CNTVCT_EL0` after the last retirement |
| 3 | Tensor DMA iterations the queue retired inside the span |
| 4 | Status: 0 complete, 1 occupied queue, 2 exhausted poll budget |
| 5-8 | The 32 echoed bytes, loaded from the commitment address |
| 9 | TUC command queue head before the first submission |
| 10 | TUC command queue head after the last retirement |
| 11-15 | Zero |

Words 0 through 4 and the status values are the five the timed control task
already publishes (**O**, `benchmark.rs:886-892`, decoded at
`benchmark.rs:788-807`). Words 5 through 10 are new. The record spans two
64-byte lines, so the task cleans both before it exits; the existing task
cleans one with `dc cvac, x16` (**O**, `benchmark.rs:997`).

### 8.3 The order the task keeps

1. Read `CNTFRQ_EL0`, then `isb`, then `CNTVCT_EL0` into word 1
   (`benchmark.rs:934`, `:941-942`).
2. Read the queue head into word 9 (`benchmark.rs:936`).
3. Run the bounded Tensor DMA schedule, counting retirements
   (`benchmark.rs:944-985`).
4. Load the 32 bytes at the commitment address with four `ldr` and store
   them into words 5 through 8.
5. Read the queue head into word 10, `isb`, read `CNTVCT_EL0` into word 2
   (`benchmark.rs:989-990`).
6. Store words 0 through 4, `dsb sy`, clean both lines, `dsb sy`, exit
   (`benchmark.rs:991-1003`).

The echo therefore stands inside the counter span, between the two readings
the same task published.

### 8.4 The two runs of the task

The probe runs the task twice in one session.

| Run | When | Echoed bytes |
| --- | --- | --- |
| `open` | Before the first row | The opening commitment of §6.2 |
| `close` | After the last row | The commitment of §6.2 |

The opening run fixes a device counter reading that precedes every row and
already answers the owner's nonce. The closing run fixes a reading that
follows every row and answers the rows themselves. The span between
`open.span_open` and `close.span_close`, at the frequency the card
published, covers the whole run, and the host clocks of `session` bracket
the same interval.

<a id="section-9"></a>

## 9. The witness the owner writes

### 9.1 Why a probe-written record needs one

Every byte of the receipt is written by the probe and transcribed by the
host. A writer who invents rows also invents a receipt over them: he
computes `rows_sha256`, computes the commitment, and writes that same value
into `close.echo`. The line stays self-consistent, because every check of
§6 and §7 recomputes values from fields the same writer supplied.

The receipt therefore binds the parts of one record to each other, and it
does not, by itself, separate a real run from a complete fabrication
(**D**). The separation comes from a second record the probe does not
write.

The eight words of §8.2 narrow the gap without closing it. A probe run on
a host with no card fills none of them: `receipt::Unreached` answers every
echo with a refusal and `record_value` renders the absent record as eight
nulls, so `open` and `close` arrive null (**O**, `receipt.rs`). A receipt
carrying those two null records, with the commitments written into
`close.echo` and `open.echo` by hand, answers all four equalities above
and fails ten of the fourteen conditions of §14 (**O**, a receipt built
over three rows on a host where `lspci -d 1ed2:` prints nothing):

```
this run file carries a receipt that does not check out: the opening
record carries the eight words §8.2 fixes, the closing record carries the
eight words §8.2 fixes, both records name one counter rate above zero,
the counter advanced across each run of the task, each run of the task
retired an iteration, each run of the task answered status complete, the
four queue heads stand inside the six-bit ring, the rows stand between
the two runs of the task, the device span fits inside the host interval
beside it fails
```

A hand that writes the run file directly, rather than running the probe,
writes those words as easily as the rest. On the same host, a receipt
carrying a counter rate of `0x17d7840`, advancing spans, 64 retired
iterations, status 0 and four queue heads below 64 answered
`run_receipted: true` (**O**, same run). So the record words refuse a
probe that reached no card, and they do not refuse a fabricator. The
witness is what §14 requires against him.

### 9.2 The witness

For each run the owner writes one witness file,
`tests/reference/runs/<stream>.witness.txt`, with his own shell, outside the
probe, and the evidence pins its digest as `witness_sha256` beside
`run_sha256`. `hack/polytime/furiosa-npu/run-receipted-probe.sh` writes it;
§9.4 states what that script does and §15.5 carries the command. The file
carries, in this order:

| Line group | Content |
| --- | --- |
| header | The 16 random bytes the owner drew for this run, written before the probe started, then the stream, the chip, the bus address and the hwmon directory, then the cadences of §9.4 and the dense budget. |
| before | `date +%s.%N`, the hwmon readings of the card and the holder table, taken before the probe started; then `holder_sample_seconds`, what one holder table costs on this host. |
| during | One block for each sample taken while the probe lived, carrying `date +%s.%N`, the hwmon readings and the holder table. A block taken while the probe held a core names the holding process identifier and the cores it holds. |
| after | `date +%s.%N`, the hwmon readings and the holder table with the holder gone, taken within one slice of the probe's exit, then the probe's exit status and the sample counts. |
| digests | `sha256sum` of the probe binary and of the two images, taken by the owner from the files he installed. |

The holder table is two readings where this driver is bound and one where
the vendor's is: `pe_holders`, which this driver publishes and the vendor
does not, and `furiosa-smi ps`, which resolves the same pairing from the
file-descriptor graph (**O**, `DRIVER_MANAGEMENT.md:140-162`). A surface a
host lacks records the refusal it answered, so the file states which tables
it read.

### 9.3 What the pair establishes

The witness answers the nonce the receipt carries, names the process
identifier the receipt carries, and brackets the host interval the receipt
carries, with readings taken by a second hand at a time the probe did not
choose. A fabrication must therefore forge two records that agree on a
value chosen before either existed, one of which the fabricator's own
process did not write.

The nonce carries the whole freshness of the pair: the owner draws it,
records it in the witness, hands it to the probe, and the card echoes a
commitment over it. A receipt answers exactly one nonce, so no stored
receipt and no earlier real run serves a later one.

The holding process identifier reaches the witness from the driver alone.
The script writes the nonce, the clocks, the sensors and the tables it
read, and writes no process identifier of its own, so the only place that
number stands in the file is a table the driver answered. A witness naming
the holder therefore carries a driver answer and not an echo of the shell
that drove the run.

The length of a run decides nothing here. Each of the three conditions §14
reads of a witness is a condition over one reading: the nonce stands in the
header the owner wrote before the probe existed, the bracket stands on the
first and last clocks of the file, and the holder stands in one table the
driver answered while the probe held a core. A run of a fraction of a
second therefore establishes exactly what an hour-long run establishes, and
it needs exactly one sample taken inside its hold. §9.4 is how the script
takes that sample.

### 9.4 The script that writes the witness

`hack/polytime/furiosa-npu/run-receipted-probe.sh` takes the stream, the
chip and the two images, draws the nonce, writes the before block, starts
the probe, samples the holder table and the sensors for as long as the probe
lives, writes the after block with the digests, and prints the two paths and
their digests. It resolves the bus address from the `busname` attribute of
the chip and the hwmon directory by globbing that function, so the twelve
temperature channels and the two power words reach the witness from the
card the receipt names.

**The cadence.** One rule chooses the wait before the next sample, from the
answer the last sample gave:

| Last sample | Wait |
| --- | --- |
| named no holder | `DENSE`, 0.05 seconds |
| named the holder | `STANDING`, 15 seconds |

`DENSE` is a floor on the wait and not the spacing between samples. The
spacing is that floor plus the time one holder table costs, which the script
measures once before the probe starts and writes as `holder_sample_seconds`,
so a reader computes the spacing from the file rather than trusting the
floor. The floor holds the sampler to twenty holder tables a second, the
cost of one driver read and no more, and it places a sample inside every
hold longer than the spacing: at the 0.034 seconds one table costs on the
host below, a hold of one second carries about twelve samples and a hold of
a tenth of a second carries one. `STANDING` holds an hour-long run near 240
blocks, which is the sensor curve under load and the standing evidence that
the same holder kept the card.

The dense cadence carries a budget of `DENSE_LIMIT` seconds divided by
`DENSE`, 2400 samples at the defaults, and a sample naming the holder
refills it. A probe that never takes the card therefore samples densely for
a bounded stretch and stands down to `STANDING` for the rest of its life,
with the stand-down written into the witness, so an hour-long run leaves a
witness of bounded size whether or not a holder is ever named. One holder
table that stops answering costs one sample: `HOLDER_TIMEOUT` bounds the
read at 10 seconds and the sample records the refusal it got.

**Both lengths of run.** The script asks nothing about how long the run
takes. Two facts it reads from the running system decide the whole
procedure: whether `kill -0` still reaches the probe, which ends the loop,
and whether the last table named the probe, which sets the wait. Waiting
runs in slices and each slice tests the probe, so the after block stands
within one slice of the exit at either cadence.

| Run | What the script does |
| --- | --- |
| A fraction of a second | Every wait is dense, and the loop ends on the first `kill -0` that fails. |
| An hour | Dense until the card is acquired, then standing, and standing anyway once the dense budget is spent. A probe that releases the card mid-run answers a standing sample with no holder, and the cadence returns to dense until the holder is named again. |

Measured on a host carrying no FuriosaAI card, with a stand-in probe and a
stand-in holder table, in `/mnt/build/polytime-npu-work/09bf-witness`
(**O**). A probe that holds the card for 0.3 seconds:

```
$ head -3 runs/fast.witness.txt | tail -2
stream fast chip 0 bdf unknown hwmon absent
cadence dense 0.05 standing 15 seconds, dense budget 2400 samples
$ grep -E '^(== |samples|holder_sample)' runs/fast.witness.txt
== before
holder_sample_seconds 0.034
== during
== after
samples 3 holder_named 1
== digests
$ awk '/^== /{l=$2} /^[0-9]{10}\./{print l, $1}' runs/fast.witness.txt
before 1790124643.053760402
during 1790124643.127962764
after 1790124644.168066505
```

The during block stands 0.074 seconds after the before block and names the
holder, inside a hold the five-second sample missed entirely.

A probe that holds the card for 8 seconds, releases it and runs 8 seconds
more, with `STANDING=5`:

```
$ awk '/^== /{l=$2} /^[0-9]{10}\./{print l, $1}' \
    runs/release.witness.txt | head -6
before 1790124649.646050323
during 1790124649.722905355
during 1790124654.768800076
during 1790124659.814055216
during 1790124659.903963796
during 1790124659.993381911
$ grep '^samples' runs/release.witness.txt
samples 72 holder_named 2
```

The first three during blocks stand 5.05 seconds apart, the standing cadence
with the holder named. The card is released at 1790124659.81, and the blocks
after it stand 0.090 seconds apart, the 0.05 floor plus the 0.034 one table
costs.

**The refusal.** A run file or a witness file that already exists is
evidence, and the script writes over neither. The refusal below is one line,
wrapped to this column and otherwise unchanged:

```
$ RUNS=$W/runs PROBE=$W/stub-probe SMI=$W/smi-stub \
    run-receipted-probe.sh fast 0 $W/boot.bin $W/fw.bin
refused: the run /mnt/build/polytime-npu-work/09bf-witness/runs/fast.jsonl
  already exists; move it aside or name another run directory, because
  this script replaces no recorded evidence
$ echo $?
2
$ cd $W/runs && sha256sum fast.jsonl fast.witness.txt | cut -c1-64
e75a56d36dd4b452c47ed10916544159d2f536569c1ee5e9165b55bb02efedc6
410872570e6cde54188bf862c43797f37ea22be525a92fbf499d00dc0ee1b8ae
```

The two digests are the ones the first run printed, so the refused rerun
moved nothing. Moving the run aside and leaving the witness refuses the same
way, naming the witness, so a rerun cannot pair fresh rows with an earlier
record. Every refusal is decided before a byte is written, and the script
runs under `set -C`, so a second invocation racing the first loses at the
redirection as well as at the check.

**What the script writes where no card stands.** The same host ran
`rngd-fetch-modes-probe` under the script. The probe answered `images do not
match the pinned RNGD firmware ABI`, wrote its two receipt lines with every
device word null and exited after 10.9 seconds; the script took 199 samples,
all dense because this host publishes no holder table to name a holder in,
and wrote the after block and the digests (**O**):

```
$ grep -E '^(probe_status|samples)' runs/fetch-modes.witness.txt
probe_status 1
samples 199 holder_named 0
```

Read against that run's own receipt by the three conditions §14 applies to a
witness (**O**, `witness_reading`, assembler:3342-3355), the file answers the
nonce and brackets the host interval, and names no holder because this host
publishes no table to name one:

```
$ python3 - <<'EOF'
import json, re
WITNESS_CLOCK = re.compile(r'(?<![\d.])(\d{10}\.\d+)(?![\d.])')
receipt = json.loads([l for l in open('fetch-modes.jsonl') if l.strip()][-1])
text = open('fetch-modes.witness.txt').read()
s, n = receipt['session'], receipt['nonce']
clocks = [float(w) for w in WITNESS_CLOCK.findall(text)]
print('carries_nonce', bool(re.search(rf'(?<![0-9a-f]){n}(?![0-9a-f])', text)))
print('carries_holder', bool(re.search(rf'(?<!\d){s["pid"]}(?!\d)', text)),
      'pid', s['pid'])
print('brackets_host_span',
      min(clocks) <= s['unix_open_seconds']
      and max(clocks) >= s['unix_close_seconds'], 'clocks', len(clocks))
print('min %.3f open %.3f close %.3f max %.3f' % (
    min(clocks), s['unix_open_seconds'], s['unix_close_seconds'],
    max(clocks)))
EOF
carries_nonce True
carries_holder False pid 388882
brackets_host_span True clocks 199
min 1790124673.278 open 1790124673.658 close 1790124684.160 max 1790124684.188
```

A card answers the third. §15.5 carries the command the owner runs.

<a id="section-10"></a>

## 10. What the receipt defeats

Each item below names what fails and which record catches it.

**A row set edited after the run.** `rows_sha256` changes, so the receipt's
recomputed commitment no longer equals its `close.echo`, and the evidence's
`run_sha256` no longer answers the file. Caught by the receipt alone.

**A receipt copied from another stream, another card or another binary.**
The commitment covers `stream`, `chip`, `bdf` and `probe_sha256`, so the
copied receipt recomputes to a commitment its own echo does not carry.
Caught by the receipt alone.

**A receipt replayed from an earlier real run of the same stream.** The
nonce enters the commitment, and the owner drew a fresh one for this run
and wrote it into the witness before the probe started. Caught by the pair.

**A run assembled from an evidence file with no run behind it.** The
receipt is a line of the run file, so a stream with no run file carries no
receipt, as `indirect-dma` carries none today (**O**, §3). Caught by the
receipt's absence.

**A probe run on a host with no card.** Every echo answers a refusal, so
`open` and `close` carry eight nulls each and none of the ten record
conditions of §14 holds. Caught by the receipt.

**A run invented on a host with no card.** The witness carries
`furiosa-smi ps` naming the holding process and its cores, hwmon readings
that move across the run, and host timestamps that bracket it, all produced
by the owner's shell rather than by the probe. A host with no card produces
none of them. Caught by the witness, and by the witness alone: a fabricator
who writes the file by hand writes the eight words of §8.2 into it as
readily as the four equalities, and a receipt so written answers §14 in
full (**O**, §9.1).

**A run whose rows were rewritten and whose receipt was rewritten with
them.** The rewritten receipt answers a nonce the owner drew and a process
identifier and host interval the witness already fixed. Caught by the pair,
and by the pair alone.

<a id="section-11"></a>

## 11. What the receipt leaves open

**A dishonest probe.** A receipt is only as honest as the probe that writes
it. A modified probe prints invented rows, hashes them, performs a real
echo on a real card while the owner watches, and publishes a receipt and a
witness that both pass every check here. Nothing in this specification
detects that, and no change to the receipt can.

**Anyone who can run the real probe on a real card can make a real receipt
for any rows that probe produces.** The receipt certifies that a card
echoed a commitment to a row set, never that the row set is what the card
answered.

**A dishonest owner.** The witness is the owner's own file. The pair
defends a run against a lying probe and a lying host, corroborated by the
owner; it never defends against the owner, who draws the nonce, runs the
probe and writes the witness.

**A hand that writes both files.** Measured, not argued. A host with no
FuriosaAI card — `lspci -d 1ed2:` prints nothing and
`/sys/class/rngd_mgmt` does not exist — wrote three rows, a receipt
carrying every one of the fourteen conditions of §14, and a witness
answering the nonce, the process identifier and the host bracket. The
assembler answered `run_receipted: true`, `run_witnessed: true` and
`run_publishes: true` over it (**O**,
`/mnt/build/polytime-npu-work/receipt-gate/publish.py`). Every condition
in this specification is a condition over bytes in a file, so a writer of
those bytes answers all of them. What the pair costs him is one more
record to keep consistent; what it never does is refuse him.

**The row content.** The receipt never speaks to whether a row's `observed`
field came from the device. That question belongs to the verifier's model
checks, which this specification leaves unchanged.

**The absence of a key.** The card signs nothing. The commitment preimage
is public, so anyone computes the commitment; the echo proves that a card
held those bytes during a run, not that anyone holds a secret. A receipt
cannot be verified offline against the card that produced it, and a card
cannot be asked later what it echoed.

**Counter epochs.** `CNTVCT_EL0` resets when the card cold-boots, so the
ordering of §4.3 holds inside one power-on epoch and a fabricator claims a
fresh epoch freely. Which reset conditions clear the counter is **U** in
this tree.

**Sensor plausibility.** Temperature and power words are invented as easily
as they are read by anyone who knows a card's idle profile, which this
document publishes for one card (**O**, §4.1). They corroborate; no field
answers `true` on their account.

**The self-reported binary digest.** §7 states the limit: the probe hashes
itself, so the digest catches accident and third-party substitution, never
the probe.

**The card the receipt names.** The probe names its own `chip` and reads
the BDF, the sensors and the occupancy for that index, so the two agree by
construction and no card catches a probe that names another. The migration
of §12 closes this by construction rather than by check: one chip index
reaches the session, the management path and the hwmon path alike.

**The fourteen streams as they stand.** No receipt and no witness exists
for any run in this tree today. Every one arrives with a rerun on the
accelerator host. Editing an existing evidence file to add a receipt field
produces a receipt no card echoed, which this specification refuses as
plainly as it refuses a fabricated run.

<a id="section-12"></a>

## 12. Migration: the fourteen probes

### 12.1 The shared module

One module, `src/arch/furiosa/rngd/receipt.rs`, carries the whole scheme so
that each probe changes in three places:

| Item | Contract |
| --- | --- |
| `Writer` | Wraps stdout, prints one compact key-sorted JSON row per line, counts the rows and keeps the running SHA-256 of §5.3. |
| `Opening` | Reads the identity, epoch and sensor fields, reads `pe_occupancy` before the session opens, computes the opening commitment, runs the task, holds the `open` record. |
| `Receipt` | Takes the `Writer` and the `Opening`, reads the closing sensors, computes the commitment, runs the task, and prints the receipt line last. |
| `receipt_task` | Emits the 128-byte-record task of §8, beside `benchmark::timed_task` (`benchmark.rs:897`). |
| `self_digest` | Reads `/proc/self/exe` whole and answers its SHA-256. |

Every failure answers as a value: a card that declines a stage, a sensor
path that is absent, and a task that reports status 1 or 2 each reach the
receipt as a recorded value or a `null`, and the probe still prints its
receipt line.

### 12.2 The per-probe change

Each probe takes one further positional argument, the nonce, and its command
grows from `CHIP BOOT FIRMWARE` to `CHIP BOOT FIRMWARE NONCE`
(`EVIDENCE_GAPS.md:503-521` carries the present forms). Each probe then:

1. Builds the `Writer` and the `Opening` before its first case.
2. Prints every row through the `Writer` in place of `println!`.
3. Closes with `Receipt`, which prints the last line.

The nonce stands fourth in every probe, ahead of any optional argument, so
`rngd-multi-pe-probe` reads `CHIP BOOT FIRMWARE NONCE [PEER_CHIP]` and each
of the other thirteen reads `CHIP BOOT FIRMWARE NONCE`.

| Stream | Probe | Rows today |
| --- | --- | --- |
| accumulators | `examples/rngd-accumulators-probe.rs` | 863 |
| architectures | `examples/rngd-architectures-probe.rs` | 79 |
| contraction | `examples/rngd-contraction-probe.rs` | 1568 |
| fetch-modes | `examples/rngd-fetch-modes-probe.rs` | 184 |
| fft | `examples/rngd-fft-probe.rs` | 68 |
| indirect-dma | `examples/rngd-indirect-dma.rs` | no run file |
| multi-pe | `examples/rngd-multi-pe-probe.rs` | 5071, and 957 in `multi-pe-fresh.jsonl` |
| nonlinear | `examples/rngd-nonlinear-probe.rs` | 296, of which one is the summary line |
| pcie-transport | `examples/rngd-pcie-transport-probe.rs` | 2910 |
| performance | `examples/rngd-performance-probe.rs` | 60 |
| register-file | `examples/rngd-register-file-probe.rs` | 582 |
| sparse | `examples/rngd-sparse-probe.rs` | 115 |
| training | `examples/rngd-training-probe.rs` | 49 |
| vector-units | `examples/rngd-vector-units-probe.rs` | 6125 |

The counts are the lines each run file holds today (**O**, `wc -l` over
`tests/reference/runs/*.jsonl`). Every one of the fourteen probes opens
`runtime::Session`, so the receipt task reaches a session in each of them
(**O**, `grep -c 'Session::open'` over the fourteen example sources named
above answers 1 for each, `rngd-indirect-dma.rs` included).

Two probes hold a second run file or a second card. `multi-pe` publishes
`multi-pe.jsonl` and `multi-pe-fresh.jsonl`, and each file carries its own
receipt over its own rows with its own nonce. `nonlinear` keeps its summary
line; the receipt line follows it, and `rows_sha256` covers both, because it
covers every byte before the receipt line.

### 12.3 The probe-owned addresses

Each probe already owns a distinct device window, as
`examples/rngd-performance-probe.rs:33-38` shows for the performance probe.
The receipt task takes two further addresses inside the probe's own window:
a 128-byte record on a 128-byte boundary, and a 32-byte commitment buffer.

<a id="section-13"></a>

## 13. Migration: the fourteen verifiers

Each verifier takes the run file as it does today and adds these steps:

1. Read the last non-empty line. Require it to carry `receipt` and no
   `case`, and require it to be the only such line.
2. Recompute `rows_sha256` over every byte before that line and require
   equality with the field.
3. Require `rows` to equal the number of lines carrying `case`.
4. Recompute the commitment from the receipt's own fields by §6.2 and
   require it to equal `commitment` and to equal `close.echo`.
5. Recompute the opening commitment and require it to equal `open.echo`.
6. Require `stream` to equal the verifier's own stream name, and `chip` and
   `bdf` to agree with `device.npu_id` and `device.config`.
7. Require `open.frequency` and `close.frequency` to be equal and nonzero,
   `span_close` above `span_open` in both records, `open.span_close` at or
   below `close.span_open`, both `iterations` above zero and both `status`
   equal to 0, and all four queue heads below 64. Each comparison is
   strict where two copies of one number would otherwise pass as two
   reads of a counter.
8. Require the device span, at the published frequency, to lie inside the
   host bracket of `session`, which is the check the performance probe
   already applies per launch (**O**, `device_span_inside_host_span` in
   `tests/reference/runs/performance.jsonl`).
9. Require `binary_sha256` to equal `probe_sha256` when `--binary` is given.
10. Read the witness file named by `--witness`. Require its nonce to equal
    the receipt's `nonce`, its holding process identifier to equal
    `session.pid`, its core list to name the chip the receipt names, and
    its before and after timestamps to bracket
    `session.unix_open_seconds` and `session.unix_close_seconds`.
11. Write the receipt into the evidence under the key `receipt`, outside
    `cases`, and write `rows_sha256` and `witness_sha256` beside
    `run_sha256`.

A verifier run without `--witness` writes no `witness_sha256`, and the
stream it produces publishes no row: §14 requires the witness. The same
holds for `--binary`. Both arguments therefore stand required rather than
optional, and a verifier that accepts their absence answers `verified`
over a run it did not anchor.

`cases` stays the rows alone, so `run_agrees` (assembler:2936) and the
case-count equality of `run_pinned` (assembler:841) hold unchanged.

| Stream | Verifier |
| --- | --- |
| accumulators | `verify-rngd-accumulators.py` |
| architectures | `verify-rngd-architectures.py` |
| contraction | `verify-rngd-contraction.py` |
| fetch-modes | `verify-rngd-fetch-modes.py` |
| fft | `verify-rngd-fft.py` |
| indirect-dma | `verify-rngd-indirect-dma.py` |
| multi-pe | `verify-rngd-multi-pe.py` |
| nonlinear | `verify-rngd-nonlinear.py` |
| pcie-transport | `verify-rngd-pcie-transport.py` |
| performance | `verify-rngd-performance.py` |
| register-file | `verify-rngd-register-file.py` |
| sparse | `verify-rngd-sparse.py` |
| training | `verify-rngd-training.py` |
| vector-units | `verify-rngd-vector-units.py` |

<a id="section-14"></a>

## 14. The assembler condition

The assembler gains three readings over each stream that names a run file.

`run_receipted` holds when fourteen conditions hold. Four of them
recompute on any host from bytes it already carries, and they bind the
receipt's parts to each other:

| # | Condition |
| --- | --- |
| 1 | The receipt names the stream whose file it stands in. |
| 2 | The digest of every byte before the receipt line equals `rows_sha256`. |
| 3 | `rows` equals the number of lines carrying `case`. |
| 4 | The commitment recomputed from the receipt's own fields by §6.2 equals `commitment`. |

Each of the four is a value the writer of the file chose or a digest over
values he chose, so none of them is a card answer and none of them alone
raises the reading (**O**, §9.1). Ten more read the two device records of
§8, which are the words a probe that reached no card leaves null:

| # | Condition |
| --- | --- |
| 5 | `open` carries all eight words of §8.2 in the spelling §5.2 fixes. |
| 6 | `close` carries all eight words of §8.2 in the spelling §5.2 fixes. |
| 7 | `open.frequency` equals `close.frequency` and stands above zero. |
| 8 | `span_close` stands above `span_open` in each record. |
| 9 | `iterations` stands above zero in each record. |
| 10 | `status` equals 0, the `complete` of the three words §8.2 fixes, in each record. |
| 11 | All four queue heads stand below 64, the six-bit ring of §4.4. |
| 12 | `open.span_close` stands at or before `close.span_open`, the order §8.4 fixes. |
| 13 | The span from `open.span_open` to `close.span_close`, at the declared frequency, fits inside the host interval `session` carries. |
| 14 | `close.echo` equals the commitment and `open.echo` equals the opening commitment. |

`run_witnessed` holds when the evidence names a `witness_sha256`, the
witness file in the run tree answers that digest, and the witness carries
the receipt's nonce, its holding process identifier and a bracket around
its host interval.

`run_publishes` holds when `run_receipted` holds, `run_witnessed` holds
and the bytes this tree carries answer the `run_sha256` the evidence
names. It is the reading a field may read a run under, and `pinned_run`
gates on exactly it. A stream that answers `run_receipted` alone
publishes no row, because §10 names two fabrications the receipt alone
never catches and §9.3 names the pair as what answers them.

The reading printed beside a stream states which conditions were checked
and which failed, and it never says a card answered. A receipt that holds
all fourteen establishes that a run filled the words a probe reaching no
card leaves null; it does not establish that a card produced them, because
the probe writes every word and a hand editing the file writes them too
(§9.1, §11).

`self_serialized_pin` stays. For a receipted run it never fires, because the
run file carries a line the evidence's `cases` array does not hold, so the
whole-file digest differs from the serialization of the cases (**D**). It
remains the refusal for a stream that carries no receipt.

The seven refused streams whose run file equals their serialization are
repaired by one rerun each on the accelerator host, never by an edit. A pin
changes because a new run produced new bytes, never to raise a number.

<a id="section-15"></a>

## 15. The commands the owner runs

Every command below runs on the accelerator host and returns output that
this specification consumes. None of them changes device state.

**15.1 The hwmon index of each card, and every attribute it publishes.**

```
for b in 0000:9d:00.0 0000:9e:00.0 0000:e3:00.0 0000:e4:00.0; do
  for h in /sys/bus/pci/devices/$b/hwmon/hwmon*; do
    echo "== $b $h"
    for a in "$h"/temp*_input "$h"/temp*_label \
             "$h"/power1_average "$h"/power1_max "$h"/power1_label; do
      [ -e "$a" ] && echo "$(basename $a) $(cat $a)"
    done
  done
done
```

This settles the hwmon path the receipt's sensor reader opens, the twelve
temperature channels in publication order, and the idle power reading of
each of the four cards.

**15.2 Whether the probe's user reads those attributes.**

```
id; ls -l /sys/bus/pci/devices/0000:9d:00.0/hwmon/hwmon*/temp1_input \
          /sys/class/rngd_mgmt/rngd!npu0mgmt/pe_occupancy \
          /sys/class/rngd_mgmt/rngd!npu0mgmt/device_state
```

This settles whether the receipt reads the sensors as the probe's own user
or as root.

**15.3 The epoch words of each function.**

```
for b in 0000:9d:00.0 0000:9e:00.0 0000:e3:00.0 0000:e4:00.0; do
  echo "== $b"
  cat /sys/bus/pci/devices/$b/resource | head -6
  cat /sys/bus/pci/devices/$b/numa_node
  cat /sys/bus/pci/devices/$b/current_link_speed
  cat /sys/bus/pci/devices/$b/current_link_width
  basename "$(readlink -f /sys/bus/pci/devices/$b/iommu_group)"
done
cat /proc/sys/kernel/random/boot_id
```

This settles the six BAR bases and sizes per card, the NUMA node, the
negotiated link, the IOMMU group and the host boot identifier.

**15.4 Whether BAR0 is readable while the vendor driver is bound.**

```
grep -n -i -B2 -A6 'furiosa\|rngd' /proc/iomem | head -60
```

This settles whether the PLDA bridge window stands claimed exclusively, and
so whether a vendor-path receipt carries `bridge_version` and `link_status`
or carries `null` for both.

**15.5 One run, with its witness.**

```
S=vector-units
mkdir -p /tmp/runs
RUNS=/tmp/runs PROBE=/tmp/rngd-$S-probe \
  hack/polytime/furiosa-npu/run-receipted-probe.sh $S 0 \
    /tmp/furiosa-opt-bootloader.signed /tmp/furiosa-opt-firmware.bin
```

This produces the run file with its receipt and the witness file of §9, with
the nonce drawn before the probe started and the holder table sampled from
the moment the probe started until it exited. The script prints the two
paths and their digests, and the owner installs both files into
`tests/reference/runs/` and pins the two digests as `run_sha256` and
`witness_sha256`.

The script resolves the bus address from `busname` and the hwmon directory
by globbing that function, so 15.1 is no longer an input to this command.
The same form serves each of the fourteen streams with `S` and `PROBE`
changed, and `rngd-multi-pe-probe` takes its peer chip as a fifth argument,
which the script passes through to the probe after the nonce.

Set `SMI="sudo furiosa-smi"` when the shell writing the witness is not the
user that runs the probe: the holder table is resolved from `/proc/<pid>/fd`
and another user's is root-only (**O**, `DRIVER_MANAGEMENT.md:147-154`).
Set `DENSE`, `STANDING` and `DENSE_LIMIT` to move the cadences of §9.4;
the defaults witness a probe of any length and the file records the ones a
run used.

**15.6 The device counter epoch of each card.**

```
./rngd-performance-probe 0 /tmp/furiosa-opt-bootloader.signed \
    /tmp/furiosa-opt-firmware.bin | head -1
date +%s.%N
```

Run once per card. This settles `CNTFRQ_EL0` per card beside a host
timestamp, which is the anchor the epoch ordering of §4.3 stands on.

**15.7 The digests of the two images and of each probe binary.**

```
sha256sum /tmp/furiosa-opt-bootloader.signed /tmp/furiosa-opt-firmware.bin
sha256sum ./rngd-*-probe ./rngd-indirect-dma
```

The two image digests answer the pinned pair when the pinned images stand
(**O**, `runtime.rs:23-26`):

```
b415bdedd9e886f1a411e37af61471129efed2fb370bb1b2cf43cded83df8543  bootloader
f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486  firmware
```

The probe digests are the `--binary` arguments the verifiers compare against
`probe_sha256`.
