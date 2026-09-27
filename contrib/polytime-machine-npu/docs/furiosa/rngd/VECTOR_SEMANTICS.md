# RNGD Vector Unit Semantics

The vector arithmetic units, the operand predicates and the accumulator
indexers of the FuriosaAI RNGD tensor unit controller, specified from one
native hardware sweep.

**Contents**

- [Scope](#scope)
- [CALLING CONVENTION](#calling-convention)
- [USAGE](#usage)
- [EXPECTED RESULTS](#expected-results)
- [EXAMPLES](#examples)

<a id="scope"></a>

## Scope

This specification defines the word a caller writes to run one vector
arithmetic unit, the sequence that carries one 32-byte packet through that
unit, the answer the hardware returns for every operation nibble, every
fixed-point encoder, every argument-mode nibble, every predicate field triple
on all five operand ports and every accumulator indexer configuration, and
five worked examples reproduced from the run.

Every number below is a value the device returned. The run is the 6125 JSON
lines `rngd-vector-units-probe CHIP BOOT FIRMWARE` printed in one session,
sha256 `b7b5c5f341db4191d973124d243229b1fed064996c7d34d23dbd11a30e0d31d4`,
kept at `/mnt/build/polytime-npu-work/runs/vector-units-pinned.jsonl`.
`hack/polytime/furiosa-npu/verify-rngd-vector-units.py` accepts that run and
writes `tests/reference/rngd-vector-units.json`, whose `run_sha256` carries
that digest and whose `cases` list holds those 6125 lines in run order. A
citation of the form "line N" names line N of that run and element N of that
case list.

The run publishes one 32-byte source packet per case. The integer packet
carries the eight i32 lanes

```
[-2147483648, -1073741825, -7, -1, 0, 1, 1073741824, 2147483647]
```

and the float packet carries the eight f32 lanes

```
[-3.5, -1.0, 0.25, 1.0, 2.0, 3.0, 8.0, 16.0]
```

The destination window carries the poison fill `0xdeadbeef` before each
launch, so a retained destination word is distinguishable from a written one.
The running execution identifier is 0.

<a id="calling-convention"></a>

## CALLING CONVENTION

A caller runs one unit by filling `arithmetic::UnitProgram`
(`src/arch/furiosa/rngd/arithmetic.rs:119-133`) and calling
`arithmetic::unit_task(source, destination, program)`
(`src/arch/furiosa/rngd/arithmetic.rs:215`). The call answers the 2816-byte
task image `arithmetic::UNIT_TASK_BYTES` names
(`src/arch/furiosa/rngd/arithmetic.rs:108`).

### The arithmetic block

`UnitProgram::arithmetic` (`src/arch/furiosa/rngd/arithmetic.rs:172`) starts
from `vector::arithmetic_defaults` (`src/arch/furiosa/rngd/vector.rs:120`)
and publishes `vector::ARITHMETIC_BYTES` = `0x2f8` bytes
(`src/arch/furiosa/rngd/vector.rs:7`). `unit_task` copies that block to task
offset `1024 + 0x230` (`src/arch/furiosa/rngd/arithmetic.rs:223`).

The caller places five items inside the block.

| Item | Width | Offset | Source |
| --- | --- | --- | --- |
| Cluster route word | 8 | cluster route offset | `vector.rs:424-431` |
| Unit mode word | 8 | unit word offset | `vector.rs:584-604` |
| Immediate operand | 4 | word offset + 8 | `arithmetic.rs:179-180` |
| Second immediate | 4 | word offset + 20 | `arithmetic.rs:181-184` |
| Reduce-mode word | 8 | `0x180` | `vector.rs:1090` |

The four cluster route offsets are `0x20` for Logic, `0xa0` for FixedPoint,
`0x108` for Float and `0x1c8` for Clip
(`src/arch/furiosa/rngd/vector.rs:424-431`). Each cluster route word holds one
four-bit source field per unit in unit order, followed by the field that
selects the cluster output. `VectorCluster::solo_route`
(`src/arch/furiosa/rngd/vector.rs:465`) answers

```
route = (index << (4 * units)) | (cluster_io_code << (4 * (index - 1)))
```

where `index` counts units from one
(`src/arch/furiosa/rngd/vector.rs:561-580`), `units` is 5 for Logic, 4 for
FixedPoint, 5 for Float and 3 for Clip
(`src/arch/furiosa/rngd/vector.rs:434-441`), and `cluster_io_code` is
`units + 1` (`src/arch/furiosa/rngd/vector.rs:445`).

### The unit mode word

`OperationWord::encode` (`src/arch/furiosa/rngd/vector.rs:1040`) packs one
64-bit little-endian word. Reserved bits stay zero and every field range is
checked before a byte moves.

| Field | Width | Bit | Source |
| --- | --- | --- | --- |
| `op_mode` | 4 | 0 | `vector.rs:975`, `vector.rs:1045` |
| `arg_mode` | 4 | 4 | `vector.rs:977`, `vector.rs:1045` |
| `reg0` comparison | 2 | 8 | `vector.rs:355` |
| `reg1` comparison | 2 | 10 | `vector.rs:356` |
| `reg2` comparison | 2 | 12 | `vector.rs:357` |
| `rhs_or_rf` comparison | 2 | 16 | `vector.rs:358` |
| `acc` comparison | 2 | 18 | `vector.rs:359` |
| `reg0` identifier | 4 | 24 | `vector.rs:355`, `vector.rs:394` |
| `reg0` identifier mask | 4 | 28 | `vector.rs:355`, `vector.rs:396` |
| `reg1` identifier | 4 | 32 | `vector.rs:356`, `vector.rs:394` |
| `reg1` identifier mask | 4 | 36 | `vector.rs:356`, `vector.rs:396` |
| `reg2` identifier | 4 | 40 | `vector.rs:357`, `vector.rs:394` |
| `reg2` identifier mask | 4 | 44 | `vector.rs:357`, `vector.rs:396` |
| `rhs_or_rf` identifier | 4 | 48 | `vector.rs:358`, `vector.rs:394` |
| `rhs_or_rf` identifier mask | 4 | 52 | `vector.rs:358`, `vector.rs:396` |
| `acc` identifier | 4 | 56 | `vector.rs:359`, `vector.rs:394` |
| `acc` identifier mask | 4 | 60 | `vector.rs:359`, `vector.rs:396` |

`Predicate::apply` (`src/arch/furiosa/rngd/vector.rs:379`) clears the two-bit
comparison and the eight bits holding the identifier and its mask, then writes
the three fields, so it preserves every field outside its own port. It rejects
a comparison above 3, an identifier above 15 and a mask above 15 before it
touches the word.

`OperationWord::immediate` (`src/arch/furiosa/rngd/vector.rs:986`) publishes
the word shape the established single-immediate operations carry: the selected
`op_mode`, `arg_mode` 0, `Predicate::OPEN` on `reg0`
(`src/arch/furiosa/rngd/vector.rs:945`) and `Predicate::CLOSED` on `reg1`,
`reg2`, `rhs_or_rf` and `acc` (`src/arch/furiosa/rngd/vector.rs:952`). That
shape encodes to `0xf0000101` for `op_mode` 1.

### The reduce-mode word

`AccumulatorIndexer::apply` (`src/arch/furiosa/rngd/vector.rs:1095`) patches
bit 12 with the proceed rule and bits 40 through 47 with the eight-bit base
index, preserving the data path, row count, depth, accumulation mode, shift
rounding mode, per-row operation modes and accumulation limit around them.
`IndexerProceed` names code 0 `MatchedOnly` and code 1 `Always`
(`src/arch/furiosa/rngd/vector.rs:1058-1074`).

<a id="usage"></a>

## USAGE

One unit of work is one 32-byte source packet reaching one 32-byte
destination packet through one unit. The caller performs this sequence, which
`examples/rngd-vector-units-probe.rs` runs 6125 times in one session.

1. Reserve two windows in device memory: a 32-byte source window and a
   32-byte destination window. The run places them at `0xc0109a0000` and
   `0xc0109a0100`.
2. Write the eight operand lanes into the source window, little-endian, four
   bytes per lane.
3. Fill all eight destination words with the poison pattern `0xdeadbeef`. A
   destination word still carrying the poison after retirement is a word the
   unit left alone.
4. Select the unit. Its cluster fixes the committed lane count that
   `VectorUnit::committed_lanes` reports
   (`src/arch/furiosa/rngd/vector.rs:634`): four for a Float cluster unit and
   eight for a Logic, FixedPoint or Clip cluster unit.
5. Select the operation nibble for that unit from the named pair table in
   EXPECTED RESULTS, and the argument nibble that names the operand pair the
   operation reads.
6. Set the five operand predicates. `reg0` gates the operand the selected
   pair reads first, so an open `reg0` predicate lets the operation apply and
   a closed one retains the register stream. `reg1`, `reg2` and `acc` gate an
   operand the pair leaves unread, so they keep the lane result under every
   field triple. Keep the `rhs_or_rf` predicate closed: that port's condition
   selects the source it reads, and an open condition names the vector
   register file, which a single-unit task leaves unpublished.
7. Write the immediate operand in the four bytes following the mode word.
   Write the second immediate twenty bytes past the mode word when the mode
   is the fused multiply-add of the floating-point add unit. Write the
   reduce-mode word at `0x180` when the program carries an accumulator
   indexer configuration.
8. Build the program as `arithmetic::UnitProgram` and call
   `arithmetic::unit_task(source, destination, program)`. Ask
   `UnitProgram::retires` (`src/arch/furiosa/rngd/arithmetic.rs:165`) whether
   the firmware accepts the image under the running execution identifier
   before submitting it.
9. Submit the task image under the firmware, memory, register-ownership and
   completion contract of `task::integer_scalar_8`, which `unit_task` shares
   (`src/arch/furiosa/rngd/arithmetic.rs:193-197`).
10. Read the 32-byte destination window back after retirement. The committed
    lanes carry the results. On a Float cluster unit the four remaining
    destination words carry the zero bit pattern, which replaces the poison
    fill.

<a id="expected-results"></a>

## EXPECTED RESULTS

### Units, word offsets and route words

Each row names the mode word offset and the cluster route word the run
published for that unit, and one run line carrying them.

| Unit | Cluster | Mode word | Route word | Lanes | Line |
| --- | --- | --- | --- | --- | --- |
| `LogicAnd` | Logic | `0x028` | `0x100006` | 8 | 1 |
| `LogicOr` | Logic | `0x040` | `0x200060` | 8 | 5 |
| `LogicXor` | Logic | `0x058` | `0x300600` | 8 | 9 |
| `LogicLeftShift` | Logic | `0x070` | `0x406000` | 8 | 13 |
| `LogicRightShift` | Logic | `0x088` | `0x560000` | 8 | 45 |
| `FxpAdd` | FixedPoint | `0x0a8` | `0x10005` | 8 | 109 |
| `FxpLeftShift` | FixedPoint | `0x0c0` | `0x20050` | 8 | 125 |
| `FxpMultiply` | FixedPoint | `0x0d8` | `0x30500` | 8 | 189 |
| `FxpRightShift` | FixedPoint | `0x0f0` | `0x45000` | 8 | 197 |
| `FloatAdd` | Float | `0x110` | `0x100006` | 4 | 317 |
| `FloatDivide` | Float | `0x130` | `0x200060` | 4 | 328 |
| `FloatExp` | Float | `0x148` | `0x300600` | 4 | 338 |
| `FloatMultiply` | Float | `0x150` | `0x406000` | 4 | 340 |
| `FloatMultiplySecond` | Float | `0x168` | `0x560000` | 4 | 343 |
| `ClipAdd` | Clip | `0x1d0` | `0x01004` | 8 | 293 |
| `ClipMaximum` | Clip | `0x1e8` | `0x02040` | 8 | 301 |
| `ClipMinimum` | Clip | `0x200` | `0x03400` | 8 | 309 |

### Committed lane width

The Float cluster commits four f32 results in the low sixteen destination
bytes and writes the zero bit pattern into the four remaining destination
words. The Logic, FixedPoint and Clip clusters commit all eight lanes, so a
Clip cluster FP32 mode delivers eight f32 results where a Float cluster mode
delivers four. Line 317 answers `float-add/2` with four results followed by
four zero words and records `uncommitted_words_read_zero: true`. Line 588
answers `float-clip-add` on all eight lanes.

### The sixteen operation nibbles on the seventeen units

All 272 unit and nibble pairs encode and run. 44 of them carry an exact lane
model; the 228 remaining pairs commit uniformly over the committed lanes,
recording `written: true`, and leave the zero bit pattern in every
uncommitted word. 249 of the 272 rows record
`uncommitted_words_read_zero: true`. The 23 remaining rows are the named
integer modes on the eight-lane Logic, FixedPoint and Clip clusters, which
leave no uncommitted word to read.

| Unit | Mode | Operation | Line |
| --- | --- | --- | --- |
| `LogicAnd` | 1 | `bit-and` | 362 |
| `LogicOr` | 1 | `bit-or` | 378 |
| `LogicXor` | 1 | `bit-xor` | 394 |
| `LogicLeftShift` | 1 | `logic-left-shift` | 410 |
| `LogicRightShift` | 1 | `logic-right-shift` | 426 |
| `LogicRightShift` | 2 | `logic-arithmetic-right-shift` | 427 |
| `FxpAdd` | 1 | `fxp-add` | 442 |
| `FxpAdd` | 2 | `fxp-add-saturating` | 443 |
| `FxpAdd` | 3 | `fxp-subtract` | 444 |
| `FxpAdd` | 4 | `fxp-subtract-saturating` | 445 |
| `FxpLeftShift` | 1 | `fxp-left-shift-saturating` | 458 |
| `FxpLeftShift` | 2 | `fxp-left-shift` | 459 |
| `FxpMultiply` | 1 | `fxp-multiply-fixedpoint` | 474 |
| `FxpMultiply` | 2 | `fxp-multiply-integer` | 475 |
| `FxpRightShift` | 1 | `fxp-right-shift-rounded` | 490 |
| `FxpRightShift` | 2 | `fxp-right-shift-arithmetic` | 491 |
| `FxpRightShift` | 3 | `fxp-right-shift-logical` | 492 |
| `FloatAdd` | 1 | `float-add` | 506 |
| `FloatAdd` | 2 | `float-subtract` | 507 |
| `FloatAdd` | 3 | `float-multiply-on-fma` | 508 |
| `FloatAdd` | 4 | `float-fused-multiply-add` | 509 |
| `FloatDivide` | 1 | `float-divide` | 522 |
| `FloatDivide` | 2 | `float-sqrt` | 523 |
| `FloatDivide` | 5 | `float-tanh` | 526 |
| `FloatDivide` | 6 | `float-sigmoid` | 527 |
| `FloatDivide` | 7 | `float-erf` | 528 |
| `FloatDivide` | 8 | `float-log` | 529 |
| `FloatDivide` | 9 | `float-sin` | 530 |
| `FloatDivide` | 10 | `float-cos` | 531 |
| `FloatExp` | 1 | `float-exp` | 538 |
| `FloatExp` | 2 | `float-negative-exp` | 539 |
| `FloatMultiply` | 1 | `float-multiply` | 554 |
| `FloatMultiplySecond` | 1 | `float-multiply-second` | 570 |
| `ClipAdd` | 1 | `clip-add` | 586 |
| `ClipAdd` | 2 | `clip-add-saturating` | 587 |
| `ClipAdd` | 3 | `float-clip-add` | 588 |
| `ClipMaximum` | 1 | `clip-maximum` | 602 |
| `ClipMaximum` | 2 | `clip-magnitude-maximum` | 603 |
| `ClipMaximum` | 3 | `float-clip-maximum` | 604 |
| `ClipMaximum` | 4 | `float-clip-magnitude-maximum` | 605 |
| `ClipMinimum` | 1 | `clip-minimum` | 618 |
| `ClipMinimum` | 2 | `clip-magnitude-minimum` | 619 |
| `ClipMinimum` | 3 | `float-clip-minimum` | 620 |
| `ClipMinimum` | 4 | `float-clip-magnitude-minimum` | 621 |

### Fixed-point encoders

Eleven named encoders reach the fixed-point cluster. Each row answers the
lane model the encoder names, and each row's mode word carries the encoder's
nibble in its low four bits.

| Encoder | Mode | Immediate | Line |
| --- | --- | --- | --- |
| `FxpAddMode::Add` | 1 | 2 | 633 |
| `FxpAddMode::SaturatingAdd` | 2 | 2 | 634 |
| `FxpAddMode::Subtract` | 3 | 2 | 635 |
| `FxpAddMode::SaturatingSubtract` | 4 | 2 | 636 |
| `FxpMulMode::FixedPoint` | 1 | 2 | 637 |
| `FxpMulMode::Integer` | 2 | 2 | 638 |
| `FxpLeftShiftMode::Saturating` | 1 | 3 | 639 |
| `FxpLeftShiftMode::Wrapping` | 2 | 3 | 640 |
| `FxpRightShiftMode::ArithmeticRounded` | 1 | 3 | 641 |
| `FxpRightShiftMode::Arithmetic` | 2 | 3 | 642 |
| `FxpRightShiftMode::Logical` | 3 | 3 | 643 |

`FxpAdd` mode 1 adds under wrapping arithmetic and mode 2 adds under signed
saturation; mode 3 subtracts under wrapping arithmetic and mode 4 subtracts
under signed saturation. Line 633 answers lane 7 of the integer packet as
`-2147483647` and line 634 answers it as `2147483647`, which separates
wrapping from saturation. Line 635 answers lane 0 as `2147483646` and line
636 answers it as `-2147483648`, which separates them again on the subtract
side.

`FxpMultiply` mode 2 multiplies as integers under wrapping arithmetic: line
638 answers `0 2147483646 -14 -2 0 2 -2147483648 -2` for the immediate 2.
Mode 1 multiplies at full product width, adds one half of the shift weight
and shifts the wide product right by 31: line 637 answers
`-2 -1 0 0 0 0 1 2` for the same immediate.

`FxpLeftShift` mode 1 shifts left under signed saturation and mode 2 shifts
left under wrapping arithmetic. With the immediate 3, line 639 answers lane 6
as `2147483647` and line 640 answers it as `0`.

`FxpRightShift` mode 1 sign-extends and rounds to nearest, mode 2
sign-extends and truncates toward negative infinity, and mode 3
zero-extends. With the immediate 3, line 641 answers lane 1 as `-134217728`,
line 642 answers it as `-134217729` and line 643 answers it as `402653183`.
The rounding adder of mode 1 runs wider than 32 bits, which
[Example 2](#examples) establishes.

### Floating-point modes

Every Float cluster answer below is the value the device returned on the
float packet. The four uncommitted words carry the zero bit pattern. The
transcendental and reciprocal modes carry the relative tolerance
`1/512 = 0.001953125`; the add, subtract, multiply and fused multiply-add
modes carry the tolerance `0.0`.

| Operation | Lane 0 answer | Lane 3 answer | Line |
| --- | --- | --- | --- |
| `float-add` | -1.5 | 3.0 | 506 |
| `float-subtract` | -5.5 | -1.0 | 507 |
| `float-multiply-on-fma` | -7.0 | 2.0 | 508 |
| `float-fused-multiply-add` | -7.0 | 2.0 | 509 |
| `float-divide` | -1.75 | 0.5 | 522 |
| `float-sqrt` | NaN | 1.0 | 523 |
| `float-tanh` | -0.9981778860092163 | 0.7615941166877747 | 526 |
| `float-sigmoid` | 0.02931223064661026 | 0.7310585379600525 | 527 |
| `float-erf` | -0.9999992251396179 | 0.8427007794380188 | 528 |
| `float-log` | NaN | 0.0 | 529 |
| `float-sin` | 0.35078322887420654 | 0.8414709568023682 | 530 |
| `float-cos` | -0.9364566802978516 | 0.5403022766113281 | 531 |
| `float-exp` | 0.03019738383591175 | 2.7182817459106445 | 538 |
| `float-negative-exp` | 33.11545181274414 | 0.3678794503211975 | 539 |
| `float-multiply` | -7.0 | 2.0 | 554 |
| `float-multiply-second` | -7.0 | 2.0 | 570 |

`float-sqrt` and `float-log` answer NaN on the two negative lanes of the
float packet, and their finite lanes agree with the reference inside the
relative tolerance.

### Clip magnitude modes

`ClipMaximum` mode 2 and `ClipMinimum` mode 2 clip an integer lane by
magnitude, and their FP32 counterparts are mode 4. A lane keeps its value
while its magnitude satisfies the comparison, a zero lane stays zero, and any
other lane takes the operand magnitude under its own sign. Line 603 answers
`clip-magnitude-maximum` with the immediate 2 as
`-2147483648 -1073741825 -7 -2 0 2 1073741824 2147483647`, and line 619
answers `clip-magnitude-minimum` as `-2 -2 -2 -1 0 1 2 2`. Line 605 answers
`float-clip-magnitude-maximum` as `-3.5 -2.0 2.0 2.0 2.0 3.0 8.0 16.0` and
line 621 answers `float-clip-magnitude-minimum` as
`-2.0 -1.0 0.25 1.0 2.0 2.0 2.0 2.0`.

### The argument-mode nibble

Bits 0 and 1 of the nibble name the operand pair, bit 2 drives both operand
ports to zero and bit 3 leaves the selection alone. The left symbol of a
selection names the operand reading the mainstream register stream and the
right symbol names the operand reading the `rhs_or_rf` port.

| Nibble | Selection | Line | Nibble | Selection | Line |
| --- | --- | --- | --- | --- | --- |
| 0 | `01` | 6110 | 8 | `01` | 6118 |
| 1 | `00` | 6111 | 9 | `00` | 6119 |
| 2 | `10` | 6112 | 10 | `10` | 6120 |
| 3 | `11` | 6113 | 11 | `11` | 6121 |
| 4 | `zero` | 6114 | 12 | `zero` | 6122 |
| 5 | `zero` | 6115 | 13 | `zero` | 6123 |
| 6 | `zero` | 6116 | 14 | `zero` | 6124 |
| 7 | `zero` | 6117 | 15 | `zero` | 6125 |

A subtraction separates the `01` and `10` selections and an integer
multiplication separates `00` from `11`, so the two operations resolve every
nibble. Each of the sixteen join rows carries the selection both operations
hold together.

### Operand predicates

Each of the five operand ports carries its own two-bit comparison, four-bit
execution identifier and four-bit mask. The comparison reads all four
identifier bits, so the mask keeps its value and leaves the outcome alone
(`src/arch/furiosa/rngd/vector.rs:888-895`). All 5120 field triples of the
sweep carry this outcome.

| Comparison | Holds for |
| --- | --- |
| 0 | no identifier |
| 1 | every identifier |
| 2 | the running identifier |
| 3 | every other identifier |

The `reg0` port gates the operand the selected pair reads first. Under
selection `01` a closed `reg0` condition answers the retained register stream:
line 644 answers `reg0/0/0/0` as the integer packet unchanged. An open `reg0`
condition answers the applied lanes: line 900 answers `reg0/1/0/0` as
`-2147483646 -1073741823 -5 1 2 3 1073741826 -2147483647`.

The `reg1`, `reg2` and `acc` ports gate an operand the selected pair leaves
unread, so all 3072 of their triples answer the applied lanes. Line 4740
answers `acc/0/0/0` as the applied lanes under a closed condition.

The `rhs_or_rf` port carries the two sources its name lists and its own
condition selects between them
(`src/arch/furiosa/rngd/vector.rs:831-837`). A condition that fails reads the
immediate slot the unit task stages, which is the `RhsSource` value
`scalar_reg_sram`, and the unit commits the lanes its operand pair names. A
condition that holds reads the vector register file, which arrives through its
own load command; a single-unit task carries one arithmetic block and one
immediate slot, so the file stays unpublished and the firmware answers that
image with the launch rejection `RNGD task launch failed`.

| Port | Committed-lane triples | Launch-rejected triples |
| --- | --- | --- |
| `reg0` | 1024 | 0 |
| `reg1` | 1024 | 0 |
| `reg2` | 1024 | 0 |
| `acc` | 1024 | 0 |
| `rhs_or_rf` | 512 | 512 |

The refusal follows the comparison outcome alone: comparison 1 refuses all
256 triples of its cell, comparison 0 refuses none, comparison 2 refuses the
16 triples naming the running identifier and comparison 3 refuses the 240
naming another identifier.

### Accumulator indexers

The 314 indexer rows sweep every reduce-mode field, including all 256
accumulator indexer bases and both proceed rules, over 305 distinct reduce
words. Every one of them answers
`-2147483646 -1073741823 -5 1 2 3 1073741826 -2147483647`, the `FxpAdd` mode
1 result under selection `01` with the immediate 2. The reduce channel stays
unselected in this sweep, so no indexer field reaches the committed lanes.

| Reduce-mode field | Cases | First line |
| --- | --- | --- |
| `acc_indexer_base` | 256 | 5796 |
| `acc_indexer_proceed` | 2 | 6052 |
| `accumulation_limit` | 18 | 6054 |
| `accumulation_mode` | 8 | 6072 |
| `data_path` | 2 | 6080 |
| `depth` | 4 | 6082 |
| `fxp_shift_rounding_mode` | 4 | 6086 |
| `num_rows` | 4 | 6090 |
| `row0_op_mode` | 8 | 6094 |
| `row1_op_mode` | 8 | 6102 |

<a id="examples"></a>

## EXAMPLES

Each example gives the bytes the caller places in the arithmetic block, the
answer the device returned, and the run line carrying that answer. The
`run-line`, `group`, `case` and `answer` fields of each block reproduce the
named line of the run.

### Example 1: the Float cluster commits four lanes

`FloatAdd` runs operation nibble 1 with the immediate `2.0f`. The caller
writes the Float cluster route word at arithmetic offset `0x108`, the unit
mode word at `0x110` and the immediate at `0x118`, over the float source
packet.

```
source  +0x00 : 00 00 60 c0 00 00 80 bf 00 00 80 3e 00 00 80 3f
source  +0x10 : 00 00 00 40 00 00 40 40 00 00 00 41 00 00 80 41
block   +0x108: 06 00 10 00 00 00 00 00   route, FloatAdd alone
block   +0x110: 01 01 00 f0 00 00 00 00   op_mode 1, reg0 open
block   +0x118: 00 00 00 40               immediate 2.0f
```

The four committed lanes answer `-3.5 + 2.0`, `-1.0 + 2.0`, `0.25 + 2.0`
and `1.0 + 2.0`. The four remaining destination words carry the zero bit
pattern, which replaces the poison fill, and the row records
`uncommitted_words_read_zero: true`.

```
run-line: 317
group: arithmetic
case: float-add/2
answer: -1.5 1.0 2.25 3.0 0.0 0.0 0.0 0.0
```

### Example 2: the fixed-point rounding adder runs wider than 32 bits

`FxpRightShift` runs operation nibble 1, the rounded arithmetic shift,
with the shift count 3. The caller writes the FixedPoint cluster route word
at arithmetic offset `0xa0`, the unit mode word at `0xf0` and the immediate
at `0xf8`, over the integer source packet.

```
source  +0x00 : 00 00 00 80 ff ff ff bf f9 ff ff ff ff ff ff ff
source  +0x10 : 00 00 00 00 01 00 00 00 00 00 00 40 ff ff ff 7f
block   +0x0a0: 00 50 04 00 00 00 00 00   route, FxpRightShift alone
block   +0x0f0: 01 01 00 f0 00 00 00 00   op_mode 1, reg0 open
block   +0x0f8: 03 00 00 00               immediate 3
```

Lane 7 carries `2147483647`. The shift weight is `2^3 = 8` and its half
is 4, so a wide rounding adder answers `(2147483647 + 4) >> 3 = 268435456`
and a 32-bit adder wraps to `-2147483645` and answers `-268435456`. The
device answers `268435456`, so the adder runs wider than 32 bits. Line 642
runs the same unit, route, routing and immediate under operation nibble 2 and
answers lane 7 as `268435455`, the truncated quotient.

```
run-line: 641
group: fixed-point-mode
case: FxpRightShiftMode::ArithmeticRounded
answer: -268435456 -134217728 -1 0 0 0 134217728 268435456
```

### Example 3: a closed reg0 predicate retains the register stream

`FxpAdd` runs operation nibble 1 under argument nibble 0, selection `01`,
with the immediate 2 and a `reg0` predicate whose comparison is 0,
identifier 0 and mask 0. Comparison 0 holds for no identifier, so the
condition fails.

```
source  +0x00 : 00 00 00 80 ff ff ff bf f9 ff ff ff ff ff ff ff
source  +0x10 : 00 00 00 00 01 00 00 00 00 00 00 40 ff ff ff 7f
block   +0x0a0: 05 00 01 00 00 00 00 00   route, FxpAdd alone
block   +0x0a8: 01 00 00 00 00 00 00 00   op_mode 1, reg0 closed
block   +0x0b0: 02 00 00 00               immediate 2
```

The destination carries the source packet lane for lane, so the closed
condition drives the first operand to the retained register stream instead of
the sum. Line 900 publishes the same bytes with the `reg0` comparison 1,
mode word `01 01 00 00 00 00 00 00`, and answers the applied lanes
`-2147483646 -1073741823 -5 1 2 3 1073741826 -2147483647`.

```
run-line: 644
group: predicate
case: reg0/0/0/0
answer: -2147483648 -1073741825 -7 -1 0 1 1073741824 2147483647
```

### Example 4: argument nibble bit 2 drives both operand ports to zero

`FxpAdd` runs operation nibble 3, the subtraction, under argument nibble
4. Bit 2 of the nibble is set, so the selection is `zero`.

```
source  +0x00 : 00 00 00 80 ff ff ff bf f9 ff ff ff ff ff ff ff
source  +0x10 : 00 00 00 00 01 00 00 00 00 00 00 40 ff ff ff 7f
block   +0x0a0: 05 00 01 00 00 00 00 00   route, FxpAdd alone
block   +0x0a8: 43 01 00 f0 00 00 00 00   op_mode 3, arg_mode 4
block   +0x0b0: 02 00 00 00               immediate 2
```

Both operand ports read zero, so the unit writes eight zero lanes over
the poison fill. The same row records the three outcome classes the operation
separates: selection `01` answers
`2147483646 -1073741827 -9 -3 -2 -1 1073741822 2147483645`, selection `10`
answers the negation of those lanes, and the classes `00`, `11` and `zero`
answer the zero lanes.

```
run-line: 5768
group: argument-mode
case: fxp-subtract/4
answer: 0 0 0 0 0 0 0 0
```

### Example 5: an accumulator indexer base leaves the lane result alone

`FxpAdd` runs operation nibble 1 under argument nibble 0 with the
immediate 2, and the caller writes a reduce-mode word carrying accumulator
indexer base 0 and proceed rule 0 at arithmetic offset `0x180`.

```
source  +0x00 : 00 00 00 80 ff ff ff bf f9 ff ff ff ff ff ff ff
source  +0x10 : 00 00 00 00 01 00 00 00 00 00 00 40 ff ff ff 7f
block   +0x0a0: 05 00 01 00 00 00 00 00   route, FxpAdd alone
block   +0x0a8: 01 01 00 f0 00 00 00 00   op_mode 1, reg0 open
block   +0x0b0: 02 00 00 00               immediate 2
block   +0x180: 00 00 00 00 00 00 00 00   reduce word, base 0
```

The answer is the sum of the register stream and the immediate 2 under
wrapping arithmetic, unchanged by the indexer. All 314 indexer rows, covering
305 distinct reduce words, answer these same eight lanes, so the reduce
channel stays unselected while the arithmetic lane result reaches the
destination.

```
run-line: 5796
group: indexer
case: acc_indexer_base/0
answer: -2147483646 -1073741823 -5 1 2 3 1073741826 -2147483647
```

### Example 6: an unnamed operation nibble commits uniformly

`LogicAnd` runs operation nibble 0, which carries no named lane model.
The caller writes the Logic cluster route word at arithmetic offset `0x20`,
the unit mode word at `0x28` and the immediate at `0x30`.

```
source  +0x00 : 00 00 00 80 ff ff ff bf f9 ff ff ff ff ff ff ff
source  +0x10 : 00 00 00 00 01 00 00 00 00 00 00 40 ff ff ff 7f
block   +0x020: 06 00 10 00 00 00 00 00   route, LogicAnd alone
block   +0x028: 00 01 00 f0 00 00 00 00   op_mode 0, reg0 open
block   +0x030: 02 00 00 00               immediate 2
```

The eight answers are the eight source words read as unsigned values, so
the nibble commits all eight lanes and the row records `written: true`. The
228 unnamed pairs of the sweep each commit uniformly over their committed
lanes this way, and none of them leaves a lane holding the poison fill while
another lane carries a result.

```
run-line: 361
group: op-mode-universe
case: LogicAnd/0
answer: 2147483648 3221225471 4294967289 4294967295 0 1 1073741824 2147483647
```

## Producers

| Role | Path |
| --- | --- |
| Driver | `examples/rngd-vector-units-probe.rs` |
| Verifier | `hack/polytime/furiosa-npu/verify-rngd-vector-units.py` |
| Evidence | `tests/reference/rngd-vector-units.json` |
| Implementation | `src/arch/furiosa/rngd/vector.rs` |
| Task builder | `src/arch/furiosa/rngd/arithmetic.rs:unit_task` |
