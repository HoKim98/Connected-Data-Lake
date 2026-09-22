# RNGD Vector Unit Semantics

**Contents**

- [1. Scope](#section-1)
- [2. Clusters](#section-2)
- [3. Argument modes and operand routing](#section-3)
- [4. Operand predicates](#section-4)
- [5. Right-hand port source rule](#section-5)
- [6. Rounding](#section-6)
- [7. Worked example](#section-7)
- [8. Evidence](#section-8)

<a id="section-1"></a>

## 1. Scope

This specification defines the committed lane width of each vector arithmetic
cluster, the operand routing every argument-mode nibble selects, the effect of
each operand predicate, the condition under which the controller refuses a task
launch, and the rounding each fixed-point shift and multiply mode applies.

Every rule below is established by named rows of `vector-units.jsonl`,
sha256 `01ca5f50b8ef9a153d6d604b9eea9d06c966699b47487f58166f6ddec47365d8`,
6125 JSON lines printed by `rngd-vector-units-probe CHIP BOOT FIRMWARE` in one
session on the accelerator host. `verify-rngd-vector-units.py` accepts that run
and writes the case list this specification cites.

The run publishes one 32-byte source packet on every case. The integer packet
carries the eight i32 lanes

```
INTEGER_INPUT = [-2147483648, -1073741825, -7, -1, 0, 1, 1073741824, 2147483647]
```

and the float packet carries the eight f32 lanes

```
FLOAT_INPUT = [-3.5, -1.0, 0.25, 1.0, 2.0, 3.0, 8.0, 16.0]
```

The destination window is filled with the poison word `0xdeadbeef` before each
launch, so a retained destination word is distinguishable from a written one.
The running execution identifier is 0.

<a id="section-2"></a>

## 2. Clusters

The arithmetic object exposes seventeen units in four clusters. Each unit owns
one word offset inside the arithmetic object and commits the lane count its
cluster fixes.

| Cluster | Unit | Word offset | Committed lanes |
| --- | --- | --- | --- |
| Logic | `LogicAnd` | 40 | 8 |
| Logic | `LogicOr` | 64 | 8 |
| Logic | `LogicXor` | 88 | 8 |
| Logic | `LogicLeftShift` | 112 | 8 |
| Logic | `LogicRightShift` | 136 | 8 |
| FixedPoint | `FxpAdd` | 168 | 8 |
| FixedPoint | `FxpLeftShift` | 192 | 8 |
| FixedPoint | `FxpMultiply` | 216 | 8 |
| FixedPoint | `FxpRightShift` | 240 | 8 |
| Float | `FloatAdd` | 272 | 4 |
| Float | `FloatDivide` | 304 | 4 |
| Float | `FloatExp` | 328 | 4 |
| Float | `FloatMultiply` | 336 | 4 |
| Float | `FloatMultiplySecond` | 360 | 4 |
| Clip | `ClipAdd` | 464 | 8 |
| Clip | `ClipMaximum` | 488 | 8 |
| Clip | `ClipMinimum` | 512 | 8 |

The Logic, FixedPoint and Clip clusters SHALL commit all eight lanes of the
32-byte packet.

The Float cluster SHALL run a four-lane data path. It commits four f32 results
in the low sixteen destination bytes and writes the zero bit pattern into the
four remaining destination words. The poison fill never survives in those
words, so the cluster writes them rather than leaving them untouched.

The Clip cluster commits eight lanes in both its integer modes and its FP32
modes, so a clip FP32 mode delivers eight f32 results where a Float cluster
mode delivers four.

**Evidence.** `float-add/2` answers
`[-1.5, 1.0, 2.25, 3.0, 0.0, 0.0, 0.0, 0.0]` with
`uncommitted_words_read_zero: true` against the float packet, which pins the
four-lane Float path and the zero fill. `float-clip-add/2` runs the same
addition on `ClipAdd` mode 3 and answers
`[-1.5, 1.0, 2.25, 3.0, 4.0, 5.0, 10.0, 18.0]`, which pins the eight-lane Clip
path. `bit-and/2` answers `[0, 2, 0, 2, 0, 0, 0, 2]` on all eight lanes of the
Logic cluster, and `FxpAddMode::Add` answers
`[-2147483646, -1073741823, -5, 1, 2, 3, 1073741826, -2147483647]` on all eight
lanes of the FixedPoint cluster.

<a id="section-3"></a>

## 3. Argument modes and operand routing

The unit word packs `op_mode` at bit 0 and `arg_mode` at bit 4. The `arg_mode`
nibble selects which of the two operand ports reads the register stream and
which reads the immediate slot. The left symbol of a selection names the port
the unit reads first and the right symbol names the port it reads second.

| Selection | Left port | Right port |
| --- | --- | --- |
| `00` | register stream | register stream |
| `01` | register stream | immediate slot |
| `10` | immediate slot | register stream |
| `11` | immediate slot | immediate slot |
| `zero` | zero | zero |

Bits 0 and 1 of the nibble SHALL name the selection. Bit 2 SHALL drive both
operand ports to zero. Bit 3 SHALL leave the selection alone.

| `arg_mode` | Selection | `arg_mode` | Selection |
| --- | --- | --- | --- |
| 0 | `01` | 8 | `01` |
| 1 | `00` | 9 | `00` |
| 2 | `10` | 10 | `10` |
| 3 | `11` | 11 | `11` |
| 4 | `zero` | 12 | `zero` |
| 5 | `zero` | 13 | `zero` |
| 6 | `zero` | 14 | `zero` |
| 7 | `zero` | 15 | `zero` |

**Evidence.** A subtraction separates `01` from `10` and an integer
multiplication separates `00` from `11`, so the pair resolves every nibble. On
the stream lane `-7` with immediate 2:

| Row | Selection | Lane 2 | Reading |
| --- | --- | --- | --- |
| `fxp-subtract/0` | `01` | `-9` | stream − immediate |
| `fxp-subtract/2` | `10` | `9` | immediate − stream |
| `fxp-multiply-integer/1` | `00` | `49` | stream × stream |
| `fxp-multiply-integer/3` | `11` | `4` | immediate × immediate |
| `fxp-multiply-integer/4` | `zero` | `0` | zero × zero |

`fxp-subtract/8` reproduces `fxp-subtract/0` lane for lane, `fxp-subtract/10`
reproduces `fxp-subtract/2`, `fxp-multiply-integer/9` reproduces
`fxp-multiply-integer/1` and `fxp-multiply-integer/12` reproduces
`fxp-multiply-integer/4`, which pins bit 3 as inert. The sixteen
`argument-mode-join` rows carry the resolved selection for every nibble.

<a id="section-4"></a>

## 4. Operand predicates

The unit word carries five operand predicates, one per port: `reg0`, `reg1`,
`reg2`, `rhs_or_rf` and `acc`. Each predicate packs a two-bit comparison, a
four-bit execution identifier and a four-bit execution identifier mask.

| Comparison | Holds for |
| --- | --- |
| 0 | no identifier |
| 1 | every identifier |
| 2 | the running identifier |
| 3 | every other identifier |

The comparison SHALL read all four identifier bits. The
`execution_id_mask` field SHALL keep its value and SHALL leave the outcome
alone.

The `reg0` port SHALL gate the operand the selected pair reads first. A closed
`reg0` predicate drives that operand to the retained register stream, so the
`FxpAdd` unit under selection `01` commits the stream unchanged. The `reg1`,
`reg2` and `acc` predicates gate an operand the selected pair leaves unread
and SHALL leave the lane result alone. The `rhs_or_rf` predicate selects the
source its own port reads, which [section 5](#section-5) defines.

**Evidence.** `reg0/2/0/0` holds, because the identifier 0 is the running
identifier, and answers
`[-2147483646, -1073741823, -5, 1, 2, 3, 1073741826, -2147483647]`, the stream
plus the immediate 2 under wrapping arithmetic. `reg0/2/1/0` names identifier 1
under the same comparison, does not hold, and answers
`[-2147483648, -1073741825, -7, -1, 0, 1, 1073741824, 2147483647]`, the
retained stream. `reg1/2/0/0` and `acc/1/7/15` both answer the applied lanes,
so those ports do not gate. Across the 320 cells of the sweep, the sixteen
rows that share a port, a comparison and an identifier and differ only in the
mask carry one outcome each, which pins the mask as inert.

<a id="section-5"></a>

## 5. Right-hand port source rule

The `rhs_or_rf` port carries the two sources its name lists: the right-hand
operand the unit stages and one row of the vector register file. The port's own
predicate SHALL select between them. A predicate that fails SHALL read the
right-hand operand, which a unit task supplies from the immediate slot in the
four bytes following the `VectorUnitOpMode` word, the `RhsId` source
`scalar_reg_sram`. A predicate that holds SHALL read the vector register file.

The vector register file arrives through its own load command, which publishes
the row base, the row count and the access window of four or eight elements the
operand validator accepts. A unit task carries one arithmetic block and one
immediate slot, so the register file stays unpublished and the controller SHALL
refuse a task launch whose `rhs_or_rf` predicate holds, answering
`RNGD task launch failed`.

The refusal SHALL follow the comparison outcome alone.

| Comparison | Identifiers that hold | Refused triples | Launched triples |
| --- | --- | --- | --- |
| 0 | none | 0 | 256 |
| 1 | all sixteen | 256 | 0 |
| 2 | the running identifier | 16 | 240 |
| 3 | the fifteen others | 240 | 16 |

512 of the 1024 `rhs_or_rf` field triples answer the refusal and the 512
remaining triples deliver lanes. The `execution_id_mask` field SHALL leave the
refusal alone: all sixteen masks agree inside each of the 64 comparison and
identifier cells of this port.

The operand pair the `arg_mode` nibble names SHALL leave the refusal alone. The
sweep under `arg_mode` 1, selection `00`, which reads the register stream on
both operands and stages nothing on the port, reaches the same 512 refusals as
the sweep under `arg_mode` 0, selection `01`, which stages the immediate slot
on the port. The open predicate alone names the register file.

A launched `rhs_or_rf` triple commits the lanes its operand pair names: under
selection `01` the register stream plus the immediate 2.

The four remaining ports SHALL launch under every field triple. All 4096
`reg0`, `reg1`, `reg2` and `acc` rows carry an observation, whether or not
their predicate holds.

**Evidence.**

| Row | Comparison | Identifier | Holds | Outcome |
| --- | --- | --- | --- | --- |
| `rhs_or_rf/0/5/9` | 0 | 5 | no | `[-2147483646, -1073741823, -5, 1, 2, 3, 1073741826, -2147483647]` |
| `rhs_or_rf/1/5/9` | 1 | 5 | yes | `RNGD task launch failed` |
| `rhs_or_rf/2/0/9` | 2 | 0 | yes | `RNGD task launch failed` |
| `rhs_or_rf/2/5/9` | 2 | 5 | no | `[-2147483646, -1073741823, -5, 1, 2, 3, 1073741826, -2147483647]` |
| `rhs_or_rf/3/0/9` | 3 | 0 | no | `[-2147483646, -1073741823, -5, 1, 2, 3, 1073741826, -2147483647]` |
| `rhs_or_rf/3/5/9` | 3 | 5 | yes | `RNGD task launch failed` |

The three refused rows and the three launched rows share the mask 9, the route
word `0x10005`, the mode nibble `0x1`, the argument nibble `0x0`, the word
offset 168 and the immediate 2, so the comparison outcome is the only field
that separates them. `reg1/2/0/0` and `acc/1/7/15` hold on their own ports and
deliver those same lanes, so an open predicate refuses a launch on the
`rhs_or_rf` port alone.

<a id="section-6"></a>

## 6. Rounding

### 6.1 Fixed-point add

`FxpAdd` mode 1 adds under wrapping arithmetic and mode 2 adds under signed
saturation. Mode 3 subtracts under wrapping arithmetic and mode 4 subtracts
under signed saturation.

| Row | Mode | Lane 7 stream `2147483647` | Lane 0 stream `-2147483648` |
| --- | --- | --- | --- |
| `FxpAddMode::Add` | 1 | `-2147483647` | `-2147483646` |
| `FxpAddMode::SaturatingAdd` | 2 | `2147483647` | `-2147483646` |
| `FxpAddMode::Subtract` | 3 | `2147483645` | `2147483646` |
| `FxpAddMode::SaturatingSubtract` | 4 | `2147483645` | `-2147483648` |

### 6.2 Fixed-point multiply

`FxpMultiply` mode 2 multiplies as integers under wrapping arithmetic.
`FxpMultiply` mode 1 multiplies at full product width, shifts the product right
by 31 and rounds the shifted product to nearest. The rounding SHALL add one
half of the shift weight to the wide product before the shift.

`FxpMulMode::Integer` with immediate 2 answers
`[0, 2147483646, -14, -2, 0, 2, -2147483648, -2]`, the doubled stream under
wrapping arithmetic. `FxpMulMode::FixedPoint` with the same immediate answers
`[-2, -1, 0, 0, 0, 0, 1, 2]`, which is `(stream * 2 + 2^30) >> 31` on all eight
lanes. Lane 7 separates the two rules: the product `4294967294` is
`1.9999999991` shift weights, and the row answers `2`, so the mode rounds
rather than truncates.

### 6.3 Fixed-point left shift

`FxpLeftShift` mode 1 shifts left under signed saturation and mode 2 shifts
left under wrapping arithmetic. With immediate 3:

| Row | Mode | Lane 0 `-2147483648` | Lane 6 `1073741824` |
| --- | --- | --- | --- |
| `FxpLeftShiftMode::Saturating` | 1 | `-2147483648` | `2147483647` |
| `FxpLeftShiftMode::Wrapping` | 2 | `0` | `0` |

### 6.4 Fixed-point right shift

`FxpRightShift` names three rounding modes.

| Mode | Row | Rule |
| --- | --- | --- |
| 1 | `FxpRightShiftMode::ArithmeticRounded` | sign-extending shift, rounded to nearest |
| 2 | `FxpRightShiftMode::Arithmetic` | sign-extending shift, truncated toward negative infinity |
| 3 | `FxpRightShiftMode::Logical` | zero-extending shift |

Mode 1 SHALL add one half of the shift weight to the operand and then shift
arithmetically. The addition SHALL run at a width wider than 32 bits, so the
half weight never wraps the operand.

With immediate 3 the three modes answer:

| Lane | Stream | Mode 1 | Mode 2 | Mode 3 |
| --- | --- | --- | --- | --- |
| 0 | `-2147483648` | `-268435456` | `-268435456` | `268435456` |
| 1 | `-1073741825` | `-134217728` | `-134217729` | `402653183` |
| 2 | `-7` | `-1` | `-1` | `536870911` |
| 3 | `-1` | `0` | `-1` | `536870911` |
| 4 | `0` | `0` | `0` | `0` |
| 5 | `1` | `0` | `0` | `0` |
| 6 | `1073741824` | `134217728` | `134217728` | `134217728` |
| 7 | `2147483647` | `268435456` | `268435455` | `268435455` |

Lane 1 separates mode 1 from mode 2: the quotient is `-134217728.125`, mode 2
answers the floor `-134217729` and mode 1 answers the nearest `-134217728`.

The run reaches no operand whose quotient lands exactly halfway, because no
lane of `INTEGER_INPUT` is congruent to 4 modulo 8. The tie direction of mode 1
is therefore undetermined by this run.

<a id="section-7"></a>

## 7. Worked example

The case `FxpRightShiftMode::ArithmeticRounded` establishes both the rounding
rule and the width of the rounding adder.

**Configuration.** Unit `FxpRightShift`, cluster FixedPoint, word offset 240,
route word `0x45000`, mode word `0xf0000101`, `op_mode` 1, `arg_mode` 0,
immediate 3, poison fill `0xdeadbeef`, committed lanes 8.

**Routing.** `arg_mode` 0 names selection `01`, so the left port reads the
register stream and the right port reads the immediate slot. Lane 7 of the
source packet carries `2147483647`, so the unit reads the pair
`(2147483647, 3)`.

**Rounding.** The shift count is 3, so the shift weight is `2^3 = 8` and one
half of it is `2^2 = 4`. The unit adds the half weight to the operand at wide
width:

```
2147483647 + 4 = 2147483651
```

and shifts the wide sum right by 3 with sign extension:

```
2147483651 >> 3 = 268435456        (floor of 268435456.375)
```

**Result.** The row answers lane 7 as `268435456`.

**The width the row establishes.** `2147483651` does not fit in an i32. Had the
unit wrapped the sum to 32 bits before shifting, the sum would be
`-2147483645` and the shift would answer `-268435456`. The hardware answers
`+268435456`, so the rounding adder is wider than 32 bits.

**The mode the row separates.** `FxpRightShiftMode::Arithmetic` runs the same
unit, the same routing and the same immediate under `op_mode` 2 and answers
lane 7 as `268435455`, the floor of `268435455.875`. The one-unit difference is
the rounding.

<a id="section-8"></a>

## 8. Evidence

| Rule | Rows |
| --- | --- |
| Float cluster commits four lanes and zeroes four words | `float-add/2`, `float-divide/2`, `float-multiply/2`, `float-exp` |
| Clip cluster commits eight FP32 lanes | `float-clip-add/2`, `float-clip-maximum/2`, `float-clip-minimum/2` |
| Logic and FixedPoint clusters commit eight lanes | `bit-and/2`, `bit-or/2`, `bit-xor/2`, `FxpAddMode::Add` |
| Selection `01` and `10` | `fxp-subtract/0`, `fxp-subtract/2` |
| Selection `00` and `11` | `fxp-multiply-integer/1`, `fxp-multiply-integer/3` |
| Bit 2 reaches the zero pair | `fxp-subtract/4`, `fxp-multiply-integer/4` |
| Bit 3 leaves the selection alone | `fxp-subtract/8`, `fxp-subtract/10`, `fxp-multiply-integer/9`, `fxp-multiply-integer/12` |
| Resolved nibble table | the sixteen `argument-mode-join` rows |
| Comparison reads all four identifier bits | the 5120 `predicate` rows |
| `reg0` gates the first operand | `reg0/2/0/0`, `reg0/2/1/0` |
| The three remaining gating ports keep the lane result | `reg1/2/0/0`, `reg2/2/0/0`, `acc/1/7/15` |
| An open `rhs_or_rf` predicate reads the unpublished register file and refuses the launch | `rhs_or_rf/1/5/9`, `rhs_or_rf/2/0/9`, `rhs_or_rf/3/5/9` |
| A closed `rhs_or_rf` predicate reads the staged immediate slot | `rhs_or_rf/0/5/9`, `rhs_or_rf/2/5/9`, `rhs_or_rf/3/0/9` |
| Fixed-point add and subtract modes | `FxpAddMode::Add`, `FxpAddMode::SaturatingAdd`, `FxpAddMode::Subtract`, `FxpAddMode::SaturatingSubtract` |
| Fixed-point multiply modes | `FxpMulMode::FixedPoint`, `FxpMulMode::Integer` |
| Left shift saturation and wrapping | `FxpLeftShiftMode::Saturating`, `FxpLeftShiftMode::Wrapping` |
| Right shift rounding, truncation and zero extension | `FxpRightShiftMode::ArithmeticRounded`, `FxpRightShiftMode::Arithmetic`, `FxpRightShiftMode::Logical` |
| The reduce channel stays unselected | the 314 `indexer` rows |

The 314 `indexer` rows sweep all 256 accumulator indexer bases, both indexer
proceed rules, all four `fxp_shift_rounding_mode` values, both data paths, all
eight accumulation modes, eighteen accumulation limits, four depths, four row
counts and both per-row operation modes across 305 distinct reduce words. Every
one of them answers
`[-2147483646, -1073741823, -5, 1, 2, 3, 1073741826, -2147483647]`, the
`FxpAdd` mode 1 result under selection `01` with immediate 2. The reduce channel
stays unselected in this sweep, so no indexer field reaches the committed lanes.

**Producer.** `examples/rngd-vector-units-probe.rs`.

**Verifier.** `hack/polytime/furiosa-npu/verify-rngd-vector-units.py`.

**Implementation.** `src/arch/furiosa/rngd/vector.rs`, with the task builder in
`src/arch/furiosa/rngd/arithmetic.rs:unit_task`.
