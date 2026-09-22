# RNGD Contraction Numeric Semantics

**Contents**

- [1. Scope](#section-1)
- [2. Fixture](#section-2)
- [3. Launch rule](#section-3)
- [4. Feed data types](#section-4)
- [5. Conversion rule](#section-5)
- [6. Accumulation rule](#section-6)
- [7. Worked examples](#section-7)
- [8. Lane tables](#section-8)
- [9. Evidence](#section-9)

<a id="section-1"></a>

## 1. Scope

This specification defines the arithmetic the RNGD dot product engine performs
for every feed data type the four main-map precision fields select: which modes
reach a retiring task, how the fetch converts one source element, how the
tensor register file presents one weight element, how the MAC tree accumulates
the products, and which lane word the commit unit publishes.

The four fields are the fetch `type_conversion` nibble in main-map byte `0x0e`
and the `DotProductEngine` element-type bytes `feed_data_type` at `0x97`,
`mac_tree_types` at `0xea` and `reg_types` at `0xf0`. A contraction task keeps
the verified BF16 8x16 spatial geometry in every other byte of the map, so
these four fields alone carry the mode.

Every rule below is established by named rows of `contraction.jsonl`,
sha256 `65a3272dd3d42d3c726f2f655f3d54131746f140278736747e0fd0637fec6268`,
1568 JSON lines printed by `rngd-contraction-probe CHIP BOOT FIRMWARE` in one
session on the accelerator host. `verify-rngd-contraction.py` accepts that run
and writes the case list this specification cites.

The run holds two families of 784 modes each. The verified-carrier family
sweeps one field at a time while every other precision field holds the verified
BF16 8x16 carrier, the triple `(feed_data_type, mac_tree_types, reg_types) =
(3, 4, 3)` with fetch conversion 0 over a bfloat16 fetch window. The
matched-precision family sweeps the same fields while the fetch conversion
code, the three element-type codes and the packed element encoding of the
uploaded images all follow the decoded code. Sections 3 through 8 state the
semantics of the matched-precision family, whose rows carry the group names
`feed_data_type_matched`, `mac_tree_types_matched`, `reg_types_matched` and
`type_conversion_matched`.

The implementation is `src/arch/furiosa/rngd/dot.rs` and the driver is
`examples/rngd-contraction-probe.rs`.

<a id="section-2"></a>

## 2. Fixture

Every mode contracts the same fixture. The source column vector holds sixteen
values that each encoding under test represents exactly:

```
INPUTS = [1, -1, 2, -2, 3, -3, 4, -4, 6, -6, 1, -1, 2, -2, 3, -3]
```

The weight block holds eight rows over the same value set:

```
WEIGHT_ROWS[0] = [ 3, -2,  2, -6, -6, -3, -6, -6, -2, -2, -8, -4, -2, -4,  0,  4]
WEIGHT_ROWS[1] = [ 4, -4, -3, -2,  0,  2, -1, -3, -1,  0, -8,  4,  0,  2,  2, -3]
WEIGHT_ROWS[2] = [ 6,  4,  1, -8, -6, -4, -1, -8, -3,  4,  6, -2,  3,  3,  1,  4]
WEIGHT_ROWS[3] = [ 1,  2, -4,  1, -4, -2,  0,  0, -3, -4, -8, -2,  3, -2, -1, -4]
WEIGHT_ROWS[4] = [-2,  3,  1, -2,  2, -2,  2,  3,  0,  2,  2,  6,  4,  0,  0,  1]
WEIGHT_ROWS[5] = [ 4, -4, -3,  1, -4, -2,  0,  6,  4,  6, -3, -4,  4,  0,  4, -8]
WEIGHT_ROWS[6] = [-8,  6, -6, -3, -1, -1, -6,  2,  1, -4, -1,  1,  6, -6,  1,  2]
WEIGHT_ROWS[7] = [ 3, -2, -8, -6,  6, -2, -1, -1, -8, -2,  6, -6,  6,  3, -2, -1]
```

The exact contraction of the fixture over all sixteen columns is

```
EXACT = [0, 1, -1, 2, -2, 3, -3, 4]
```

The probe uploads a 32-byte fetch window that carries source element `column` at
packed slot `column`, and a 2048-byte weight image whose 32-byte slice for
output row `r` carries logical column `spatial_column(slot)` at physical slot
`slot`, where

```
spatial_column(slot) = slot // 2 + 8 * (slot % 2)
```

Output row `r` reads logical slice `2 * r`. The two images that the Int4 and
Int8 modes upload therefore begin with these bytes:

| Mode | Fetch window | Weight slice of output row 0 |
| --- | --- | --- |
| Int4 | `f1 e2 d3 c4 a6 f1 e2 d3` | `e3 ee 82 ca ea cd 0a 4a` |
| Int8 | `01 ff 02 fe 03 fd 04 fc 06 fa 01 ff 02 fe 03 fd` | `03 fe fe fe 02 f8 fa fc fa fe fd fc fa 00 fa 04` |

<a id="section-3"></a>

## 3. Launch rule

The fetch `type_conversion` code alone decides whether a contraction task
retires. Codes 0, 1 and 3 reach a retiring task. The remaining thirteen codes
hold the task in the controller, which answers `RNGD task launch failed`.

| Code | Conversion | Outcome |
| ---: | --- | --- |
| 0 | `None` | retires |
| 1 | `Int4ToInt5` | retires |
| 2 | `Int4ToInt32` | holds |
| 3 | `Int8ToInt9` | retires |
| 4 | `Int8ToInt32` | holds |
| 5 | `Int16ToInt32` | holds |
| 6 | `Float8e4m3ToFloat32` | holds |
| 7 | `Float8e5m2ToFloat32` | holds |
| 8 | `Bfloat16ToFloat32` | holds |
| 9 | `Float16ToFloat32` | holds |
| 10 | `Float32ToBfloat16` | holds |
| 11 | `Int4ToInt9` | holds |
| 12 | `Int16ToInt9` | holds |
| 13 | `Float8e4m3ToBfloat16` | holds |
| 14 | `Float8e5m2ToBfloat16` | holds |
| 15 | unnamed | holds |

The rule holds whatever the three element-type bytes carry. The
verified-carrier conversion sweep reaches these sixteen outcomes while the
element-type triple stays at the bfloat16 carrier `(3, 4, 3)`, and the
matched-precision conversion sweep reaches the same sixteen outcomes while the
triple follows the width each code names. All 205 matched-precision modes whose
conversion code lies outside `{0, 1, 3}` hold, and the 204 of them that name a
conversion carry the element-type triple of their own width, so the fetch
conversion code alone governs the launch.

A `mac_tree_types` code of 5, 6 or 7 also holds the task. Those codes reach
past the five element-type codes the engine names, and the controller answers
`RNGD task launch failed` for all 96 such matched-precision modes even though
their fetch conversion code is 0.

<a id="section-4"></a>

## 4. Feed data types

Three feed data types reach a retiring contraction, one for each retiring
conversion code. Each names the packed source encoding of the fetch window and
the weight image, the element-type triple the matched-precision family carries,
and the lane rendering the `mac_tree_types` code publishes.

| Feed data type | Conversion | Triple | Packed element | Lane rendering |
| --- | --- | --- | --- | --- |
| Int4 | 1 `Int4ToInt5` | `(0, 0, 0)` | 4-bit two's complement | two's complement |
| Int8 | 3 `Int8ToInt9` | `(1, 1, 1)` | 8-bit two's complement | two's complement |
| Bfloat16 | 0 `None` | `(3, 4, 3)` | 16-bit bfloat16 | binary32 |

The lane rendering follows the `mac_tree_types` code alone:

| `mac_tree_types` code | Lane rendering |
| ---: | --- |
| 0 | two's complement |
| 1 | two's complement |
| 2 | binary32 |
| 3 | bfloat16 word in the high half of the lane |
| 4 | binary32 |

<a id="section-5"></a>

## 5. Conversion rule

### 5.1 Int4 and Int8

An integer feed converts its two operands differently, and the asymmetry is the
whole of the arithmetic.

The fetch converts one source element by reading the packed field at its own
width and sign extending it. An Int4 source element is the 4-bit field at
nibble index `term`, read over the range -8 through 7. An Int8 source element is
the byte at index `term`, read over the range -128 through 127.

The tensor register file presents one weight element by reading **the low four
bits of one weight byte and zero extending them**, over the range 0 through 15.
The high four bits of that byte never reach the MAC tree, so a weight the packer
stored as a negative value arrives as that value plus sixteen.

The engine forms one product per eight bits of source element over the first
eight bytes of the weight slice. An Int4 source therefore advances the weight
byte index by two and the source nibble index by one, which yields four
products, and an Int8 source advances both indices by one, which yields eight
products. Every remaining column of the fixture stays out of the contraction.

The products of one mode are therefore

| Feed data type | Products | Weight byte of term | Logical column that byte carries | Source element of term |
| --- | ---: | --- | --- | --- |
| Int4 | 4 | `2 * term` | `2 * term` | nibble `term` |
| Int8 | 8 | `term` | `spatial_column(term)` | byte `term` |

### 5.2 Bfloat16

The bfloat16 carrier converts both operands at the full sixteen-bit width and
keeps the encoding, so it contracts all sixteen columns of the fixture exactly.

<a id="section-6"></a>

## 6. Accumulation rule

The MAC tree sums the products of one output row into one accumulator and the
commit unit publishes that accumulator as one 32-bit lane word.

An integer mode accumulates the exact two's complement sum of its products and
publishes it in the low 32 bits. The run pins the range -72 through 68 over the
sixteen retiring integer lanes, so no product and no partial sum reaches a
saturating or wrapping boundary, and no zero-point offset enters the sum. The
zero extension of the weight nibble is the only departure from the exact
integer contraction of the uploaded values.

The bfloat16 carrier accumulates in binary32 and publishes the binary32 bit
pattern of the exact contraction.

The engine publishes eight lanes in every retiring mode, one per output row, in
row order, into the 32 bytes of the destination window.

<a id="section-7"></a>

## 7. Worked examples

### 7.1 Int4, output row 0

The mode carries fetch conversion 1 `Int4ToInt5` and the element-type triple
`(0, 0, 0)`. The weight slice of output row 0 begins `e3 ee 82 ca ea cd 0a 4a`
and the fetch window begins `f1 e2 d3 c4 a6 f1 e2 d3`. Four products form:

| Term | Weight byte | Byte value | Low nibble | Logical column | Stored weight | Source nibble | Source value | Product | Running sum |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | `0xe3` | 3 | 0 | 3 | 0 | 1 | 3 | 3 |
| 1 | 2 | `0x82` | 2 | 2 | 2 | 1 | -1 | -2 | 1 |
| 2 | 4 | `0xea` | 10 | 4 | -6 | 2 | 2 | 20 | 21 |
| 3 | 6 | `0x0a` | 10 | 6 | -6 | 3 | -2 | -20 | 1 |

The accumulator holds 1 and the two's complement lane word is `0x00000001`. The
exact sixteen-column contraction of the same row is 0, so the zero extension of
the two negative weights moves the lane by `16 * (2 + (-2)) = 0` and the
narrowing to four products supplies the remaining difference.

### 7.2 Int8, output row 0

The mode carries fetch conversion 3 `Int8ToInt9` and the element-type triple
`(1, 1, 1)`. The weight slice of output row 0 begins
`03 fe fe fe 02 f8 fa fc` and the fetch window begins
`01 ff 02 fe 03 fd 04 fc`. Eight products form:

| Term | Weight byte | Byte value | Low nibble | Logical column | Stored weight | Source byte | Source value | Product | Running sum |
| ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | `0x03` | 3 | 0 | 3 | 0 | 1 | 3 | 3 |
| 1 | 1 | `0xfe` | 14 | 8 | -2 | 1 | -1 | -14 | -11 |
| 2 | 2 | `0xfe` | 14 | 1 | -2 | 2 | 2 | 28 | 17 |
| 3 | 3 | `0xfe` | 14 | 9 | -2 | 3 | -2 | -28 | -11 |
| 4 | 4 | `0x02` | 2 | 2 | 2 | 4 | 3 | 6 | -5 |
| 5 | 5 | `0xf8` | 8 | 10 | -8 | 5 | -3 | -24 | -29 |
| 6 | 6 | `0xfa` | 10 | 3 | -6 | 6 | 4 | 40 | 11 |
| 7 | 7 | `0xfc` | 12 | 11 | -4 | 7 | -4 | -48 | -37 |

The accumulator holds -37 and the two's complement lane word is `0xffffffdb`,
which the run reports as the unsigned word 4294967259.

### 7.3 Bfloat16 carrier, output row 1

The mode carries fetch conversion 0 and the element-type triple `(3, 4, 3)`.
All sixteen columns contract:

```
4 * 1 + -4 * -1 + -3 * 2 + -2 * -2 + 0 * 3 + 2 * -3 + -1 * 4 + -3 * -4
  + -1 * 6 + 0 * -6 + -8 * 1 + 4 * -1 + 0 * 2 + 2 * -2 + 2 * 3 + -3 * -3
```

Row 1 of the fixture contracts to 1, and the binary32 lane word is
`0x3f800000`, which the run reports as the unsigned word 1065353216.

<a id="section-8"></a>

## 8. Lane tables

The three retiring feed data types publish these eight lanes. Every
matched-precision mode that decodes to the same element-type code publishes the
same eight words, so 161 rows of the run carry each vector.

### 8.1 Int4

| Lane | Products | Value | Lane word |
| ---: | --- | ---: | --- |
| 0 | `3*1 + 2*-1 + 10*2 + 10*-2` | 1 | `0x00000001` |
| 1 | `4*1 + 13*-1 + 0*2 + 15*-2` | -39 | `0xffffffd9` |
| 2 | `6*1 + 1*-1 + 10*2 + 15*-2` | -5 | `0xfffffffb` |
| 3 | `1*1 + 12*-1 + 12*2 + 0*-2` | 13 | `0x0000000d` |
| 4 | `14*1 + 1*-1 + 2*2 + 2*-2` | 13 | `0x0000000d` |
| 5 | `4*1 + 13*-1 + 12*2 + 0*-2` | 15 | `0x0000000f` |
| 6 | `8*1 + 10*-1 + 15*2 + 10*-2` | 8 | `0x00000008` |
| 7 | `3*1 + 8*-1 + 6*2 + 15*-2` | -23 | `0xffffffe9` |

### 8.2 Int8

| Lane | Products | Value | Lane word |
| ---: | --- | ---: | --- |
| 0 | `3*1 + 14*-1 + 14*2 + 14*-2 + 2*3 + 8*-3 + 10*4 + 12*-4` | -37 | `0xffffffdb` |
| 1 | `4*1 + 15*-1 + 12*2 + 0*-2 + 13*3 + 8*-3 + 14*4 + 4*-4` | 68 | `0x00000044` |
| 2 | `6*1 + 13*-1 + 4*2 + 4*-2 + 1*3 + 6*-3 + 8*4 + 14*-4` | -46 | `0xffffffd2` |
| 3 | `1*1 + 13*-1 + 2*2 + 12*-2 + 12*3 + 8*-3 + 1*4 + 14*-4` | -72 | `0xffffffb8` |
| 4 | `14*1 + 0*-1 + 3*2 + 2*-2 + 1*3 + 2*-3 + 14*4 + 6*-4` | 45 | `0x0000002d` |
| 5 | `4*1 + 4*-1 + 12*2 + 6*-2 + 13*3 + 13*-3 + 1*4 + 12*-4` | -32 | `0xffffffe0` |
| 6 | `8*1 + 1*-1 + 6*2 + 12*-2 + 10*3 + 15*-3 + 13*4 + 1*-4` | 28 | `0x0000001c` |
| 7 | `3*1 + 8*-1 + 14*2 + 14*-2 + 8*3 + 6*-3 + 10*4 + 10*-4` | 1 | `0x00000001` |

### 8.3 Bfloat16

| Lane | Exact contraction | Lane word |
| ---: | ---: | --- |
| 0 | 0 | `0x00000000` |
| 1 | 1 | `0x3f800000` |
| 2 | -1 | `0xbf800000` |
| 3 | 2 | `0x40000000` |
| 4 | -2 | `0xc0000000` |
| 5 | 3 | `0x40400000` |
| 6 | -3 | `0xc0400000` |
| 7 | 4 | `0x40800000` |

<a id="section-9"></a>

## 9. Evidence

`verify-rngd-contraction.py` carries the fixture of section 2, the launch rule
of section 3 in `RETIRING_CONVERSIONS`, the conversion rule of section 5 in
`LOW_NIBBLE_PRODUCTS` and the accumulation rule of section 6 in
`low_nibble_lanes`, and it refuses a run that leaves any of them.

### 9.1 Rows that establish the Int4 conversion rule

`feed-data-type-0-matched`, `reg-types-0-matched`, `mac-tree-types-0-matched`
and `type-conversion-int4-int5-matched` publish
`[1, -39, -5, 13, 13, 15, 8, -23]`. Each of the 64 `feed_data_type` byte values
whose low two bits are 0, each of the 64 `reg_types` byte values whose low two
bits are 0, and each of the 32 `mac_tree_types` byte values whose low three bits
are 0 repeat those eight words, so 161 rows carry the vector.

### 9.2 Rows that establish the Int8 conversion rule

`feed-data-type-1-matched`, `reg-types-1-matched`, `mac-tree-types-1-matched`
and `type-conversion-int8-int9-matched` publish
`[-37, 68, -46, -72, 45, -32, 28, 1]`, and the same alias sets repeat those
eight words over 161 rows.

### 9.3 Rows that establish the Bfloat16 carrier

`feed-data-type-3-matched`, `reg-types-3-matched`, `mac-tree-types-4-matched`
and `type-conversion-none-bfloat16-float32-matched` publish the binary32 lane
words of section 8.3 over 161 rows. The verified-carrier rows
`feed-data-type-3`, `mac-tree-types-4`, `reg-types-3` and
`type-conversion-none-bfloat16-float32` publish the same eight words and stand
as the four required rows of the run.

### 9.4 Rows that establish the launch rule

`type-conversion-int4-int32-matched`, `type-conversion-int8-int32-matched`,
`type-conversion-int16-int32-matched`,
`type-conversion-float8e4m3-float32-matched`,
`type-conversion-float8e5m2-float32-matched`,
`type-conversion-bfloat16-float32-matched`,
`type-conversion-float16-float32-matched`,
`type-conversion-float32-bfloat16-matched`,
`type-conversion-int4-int9-matched`, `type-conversion-int16-int9-matched`,
`type-conversion-float8e4m3-bfloat16-matched`,
`type-conversion-float8e5m2-bfloat16-matched` and
`type-conversion-open-15-matched` hold, and their verified-carrier counterparts
`type-conversion-int4-int32` through `type-conversion-open-15` hold as well.
The `feed_data_type_matched` and `reg_types_matched` code 2, 64 byte values
each, and the `mac_tree_types_matched` code 2, 32 byte values, carry conversion
5 `Int16ToInt32` and hold over 160 further rows. The `mac_tree_types_matched`
code 3, 32 byte values, carries conversion 13 `Float8e4m3ToBfloat16` and holds
over 32 further rows. The three sets bring the modes the launch rule holds to
205.

### 9.5 Rows that establish the mac tree hold

`mac-tree-types-5-matched`, `mac-tree-types-6-matched` and
`mac-tree-types-7-matched`, with the 31 further byte values that decode to each
of those three codes, hold over 96 rows, and the verified-carrier rows
`mac-tree-types-5`, `mac-tree-types-6` and `mac-tree-types-7` hold with them.
