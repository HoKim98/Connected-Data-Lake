# RNGD Contraction Numeric Semantics

**Contents**

- [1. Scope](#section-1)
- [2. Calling convention](#section-2)
- [3. Usage](#section-3)
- [4. Expected results](#section-4)
- [5. Examples](#section-5)
- [6. Evidence](#section-6)

<a id="section-1"></a>

## 1. Scope

This specification states the calling convention, the usage sequence, the
expected results and the worked examples of the RNGD dot product engine over
every arithmetic precision its four main-map precision fields select, BF16,
FP8, INT8 and INT4 among them.

The four fields are the fetch `type_conversion` nibble in main-map byte `0x0e`
and the `DotProductEngine` element-type bytes `feed_data_type` at `0x97`,
`mac_tree_types` at `0xea` and `reg_types` at `0xf0`. A contraction task keeps
the verified BF16 8x16 spatial geometry in every other byte of the map, so
these four fields alone carry the mode.

The implementation is `src/arch/furiosa/rngd/dot.rs`, the driver is
`examples/rngd-contraction-probe.rs`, and every citation of the form
`dot.rs:N` names a line of that implementation.

Every number below comes from `contraction.jsonl`, sha256
`65a3272dd3d42d3c726f2f655f3d54131746f140278736747e0fd0637fec6268`,
1568 JSON lines that `rngd-contraction-probe CHIP BOOT FIRMWARE` printed in
one session on the accelerator host. `verify-rngd-contraction.py` accepts that
run and writes the case list this specification cites. A line number of the
form `line N` names line N of that run file.

The run covers 1568 modes in eight groups:

```
feed_data_type            256 rows
mac_tree_types            256 rows
reg_types                 256 rows
type_conversion            16 rows
feed_data_type_matched    256 rows
mac_tree_types_matched    256 rows
reg_types_matched         256 rows
type_conversion_matched    16 rows
```

The verified-carrier family sweeps one field at a time while every other
precision field holds the verified BF16 8x16 carrier, the triple
`(feed_data_type, mac_tree_types, reg_types) = (3, 4, 3)` with fetch
conversion 0 over a bfloat16 fetch window. The matched-precision family, whose
group names end in `_matched`, sweeps the same fields while the fetch
conversion code, the three element-type codes and the packed element encoding
of the uploaded images all follow the decoded code.

<a id="section-2"></a>

## 2. Calling convention

### 2.1 Task image

`contraction_task(source, weights, destination, conversion, types)`
(`dot.rs:1114`) answers one task image of `TASK_BYTES` = 3584 bytes
(`dot.rs:7`). The image carries these regions, at these byte offsets:

```
   0 ..  640  ARM control, 160 little-endian words     dot.rs:76
 640 .. 1024  nop fill, 0xd503201f per word            dot.rs:72
1024 .. 1280  Tensor DMA descriptor, source to SPM     dot.rs:81
1280 .. 1536  Tensor DMA descriptor, SPM to device     dot.rs:82
1536 .. 2856  main register map, 1320 bytes            dot.rs:104
2856 .. 3072  nop fill, 0xd503201f per word            dot.rs:105
3072 .. 3328  Tensor DMA descriptor, device to SPM     dot.rs:83
3328 .. 3584  Tensor DMA descriptor, weights to SPM    dot.rs:84
```

### 2.2 Windows the caller places

The caller places three device DRAM windows and passes their addresses in this
order:

```
argument      bytes  contents
source           32  the packed fetch window of one column vector
weights        2048  the packed TRF image, PACKED_WEIGHT_BYTES  dot.rs:9
destination      32  eight 32-bit lanes the commit unit writes
```

Each window is 32-byte aligned, none overlaps another, and none wraps;
`validate_windows` (`dot.rs:111`) answers `Error::Invalid` for each of those
three faults instead of emitting an image. The task requires exclusive PE0,
TUC registers 0 through 19, SRAM `[0, 64)` and `[0x1000, 0x1020)` on every
active slice, and a 256-byte aligned task load. The controller answers status
0 for success, 1 for busy, 2 for a bounded timeout and 3 for an unsuitable
stack (`dot.rs:55` through `dot.rs:63`).

### 2.3 The four precision fields

The mode travels in four bytes of the 1320-byte main register map, which the
task image carries at offsets 1536 through 2856:

```
field            main map  component  width   values  decoded  source
type_conversion      0x0e  fetch      nibble      16       16  dot.rs:579
feed_data_type       0x97  136+0x0f   byte       256        4  dot.rs:585
mac_tree_types       0xea  136+0x62   byte       256        8  dot.rs:588
reg_types            0xf0  136+0x68   byte       256        4  dot.rs:591
```

`type_conversion` occupies the low nibble of its byte, which is byte six of
the eight-byte `last_dim_info` word at fetch offset 8, so the field sits at
bit 48 of that word and encodes sixteen values (`dot.rs:398`, `fetch.rs:253`).
The three element-type fields each occupy one whole byte of the
`dot_product_engine` component at main-map offset 136 (`dot.rs:582`), so each
encodes 256 values. The engine decodes `feed_data_type` from bits 0 and 1,
`mac_tree_types` from bits 0 through 2 and `reg_types` from bits 0 and 1
(`dot.rs:602`, `dot.rs:606`, `dot.rs:608`), which leaves 4, 8 and 4 distinct
codes. `DpeTypes` (`dot.rs:613`) carries the three bytes and
`DpeTypes::feed_code`, `mac_code` and `reg_code` (`dot.rs:649`, `dot.rs:654`,
`dot.rs:659`) answer the codes the engine decodes from them.

`contraction_configuration` (`dot.rs:1090`) writes exactly these four bytes
over the verified BF16 8x16 map and leaves every other byte of the map at its
verified value.

### 2.4 Fetch window layout

`pack_precision_inputs(precision, elements)` (`dot.rs:1171`) fills the 32-byte
fetch window. `Precision::columns` (`dot.rs:259`) answers 8 for Float32 and 16
for every other encoding, and `place` (`dot.rs:1129`) writes element `slot` at
these positions:

```
element bits  position of element `slot`                     source
           4  low nibble of byte slot/2 when slot is even,   dot.rs:1132
              high nibble of that byte when slot is odd
           8  byte `slot`                                    dot.rs:1142
          16  little-endian halfword at byte 2*slot          dot.rs:1147
          32  little-endian word at byte 4*slot              dot.rs:1155
```

### 2.5 Weight image layout

`pack_precision_weights(precision, weights)` (`dot.rs:1190`) fills the
2048-byte TRF image as 64 slices of 32 bytes. Output row `r` reads logical
slice `2*r`, so the block of row `r` begins at byte `64*r`, and physical slot
`p` of a block carries logical column `p/2 + (columns/2) * (p%2)`
(`dot.rs:1197` through `dot.rs:1208`). `place` writes each element at the same
positions section 2.4 gives.

An integer MAC tree reads one weight per column from the first eight bytes of
the slice. `integer_weight_element(image, row, column)` (`dot.rs:880`) reads
byte `64*row + column` and presents its low four bits zero extended, over the
range 0 through 15, and rejects a column at or above
`INTEGER_CONTRACTION_COLUMNS` = 8 (`dot.rs:813`) and a row at or above
`CONTRACTION_LANES` = 8 (`dot.rs:775`).

### 2.6 Destination lanes

The commit unit writes `CONTRACTION_LANES` = 8 lanes, one per output row, in
row order, as little-endian 32-bit words filling the 32-byte destination
window.

<a id="section-3"></a>

## 3. Usage

One unit of work is one contraction of one column vector against the eight
weight rows, and a caller performs it in this sequence.

1. Name the mode. `ConversionCode::new(value)` (`dot.rs:420`) answers the
   fetch conversion code and rejects a value beyond four bits.
   `DpeTypes::for_widened(widened)` (`dot.rs:634`) answers the element-type
   triple one widened feed width names, and `DpeTypes::BFLOAT16`
   (`dot.rs:624`) is the verified triple `(3, 4, 3)`.
   `mode_for_conversion` (`dot.rs:760`) answers the whole precision state one
   conversion code names, and `CONTRACTION_MODES` (`dot.rs:455`) lists all
   sixteen.
2. Encode the column vector at the element encoding the mode names and pack
   it with `pack_precision_inputs` (`dot.rs:1171`), which answers the 32 bytes
   of the fetch window.
3. Encode the eight weight rows at the same element encoding and pack them
   with `pack_precision_weights` (`dot.rs:1190`), which answers the 2048 bytes
   of the TRF image.
4. Place the two images and the destination window in device DRAM at three
   32-byte aligned, non-overlapping addresses.
5. Emit the task with `contraction_task` (`dot.rs:1114`), which builds the
   image of section 2.1 and writes the mode into the four bytes of section
   2.3 through `contraction_configuration` (`dot.rs:1090`).
6. Load the image at a 256-byte aligned address and run it. The controller
   answers a retiring task with status 0 and holds a task whose mode section
   4.1 names, answering `RNGD task launch failed`.
7. Read the 32 bytes of the destination window back and take them as eight
   little-endian 32-bit lanes in output row order.
8. Read each lane at the rendering the `mac_tree_types` code names, which
   `rendering_for_code` (`dot.rs:795`) answers and section 4.4 states.
   `integer_contraction_lanes(conversion, window, image)` (`dot.rs:903`)
   answers the eight lane words a retiring integer mode publishes for the two
   images the caller uploaded, and `VERIFIED_CARRIER_LANES` (`dot.rs:1064`)
   is the answer of the verified BF16 8x16 kernel for the probe fixture.

<a id="section-4"></a>

## 4. Expected results

Every table of this section carries the outcome the device recorded and the
line of the run file that carries it. A retiring mode publishes eight lane
words and section 4.4 names the vector; a holding mode publishes none, and
the controller answers `RNGD task launch failed` in all 410 of them.

### 4.1 Launch outcome of every fetch conversion code

The fetch `type_conversion` code alone decides whether a contraction task
retires. Codes 0, 1 and 3 reach a retiring task, and the other thirteen codes
hold the queue whatever the three element-type bytes carry.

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

`RETIRING_CONVERSIONS` (`dot.rs:804`) carries the set and
`conversion_retires` (`dot.rs:807`) answers it. A `mac_tree_types` code of 5,
6 or 7 also holds the task, because those codes reach past the five element
type codes the engine names.

### 4.2 Outcome of every decoded code, verified-carrier family

Each row names the case, the code the engine decodes, the run line, the
outcome the controller reached and the lane model the device published.

```
feed-data-type-0  0    1 retired carrier/feed-data-type-0
feed-data-type-1  1    2 retired carrier/feed-data-type-1
feed-data-type-2  2    3 retired carrier/feed-data-type-2
feed-data-type-3  3    4 retired bfloat16/binary32
```

```
mac-tree-types-0  0  257 retired carrier/mac-tree-types-0
mac-tree-types-1  1  258 retired carrier/mac-tree-types-1
mac-tree-types-2  2  259 retired carrier/mac-tree-types-2
mac-tree-types-3  3  260 retired carrier/mac-tree-types-3
mac-tree-types-4  4  261 retired bfloat16/binary32
mac-tree-types-5  5  262 held    -
mac-tree-types-6  6  263 held    -
mac-tree-types-7  7  264 held    -
```

```
reg-types-0  0  513 retired carrier/reg-types-0
reg-types-1  1  514 retired carrier/reg-types-1
reg-types-2  2  515 retired carrier/reg-types-2
reg-types-3  3  516 retired bfloat16/binary32
```

```
type-conversion-none-bfloat16-float32  769 retired bfloat16/binary32
type-conversion-int4-int5              770 retired carrier/type-conversion-1
type-conversion-int4-int32             771 held    -
type-conversion-int8-int9              772 retired carrier/type-conversion-3
type-conversion-int8-int32             773 held    -
type-conversion-int16-int32            774 held    -
type-conversion-float8e4m3-float32     775 held    -
type-conversion-float8e5m2-float32     776 held    -
type-conversion-bfloat16-float32       777 held    -
type-conversion-float16-float32        778 held    -
type-conversion-float32-bfloat16       779 held    -
type-conversion-int4-int9              780 held    -
type-conversion-int16-int9             781 held    -
type-conversion-float8e4m3-bfloat16    782 held    -
type-conversion-float8e5m2-bfloat16    783 held    -
type-conversion-open-15                784 held    -
```

### 4.3 Outcome of every decoded code, matched-precision family

```
feed-data-type-0-matched  0  785 retired int4/twos-complement
feed-data-type-1-matched  1  786 retired int8/twos-complement
feed-data-type-2-matched  2  787 held    -
feed-data-type-3-matched  3  788 retired bfloat16/binary32
```

```
mac-tree-types-0-matched  0 1041 retired int4/twos-complement
mac-tree-types-1-matched  1 1042 retired int8/twos-complement
mac-tree-types-2-matched  2 1043 held    -
mac-tree-types-3-matched  3 1044 held    -
mac-tree-types-4-matched  4 1045 retired bfloat16/binary32
mac-tree-types-5-matched  5 1046 held    -
mac-tree-types-6-matched  6 1047 held    -
mac-tree-types-7-matched  7 1048 held    -
```

```
reg-types-0-matched  0 1297 retired int4/twos-complement
reg-types-1-matched  1 1298 retired int8/twos-complement
reg-types-2-matched  2 1299 held    -
reg-types-3-matched  3 1300 retired bfloat16/binary32
```

```
type-conversion-none-bfloat16-float32-matched 1553 retired bfloat16/binary32
type-conversion-int4-int5-matched             1554 retired int4/twos-complement
type-conversion-int4-int32-matched            1555 held    -
type-conversion-int8-int9-matched             1556 retired int8/twos-complement
type-conversion-int8-int32-matched            1557 held    -
type-conversion-int16-int32-matched           1558 held    -
type-conversion-float8e4m3-float32-matched    1559 held    -
type-conversion-float8e5m2-float32-matched    1560 held    -
type-conversion-bfloat16-float32-matched      1561 held    -
type-conversion-float16-float32-matched       1562 held    -
type-conversion-float32-bfloat16-matched      1563 held    -
type-conversion-int4-int9-matched             1564 held    -
type-conversion-int16-int9-matched            1565 held    -
type-conversion-float8e4m3-bfloat16-matched   1566 held    -
type-conversion-float8e5m2-bfloat16-matched   1567 held    -
type-conversion-open-15-matched               1568 held    -
```

### 4.4 Lane words the device publishes

Each block names the lane model, the first run line that publishes it, the
rendering of its lanes and the number of rows that repeat it, then the eight
lane words in output row order.

```
carrier/feed-data-type-0 line 1 binary32 64 rows
  0x4d97bfb7 0xcda47ff4 0x4ccc01d0 0x4d98bf92
  0xce1e5fe8 0x4e190049 0xcd16c10c 0x4e1edff1
carrier/feed-data-type-1 line 2 binary32 64 rows
  0xc2502000 0xc197e000 0xc3035400 0x4227b000
  0x40240000 0x4297c000 0x42767000 0xc1270000
carrier/feed-data-type-2 line 3 binary32 64 rows
  0x424c2000 0x420f8000 0x4314c400 0x40fd0000
  0xc1d8a000 0x4283b000 0xc25c2000 0x428d8800
bfloat16/binary32 line 4 binary32 322 rows
  0x00000000 0x3f800000 0xbf800000 0x40000000
  0xc0000000 0x40400000 0xc0400000 0x40800000
carrier/mac-tree-types-0 line 257 twos-complement 32 rows
  0x00000170 0x0000019c 0x000001c8 0x000002a6
  0x000000a0 0x00000240 0x0000021b 0x00000170
carrier/mac-tree-types-1 line 258 twos-complement 32 rows
  0x0001916f 0x000337ef 0x0002a600 0x0000c190
  0xffffa680 0x00035980 0x0002fa31 0x00018100
carrier/mac-tree-types-2 line 259 binary32 32 rows
  0x41708000 0xc0870000 0x40700000 0xc1474000
  0xc0700000 0x40700000 0xc0e80000 0x41600000
carrier/mac-tree-types-3 line 260 bfloat16 32 rows
  0x41620000 0xc08c0000 0x40600000 0xc14d0000
  0xc0600000 0x40600000 0xc0d00000 0x41400000
carrier/reg-types-0 line 513 binary32 64 rows
  0x42480000 0x42880000 0xc2800000 0x40000000
  0xc2940000 0x42600000 0xc2a00000 0xc1b00000
carrier/reg-types-1 line 514 binary32 64 rows
  0x8d7ffe80 0x0c650400 0x8cffff00 0x8dc01fdc
  0x0d800060 0x8c7d0200 0x0da0601c 0x8d80ff40
carrier/reg-types-2 line 515 binary32 64 rows
  0x42500000 0xc1f00000 0x42180000 0xc2480000
  0xc2080000 0xc0800000 0xc2280000 0x41000000
carrier/type-conversion-1 line 770 binary32 1 rows
  0x7f800000 0xb065b435 0xe8497600 0x739af400
  0xc685ae00 0xff800000 0x698f1800 0x7f800000
carrier/type-conversion-3 line 772 binary32 1 rows
  0x7f800000 0x7f800000 0x7f800000 0x7f800000
  0xc1c5cc80 0x7f800000 0x7fc00000 0x7f800000
int4/twos-complement line 785 twos-complement 161 rows
  0x00000001 0xffffffd9 0xfffffffb 0x0000000d
  0x0000000d 0x0000000f 0x00000008 0xffffffe9
int8/twos-complement line 786 twos-complement 161 rows
  0xffffffdb 0x00000044 0xffffffd2 0xffffffb8
  0x0000002d 0xffffffe0 0x0000001c 0x00000001
```

The rendering follows the `mac_tree_types` code alone: codes 0 and 1 publish
two's complement lanes, code 2 publishes binary32 lanes, code 3 publishes a
bfloat16 word in the high half of the lane with the low half clear, and code 4
publishes binary32 lanes (`MAC_CODE_RENDERINGS`, `dot.rs:784`).

### 4.5 Every byte value of every element-type field

A byte value above its field width reaches the outcome of the value it shares
its decoded bits with. Each line names one witness row whose byte value
exceeds its code, the run line that carries it, and how many of the 256 byte
values reach that code.

```
feed-data-type-4          line    5 repeats code 0 of  64 byte values
feed-data-type-5          line    6 repeats code 1 of  64 byte values
feed-data-type-6          line    7 repeats code 2 of  64 byte values
feed-data-type-7          line    8 repeats code 3 of  64 byte values
mac-tree-types-8          line  265 repeats code 0 of  32 byte values
mac-tree-types-9          line  266 repeats code 1 of  32 byte values
mac-tree-types-10         line  267 repeats code 2 of  32 byte values
mac-tree-types-11         line  268 repeats code 3 of  32 byte values
mac-tree-types-12         line  269 repeats code 4 of  32 byte values
mac-tree-types-13         line  270 repeats code 5 of  32 byte values
mac-tree-types-14         line  271 repeats code 6 of  32 byte values
mac-tree-types-15         line  272 repeats code 7 of  32 byte values
reg-types-4               line  517 repeats code 0 of  64 byte values
reg-types-5               line  518 repeats code 1 of  64 byte values
reg-types-6               line  519 repeats code 2 of  64 byte values
reg-types-7               line  520 repeats code 3 of  64 byte values
feed-data-type-4-matched  line  789 repeats code 0 of  64 byte values
feed-data-type-5-matched  line  790 repeats code 1 of  64 byte values
feed-data-type-6-matched  line  791 repeats code 2 of  64 byte values
feed-data-type-7-matched  line  792 repeats code 3 of  64 byte values
mac-tree-types-8-matched  line 1049 repeats code 0 of  32 byte values
mac-tree-types-9-matched  line 1050 repeats code 1 of  32 byte values
mac-tree-types-10-matched line 1051 repeats code 2 of  32 byte values
mac-tree-types-11-matched line 1052 repeats code 3 of  32 byte values
mac-tree-types-12-matched line 1053 repeats code 4 of  32 byte values
mac-tree-types-13-matched line 1054 repeats code 5 of  32 byte values
mac-tree-types-14-matched line 1055 repeats code 6 of  32 byte values
mac-tree-types-15-matched line 1056 repeats code 7 of  32 byte values
reg-types-4-matched       line 1301 repeats code 0 of  64 byte values
reg-types-5-matched       line 1302 repeats code 1 of  64 byte values
reg-types-6-matched       line 1303 repeats code 2 of  64 byte values
reg-types-7-matched       line 1304 repeats code 3 of  64 byte values
```

### 4.6 Fetch window bytes of every packed element encoding

The fixture column vector is `[1, -1, 2, -2, 3, -3, 4, -4, 6, -6, 1, -1, 2,
-2, 3, -3]`, and each encoding represents every one of those values exactly.
The 32 bytes the caller uploads for each encoding are:

```
bfloat16 feed-data-type-0 line 1
  80 3f 80 bf 00 40 00 c0 40 40 40 c0 80 40 80 c0
  c0 40 c0 c0 80 3f 80 bf 00 40 00 c0 40 40 40 c0
float16 type-conversion-float16-float32 line 778
  00 3c 00 bc 00 40 00 c0 00 42 00 c2 00 44 00 c4
  00 46 00 c6 00 3c 00 bc 00 40 00 c0 00 42 00 c2
float32 type-conversion-float32-bfloat16 line 779
  00 00 80 3f 00 00 80 bf 00 00 00 40 00 00 00 c0
  00 00 40 40 00 00 40 c0 00 00 80 40 00 00 80 c0
float8e4m3 type-conversion-float8e4m3-float32 line 775
  38 b8 40 c0 44 c4 48 c8 4c cc 38 b8 40 c0 44 c4
  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
float8e5m2 type-conversion-float8e5m2-float32 line 776
  3c bc 40 c0 42 c2 44 c4 46 c6 3c bc 40 c0 42 c2
  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
int16 type-conversion-int16-int32 line 774
  01 00 ff ff 02 00 fe ff 03 00 fd ff 04 00 fc ff
  06 00 fa ff 01 00 ff ff 02 00 fe ff 03 00 fd ff
int4 type-conversion-int4-int5 line 770
  f1 e2 d3 c4 a6 f1 e2 d3 00 00 00 00 00 00 00 00
  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
int8 type-conversion-int8-int9 line 772
  01 ff 02 fe 03 fd 04 fc 06 fa 01 ff 02 fe 03 fd
  00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

Float32 fills the window with eight columns and every other encoding with
sixteen, which `Precision::columns` (`dot.rs:259`) states.

### 4.7 Arithmetic of a retiring mode

Three feed data types reach a retiring contraction, one for each retiring
conversion code:

| Feed | Code | Triple | Packed element | Lane rendering |
| --- | ---: | --- | --- | --- |
| Int4 | 1 | `(0, 0, 0)` | 4-bit two's complement | two's complement |
| Int8 | 3 | `(1, 1, 1)` | 8-bit two's complement | two's complement |
| Bfloat16 | 0 | `(3, 4, 3)` | 16-bit bfloat16 | binary32 |

An integer mode converts its two operands differently. The fetch reads one
source element at its own width and sign extends it. The tensor register file
presents the low four bits of one weight byte zero extended, so a weight the
packer stored as a negative value arrives as that value plus sixteen. The
engine forms one product per eight bits of source element over the first eight
bytes of the weight slice, which `integer_feed_element` (`dot.rs:840`) and
`integer_weight_element` (`dot.rs:880`) state:

| Feed data type | Products | Weight byte | Logical column | Source element |
| --- | ---: | --- | --- | --- |
| Int4 | 4 | `2 * term` | `2 * term` | nibble `term` |
| Int8 | 8 | `term` | `term/2 + 8 * (term%2)` | byte `term` |

The MAC tree sums the products of one output row into one accumulator and the
commit unit publishes that accumulator as one lane word. An integer mode
publishes the exact two's complement sum in the low 32 bits. The run pins the
range -72 through 68 over the sixteen retiring integer lanes of section 4.4,
so no product and no partial sum reaches a saturating or wrapping boundary,
and no zero-point offset enters the sum. The bfloat16 carrier converts both
operands at the full sixteen-bit width, contracts all sixteen columns exactly
and publishes the binary32 bit pattern of the result.

### 4.8 Special values

The bfloat16 element-type triple `(3, 4, 3)` over an integer-packed fetch
window reads integer bytes as bfloat16 operands, and the engine answers with
the IEEE special values that reading produces. Two rows carry them:

```
type-conversion-int4-int5 line 770
  0x7f800000 0xb065b435 0xe8497600 0x739af400
  0xc685ae00 0xff800000 0x698f1800 0x7f800000
type-conversion-int8-int9 line 772
  0x7f800000 0x7f800000 0x7f800000 0x7f800000
  0xc1c5cc80 0x7f800000 0x7fc00000 0x7f800000
```

`0x7f800000` is a positive infinity, `0xff800000` a negative infinity and
`0x7fc00000` a quiet NaN. Lane 4 of `type-conversion-int8-int9` answers the
finite `0xc1c5cc80` and lane 6 answers the only NaN the run publishes in a
binary32 lane. No other mode of the run publishes an infinity or a NaN in a
lane its rendering reads as a float.

<a id="section-5"></a>

## 5. Examples

Each example names the run line that carries it, the case at that line, the 32
bytes of the fetch window the caller uploads and the 32 bytes the commit unit
writes into the destination window. The answer bytes are the eight lane words
of section 4.4 in little-endian order.

### 5.1 Int4 contraction through fetch conversion 1

- run line: 1554
- case:
`type-conversion-int4-int5-matched`
- input bytes:
`f1 e2 d3 c4 a6 f1 e2 d3 00 00 00 00 00 00 00 00`
`00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00`
- hardware answer:
`01 00 00 00 d9 ff ff ff fb ff ff ff 0d 00 00 00`
`0d 00 00 00 0f 00 00 00 08 00 00 00 e9 ff ff ff`

The mode carries the element-type triple `(0, 0, 0)`, so the MAC tree renders
two's complement lanes. The weight slice of output row 0 begins
`e3 ee 82 ca ea cd 0a 4a`, which `pack_precision_weights` fills from the
logical weight row `[3, -2, 2, -6, -6, -3, -6, -6, ...]`. Four products form,
one per eight bits of the Int4 source:

| Term | Weight byte | Byte | Low nibble | Source nibble | Value | Product |
| ---: | ---: | --- | ---: | ---: | ---: | ---: |
| 0 | 0 | `0xe3` | 3 | 0 | 1 | 3 |
| 1 | 2 | `0x82` | 2 | 1 | -1 | -2 |
| 2 | 4 | `0xea` | 10 | 2 | 2 | 20 |
| 3 | 6 | `0x0a` | 10 | 3 | -2 | -20 |

The accumulator holds 1 and lane 0 is `0x00000001`, the first four answer
bytes `01 00 00 00`.

### 5.2 Int8 contraction through fetch conversion 3

- run line: 1556
- case:
`type-conversion-int8-int9-matched`
- input bytes:
`01 ff 02 fe 03 fd 04 fc 06 fa 01 ff 02 fe 03 fd`
`00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00`
- hardware answer:
`db ff ff ff 44 00 00 00 d2 ff ff ff b8 ff ff ff`
`2d 00 00 00 e0 ff ff ff 1c 00 00 00 01 00 00 00`

The mode carries the element-type triple `(1, 1, 1)`. The weight slice of
output row 0 begins `03 fe fe fe 02 f8 fa fc`, and eight products form:

| Term | Weight byte | Byte | Low nibble | Source byte | Value | Product |
| ---: | ---: | --- | ---: | ---: | ---: | ---: |
| 0 | 0 | `0x03` | 3 | 0 | 1 | 3 |
| 1 | 1 | `0xfe` | 14 | 1 | -1 | -14 |
| 2 | 2 | `0xfe` | 14 | 2 | 2 | 28 |
| 3 | 3 | `0xfe` | 14 | 3 | -2 | -28 |
| 4 | 4 | `0x02` | 2 | 4 | 3 | 6 |
| 5 | 5 | `0xf8` | 8 | 5 | -3 | -24 |
| 6 | 6 | `0xfa` | 10 | 6 | 4 | 40 |
| 7 | 7 | `0xfc` | 12 | 7 | -4 | -48 |

The accumulator holds -37 and lane 0 is `0xffffffdb`, the first four answer
bytes `db ff ff ff`.

### 5.3 Bfloat16 contraction through fetch conversion 0

- run line: 1553
- case:
`type-conversion-none-bfloat16-float32-matched`
- input bytes:
`80 3f 80 bf 00 40 00 c0 40 40 40 c0 80 40 80 c0`
`c0 40 c0 c0 80 3f 80 bf 00 40 00 c0 40 40 40 c0`
- hardware answer:
`00 00 00 00 00 00 80 3f 00 00 80 bf 00 00 00 40`
`00 00 00 c0 00 00 40 40 00 00 40 c0 00 00 80 40`

The mode carries the element-type triple `(3, 4, 3)` and contracts all sixteen
columns exactly. Output row 1 contracts
`4*1 + -4*-1 + -3*2 + -2*-2 + 0*3 + 2*-3 + -1*4 + -3*-4 + -1*6 + 0*-6 + -8*1 +
4*-1 + 0*2 + 2*-2 + 2*3 + -3*-3` to 1, and lane 1 is the binary32 word
`0x3f800000`, answer bytes 4 through 7 `00 00 80 3f`. The eight lanes carry
the exact contractions 0, 1, -1, 2, -2, 3, -3 and 4.

### 5.4 The pinned BF16 8x16 kernel

- run line: 4
- case:
`feed-data-type-3`
- input bytes:
`80 3f 80 bf 00 40 00 c0 40 40 40 c0 80 40 80 c0`
`c0 40 c0 c0 80 3f 80 bf 00 40 00 c0 40 40 40 c0`
- hardware answer:
`00 00 00 00 00 00 80 3f 00 00 80 bf 00 00 00 40`
`00 00 00 c0 00 00 40 40 00 00 40 c0 00 00 80 40`

This row is one of the four the run marks required, and it answers the same
eight lane words `VERIFIED_CARRIER_LANES` (`dot.rs:1064`) carries. The other
three required rows are `mac-tree-types-4` at line
261, `reg-types-3` at line 516 and
`type-conversion-none-bfloat16-float32` at line 769.

### 5.5 The bfloat16 lane rendering

- run line: 260
- case:
`mac-tree-types-3`
- input bytes:
`80 3f 80 bf 00 40 00 c0 40 40 40 c0 80 40 80 c0`
`c0 40 c0 c0 80 3f 80 bf 00 40 00 c0 40 40 40 c0`
- hardware answer:
`00 00 62 41 00 00 8c c0 00 00 60 40 00 00 4d c1`
`00 00 60 c0 00 00 60 40 00 00 d0 c0 00 00 40 41`

The mode carries `mac_tree_types` code 3, which publishes a bfloat16 word in
the high half of the lane and leaves the low half clear, so the first two
answer bytes of every lane are zero. Lane 0 reads `0x4162` as bfloat16, the
value 14.125.

### 5.6 A mode that answers special values

- run line: 772
- case:
`type-conversion-int8-int9`
- input bytes:
`01 ff 02 fe 03 fd 04 fc 06 fa 01 ff 02 fe 03 fd`
`00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00`
- hardware answer:
`00 00 80 7f 00 00 80 7f 00 00 80 7f 00 00 80 7f`
`80 cc c5 c1 00 00 80 7f 00 00 c0 7f 00 00 80 7f`

The mode carries fetch conversion 3 over an Int8-packed fetch window while the
element-type triple stays at the bfloat16 carrier `(3, 4, 3)`, so the MAC tree
reads integer bytes as bfloat16 operands. Six lanes answer a positive
infinity, lane 4 answers the finite `0xc1c5cc80` and lane 6 answers a quiet
NaN.

<a id="section-6"></a>

## 6. Evidence

`verify-rngd-contraction.py` carries the fixture of section 4.6, the launch
rule of section 4.1 in `RETIRING_CONVERSIONS`, the conversion rule of section
4.7 in `LOW_NIBBLE_PRODUCTS` and the accumulation rule of section 4.7 in
`low_nibble_lanes`, and it refuses a run that leaves any of them.

`assemble-rngd-hardware-coverage.py` reads this specification beside the
pinned case list. It holds every anchor row of section 4.2 and section 4.3 to
the outcome and the lane model the run recorded, every worked example of
section 5 to the source window and the destination bytes of the run line it
cites, and every step of section 3 to a definition the implementation carries.

The four rows the run marks required are `feed-data-type-3`,
`mac-tree-types-4`, `reg-types-3` and
`type-conversion-none-bfloat16-float32`. Each answers the verified BF16 8x16
lane words, and `contraction_verified` stands true over the whole run.
