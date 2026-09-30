# Qwen GAT routing indices and DPE result cadence

2026-09-28. Addresses below use the installed b7 ELF virtual address space.
The primary model is `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip`.
The source compiler owns the generated PE instructions; the primary bytes establish field meaning and geometry.
`VECTOR_FIELDS.md` gives the VRU field names; `QWEN_MATMUL.md` gives the logical matrices.

## 1. Primary byte coordinates

The first T128 member is `7482236ed330efa3c9df12377cc7f3a5.edf`.
Its PE arena starts at EDF byte1753 and contains51712B.
The mid T128 member is `b0377e65585f5c0f9658b0978b5ddf50.edf`.
Its PE arena starts at EDF byte2672 and contains87040B.
SPM addresses in this file are offsets inside those PE arenas.

```sh
QWEN_ZIP=/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip
unzip -p "$QWEN_ZIP" 7482236ed330efa3c9df12377cc7f3a5.edf | dd bs=1 skip=1753 count=51712 of=/tmp/qwen-first.pe status=none
unzip -p "$QWEN_ZIP" b0377e65585f5c0f9658b0978b5ddf50.edf | dd bs=1 skip=2672 count=87040 of=/tmp/qwen-mid.pe status=none
od -Ax -tx1 -j44312 -N104 /tmp/qwen-first.pe
od -Ax -tx1 -j61536 -N104 /tmp/qwen-mid.pe
ELF=/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x3af00cf --stop-address=0x3af03cd "$ELF"
objdump -d -Mintel --start-address=0x3af05c1 --stop-address=0x3af05d7 "$ELF"
readelf -rW "$ELF" | rg 'a8e6bd0|a8e6bd8|a8ee4c0|a8ea150|a8e5c40'
```

The two `od` positions equal first `0xabb8+0x160` and mid `0xef00+0x160`.
All integer arrays use little-endian encoding and axis0 as the first array entry.

## 2. Exact packed fields

| main offset | Width | Meaning |
|---|---|---|
| 0x160 | 3B | Four VRU source selectors, 4bits each |
| 0x163 | 1B | valid_generator_mode; the four projection images use0 |
| 0x164 | 1B | route_mask |
| 0x165 | 1B | route_group_size, log2 of the power-of-two group count |
| 0x166 | 2B | index_base |
| 0x168 | 8u16 | index_limits |
| 0x178 | 8u16 | index_strides |
| 0x188..0x1c8 | 64B | Lowered dimensions, valid counts, slices, compaction and cast |

Source bits0/4/8/12 name IO, GACC output, Reduce input and Arithmetic input.
Their enum values are0Hang,1FromDataPath,2FromReduceChannel,3FromDistributeChannel,4FromVRU,5FromVAU.
`0x0143` connects IO←Distribute, GACC←VRU and Reduce←DataPath.
`0x3145` also connects Arithmetic←Distribute and IO←VAU for the affine projection stage.
The VRD word at0x1c8 is `0x00010005`: Add←IO and IO←Add.
Its RF-add mode at0x1e8 is `0x00f0000000010002`.

## 3. Four original projection geometries

Trailing limits equal1 and trailing strides equal0.
`C` is the original acc_cols bits16..21 of acc_info; `L` is its low16bits.

| Main | Source/mask/log2G | DPE limits0xa0 | acc_info | VRU limits / strides | I |
|---|---|---|---|---|---|
| first0xabb8 |3145/0f/4|[4,4,7,14]|10040007|[4,4,56]/[4,1,0]|896|
| mid O0xbc70 |0143/07/3|[2,7,4,2,14]|10020007|[2,8,28]/[0,1,0]|448|
| mid UP0xef00 |0143/03/2|[4,2,7,4,19]|1004001c|[4,4,38]/[0,1,0]|608|
| mid down0x114a8 |0143/3f/6|[2,5,4,4,2,28]|10020005|[2,8,4,56]/[8,1,16,0]|3584|

All four images carry zero bytes from0x188 through0x1c7.
Their base indices equal0 and their valid_generator_mode bytes equal0.
The array products establish the same cadence relation in all four images:

```text
D = product(DPE limits)
I = product(VRU index_limits)
I = C * D / L
first: 896 = 4 * 1568 / 7
O:     448 = 2 * 1568 / 7
UP:    608 = 4 * 4256 / 28
down: 3584 = 2 * 8960 / 5
```

The original Commit products P are56,56,152,56 respectively.
Every image also satisfies `P=D/L` and `I=P*G`.
Thus the index cardinality includes the contraction group axis; Commit counts32B MAC8 result packets before its optional32→16B conversion.
The physical per-result index timing remains tied to the parallel group coordinate and the routing producer.
The group coordinate emitted by each original index array is:
first `4*i0+i1`, O `i1`, UP `i1`, down `8*i0+i1+16*i2`.
These enumerate0..15,0..7,0..3,0..63 respectively; the last zero-stride axis carries output repetition.
The routes therefore express a destination coordinate plus repeated results.

## 4. Shape-to-SFR producer

ELF lowering0x3af0125 calls GOT0xa8e6bd0→0x792bf20.
It supplies the input shape, group configuration/filter, source operation and output shape.
0x792bf20 calls0x792d0b0 for the output shape, clones the input and calls0x7909e70.
0x7909e70 derives a shared leading extent, a coordinate iterator and a mask:
0x790a200..20f ORs the iterator's base-plus-coordinate values;
0x790a28a..28e applies `mask &= group_width-1`.
The returned mask travels through stack0x6d8 at0x3af0170 and into builder+0x4ac at0x3af0189.
Builder VRU starts at+0x4a8, so the final physical field is main+0x164.

0x3af019f calls GOT0xa8e6bd8→0x792bf00.
That wrapper passes object+0x38 and object+0xd8 to GOT0xa8ee4c0→0x792c060.
The latter derives the coordinate relation through0x792c360 and serializes it through0x793b420.
0x793b490..4f1 extracts each axis extent;
0x793b50c creates the u16 limit array;
0x793b650 creates the stride array using the captured base index.
0x3af0219..0225 copies limits into builder+0x4b0, physical main+0x168.
0x3af0242..03bc checks stride range and writes builder+0x4c0, physical main+0x178.
The returned base index enters builder+0x4ae, physical main+0x166.

0x3af05cb reads the group-count field at configuration+0x30 with `tzcnt`.
0x3af05d1 stores that byte into builder+0x4ad, physical main+0x165.
The packed route_group_size thus represents the exponent of the group count.
The empty lowered arrays reproduce the primary projection configuration.

The debug formatter0x7934af0 names GAT object+0 `element_type` and+0x1a1 `contraction_mode`.
The former uses0x7933b10: raw0 is Float32; size getter0x82b2a00 returns4B.
The latter uses vtable0xa7e1088→0x79353d0:0GatAdd,1GatMax,2GatMin,3GatMul,4GatAddSat.
RO0x9b7993 maps source operation to contraction mode.

## 5. Own single-row K leaves

The ordinary matmul source retains logical `[M,K]×[N,K]→[M,N]` semantics.
`native_matmul/device.rs::Tile` derives a K-leaf group count and SRAM extent from dimensions.
For the direct GAT candidate its DPE iterations are `[T,F,O]`, C=T and L=F.
MAC8 emits eight FP32 row results per logical N, forming one32B packet.
Its local result count is `P=D/L=T*O`; T4/F7/O8 emits32packets and1024B per physical slice.
The geometry-derived routing count `C*D/L=T*T*O` describes a separate coordinate cardinality.
The original relation `I=P*G` connects that cardinality to contraction groups.
The current candidate uses Commit `[T,O]`; global routing and local Commit cardinalities receive separate lowering.
The correct destination stride follows the logical output grouping; K-leaf ordinal and destination ordinal carry distinct coordinates.
For single-row outputs stored on group0 slices, constant destination0 uses zero index strides.
This destination interpretation follows the current DMA layout and the original shape producer; physical routing closure determines its final lowering.

The current concrete compiler path exports each K leaf as FP32:
source physical slices `group + leader*G`, destination HBM cell `group*4096 + output*32`.
An ordinary ascending FP32 fold combines the same output cell across G leaves.
Each target source access names its dimensions and dtype, preserving the logical matmul function.
This path makes the local MAC-tree boundary and the global FP32 fold explicit in generated code.

## 6. MAC rows and the feed dimensions

Main+0xeb names `mac_rows` directly. ELF0x82f3731 takes DPE structure+0x63;
0x82f3aa3..3abd prints RO0x5d8a10, the eight-byte name `mac_rows`.
The physical DPE structure starts at main+0x88, so0x88+0x63=0xeb.
Every primary Q/K/O/UP/down/head image discussed here carries8 at this field.
The TRF field `write_mac_rows` and DPE `mac_rows` therefore share the row-bank extent.

ELF0x3afe771 calls GOT0xa8e6d38→0x79b0f20 for this extent.
The ordinary configuration holds an axis list at+0x258 and a count at+0x260;
the getter multiplies the axis extents, preserving its result through r12 into0x3aff7f4.
That final store writes temporary DPE+0x63, which becomes main+0xeb.
The logical setter0x7aff1d0..0x7aff85a applies the same product to `mac_rows_axes`.
Hardware configuration+0x50 supplies the maximum row extent.
Its scalar loop0x7aff81c..0x7aff82e starts at1 and admits powers of two through that maximum:
`c ^ (c-1) > c-1`. The setter admits MAC1; the read3 packet contract requires its own closure.

Main+0x94/0x95 name `pop_dim`/`shift_dim`.
0x3afec47→GOT0xa8e6d48→0x79b1750 produces pop_dim;
0x3afec61→GOT0xa8e6d58→0x79b1600 produces shift_dim.
In the ordinary configuration, pop_dim is configuration+0x100,
shifted once for operation type0x16; shift_dim is configuration+0x118.
In the split configuration, pop uses+0x238 and shift counts zero-stride entries in the first axis list.
The final stores0x3aff770/0x3aff77f write DPE+0x0c/+0x0d.
The original Q/UP images use2/2; K/O/down use1/1.
These values follow feed geometry, with separate inputs to the row-bank and read-width fields.

The own MAC8 candidate repeats each logical32B input flit eight times:
TRF limits `[4,8,R]`, byte strides `[8,0,32]`, MAC rows8 and row_countR.
For K896/G16/T4/read3, R14 turns448B of unique input into3584B of RF input.
The own main emits `[T,O]`32B cells; each cell contains the eight repeated MAC rows.
Each repeated bank carries identical source values; physical output order remains a packet-layout question.
The candidate retains logical source arithmetic and joins the original bank count to its own dimensions.

```sh
objdump -d -Mintel --start-address=0x82f3a69 --stop-address=0x82f3ac0 "$ELF"
objdump -d -Mintel --start-address=0x3afec44 --stop-address=0x3afec7c "$ELF"
objdump -d -Mintel --start-address=0x7aff81c --stop-address=0x7aff846 "$ELF"
```

## 7. Renegade configuration and the logical tail

The embedded Renegade configuration begins at RO0x9ed698 and occupies1105B.
Its fields are `gat_data_width=8`, `scalar_alignment=4`, `ve_max_access_width=8`,
`num_slices=64`, `mac_width=64`, `mac_height=8`, `accumulator_size=4`,
`fetch_network_width=32`, `register_file_size=65536` and `sram_size=524288`.
RO0x9ecf3d contains the separate Warboy configuration.
The parser0x83183a0..0x831956e copies232B from stack+0x78 into the hardware configuration.
`gat_data_width` travels through stack+0xb4→configuration+0x3c;
`scalar_alignment` travels through stack+0xb8→configuration+0x40;
`ve_max_access_width` travels through stack+0xe0→configuration+0x68.
The arithmetic element-count helper0x830a020 uses configuration+0x68/2, yielding4 for Renegade.
GAT iteration producer0x792c385 reads configuration+0x40 and0x792c3ab applies that4-element tail bound.
Its logical axis kind4 receives the name `gat_tail` through0x7aa6890/0x7aa3800.
The immediate8 at0x792c3d4 is the eight-character name length.
The output relation0x792c55f uses a unit axis3 and unit axis4 after tail splitting.
These are logical scalar coordinates; the GAT shape and physical packet geometry supply their parallel grouping.

```sh
od -An -tc -j10409624 -N1105 "$ELF"
objdump -d -Mintel --start-address=0x792c360 --stop-address=0x792c568 "$ELF"
objdump -d -Mintel --start-address=0x79353d0 --stop-address=0x79353f8 "$ELF"
```
