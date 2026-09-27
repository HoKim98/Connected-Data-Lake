# RNGD reduce-layer accumulator semantics

The reduce layer of the RNGD vector arithmetic unit accumulates
contraction partial sums on two axes. The temporal axis holds one row and
walks the accumulator over `accumulation_limit` iterations. The spatial
axis opens the four-row reduction tree at full depth and completes inside
one iteration. Both axes read the same 48-byte accumulator window in the
reduce-layer special function register block, so one calling convention
drives both.

This document specifies that convention, the sequence a caller performs,
the value the hardware answers for every mode, code and boundary value the
unit takes, and worked examples. Every number comes from one native sweep
of 863 cases executed on RNGD and recorded at
`runs/accumulators.jsonl`, pinned as
`tests/reference/rngd-accumulators.json`, whose `run_sha256` field holds
`d8c466165842973b8741312fa74a103b1c71e5590fa50190b4ac2cb3f3f60d51` and
whose `modes_enumerated` field holds 863. Each citation names the line of
that run file that carries the number, and run line N is element N - 1 of
the pinned `cases` list, the element whose `reported_index` is N - 1.

## Calling convention

### The packed mode word

The first eight bytes of the window carry the `ReduceLayerMode` word in
little-endian order. The register itself spans six bytes; the caller places
each field at the bit position below. The crate source
`src/arch/furiosa/rngd/operand.rs` defines the packing: the
`packed_argument!` macro at `operand.rs:6` generates
`ReduceLayerMode::encode` at `operand.rs:12`, and the range check that
macro writes at `operand.rs:15` rejects a field wider than its width.
Paths below are relative to `contrib/polytime-machine-npu`.

| Field                      | Bit | Width | Source          |
| -------------------------- | --- | ----- | --------------- |
| `data_path`                |   0 |     1 | `operand.rs:53` |
| `num_rows`                 |   2 |     2 | `operand.rs:54` |
| `depth`                    |   4 |     2 | `operand.rs:55` |
| `accumulation_mode`        |   8 |     3 | `operand.rs:56` |
| `acc_indexer_proceed`      |  12 |     1 | `operand.rs:57` |
| `fxp_shift_rounding_mode`  |  14 |     2 | `operand.rs:58` |
| `row0_op_mode`             |  16 |     3 | `operand.rs:59` |
| `row1_op_mode`             |  20 |     3 | `operand.rs:60` |
| `accumulation_limit`       |  24 |    16 | `operand.rs:61` |
| `acc_indexer_base`         |  40 |     8 | `operand.rs:62` |

Bits 1, 6, 7, 11, 13, 19 and 23 lie between the named ranges. `commit.rs`
names them `MODE_GAP_BITS` at `commit.rs:92` and holds the set as
`0x0000_0000_0088_28c2`. Bits 48 through 63 lie past the six-byte register
and `AccumulatorFields` carries them as `mode_reserved` at `commit.rs:421`.

### The 48-byte accumulator window

The window follows the `VectorArithmeticUnit` field order. The caller lays
the mode word at offset 0 and each following register at the offset below.
The crate source `src/arch/furiosa/rngd/commit.rs` defines every offset,
and `block_bytes` at `commit.rs:364` assembles the window in this order.

| Constant                   | Offset | Bytes | Source         |
| -------------------------- | ------ | ----- | -------------- |
| `ACCUMULATION_INIT_OFFSET` |      8 |     8 | `commit.rs:69` |
| `INDEXER_LIMIT_OFFSET`     |     16 |    16 | `commit.rs:72` |
| `INDEXER_STRIDE_OFFSET`    |     32 |     8 | `commit.rs:77` |
| `DIVISION_MODE_OFFSET`     |     40 |     4 | `commit.rs:82` |
| `LAYER_MODE_OFFSET`        |     44 |     4 | `commit.rs:86` |

`ACCUMULATOR_BLOCK_BYTES` at `commit.rs:65` closes the window at 48 bytes.
The initial value occupies two thirty-two-bit halves. The indexer limits
are eight sixteen-bit values. The indexer strides are eight signed bytes.
The `fp_div` register is one four-byte word. The four closing bytes are
`fxp_to_fp_mode`, `fp_to_fxp_mode`, `split_layer_mode` and
`concat_layer_mode`, one byte each, in that order.

### The order the caller fills

`AccumulatorFields` at `commit.rs:401` carries the whole window as raw
codes in the order the unit consumes them: `data_path_code`,
`row_count_code`, `depth_code`, `accumulation_code`, `proceed_code`,
`rounding_code`, `row_operation_codes`, `accumulation_limit`,
`indexer_base`, `mode_reserved`, `mode_gaps`, `initial_value`,
`indexer_limits`, `indexer_strides`, `division_mode` and `layer_modes`.
`AccumulatorFields::mode_word` at `commit.rs:446` packs the first eleven,
`data_path_code` through `mode_gaps`, into the mode word, and
`AccumulatorFields::encode` at `commit.rs:479` lays the whole window out.
A caller that prefers the named selections builds `AccumulatorLayer` at
`commit.rs:232` and calls `AccumulatorLayer::fields` at `commit.rs:294`,
which supplies the geometry from the axis.

`AccumulationAxis::geometry` at `commit.rs:203` fixes the geometry of each
axis. The temporal axis takes `row_count_code` 0, `depth_code` 0,
`accumulation_limit` 32 and `indexer_base` 0. The spatial axis takes
`row_count_code` 3, `depth_code` 3, `accumulation_limit` 1 and
`indexer_base` 8.

### Register and descriptor placement

The window reaches the unit through one control task, which
`accumulator_probe` at `commit.rs:615` emits.

- The reduce-layer window sits at SFR offset `0x13b0`, which
  `ACCUMULATOR_SFR_OFFSET` at `commit.rs:130` forms as `0x1000 + 0x230 +
  0x180`: the main register map, the arithmetic object and the reduce-layer
  mode word.
- The task carries its 48 payload bytes at task offset `0x200`, which
  `ACCUMULATOR_PAYLOAD_OFFSET` at `commit.rs:140` names, inside the
  768 bytes `ACCUMULATOR_TASK_BYTES` at `commit.rs:137` reserves.
- General register 0 carries the argument word at TUC base offset `0x200`,
  which `commit.rs:674` writes as `str x1, [x10, #512]`. Bits 0 through 23
  hold the source address, bits 24 through 31 hold the payload size in
  eight-byte units, and bits 32 through 63 hold the SFR address in a
  thirty-two-bit field. The task builds the word at `commit.rs:669`
  through `commit.rs:674`.
- The source address field is twenty-four bits wide, so a stack pointer at
  or above `0x0100_0000` cannot reach it. `commit.rs:648` is
  `0xd358_fc64`, `ubfx x4, x3, #24, #40`, which a disassembler renders
  through the preferred alias `lsr x4, x3, #24` of that same encoding, and
  `commit.rs:649` branches on a nonzero result to `commit.rs:697`, which
  writes outcome code 3, `UnsuitableStack` at `commit.rs:533`.
  `probe_branches_land_on_their_status_writers` at
  `commit.rs:901` holds that branch to that writer at `commit.rs:915`. A
  rejected task publishes no command and writes no window, so the guard
  fixes the source field at twenty-four bits and leaves bits 24 through 63
  free for the payload size and the SFR address.
- The SFR address the argument word names is `0x00ff13b0`, which
  `commit.rs:629` forms as `ACCUMULATOR_SFR_OFFSET + 0xff_0000`: the
  command-space prefix ahead of the reduce-layer offset. The fetch mode
  window carries the same shape, which `fetch.rs:792` through
  `fetch.rs:793` states as
  `(0xff1000 << 32) | (1 << 24) | stack_address` and which `fetch.rs:841`
  through `fetch.rs:845` emits as `movz x1, #0x0100, lsl #16`,
  `movk x1, #0x1000, lsl #32`, `movk x1, #0x00ff, lsl #48`,
  `orr x1, x1, x3` and `str x1, [x10, #512]`.
- The command word is opcode 4, LOAD_SFR_FROM_MEMORY, which
  `LOAD_SFR_FROM_MEMORY_WORD` at `commit.rs:148` holds as `4 << 25`.
- The read-back path opens the same window through the PE slice-0 SFR view
  at `0x0e00_0000 + 0x13b0`, which two words build in register x17.
  `commit.rs:701` is `movz(17, 0x13b0, 0)`, `0xd282_7611`,
  `mov x17, #0x13b0`, which places the reduce-layer SFR offset at bits 0
  through 15 and clears bits 16 through 63. `commit.rs:702` is
  `movk(17, 0x0e00, 1)`, `0xf2a1_c011`, `movk x17, #0xe00, lsl #16`, which
  places the slice-0 view base at bits 16 through 31. The pair answers
  `0x0e00_13b0`, which
  `probe_names_the_reduce_layer_sfr_address_on_both_sides` at
  `commit.rs:876` holds to `0x0e00_0000 + ACCUMULATOR_SFR_OFFSET` at
  `commit.rs:884`.
- The record is 64 bytes, which `ACCUMULATOR_RECORD_BYTES` at
  `commit.rs:134` names. It holds the case index at offset 0, the outcome
  at offset 8 and the 48 read-back bytes at offset 16.
  `AccumulatorOutcome::decode` at `commit.rs:519` reads it, and the record
  address needs a 64-byte alignment, which `commit.rs:620` enforces.

### The argument word

The argument word carries three fields at these bit positions.

| Argument field            | Bit | Width | Source                           |
| ------------------------- | --- | ----- | -------------------------------- |
| `argument_source_address` |   0 |    24 | `commit.rs:673`                  |
| `argument_payload_qwords` |  24 |     8 | `commit.rs:670`                  |
| `argument_sfr_address`    |  32 |    32 | `commit.rs:671`, `commit.rs:672` |

Six words build and publish that word. Four of them place a field the
table names at the bit position the table gives: `commit.rs:670` places
`argument_payload_qwords`, `commit.rs:671` and `commit.rs:672` place the
low and the high half of `argument_sfr_address`, and `commit.rs:673`
places `argument_source_address`. The remaining two place no field of the
table: `commit.rs:669` copies the stack pointer into a scratch register,
and `commit.rs:674` stores the finished word.

- `0x9100_03e3` at `commit.rs:669` is `add x3, sp, #0`, which a
  disassembler renders through the preferred alias `mov x3, sp`. It copies
  the stack pointer, which names the reserved payload window, into scratch
  register x3, and it places no field of the argument word.
- `0xd2a0_c001` at `commit.rs:670` is `movz x1, #0x0600, lsl #16`, which
  places the six eight-byte payload words at bits 24 through 31 and clears
  every other bit of x1, so each word that follows meets a cleared field.
- `0xf2c2_7601` at `commit.rs:671` is `movk x1, #0x13b0, lsl #32`, which
  places the low half of SFR address `0x00ff13b0` at bits 32 through 47.
- `0xf2e0_1fe1` at `commit.rs:672` is `movk x1, #0x00ff, lsl #48`, which
  places the high half at bits 48 through 63. The two halfwords together
  make the SFR field thirty-two bits wide, so the table sources
  `argument_sfr_address` to both lines.
- `0xaa03_0021` at `commit.rs:673` is `orr x1, x1, x3`, which folds the
  source address into bits 0 through 23. The guard at `commit.rs:648` and
  `commit.rs:649` has already proved bits 24 through 63 of the stack
  pointer clear, so this fold disturbs no other field.
- `0xf901_0141` at `commit.rs:674` is `str x1, [x10, #512]`, which places
  no field and publishes the finished word in general register 0 at TUC
  base offset `0x200`, which the 512-byte displacement names.

These six words read neither the case index nor the record address, so
every task `accumulator_probe` emits carries them.
`accumulator_probe(0, &block, 0xc010_9600_40)` over the temporal snoop
window of run line 1 places them at task offsets `0x64`, `0x68`, `0x6c`,
`0x70`, `0x74` and `0x78`, which are words 25 through 30 of the task.
`probe_names_the_reduce_layer_sfr_address_on_both_sides` at
`commit.rs:876` holds the two SFR halfwords, words 27 and 28, to
`ACCUMULATOR_SFR_OFFSET + 0xff_0000` at `commit.rs:881`.

## Usage

One unit of work loads one accumulator window into the reduce layer and
reads the same window back. The caller performs this sequence.

1. Choose the axis. `AccumulationAxis::Temporal` accumulates one row over
   32 iterations; `AccumulationAxis::Spatial` reduces the four-row tree at
   full depth in one iteration. `AccumulationAxis::geometry` at
   `commit.rs:203` answers the four geometry fields for the axis.
2. Fill `AccumulatorFields` at `commit.rs:401`: the data-path, accumulation,
   indexer-proceed, rounding and two row-operation codes, the geometry from
   step 1, the accumulation initial value, the eight indexer limits, the
   eight signed indexer strides, the `fp_div` word and the four layer mode
   bytes.
3. Call `AccumulatorFields::encode` at `commit.rs:479`. It packs the mode
   word and returns the 48 window bytes. It answers `Error::Invalid` when a
   code exceeds its width or a gap selection reaches a named field range.
4. Reserve a 64-byte aligned record window in caller-owned DRAM and zero
   it.
5. Call `accumulator_probe(case, &block, record)` at `commit.rs:615`. It
   returns a 768-byte ARM control task that carries the window at offset
   `0x200`.
6. Launch the task with a stack pointer below `0x0100_0000`, which the
   twenty-four-bit source address field of the argument word requires. The
   task reserves 64 stack bytes, answers `UnsuitableStack` and publishes
   nothing when the reserved window sits at or above that boundary,
   otherwise copies the payload into that window, cleans both cache lines
   the window covers, publishes the LOAD_SFR_FROM_MEMORY command at the
   queue tail and advances the tail.
7. The task polls the queue head for retirement within
   `ACCUMULATOR_POLL_BUDGET` iterations, which `commit.rs:144` sets to
   `0x10_0000`.
8. On retirement the task reads the 48 bytes back through the slice-0 SFR
   view, writes the record, cleans its single cache line and exits with
   status zero. Every other path writes its status and exits with status
   zero as well, so one held command leaves the session usable.
9. Read the record with `AccumulatorOutcome::decode` at `commit.rs:519`.
   It answers the case index, the outcome and the 48 read-back bytes.
10. Compare the read-back bytes against `AccumulatorFields::readback` at
    `commit.rs:495`, which applies the storage masks of the next section.

## Expected results

The unit stores the window and answers it through fixed storage masks.
`expected_readback` at `commit.rs:110` applies them: the mode word keeps
`REDUCE_MODE_READBACK` at `commit.rs:99`, which is
`0x0000_ffff_ff77_173d`, and the `fp_div` register keeps
`DIVISION_MODE_READBACK` at `commit.rs:103`, which is `0xff0f_3f7f`. The
initial value, the indexer limits, the indexer strides and the four layer
mode bytes keep every written bit.

All 863 cases of the run retire and answer exactly the block those two
masks predict for the block they wrote. The sweep withholds bits in 623 of
them, so the masks carry the run rather than describe an identity. The 863
cases write 847 distinct windows and read 353 distinct windows back.
Sixteen cases repeat a window another case writes: twelve row-pair cases
write the window their matching mode-family case writes, and one case each
of the tree, limit, division and layer families writes the spatial
baseline window a thirteenth row-pair case writes.

### Data path, bit 0

| Selection              | Written              | Answered             | Line |
| ---------------------- | -------------------- | -------------------- | ---- |
| data_path 0 Snoop      | `0x0000000020000000` | `0x0000000020000000` |    1 |
| data_path 1 Blocking   | `0x0000000020000001` | `0x0000000020000001` |  181 |

The unit answers both data-path codes.

### Accumulation mode, bits 8 through 10

| Selection              | Written              | Answered             | Line |
| ---------------------- | -------------------- | -------------------- | ---- |
| acc 0 Nop              | `0x0000000020000000` | `0x0000000020000000` |    1 |
| acc 1 AccWithReset     | `0x0000000020000100` | `0x0000000020000100` |   37 |
| acc 2 AccWithoutReset  | `0x0000000020000200` | `0x0000000020000200` |   73 |
| acc 3 ReadRow          | `0x0000000020000300` | `0x0000000020000300` |  109 |
| acc 4 ReadBroadcast    | `0x0000000020000400` | `0x0000000020000400` |  145 |
| acc 5                  | `0x000008000130553c` | `0x000008000130153c` |  809 |
| acc 6                  | `0x000008000130563c` | `0x000008000130163c` |  810 |
| acc 7                  | `0x000008000130573c` | `0x000008000130173c` |  811 |

The unit answers all eight codes the three-bit field encodes, including
codes 5, 6 and 7, which the name table leaves open. The answered words of
the three reserved cases differ from the written words only in the rounding
lane, which the next table covers.

### Indexer proceed, bit 12

| Selection              | Written              | Answered             | Line |
| ---------------------- | -------------------- | -------------------- | ---- |
| proceed 0 MatchedOnly  | `0x0000000020000000` | `0x0000000020000000` |    1 |
| proceed 1 Always       | `0x0000000020001000` | `0x0000000020001000` |   19 |

The unit answers both proceed codes.

### Fixed-point shift rounding, bits 14 and 15

| Selection              | Written              | Answered             | Line |
| ---------------------- | -------------------- | -------------------- | ---- |
| round 0 AwayFromZero   | `0x0000000020000000` | `0x0000000020000000` |    1 |
| round 1 ToNearestEven  | `0x0000000020004000` | `0x0000000020000000` |    7 |
| round 2 KeepStickyBit  | `0x0000000020008000` | `0x0000000020000000` |   13 |
| round 3                | `0x000008000130d23c` | `0x000008000130123c` |  812 |

The rounding lane answers zero for every code, including code 3, which the
name table leaves open. This is the rule
`reduce-mode-rounding-lanes-answer-zero`.

### Row operations, bits 16 through 18 and 20 through 22

| Selection              | Written              | Answered             | Line |
| ---------------------- | -------------------- | -------------------- | ---- |
| row pair 0 IntAdd      | `0x0000000020005200` | `0x0000000020001200` |  721 |
| row pair 1 IntMax      | `0x0000000020115200` | `0x0000000020111200` |  728 |
| row pair 2 IntMin      | `0x0000000020225200` | `0x0000000020221200` |  735 |
| row pair 3 FloatAdd    | `0x0000000020335200` | `0x0000000020331200` |  742 |
| row pair 4 FloatMax    | `0x0000000020445200` | `0x0000000020441200` |  749 |
| row pair 5 FloatMin    | `0x0000000020555200` | `0x0000000020551200` |  756 |
| row0 6                 | `0x000008000136523c` | `0x000008000136123c` |  813 |
| row1 6                 | `0x000008000160523c` | `0x000008000160123c` |  814 |
| row0 7                 | `0x000008000137523c` | `0x000008000137123c` |  815 |
| row1 7                 | `0x000008000170523c` | `0x000008000170123c` |  816 |

The unit answers all eight codes each three-bit row field encodes,
including codes 6 and 7, which the name table leaves open. The row-pair
cases write rounding code 1, so their answered words clear bit 14.

### Row count and depth, bits 2 through 3 and 4 through 5

| Shape                  | Written              | Answered             | Line |
| ---------------------- | -------------------- | -------------------- | ---- |
| num_rows 0 depth 0     | `0x0000080001305200` | `0x0000080001301200` |  793 |
| num_rows 0 depth 1     | `0x0000080001305210` | `0x0000080001301210` |  794 |
| num_rows 0 depth 2     | `0x0000080001305220` | `0x0000080001301220` |  795 |
| num_rows 0 depth 3     | `0x0000080001305230` | `0x0000080001301230` |  796 |
| num_rows 1 depth 0     | `0x0000080001305204` | `0x0000080001301204` |  797 |
| num_rows 1 depth 1     | `0x0000080001305214` | `0x0000080001301214` |  798 |
| num_rows 1 depth 2     | `0x0000080001305224` | `0x0000080001301224` |  799 |
| num_rows 1 depth 3     | `0x0000080001305234` | `0x0000080001301234` |  800 |
| num_rows 2 depth 0     | `0x0000080001305208` | `0x0000080001301208` |  801 |
| num_rows 2 depth 1     | `0x0000080001305218` | `0x0000080001301218` |  802 |
| num_rows 2 depth 2     | `0x0000080001305228` | `0x0000080001301228` |  803 |
| num_rows 2 depth 3     | `0x0000080001305238` | `0x0000080001301238` |  804 |
| num_rows 3 depth 0     | `0x000008000130520c` | `0x000008000130120c` |  805 |
| num_rows 3 depth 1     | `0x000008000130521c` | `0x000008000130121c` |  806 |
| num_rows 3 depth 2     | `0x000008000130522c` | `0x000008000130122c` |  807 |
| num_rows 3 depth 3     | `0x000008000130523c` | `0x000008000130123c` |  808 |

The unit answers all sixteen tree shapes the two two-bit fields encode.

### Accumulation limit, bits 24 through 39

| Limit    | Answered lane | Line |
| -------- | ------------- | ---- |
| `0x0000` | `0x0000`      |  817 |
| `0x0001` | `0x0001`      |  818 |
| `0x0002` | `0x0002`      |  819 |
| `0x00ff` | `0x00ff`      |  820 |
| `0x0100` | `0x0100`      |  821 |
| `0x7fff` | `0x7fff`      |  822 |
| `0x8000` | `0x8000`      |  823 |
| `0xffff` | `0xffff`      |  824 |

The sixteen-bit limit answers every boundary value across its full range.

### Accumulator indexer base, bits 40 through 47

| Base   | Answered lane | Line |
| ------ | ------------- | ---- |
| `0x00` | `0x00`        |  825 |
| `0x01` | `0x01`        |  826 |
| `0x0f` | `0x0f`        |  827 |
| `0x7f` | `0x7f`        |  828 |
| `0x80` | `0x80`        |  829 |
| `0xff` | `0xff`        |  830 |

The eight-bit base answers every boundary value across its full range.

### Mode register tail, bits 48 through 63

| Tail                   | Written              | Answered             | Line |
| ---------------------- | -------------------- | -------------------- | ---- |
| tail 0x0001            | `0x000108000130523c` | `0x000008000130123c` |  853 |
| tail 0x8000            | `0x800008000130523c` | `0x000008000130123c` |  854 |
| tail 0xffff            | `0xffff08000130523c` | `0x000008000130123c` |  855 |

The register spans six bytes, so the two trailing bytes answer zero for
every written pattern. This is the rule
`reduce-mode-register-spans-six-bytes`.

### Gap bits of the mode word

| Gap                    | Written              | Answered             | Line |
| ---------------------- | -------------------- | -------------------- | ---- |
| gap bit 1              | `0x000008000130523e` | `0x000008000130123c` |  856 |
| gap bit 6              | `0x000008000130527c` | `0x000008000130123c` |  857 |
| gap bit 7              | `0x00000800013052bc` | `0x000008000130123c` |  858 |
| gap bit 11             | `0x0000080001305a3c` | `0x000008000130123c` |  859 |
| gap bit 13             | `0x000008000130723c` | `0x000008000130123c` |  860 |
| gap bit 19             | `0x000008000138523c` | `0x000008000130123c` |  861 |
| gap bit 23             | `0x0000080001b0523c` | `0x000008000130123c` |  862 |
| every gap bit          | `0x0000080001b87afe` | `0x000008000130123c` |  863 |

Every bit between the named field ranges answers zero, one at a time and
all seven at once. This is the rule `mode-word-gap-bits-answer-zero`.

### Accumulation initial value, offset 8

| Written value        | Answered bytes       | Line |
| -------------------- | -------------------- | ---- |
| `0x0000000000000000` | `0000000000000000` |  831 |
| `0x0000000000000001` | `0100000000000000` |  832 |
| `0x000000003f800000` | `0000803f00000000` |  833 |
| `0x8000000000000000` | `0000000000000080` |  834 |
| `0xffffffffffffffff` | `ffffffffffffffff` |  835 |
| `0x0123456789abcdef` | `efcdab8967452301` |  836 |

The initial value answers every written bit of both thirty-two-bit halves.

### Indexer limits and strides, offsets 16 and 32

| Walk | Answered limits                    | Answered strides   | Line |
| ---- | ---------------------------------- | ------------------ | ---- |
|    0 | `01000100010001000100010001000100` | `0000000000000000` |  837 |
|    1 | `20000100010001000100010001000100` | `0100000000000000` |  838 |
|    2 | `01000200030004000500060007000800` | `ff02fd04fb06f908` |  839 |
|    3 | `08000700060005000400030002000100` | `807fff01f010c040` |  840 |
|    4 | `ffffffffffffffffffffffffffffffff` | `7f7f7f7f7f7f7f7f` |  841 |
|    5 | `00000000000000000000000000000000` | `8080808080808080` |  842 |

The eight sixteen-bit limits and the eight signed-byte strides answer every
written bit, including the signed boundaries `0x80` and `0x7f`. This is the
rule `indexer-strides-are-eight-signed-bytes`.

### The fp_div register, offset 40

| Written      | Answered     | Line |
| ------------ | ------------ | ---- |
| `0x00000000` | `0x00000000` |  843 |
| `0xffffffff` | `0xff0f3f7f` |  844 |
| `0xff0f3f7f` | `0xff0f3f7f` |  845 |
| `0x00f0c080` | `0x00000000` |  846 |
| `0x01234567` | `0x01030567` |  847 |
| `0x80000001` | `0x80000001` |  848 |

The register answers seven bits in its first byte lane, six in its second,
four in its third and eight in its fourth, which is the mask `0xff0f3f7f`.
Writing every bit answers `0xff0f3f7f`, and writing `0x00f0c080`, which
lands entirely outside the mask, answers zero. This is the rule
`division-mode-lanes-answer-seven-six-four-eight`.

### The four layer mode bytes, offset 44

| Pattern | Answered bytes | Line |
| ------- | -------------- | ---- |
|       0 | `00000000`     |  849 |
|       1 | `ffffffff`     |  850 |
|       2 | `80402010`     |  851 |
|       3 | `01020408`     |  852 |

`fxp_to_fp_mode`, `fp_to_fxp_mode`, `split_layer_mode` and
`concat_layer_mode` each answer every bit of their one byte. This is the
rule `layer-mode-bytes-answer-every-bit`.

### Outcome

Every one of the 863 cases answers outcome `Retired` and reports back the
case index it was given. `AccumulatorOutcome` at `commit.rs:502` also
encodes `QueueBusy`, `Pending` and `UnsuitableStack`, which the run does
not reach. `UnsuitableStack` is the twenty-four-bit source address guard
of `commit.rs:649`, which writes outcome code 3 exactly when bits 24
through 63 of the stack pointer carry a nonzero value, so its absence from
all 863 cases proves every launch held a stack pointer below
`0x0100_0000`.

## Examples

Each example gives the 48 input bytes the caller places in the window, the
48 bytes the hardware answers, and the line of
`runs/accumulators.jsonl` that carries them. The bytes appear as twelve
four-byte groups in window order.

### Example 1 — Temporal snoop accumulation answers every written lane

- run line: 1
- case:
  `mode-temporal-Snoop-Nop-MatchedOnly-RoundAwayFromZero-IntAddxIntAdd`
- family: `mode`, rule: `reduce-mode-rounding-lanes-answer-zero`
- codes:
  data_path 0, num_rows 0, depth 0, accumulation 0, proceed 0, rounding 0,
  row0 0, row1 0, limit 32, base 0
- input bytes:
  `00000020 00000000 0000803f 00000000 20000100 01000100`
  `01000100 01000100 01000000 00000000 00000000 00000000`
- hardware answer:
  `00000020 00000000 0000803f 00000000 20000100 01000100`
  `01000100 01000100 01000000 00000000 00000000 00000000`
- outcome: `Retired`, reported index 0

### Example 2 — Spatial blocking broadcast withholds the rounding lane

- run line: 720
- case:
  `mode-spatial-Blocking-ReadBroadcast-Always-KeepStickyBit-FloatMinxFloatMin`
- family: `mode`, rule: `reduce-mode-rounding-lanes-answer-zero`
- codes:
  data_path 1, num_rows 3, depth 3, accumulation 4, proceed 1, rounding 2,
  row0 5, row1 5, limit 1, base 8
- input bytes:
  `3d945501 00080000 40000000 00000000 01000400 01000100`
  `01000100 01000100 00080000 00000000 00000000 00000000`
- hardware answer:
  `3d145501 00080000 40000000 00000000 01000400 01000100`
  `01000100 01000100 00080000 00000000 00000000 00000000`
- outcome: `Retired`, reported index 719

### Example 3 — The fp_div register answers seven, six, four and eight bits

- run line: 844
- case:
  `division-0xffffffff`
- family: `division`, rule: `division-mode-lanes-answer-seven-six-four-eight`
- codes:
  data_path 0, num_rows 3, depth 3, accumulation 2, proceed 1, rounding 1,
  row0 0, row1 3, limit 1, base 8
- input bytes:
  `3c523001 00080000 40000000 00000000 01000400 01000100`
  `01000100 01000100 00080000 00000000 ffffffff 00000000`
- hardware answer:
  `3c123001 00080000 40000000 00000000 01000400 01000100`
  `01000100 01000100 00080000 00000000 7f3f0fff 00000000`
- outcome: `Retired`, reported index 843

### Example 4 — The mode register spans six bytes

- run line: 855
- case:
  `tail-0xffff`
- family: `tail`, rule: `reduce-mode-register-spans-six-bytes`
- codes:
  data_path 0, num_rows 3, depth 3, accumulation 2, proceed 1, rounding 1,
  row0 0, row1 3, limit 1, base 8
- input bytes:
  `3c523001 0008ffff 40000000 00000000 01000400 01000100`
  `01000100 01000100 00080000 00000000 00000000 00000000`
- hardware answer:
  `3c123001 00080000 40000000 00000000 01000400 01000100`
  `01000100 01000100 00080000 00000000 00000000 00000000`
- outcome: `Retired`, reported index 854

### Example 5 — Every gap bit of the mode word answers zero

- run line: 863
- case:
  `gap-all`
- family: `gap`, rule: `mode-word-gap-bits-answer-zero`
- codes:
  data_path 0, num_rows 3, depth 3, accumulation 2, proceed 1, rounding 1,
  row0 0, row1 3, limit 1, base 8
- input bytes:
  `fe7ab801 00080000 40000000 00000000 01000400 01000100`
  `01000100 01000100 00080000 00000000 00000000 00000000`
- hardware answer:
  `3c123001 00080000 40000000 00000000 01000400 01000100`
  `01000100 01000100 00080000 00000000 00000000 00000000`
- outcome: `Retired`, reported index 862

Example 1 writes rounding code 0 and every mask lane answers what it holds,
so the answer repeats the input byte for byte. Example 2 writes rounding
code 2 on the spatial axis, which sets bit 15 and leaves bit 14 clear, and
the answered mode word answers zero in both bits while keeping the
broadcast, proceed and row-operation lanes. Example 3 writes every bit of
`fp_div` and the register answers `0xff0f3f7f` in little-endian order.
Example 4 writes `0xffff` past the six-byte mode register and the tail
answers zero. Example 5 writes all seven gap bits and every one of them
answers zero.

## Source and evidence

Paths below are relative to `contrib/polytime-machine-npu` except the
verifier, which is relative to the repository root.

- Implementation: `src/arch/furiosa/rngd/commit.rs`
- Packing: `src/arch/furiosa/rngd/operand.rs`
- Driver: `examples/rngd-accumulators-probe.rs`
- Pinned evidence: `tests/reference/rngd-accumulators.json`
- Verifier: `hack/polytime/furiosa-npu/verify-rngd-accumulators.py`
