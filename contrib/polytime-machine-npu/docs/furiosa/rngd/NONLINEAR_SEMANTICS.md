# RNGD Nonlinear Modes and Special Values

**Contents**

- [1. Scope](#section-1)
- [2. Calling convention](#section-2)
- [3. Usage](#section-3)
- [4. Special values](#section-4)
- [5. Expected results](#section-5)
- [6. Worked examples](#section-6)
- [7. Evidence](#section-7)

<a id="section-1"></a>

## 1. Scope

This specification defines every nonlinear function the RNGD floating point
cluster and commit engine evaluate, the calling convention each one takes, the
sequence a caller performs to make it do one unit of work, and the word the
hardware answers for every mode and every IEEE special value.

The mode space has three surfaces. The multi-function unit at arithmetic
offset `0x130` and the exponential unit at `0x148` each select a function with
a four-bit mode field, so the two units span 32 mode values. The commit engine
selects a conversion with one selector byte, so it spans 256 codes. Seven
composed activations close the space by chaining cluster steps. The three
surfaces together hold 295 cases, and each case meets 24 IEEE special values.

Every number below comes from `nonlinear.jsonl`, sha256
`0dff57d75e794543be92eda8ff182c776d23208de81349a15af6eebaeb99f9e5`, 296 JSON
lines printed by `rngd-nonlinear-probe CHIP BOOT FIRMWARE` in one session on
the accelerator host. `hack/polytime/furiosa-npu/verify-rngd-nonlinear.py`
accepts that run and writes `tests/reference/rngd-nonlinear.json`, which pins
the same digest and the same case list. The run retires every launch: its
summary line 295 modes, 24 special values, 0 session reopens and 0 failures
closes the file.

The implementation is `src/arch/furiosa/rngd/float.rs` and
`src/arch/furiosa/rngd/activation.rs`, and the driver is
`examples/rngd-nonlinear-probe.rs`. Each citation below names the file and the
line that carries the field it states.

<a id="section-2"></a>

## 2. Calling convention

### 2.1 The nonlinear operation word

Each of the two units owns an eight-byte operation word inside the arithmetic
block. The caller places the mode in the low nibble of that word and the
predicate above it. `float.rs:334` declares that word and `float.rs:342`
writes its eight bytes at the unit offset. The fields are:

| Field | Bits | Width | Value the caller writes | Source |
| --- | ---: | ---: | --- | --- |
| `op_mode` | 3:0 | 4 | the mode nibble, 0 through 15 | `float.rs:213` |
| `arg_mode` | 7:4 | 4 | 0 in every emitted task | `float.rs:223` |
| comparison | 8 | 1 | 1 | `float.rs:232` |
| execution mask | 31:28 | 4 | 15 on register 0 | `float.rs:232` |

The source of each row is the line that fixes where the field begins.
`float.rs:217` fixes the mode field at four bits and `float.rs:216` names
`arg_mode` as bits 4 through 7. `float.rs:335` writes the mode into byte 0
alone, which leaves `arg_mode` clear in every emitted task. `float.rs:232`
holds `0xf0000100`, whose bit 8 carries the comparison code 1 and whose bits
28 through 31 carry the register 0 execution mask 15.

`float.rs:228` fixes the mode space of one unit at `1 << 4`, 16 values.
`float.rs:232` fixes the predicate contribution at `0xf0000100`, so the
operation word one mode carries is `0xf0000100 | mode`: `float.rs:297` masks
the mode to the nibble and `float.rs:298` composes the word. `float.rs:320`
rejects a mode of 16 or more and `float.rs:321` names the rejection
`nonlinear mode exceeds four bits`.

### 2.2 Where the caller places each field

The arithmetic block begins at main-map offset `0x230`, which
`tests/reference/rngd-float-fields.json` records as `arithmetic_offset` 560.
Inside that block:

| Item | Offset | Width | Source |
| --- | ---: | ---: | --- |
| multi-function operation word | `0x130` | 8 | `float.rs:263` |
| multi-function immediate | `0x138` | 4 | `float.rs:344` |
| exponential operation word | `0x148` | 8 | `float.rs:264` |
| cluster source word | `0x108` | 8 | `float.rs:333` |

The source of each unit row is the arm of `offset()` that returns the offset.
`float.rs:342` writes eight bytes at that offset and `float.rs:344` writes
four bytes at offset +8, which fix the two widths.

The cluster source word carries three-bit route fields.
`rngd-float-fields.json` names their shifts: `fma` 0, `fpu` 4, `exp` 8, `mul0`
12, `mul1` 16 and `cluster_io` 20. The caller writes the unit route code at
bit 20 to publish that unit as the cluster output and writes code 6, cluster
input, at the unit's own shift to feed it from the fetch stream.
`float.rs:332` composes exactly that word: `(route << 20) | (6 <<
source_shift)`. The multi-function unit takes route 2 and shift 4, and the
exponential unit takes route 3 and shift 8, from `float.rs:271`,
`float.rs:272`, `float.rs:279` and `float.rs:280`.

The multi-function unit reads its immediate from the four bytes at offset +8
of its operation word, which `float.rs:344` writes. The exponential unit
carries no immediate, and `float.rs:343` leaves its slot untouched.

### 2.3 The commit conversion selector

The commit engine takes its conversion from one byte at commit block offset 0,
which `activation.rs:35` writes as `config[0x100]`. `copy.rs:50` places the
commit block at configuration offset `0x100`, so `config[0x100]` is commit
block byte 0, the byte `commit.rs:49` fills with the conversion code. The same
configuration writes 16 into `config[0x10d]`, commit block byte `0x0d`, from
`activation.rs:36`. That byte is the commit output access width
`addressing.rs:39` writes, and `addressing.rs:13` states it is the lowered
access-width field and not a tensor element count. The configuration also
writes 16 into `config[0x120..0x124]`, commit block bytes `0x20` through
`0x23`, from `activation.rs:37`. Those bytes are the commit addressing's first
stride, which `addressing.rs:52` writes; `copy.rs:43` holds every commit limit
at 1, so that stride is the 16-byte output window one launch publishes. The
selector byte holds 256 values, which
`activation.rs:50` states, and the engine reads its low two bits, which
`activation.rs:56` states, so the 256 codes land on three classes:

| Selector bits | Class | Element bytes | Source |
| ---: | --- | ---: | --- |
| 00 | `raw-f32` | 4 | `activation.rs:114`, `activation.rs:88` |
| 01 | `bf16` | 2 | `activation.rs:116`, `activation.rs:89` |
| 10 | `relu-bf16` | 2 | `activation.rs:115`, `activation.rs:89` |
| 11 | `bf16` | 2 | `activation.rs:116`, `activation.rs:89` |

The first citation of each row is the arm of `conversion_class` that
selects the class, and the second is the arm of `element_bytes` that gives
the bytes one committed element occupies under it.

The lowered CommitUnit names three of the 256 codes, 0, 1 and 2, which
`activation.rs:43` records. Every remaining code reaches the engine through
the same byte and lands on the class its low two bits name.

### 2.4 The window contract

`float.rs:326` holds both windows to 32 bytes and hands the pair to
`dot::validate_windows`, which rejects a window that wraps at `dot.rs:115`,
one that is not 32-byte aligned at `dot.rs:116` and a pair that overlaps at
`dot.rs:122`. Caller ownership of both windows is a precondition
`float.rs:309` states and no line enforces. A unit task reads four FP32 lanes
from the first 16 bytes of the source window, which
`rngd-nonlinear-probe.rs:509` packs, and writes four FP32 lanes to the first
16 bytes of the destination window, which `rngd-nonlinear-probe.rs:519` reads
and `float.rs:309` names. A commit task writes 16 bytes, from
`rngd-nonlinear-probe.rs:47`, which holds four FP32 words under the `raw-f32`
class and eight half words under both converting classes. An emitted unit task
occupies 2816 bytes, from `float.rs:8`.

<a id="section-3"></a>

## 3. Usage

### 3.1 One unit mode

A caller makes the multi-function or exponential unit evaluate one function of
four FP32 lanes in five steps:

1. Open a session against the chip with the pinned boot image and
   firmware, `rngd-nonlinear-probe.rs:101`.
2. Build the task with `float::nonlinear_task_4(source, destination,
   unit, mode, immediate)`, `float.rs:313`. It writes the cluster source
   word at `float.rs:333`, the operation word at `float.rs:342` and, on
   the multi-function unit, the immediate at `float.rs:344`. Every
   unit-mode launch of the run carries immediate 1,
   `rngd-nonlinear-probe.rs:50` and `rngd-nonlinear-probe.rs:552`.
3. Upload the 32-byte source packet holding four FP32 lanes to the
   source window, `rngd-nonlinear-probe.rs:506`.
4. Submit the task and wait for the controller to retire it,
   `rngd-nonlinear-probe.rs:465`.
5. Read 32 bytes from the destination window and take the four FP32
   lanes from its first 16 bytes, `rngd-nonlinear-probe.rs:515`.

The run drives the 24 special values of one mode as six launches of four lanes
each. `rngd-nonlinear-probe.rs:544` sweeps one mode,
`rngd-nonlinear-probe.rs:45` fixes four lanes, and
`rngd-nonlinear-probe.rs:546` cuts the 24 values into chunks of that width.
Special value index `i` therefore rides launch `i / 4` in lane `i % 4`.

### 3.2 One commit conversion

A caller makes the commit engine read one 32-byte source packet, eight FP32
elements, and publish a 16-byte output window in five steps:

1. Build a 32-byte tensor copy task, `rngd-nonlinear-probe.rs:586`.
2. Build the commit configuration with
   `activation::conversion_bf16_8_configuration(source, destination,
   conversion)`, `activation.rs:29`.
3. Copy that 352-byte configuration into the task at byte 1024,
   `rngd-nonlinear-probe.rs:604`.
4. Upload the source packet, `rngd-nonlinear-probe.rs:605`, clear the
   destination window with a zero packet,
   `rngd-nonlinear-probe.rs:606`, and submit the task with both
   uploads, `rngd-nonlinear-probe.rs:607`.
5. Read the 16-byte output window as four FP32 words under the
   `raw-f32` class and as eight BF16 half words under both converting
   classes. `rngd-nonlinear-probe.rs:613` picks between the two,
   `rngd-nonlinear-probe.rs:614` reads the words and
   `rngd-nonlinear-probe.rs:615` reads the half words.

The class fixes the lane count, so the `raw-f32` class drives the 24 special
values as six launches of four lanes and both converting classes drive them as
three launches of eight lanes. `rngd-nonlinear-probe.rs:47` fixes the output
window at 16 bytes, `rngd-nonlinear-probe.rs:582` divides that by the class
element width, and `rngd-nonlinear-probe.rs:584` cuts the 24 values into
chunks of the quotient.

### 3.3 One composed activation

A composed activation is a chain of cluster steps, each one a task of its own.
The caller fills all four lanes with the same value,
`rngd-nonlinear-probe.rs:920`, launches each step into a scratch window, and
feeds the word a step wrote to the step that follows,
`rngd-nonlinear-probe.rs:916`. The chains and their steps are:

| Chain | Steps | Sequence |
| --- | ---: | --- |
| `relu` | 1 | clip-maximum with 0 |
| `silu` | 2 | sigmoid, multiply by the source |
| `gelu` | 5 | scale, erf, add-one, multiply, halve |
| `mish` | 5 | exp, add-one, log, tanh, multiply |
| `softplus` | 3 | exp, add-one, log |
| `reciprocal` | 1 | divide one by the source |
| `rsqrt` | 2 | sqrt, divide one by the root |

`rngd-nonlinear-probe.rs:748` builds each chain, and
`rngd-nonlinear-probe.rs:671` encodes one step as a nonlinear task, a cluster
task with an immediate, or a cluster task whose second operand rides a window.

### 3.4 Recovery

A launch failure drops the session and reopens it, then continues with the
next chunk, so one held task costs one chunk of one mode.
`rngd-nonlinear-probe.rs:446` holds that path, `rngd-nonlinear-probe.rs:456`
takes the reopen, and `rngd-nonlinear-probe.rs:103` runs the reopen loop.
`rngd-nonlinear-probe.rs:42` fixes the attempt count at 40 and
`rngd-nonlinear-probe.rs:43` fixes the pause between attempts at 1500 ms. The
pinned run spends that path 0 times.

<a id="section-4"></a>

## 4. Special values

Every case meets these 24 source words. Each finite endpoint arrives with its
sign pair, so a sign-sensitive unit shows the difference.
`rngd-nonlinear-probe.rs:118` holds the list.

| Special value | Source word | Meaning |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | positive zero |
| `negative-zero` | `0x80000000` | negative zero |
| `smallest-subnormal` | `0x00000001` | smallest positive subnormal, 2^-149 |
| `negative-smallest-subnormal` | `0x80000001` | negated smallest subnormal |
| `largest-subnormal` | `0x007fffff` | largest subnormal, just below 2^-126 |
| `negative-largest-subnormal` | `0x807fffff` | negated largest subnormal |
| `smallest-normal` | `0x00800000` | smallest positive normal, 2^-126 |
| `negative-smallest-normal` | `0x80800000` | negated smallest normal |
| `bf16-smallest-subnormal` | `0x00010000` | smallest BF16 subnormal, 2^-133 |
| `negative-bf16-smallest-subnormal` | `0x80010000` | negated BF16 subnormal |
| `bf16-largest-finite` | `0x7f7f0000` | largest finite BF16 magnitude |
| `negative-bf16-largest-finite` | `0xff7f0000` | negated BF16 maximum |
| `largest-finite` | `0x7f7fffff` | largest finite FP32 magnitude |
| `negative-largest-finite` | `0xff7fffff` | negated FP32 maximum |
| `positive-infinity` | `0x7f800000` | positive infinity |
| `negative-infinity` | `0xff800000` | negative infinity |
| `quiet-nan` | `0x7fc00000` | canonical quiet NaN |
| `negative-quiet-nan` | `0xffc00000` | negated canonical quiet NaN |
| `signaling-nan` | `0x7f800001` | signaling NaN, payload 1 |
| `negative-signaling-nan` | `0xff800001` | negated signaling NaN, payload 1 |
| `one` | `0x3f800000` | unit anchor, 1 |
| `negative-one` | `0xbf800000` | negated unit anchor, -1 |
| `one-half` | `0x3f000000` | half-unit anchor, 0.5 |
| `negative-one-half` | `0xbf000000` | negated half-unit anchor, -0.5 |

<a id="section-5"></a>

## 5. Expected results

The run answers 295 cases over 24 special values each. A case's answer class
is the surface that answered joined to the function the run names for it, and
every case in one class answers word for word like every other case in that
class. The run holds 24 classes. Three of them, `fpu/passthrough`,
`exp/passthrough` and `commit/raw-f32`, answer the same 24 words as one
another, and the remaining 21 tables are distinct, so the 24 classes carry 22
distinct answer tables. Section 5.1 assigns every case to its class and cites
the line of the run file that carries it. Sections 5.2 through 5.5 give the
answer of each class, one row per special value. Every word in those tables is
the word the device wrote.

### 5.1 Case map

The 295 cases of the run, the class each one answers and the line of
`nonlinear.jsonl` that carries it.

| Case | Class | Run line |
| --- | --- | ---: |
| `fpu-mode-0` | `fpu/passthrough` | 1 |
| `fpu-mode-1` | `fpu/divide` | 2 |
| `fpu-mode-2` | `fpu/sqrt` | 3 |
| `fpu-mode-3` | `fpu/zero` | 4 |
| `fpu-mode-4` | `fpu/exp` | 5 |
| `fpu-mode-5` | `fpu/tanh` | 6 |
| `fpu-mode-6` | `fpu/sigmoid` | 7 |
| `fpu-mode-7` | `fpu/erf` | 8 |
| `fpu-mode-8` | `fpu/log` | 9 |
| `fpu-mode-9` | `fpu/sin` | 10 |
| `fpu-mode-10` | `fpu/cos` | 11 |
| `fpu-mode-11` | `fpu/zero` | 12 |
| `fpu-mode-12` | `fpu/zero` | 13 |
| `fpu-mode-13` | `fpu/zero` | 14 |
| `fpu-mode-14` | `fpu/zero` | 15 |
| `fpu-mode-15` | `fpu/zero` | 16 |
| `exp-mode-0` | `exp/passthrough` | 17 |
| `exp-mode-1` | `exp/exp` | 18 |
| `exp-mode-2` | `exp/negexp` | 19 |
| `exp-mode-3` | `exp/exp` | 20 |
| `exp-mode-4` | `exp/exp` | 21 |
| `exp-mode-5` | `exp/exp` | 22 |
| `exp-mode-6` | `exp/exp` | 23 |
| `exp-mode-7` | `exp/exp` | 24 |
| `exp-mode-8` | `exp/exp` | 25 |
| `exp-mode-9` | `exp/exp` | 26 |
| `exp-mode-10` | `exp/exp` | 27 |
| `exp-mode-11` | `exp/exp` | 28 |
| `exp-mode-12` | `exp/exp` | 29 |
| `exp-mode-13` | `exp/exp` | 30 |
| `exp-mode-14` | `exp/exp` | 31 |
| `exp-mode-15` | `exp/exp` | 32 |
| `commit-conversion-0` | `commit/raw-f32` | 33 |
| `commit-conversion-1` | `commit/bf16` | 34 |
| `commit-conversion-2` | `commit/relu-bf16` | 35 |
| `commit-conversion-3` | `commit/bf16` | 36 |
| `commit-conversion-4` | `commit/raw-f32` | 37 |
| `commit-conversion-5` | `commit/bf16` | 38 |
| `commit-conversion-6` | `commit/relu-bf16` | 39 |
| `commit-conversion-7` | `commit/bf16` | 40 |
| `commit-conversion-8` | `commit/raw-f32` | 41 |
| `commit-conversion-9` | `commit/bf16` | 42 |
| `commit-conversion-10` | `commit/relu-bf16` | 43 |
| `commit-conversion-11` | `commit/bf16` | 44 |
| `commit-conversion-12` | `commit/raw-f32` | 45 |
| `commit-conversion-13` | `commit/bf16` | 46 |
| `commit-conversion-14` | `commit/relu-bf16` | 47 |
| `commit-conversion-15` | `commit/bf16` | 48 |
| `commit-conversion-16` | `commit/raw-f32` | 49 |
| `commit-conversion-17` | `commit/bf16` | 50 |
| `commit-conversion-18` | `commit/relu-bf16` | 51 |
| `commit-conversion-19` | `commit/bf16` | 52 |
| `commit-conversion-20` | `commit/raw-f32` | 53 |
| `commit-conversion-21` | `commit/bf16` | 54 |
| `commit-conversion-22` | `commit/relu-bf16` | 55 |
| `commit-conversion-23` | `commit/bf16` | 56 |
| `commit-conversion-24` | `commit/raw-f32` | 57 |
| `commit-conversion-25` | `commit/bf16` | 58 |
| `commit-conversion-26` | `commit/relu-bf16` | 59 |
| `commit-conversion-27` | `commit/bf16` | 60 |
| `commit-conversion-28` | `commit/raw-f32` | 61 |
| `commit-conversion-29` | `commit/bf16` | 62 |
| `commit-conversion-30` | `commit/relu-bf16` | 63 |
| `commit-conversion-31` | `commit/bf16` | 64 |
| `commit-conversion-32` | `commit/raw-f32` | 65 |
| `commit-conversion-33` | `commit/bf16` | 66 |
| `commit-conversion-34` | `commit/relu-bf16` | 67 |
| `commit-conversion-35` | `commit/bf16` | 68 |
| `commit-conversion-36` | `commit/raw-f32` | 69 |
| `commit-conversion-37` | `commit/bf16` | 70 |
| `commit-conversion-38` | `commit/relu-bf16` | 71 |
| `commit-conversion-39` | `commit/bf16` | 72 |
| `commit-conversion-40` | `commit/raw-f32` | 73 |
| `commit-conversion-41` | `commit/bf16` | 74 |
| `commit-conversion-42` | `commit/relu-bf16` | 75 |
| `commit-conversion-43` | `commit/bf16` | 76 |
| `commit-conversion-44` | `commit/raw-f32` | 77 |
| `commit-conversion-45` | `commit/bf16` | 78 |
| `commit-conversion-46` | `commit/relu-bf16` | 79 |
| `commit-conversion-47` | `commit/bf16` | 80 |
| `commit-conversion-48` | `commit/raw-f32` | 81 |
| `commit-conversion-49` | `commit/bf16` | 82 |
| `commit-conversion-50` | `commit/relu-bf16` | 83 |
| `commit-conversion-51` | `commit/bf16` | 84 |
| `commit-conversion-52` | `commit/raw-f32` | 85 |
| `commit-conversion-53` | `commit/bf16` | 86 |
| `commit-conversion-54` | `commit/relu-bf16` | 87 |
| `commit-conversion-55` | `commit/bf16` | 88 |
| `commit-conversion-56` | `commit/raw-f32` | 89 |
| `commit-conversion-57` | `commit/bf16` | 90 |
| `commit-conversion-58` | `commit/relu-bf16` | 91 |
| `commit-conversion-59` | `commit/bf16` | 92 |
| `commit-conversion-60` | `commit/raw-f32` | 93 |
| `commit-conversion-61` | `commit/bf16` | 94 |
| `commit-conversion-62` | `commit/relu-bf16` | 95 |
| `commit-conversion-63` | `commit/bf16` | 96 |
| `commit-conversion-64` | `commit/raw-f32` | 97 |
| `commit-conversion-65` | `commit/bf16` | 98 |
| `commit-conversion-66` | `commit/relu-bf16` | 99 |
| `commit-conversion-67` | `commit/bf16` | 100 |
| `commit-conversion-68` | `commit/raw-f32` | 101 |
| `commit-conversion-69` | `commit/bf16` | 102 |
| `commit-conversion-70` | `commit/relu-bf16` | 103 |
| `commit-conversion-71` | `commit/bf16` | 104 |
| `commit-conversion-72` | `commit/raw-f32` | 105 |
| `commit-conversion-73` | `commit/bf16` | 106 |
| `commit-conversion-74` | `commit/relu-bf16` | 107 |
| `commit-conversion-75` | `commit/bf16` | 108 |
| `commit-conversion-76` | `commit/raw-f32` | 109 |
| `commit-conversion-77` | `commit/bf16` | 110 |
| `commit-conversion-78` | `commit/relu-bf16` | 111 |
| `commit-conversion-79` | `commit/bf16` | 112 |
| `commit-conversion-80` | `commit/raw-f32` | 113 |
| `commit-conversion-81` | `commit/bf16` | 114 |
| `commit-conversion-82` | `commit/relu-bf16` | 115 |
| `commit-conversion-83` | `commit/bf16` | 116 |
| `commit-conversion-84` | `commit/raw-f32` | 117 |
| `commit-conversion-85` | `commit/bf16` | 118 |
| `commit-conversion-86` | `commit/relu-bf16` | 119 |
| `commit-conversion-87` | `commit/bf16` | 120 |
| `commit-conversion-88` | `commit/raw-f32` | 121 |
| `commit-conversion-89` | `commit/bf16` | 122 |
| `commit-conversion-90` | `commit/relu-bf16` | 123 |
| `commit-conversion-91` | `commit/bf16` | 124 |
| `commit-conversion-92` | `commit/raw-f32` | 125 |
| `commit-conversion-93` | `commit/bf16` | 126 |
| `commit-conversion-94` | `commit/relu-bf16` | 127 |
| `commit-conversion-95` | `commit/bf16` | 128 |
| `commit-conversion-96` | `commit/raw-f32` | 129 |
| `commit-conversion-97` | `commit/bf16` | 130 |
| `commit-conversion-98` | `commit/relu-bf16` | 131 |
| `commit-conversion-99` | `commit/bf16` | 132 |
| `commit-conversion-100` | `commit/raw-f32` | 133 |
| `commit-conversion-101` | `commit/bf16` | 134 |
| `commit-conversion-102` | `commit/relu-bf16` | 135 |
| `commit-conversion-103` | `commit/bf16` | 136 |
| `commit-conversion-104` | `commit/raw-f32` | 137 |
| `commit-conversion-105` | `commit/bf16` | 138 |
| `commit-conversion-106` | `commit/relu-bf16` | 139 |
| `commit-conversion-107` | `commit/bf16` | 140 |
| `commit-conversion-108` | `commit/raw-f32` | 141 |
| `commit-conversion-109` | `commit/bf16` | 142 |
| `commit-conversion-110` | `commit/relu-bf16` | 143 |
| `commit-conversion-111` | `commit/bf16` | 144 |
| `commit-conversion-112` | `commit/raw-f32` | 145 |
| `commit-conversion-113` | `commit/bf16` | 146 |
| `commit-conversion-114` | `commit/relu-bf16` | 147 |
| `commit-conversion-115` | `commit/bf16` | 148 |
| `commit-conversion-116` | `commit/raw-f32` | 149 |
| `commit-conversion-117` | `commit/bf16` | 150 |
| `commit-conversion-118` | `commit/relu-bf16` | 151 |
| `commit-conversion-119` | `commit/bf16` | 152 |
| `commit-conversion-120` | `commit/raw-f32` | 153 |
| `commit-conversion-121` | `commit/bf16` | 154 |
| `commit-conversion-122` | `commit/relu-bf16` | 155 |
| `commit-conversion-123` | `commit/bf16` | 156 |
| `commit-conversion-124` | `commit/raw-f32` | 157 |
| `commit-conversion-125` | `commit/bf16` | 158 |
| `commit-conversion-126` | `commit/relu-bf16` | 159 |
| `commit-conversion-127` | `commit/bf16` | 160 |
| `commit-conversion-128` | `commit/raw-f32` | 161 |
| `commit-conversion-129` | `commit/bf16` | 162 |
| `commit-conversion-130` | `commit/relu-bf16` | 163 |
| `commit-conversion-131` | `commit/bf16` | 164 |
| `commit-conversion-132` | `commit/raw-f32` | 165 |
| `commit-conversion-133` | `commit/bf16` | 166 |
| `commit-conversion-134` | `commit/relu-bf16` | 167 |
| `commit-conversion-135` | `commit/bf16` | 168 |
| `commit-conversion-136` | `commit/raw-f32` | 169 |
| `commit-conversion-137` | `commit/bf16` | 170 |
| `commit-conversion-138` | `commit/relu-bf16` | 171 |
| `commit-conversion-139` | `commit/bf16` | 172 |
| `commit-conversion-140` | `commit/raw-f32` | 173 |
| `commit-conversion-141` | `commit/bf16` | 174 |
| `commit-conversion-142` | `commit/relu-bf16` | 175 |
| `commit-conversion-143` | `commit/bf16` | 176 |
| `commit-conversion-144` | `commit/raw-f32` | 177 |
| `commit-conversion-145` | `commit/bf16` | 178 |
| `commit-conversion-146` | `commit/relu-bf16` | 179 |
| `commit-conversion-147` | `commit/bf16` | 180 |
| `commit-conversion-148` | `commit/raw-f32` | 181 |
| `commit-conversion-149` | `commit/bf16` | 182 |
| `commit-conversion-150` | `commit/relu-bf16` | 183 |
| `commit-conversion-151` | `commit/bf16` | 184 |
| `commit-conversion-152` | `commit/raw-f32` | 185 |
| `commit-conversion-153` | `commit/bf16` | 186 |
| `commit-conversion-154` | `commit/relu-bf16` | 187 |
| `commit-conversion-155` | `commit/bf16` | 188 |
| `commit-conversion-156` | `commit/raw-f32` | 189 |
| `commit-conversion-157` | `commit/bf16` | 190 |
| `commit-conversion-158` | `commit/relu-bf16` | 191 |
| `commit-conversion-159` | `commit/bf16` | 192 |
| `commit-conversion-160` | `commit/raw-f32` | 193 |
| `commit-conversion-161` | `commit/bf16` | 194 |
| `commit-conversion-162` | `commit/relu-bf16` | 195 |
| `commit-conversion-163` | `commit/bf16` | 196 |
| `commit-conversion-164` | `commit/raw-f32` | 197 |
| `commit-conversion-165` | `commit/bf16` | 198 |
| `commit-conversion-166` | `commit/relu-bf16` | 199 |
| `commit-conversion-167` | `commit/bf16` | 200 |
| `commit-conversion-168` | `commit/raw-f32` | 201 |
| `commit-conversion-169` | `commit/bf16` | 202 |
| `commit-conversion-170` | `commit/relu-bf16` | 203 |
| `commit-conversion-171` | `commit/bf16` | 204 |
| `commit-conversion-172` | `commit/raw-f32` | 205 |
| `commit-conversion-173` | `commit/bf16` | 206 |
| `commit-conversion-174` | `commit/relu-bf16` | 207 |
| `commit-conversion-175` | `commit/bf16` | 208 |
| `commit-conversion-176` | `commit/raw-f32` | 209 |
| `commit-conversion-177` | `commit/bf16` | 210 |
| `commit-conversion-178` | `commit/relu-bf16` | 211 |
| `commit-conversion-179` | `commit/bf16` | 212 |
| `commit-conversion-180` | `commit/raw-f32` | 213 |
| `commit-conversion-181` | `commit/bf16` | 214 |
| `commit-conversion-182` | `commit/relu-bf16` | 215 |
| `commit-conversion-183` | `commit/bf16` | 216 |
| `commit-conversion-184` | `commit/raw-f32` | 217 |
| `commit-conversion-185` | `commit/bf16` | 218 |
| `commit-conversion-186` | `commit/relu-bf16` | 219 |
| `commit-conversion-187` | `commit/bf16` | 220 |
| `commit-conversion-188` | `commit/raw-f32` | 221 |
| `commit-conversion-189` | `commit/bf16` | 222 |
| `commit-conversion-190` | `commit/relu-bf16` | 223 |
| `commit-conversion-191` | `commit/bf16` | 224 |
| `commit-conversion-192` | `commit/raw-f32` | 225 |
| `commit-conversion-193` | `commit/bf16` | 226 |
| `commit-conversion-194` | `commit/relu-bf16` | 227 |
| `commit-conversion-195` | `commit/bf16` | 228 |
| `commit-conversion-196` | `commit/raw-f32` | 229 |
| `commit-conversion-197` | `commit/bf16` | 230 |
| `commit-conversion-198` | `commit/relu-bf16` | 231 |
| `commit-conversion-199` | `commit/bf16` | 232 |
| `commit-conversion-200` | `commit/raw-f32` | 233 |
| `commit-conversion-201` | `commit/bf16` | 234 |
| `commit-conversion-202` | `commit/relu-bf16` | 235 |
| `commit-conversion-203` | `commit/bf16` | 236 |
| `commit-conversion-204` | `commit/raw-f32` | 237 |
| `commit-conversion-205` | `commit/bf16` | 238 |
| `commit-conversion-206` | `commit/relu-bf16` | 239 |
| `commit-conversion-207` | `commit/bf16` | 240 |
| `commit-conversion-208` | `commit/raw-f32` | 241 |
| `commit-conversion-209` | `commit/bf16` | 242 |
| `commit-conversion-210` | `commit/relu-bf16` | 243 |
| `commit-conversion-211` | `commit/bf16` | 244 |
| `commit-conversion-212` | `commit/raw-f32` | 245 |
| `commit-conversion-213` | `commit/bf16` | 246 |
| `commit-conversion-214` | `commit/relu-bf16` | 247 |
| `commit-conversion-215` | `commit/bf16` | 248 |
| `commit-conversion-216` | `commit/raw-f32` | 249 |
| `commit-conversion-217` | `commit/bf16` | 250 |
| `commit-conversion-218` | `commit/relu-bf16` | 251 |
| `commit-conversion-219` | `commit/bf16` | 252 |
| `commit-conversion-220` | `commit/raw-f32` | 253 |
| `commit-conversion-221` | `commit/bf16` | 254 |
| `commit-conversion-222` | `commit/relu-bf16` | 255 |
| `commit-conversion-223` | `commit/bf16` | 256 |
| `commit-conversion-224` | `commit/raw-f32` | 257 |
| `commit-conversion-225` | `commit/bf16` | 258 |
| `commit-conversion-226` | `commit/relu-bf16` | 259 |
| `commit-conversion-227` | `commit/bf16` | 260 |
| `commit-conversion-228` | `commit/raw-f32` | 261 |
| `commit-conversion-229` | `commit/bf16` | 262 |
| `commit-conversion-230` | `commit/relu-bf16` | 263 |
| `commit-conversion-231` | `commit/bf16` | 264 |
| `commit-conversion-232` | `commit/raw-f32` | 265 |
| `commit-conversion-233` | `commit/bf16` | 266 |
| `commit-conversion-234` | `commit/relu-bf16` | 267 |
| `commit-conversion-235` | `commit/bf16` | 268 |
| `commit-conversion-236` | `commit/raw-f32` | 269 |
| `commit-conversion-237` | `commit/bf16` | 270 |
| `commit-conversion-238` | `commit/relu-bf16` | 271 |
| `commit-conversion-239` | `commit/bf16` | 272 |
| `commit-conversion-240` | `commit/raw-f32` | 273 |
| `commit-conversion-241` | `commit/bf16` | 274 |
| `commit-conversion-242` | `commit/relu-bf16` | 275 |
| `commit-conversion-243` | `commit/bf16` | 276 |
| `commit-conversion-244` | `commit/raw-f32` | 277 |
| `commit-conversion-245` | `commit/bf16` | 278 |
| `commit-conversion-246` | `commit/relu-bf16` | 279 |
| `commit-conversion-247` | `commit/bf16` | 280 |
| `commit-conversion-248` | `commit/raw-f32` | 281 |
| `commit-conversion-249` | `commit/bf16` | 282 |
| `commit-conversion-250` | `commit/relu-bf16` | 283 |
| `commit-conversion-251` | `commit/bf16` | 284 |
| `commit-conversion-252` | `commit/raw-f32` | 285 |
| `commit-conversion-253` | `commit/bf16` | 286 |
| `commit-conversion-254` | `commit/relu-bf16` | 287 |
| `commit-conversion-255` | `commit/bf16` | 288 |
| `composed-relu` | `composed/relu` | 289 |
| `composed-silu` | `composed/silu` | 290 |
| `composed-gelu` | `composed/gelu` | 291 |
| `composed-mish` | `composed/mish` | 292 |
| `composed-softplus` | `composed/softplus` | 293 |
| `composed-reciprocal` | `composed/reciprocal` | 294 |
| `composed-rsqrt` | `composed/rsqrt` | 295 |

### 5.2 Multi-function unit answers

The multi-function unit answers 11 classes over its 16 modes. Modes 0, 1, 2
and 4 through 10 carry a function of their own, and modes 3 and 11 through 15
share the constant-zero class. `activation.rs:335` through `activation.rs:345`
name each one.

#### Class `fpu/passthrough`

Multi-function pass-through. One case carries this class, `fpu-mode-0`. Every
case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x00000000` |
| `negative-zero` | `0x80000000` | `0x80000000` |
| `smallest-subnormal` | `0x00000001` | `0x00000001` |
| `negative-smallest-subnormal` | `0x80000001` | `0x80000001` |
| `largest-subnormal` | `0x007fffff` | `0x007fffff` |
| `negative-largest-subnormal` | `0x807fffff` | `0x807fffff` |
| `smallest-normal` | `0x00800000` | `0x00800000` |
| `negative-smallest-normal` | `0x80800000` | `0x80800000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x00010000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x80010000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7f7f0000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0xff7f0000` |
| `largest-finite` | `0x7f7fffff` | `0x7f7fffff` |
| `negative-largest-finite` | `0xff7fffff` | `0xff7fffff` |
| `positive-infinity` | `0x7f800000` | `0x7f800000` |
| `negative-infinity` | `0xff800000` | `0xff800000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0xffc00000` |
| `signaling-nan` | `0x7f800001` | `0x7f800001` |
| `negative-signaling-nan` | `0xff800001` | `0xff800001` |
| `one` | `0x3f800000` | `0x3f800000` |
| `negative-one` | `0xbf800000` | `0xbf800000` |
| `one-half` | `0x3f000000` | `0x3f000000` |
| `negative-one-half` | `0xbf000000` | `0xbf000000` |

#### Class `fpu/divide`

Multi-function divide by the unit immediate. One case carries this class,
`fpu-mode-1`. Every case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x00000000` |
| `negative-zero` | `0x80000000` | `0x80000000` |
| `smallest-subnormal` | `0x00000001` | `0x00000000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x80000000` |
| `largest-subnormal` | `0x007fffff` | `0x00000000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x80000000` |
| `smallest-normal` | `0x00800000` | `0x00800000` |
| `negative-smallest-normal` | `0x80800000` | `0x80800000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x00000000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x80000000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7f7f0000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0xff7f0000` |
| `largest-finite` | `0x7f7fffff` | `0x7f7fffff` |
| `negative-largest-finite` | `0xff7fffff` | `0xff7fffff` |
| `positive-infinity` | `0x7f800000` | `0x7f800000` |
| `negative-infinity` | `0xff800000` | `0xff800000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3f800000` |
| `negative-one` | `0xbf800000` | `0xbf800000` |
| `one-half` | `0x3f000000` | `0x3f000000` |
| `negative-one-half` | `0xbf000000` | `0xbf000000` |

#### Class `fpu/sqrt`

Multi-function square root. One case carries this class, `fpu-mode-2`. Every
case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x00000000` |
| `negative-zero` | `0x80000000` | `0x80000000` |
| `smallest-subnormal` | `0x00000001` | `0x00000000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x80000000` |
| `largest-subnormal` | `0x007fffff` | `0x00000000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x80000000` |
| `smallest-normal` | `0x00800000` | `0x20000000` |
| `negative-smallest-normal` | `0x80800000` | `0x7fc00000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x00000000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x80000000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x5f7f7fe0` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x7fc00000` |
| `largest-finite` | `0x7f7fffff` | `0x5f7fffff` |
| `negative-largest-finite` | `0xff7fffff` | `0x7fc00000` |
| `positive-infinity` | `0x7f800000` | `0x7f800000` |
| `negative-infinity` | `0xff800000` | `0x7fc00000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3f800000` |
| `negative-one` | `0xbf800000` | `0x7fc00000` |
| `one-half` | `0x3f000000` | `0x3f3504f3` |
| `negative-one-half` | `0xbf000000` | `0x7fc00000` |

#### Class `fpu/zero`

Multi-function constant zero. 6 cases carry this class: `fpu-mode-3`,
`fpu-mode-11`, `fpu-mode-12`, `fpu-mode-13`, `fpu-mode-14`, `fpu-mode-15`.
Every case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x00000000` |
| `negative-zero` | `0x80000000` | `0x00000000` |
| `smallest-subnormal` | `0x00000001` | `0x00000000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x00000000` |
| `largest-subnormal` | `0x007fffff` | `0x00000000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x00000000` |
| `smallest-normal` | `0x00800000` | `0x00000000` |
| `negative-smallest-normal` | `0x80800000` | `0x00000000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x00000000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x00000000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x00000000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x00000000` |
| `largest-finite` | `0x7f7fffff` | `0x00000000` |
| `negative-largest-finite` | `0xff7fffff` | `0x00000000` |
| `positive-infinity` | `0x7f800000` | `0x00000000` |
| `negative-infinity` | `0xff800000` | `0x00000000` |
| `quiet-nan` | `0x7fc00000` | `0x00000000` |
| `negative-quiet-nan` | `0xffc00000` | `0x00000000` |
| `signaling-nan` | `0x7f800001` | `0x00000000` |
| `negative-signaling-nan` | `0xff800001` | `0x00000000` |
| `one` | `0x3f800000` | `0x00000000` |
| `negative-one` | `0xbf800000` | `0x00000000` |
| `one-half` | `0x3f000000` | `0x00000000` |
| `negative-one-half` | `0xbf000000` | `0x00000000` |

#### Class `fpu/exp`

Multi-function exponential. One case carries this class, `fpu-mode-4`. Every
case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x3f800000` |
| `negative-zero` | `0x80000000` | `0x3f800000` |
| `smallest-subnormal` | `0x00000001` | `0x3f800000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x3f800000` |
| `largest-subnormal` | `0x007fffff` | `0x3f800000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x3f800000` |
| `smallest-normal` | `0x00800000` | `0x3f800000` |
| `negative-smallest-normal` | `0x80800000` | `0x3f800000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x3f800000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x3f800000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7f800000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x00000000` |
| `largest-finite` | `0x7f7fffff` | `0x7f800000` |
| `negative-largest-finite` | `0xff7fffff` | `0x00000000` |
| `positive-infinity` | `0x7f800000` | `0x7f800000` |
| `negative-infinity` | `0xff800000` | `0x00000000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x402df854` |
| `negative-one` | `0xbf800000` | `0x3ebc5ab1` |
| `one-half` | `0x3f000000` | `0x3fd3094c` |
| `negative-one-half` | `0xbf000000` | `0x3f1b4597` |

#### Class `fpu/tanh`

Multi-function hyperbolic tangent. One case carries this class, `fpu-mode-5`.
Every case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x00000000` |
| `negative-zero` | `0x80000000` | `0x80000000` |
| `smallest-subnormal` | `0x00000001` | `0x00000000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x80000000` |
| `largest-subnormal` | `0x007fffff` | `0x00000000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x80000000` |
| `smallest-normal` | `0x00800000` | `0x00800000` |
| `negative-smallest-normal` | `0x80800000` | `0x80800000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x00000000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x80000000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x3f800000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0xbf800000` |
| `largest-finite` | `0x7f7fffff` | `0x3f800000` |
| `negative-largest-finite` | `0xff7fffff` | `0xbf800000` |
| `positive-infinity` | `0x7f800000` | `0x3f800000` |
| `negative-infinity` | `0xff800000` | `0xbf800000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3f42f7d5` |
| `negative-one` | `0xbf800000` | `0xbf42f7d5` |
| `one-half` | `0x3f000000` | `0x3eec9a9e` |
| `negative-one-half` | `0xbf000000` | `0xbeec9a9e` |

#### Class `fpu/sigmoid`

Multi-function logistic sigmoid. One case carries this class, `fpu-mode-6`.
Every case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x3f000000` |
| `negative-zero` | `0x80000000` | `0x3f000000` |
| `smallest-subnormal` | `0x00000001` | `0x3f000000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x3f000000` |
| `largest-subnormal` | `0x007fffff` | `0x3f000000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x3f000000` |
| `smallest-normal` | `0x00800000` | `0x3f000000` |
| `negative-smallest-normal` | `0x80800000` | `0x3f000000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x3f000000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x3f000000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x3f800000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x00000000` |
| `largest-finite` | `0x7f7fffff` | `0x3f800000` |
| `negative-largest-finite` | `0xff7fffff` | `0x00000000` |
| `positive-infinity` | `0x7f800000` | `0x3f800000` |
| `negative-infinity` | `0xff800000` | `0x00000000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3f3b26a7` |
| `negative-one` | `0xbf800000` | `0x3e89b2b0` |
| `one-half` | `0x3f000000` | `0x3f1f597e` |
| `negative-one-half` | `0xbf000000` | `0x3ec14d02` |

#### Class `fpu/erf`

Multi-function error function. One case carries this class, `fpu-mode-7`.
Every case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x00000000` |
| `negative-zero` | `0x80000000` | `0x80000000` |
| `smallest-subnormal` | `0x00000001` | `0x00000000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x80000000` |
| `largest-subnormal` | `0x007fffff` | `0x00000000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x80000000` |
| `smallest-normal` | `0x00800000` | `0x00906eba` |
| `negative-smallest-normal` | `0x80800000` | `0x80906eba` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x00000000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x80000000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x3f800000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0xbf800000` |
| `largest-finite` | `0x7f7fffff` | `0x3f800000` |
| `negative-largest-finite` | `0xff7fffff` | `0xbf800000` |
| `positive-infinity` | `0x7f800000` | `0x3f800000` |
| `negative-infinity` | `0xff800000` | `0xbf800000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3f57bb3d` |
| `negative-one` | `0xbf800000` | `0xbf57bb3d` |
| `one-half` | `0x3f000000` | `0x3f053f7a` |
| `negative-one-half` | `0xbf000000` | `0xbf053f7a` |

#### Class `fpu/log`

Multi-function natural logarithm. One case carries this class, `fpu-mode-8`.
Every case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0xff800000` |
| `negative-zero` | `0x80000000` | `0xff800000` |
| `smallest-subnormal` | `0x00000001` | `0xff800000` |
| `negative-smallest-subnormal` | `0x80000001` | `0xff800000` |
| `largest-subnormal` | `0x007fffff` | `0xff800000` |
| `negative-largest-subnormal` | `0x807fffff` | `0xff800000` |
| `smallest-normal` | `0x00800000` | `0xc2aeac4f` |
| `negative-smallest-normal` | `0x80800000` | `0x7fc00000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0xff800000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0xff800000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x42b17016` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x7fc00000` |
| `largest-finite` | `0x7f7fffff` | `0x42b17217` |
| `negative-largest-finite` | `0xff7fffff` | `0x7fc00000` |
| `positive-infinity` | `0x7f800000` | `0x7f800000` |
| `negative-infinity` | `0xff800000` | `0x7fc00000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x00000000` |
| `negative-one` | `0xbf800000` | `0x7fc00000` |
| `one-half` | `0x3f000000` | `0xbf317217` |
| `negative-one-half` | `0xbf000000` | `0x7fc00000` |

#### Class `fpu/sin`

Multi-function sine. One case carries this class, `fpu-mode-9`. Every case of
the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x00000000` |
| `negative-zero` | `0x80000000` | `0x80000000` |
| `smallest-subnormal` | `0x00000001` | `0x00000000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x80000000` |
| `largest-subnormal` | `0x007fffff` | `0x00000000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x80000000` |
| `smallest-normal` | `0x00800000` | `0x00800000` |
| `negative-smallest-normal` | `0x80800000` | `0x80800000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x00000000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x80000000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7fc00000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x7fc00000` |
| `largest-finite` | `0x7f7fffff` | `0x7fc00000` |
| `negative-largest-finite` | `0xff7fffff` | `0x7fc00000` |
| `positive-infinity` | `0x7f800000` | `0x7fc00000` |
| `negative-infinity` | `0xff800000` | `0x7fc00000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3f576aa4` |
| `negative-one` | `0xbf800000` | `0xbf576aa4` |
| `one-half` | `0x3f000000` | `0x3ef57744` |
| `negative-one-half` | `0xbf000000` | `0xbef57744` |

#### Class `fpu/cos`

Multi-function cosine. One case carries this class, `fpu-mode-10`. Every case
of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x3f800000` |
| `negative-zero` | `0x80000000` | `0x3f800000` |
| `smallest-subnormal` | `0x00000001` | `0x3f800000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x3f800000` |
| `largest-subnormal` | `0x007fffff` | `0x3f800000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x3f800000` |
| `smallest-normal` | `0x00800000` | `0x3f800000` |
| `negative-smallest-normal` | `0x80800000` | `0x3f800000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x3f800000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x3f800000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7fc00000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x7fc00000` |
| `largest-finite` | `0x7f7fffff` | `0x7fc00000` |
| `negative-largest-finite` | `0xff7fffff` | `0x7fc00000` |
| `positive-infinity` | `0x7f800000` | `0x7fc00000` |
| `negative-infinity` | `0xff800000` | `0x7fc00000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3f0a5140` |
| `negative-one` | `0xbf800000` | `0x3f0a5140` |
| `one-half` | `0x3f000000` | `0x3f60a940` |
| `negative-one-half` | `0xbf000000` | `0x3f60a940` |

### 5.3 Exponential unit answers

The exponential unit answers 3 classes over its 16 modes. Mode 0 passes the
source through, mode 2 negates the source ahead of the exponential, and mode 1
together with every mode above 2 raises e to the source. `activation.rs:354`
through `activation.rs:356` name each one.

#### Class `exp/passthrough`

Exponential unit pass-through. One case carries this class, `exp-mode-0`.
Every case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x00000000` |
| `negative-zero` | `0x80000000` | `0x80000000` |
| `smallest-subnormal` | `0x00000001` | `0x00000001` |
| `negative-smallest-subnormal` | `0x80000001` | `0x80000001` |
| `largest-subnormal` | `0x007fffff` | `0x007fffff` |
| `negative-largest-subnormal` | `0x807fffff` | `0x807fffff` |
| `smallest-normal` | `0x00800000` | `0x00800000` |
| `negative-smallest-normal` | `0x80800000` | `0x80800000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x00010000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x80010000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7f7f0000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0xff7f0000` |
| `largest-finite` | `0x7f7fffff` | `0x7f7fffff` |
| `negative-largest-finite` | `0xff7fffff` | `0xff7fffff` |
| `positive-infinity` | `0x7f800000` | `0x7f800000` |
| `negative-infinity` | `0xff800000` | `0xff800000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0xffc00000` |
| `signaling-nan` | `0x7f800001` | `0x7f800001` |
| `negative-signaling-nan` | `0xff800001` | `0xff800001` |
| `one` | `0x3f800000` | `0x3f800000` |
| `negative-one` | `0xbf800000` | `0xbf800000` |
| `one-half` | `0x3f000000` | `0x3f000000` |
| `negative-one-half` | `0xbf000000` | `0xbf000000` |

#### Class `exp/exp`

Exponential unit exponential. 14 cases carry this class: `exp-mode-1`,
`exp-mode-3`, `exp-mode-4`, `exp-mode-5`, `exp-mode-6`, `exp-mode-7`,
`exp-mode-8`, `exp-mode-9`, `exp-mode-10`, `exp-mode-11`, `exp-mode-12`,
`exp-mode-13`, `exp-mode-14`, `exp-mode-15`. Every case of the class answers
these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x3f800000` |
| `negative-zero` | `0x80000000` | `0x3f800000` |
| `smallest-subnormal` | `0x00000001` | `0x3f800000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x3f800000` |
| `largest-subnormal` | `0x007fffff` | `0x3f800000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x3f800000` |
| `smallest-normal` | `0x00800000` | `0x3f800000` |
| `negative-smallest-normal` | `0x80800000` | `0x3f800000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x3f800000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x3f800000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7f800000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x00000000` |
| `largest-finite` | `0x7f7fffff` | `0x7f800000` |
| `negative-largest-finite` | `0xff7fffff` | `0x00000000` |
| `positive-infinity` | `0x7f800000` | `0x7f800000` |
| `negative-infinity` | `0xff800000` | `0x00000000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x402df854` |
| `negative-one` | `0xbf800000` | `0x3ebc5ab2` |
| `one-half` | `0x3f000000` | `0x3fd3094c` |
| `negative-one-half` | `0xbf000000` | `0x3f1b4598` |

#### Class `exp/negexp`

Exponential unit negated exponential. One case carries this class,
`exp-mode-2`. Every case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x3f800000` |
| `negative-zero` | `0x80000000` | `0x3f800000` |
| `smallest-subnormal` | `0x00000001` | `0x3f800000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x3f800000` |
| `largest-subnormal` | `0x007fffff` | `0x3f800000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x3f800000` |
| `smallest-normal` | `0x00800000` | `0x3f800000` |
| `negative-smallest-normal` | `0x80800000` | `0x3f800000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x3f800000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x3f800000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x00000000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x7f800000` |
| `largest-finite` | `0x7f7fffff` | `0x00000000` |
| `negative-largest-finite` | `0xff7fffff` | `0x7f800000` |
| `positive-infinity` | `0x7f800000` | `0x00000000` |
| `negative-infinity` | `0xff800000` | `0x7f800000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3ebc5ab2` |
| `negative-one` | `0xbf800000` | `0x402df854` |
| `one-half` | `0x3f000000` | `0x3f1b4598` |
| `negative-one-half` | `0xbf000000` | `0x3fd3094c` |

### 5.4 Commit conversion answers

The commit engine answers 3 classes over its 256 selector codes. The `raw-f32`
class publishes 32-bit words and both converting classes publish 16-bit half
words, which the device word column shows.

#### Class `commit/raw-f32`

Commit selector bits 00, unconverted FP32. The 64 selector codes whose low two
bits read 00 carry this class. Every case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x00000000` |
| `negative-zero` | `0x80000000` | `0x80000000` |
| `smallest-subnormal` | `0x00000001` | `0x00000001` |
| `negative-smallest-subnormal` | `0x80000001` | `0x80000001` |
| `largest-subnormal` | `0x007fffff` | `0x007fffff` |
| `negative-largest-subnormal` | `0x807fffff` | `0x807fffff` |
| `smallest-normal` | `0x00800000` | `0x00800000` |
| `negative-smallest-normal` | `0x80800000` | `0x80800000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x00010000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x80010000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7f7f0000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0xff7f0000` |
| `largest-finite` | `0x7f7fffff` | `0x7f7fffff` |
| `negative-largest-finite` | `0xff7fffff` | `0xff7fffff` |
| `positive-infinity` | `0x7f800000` | `0x7f800000` |
| `negative-infinity` | `0xff800000` | `0xff800000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0xffc00000` |
| `signaling-nan` | `0x7f800001` | `0x7f800001` |
| `negative-signaling-nan` | `0xff800001` | `0xff800001` |
| `one` | `0x3f800000` | `0x3f800000` |
| `negative-one` | `0xbf800000` | `0xbf800000` |
| `one-half` | `0x3f000000` | `0x3f000000` |
| `negative-one-half` | `0xbf000000` | `0xbf000000` |

#### Class `commit/bf16`

Commit selector bits 01 and 11, BF16. The 128 selector codes whose low two
bits read 01 or 11 carry this class. Every case of the class answers these
words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x0000` |
| `negative-zero` | `0x80000000` | `0x8000` |
| `smallest-subnormal` | `0x00000001` | `0x0000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x8000` |
| `largest-subnormal` | `0x007fffff` | `0x0000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x8000` |
| `smallest-normal` | `0x00800000` | `0x0080` |
| `negative-smallest-normal` | `0x80800000` | `0x8080` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x0000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x8000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7f7f` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0xff7f` |
| `largest-finite` | `0x7f7fffff` | `0x7f80` |
| `negative-largest-finite` | `0xff7fffff` | `0xff80` |
| `positive-infinity` | `0x7f800000` | `0x7f80` |
| `negative-infinity` | `0xff800000` | `0xff80` |
| `quiet-nan` | `0x7fc00000` | `0x7fc0` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc0` |
| `signaling-nan` | `0x7f800001` | `0x7fc0` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc0` |
| `one` | `0x3f800000` | `0x3f80` |
| `negative-one` | `0xbf800000` | `0xbf80` |
| `one-half` | `0x3f000000` | `0x3f00` |
| `negative-one-half` | `0xbf000000` | `0xbf00` |

#### Class `commit/relu-bf16`

Commit selector bits 10, rectified BF16. The 64 selector codes whose low two
bits read 10 carry this class. Every case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x0000` |
| `negative-zero` | `0x80000000` | `0x0000` |
| `smallest-subnormal` | `0x00000001` | `0x0000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x0000` |
| `largest-subnormal` | `0x007fffff` | `0x0000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x0000` |
| `smallest-normal` | `0x00800000` | `0x0080` |
| `negative-smallest-normal` | `0x80800000` | `0x0000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x0000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x0000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7f7f` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x0000` |
| `largest-finite` | `0x7f7fffff` | `0x7f80` |
| `negative-largest-finite` | `0xff7fffff` | `0x0000` |
| `positive-infinity` | `0x7f800000` | `0x7f80` |
| `negative-infinity` | `0xff800000` | `0x0000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc0` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc0` |
| `signaling-nan` | `0x7f800001` | `0x7fc0` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc0` |
| `one` | `0x3f800000` | `0x3f80` |
| `negative-one` | `0xbf800000` | `0x0000` |
| `one-half` | `0x3f000000` | `0x3f00` |
| `negative-one-half` | `0xbf000000` | `0x0000` |

### 5.5 Composed activation answers

Each composed activation answers one class. The device word is the word the
last step of the chain wrote, and every intermediate step carries its own word
in the run.

#### Class `composed/relu`

Composed ReLU. One case carries this class, `composed-relu`. Every case of the
class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x00000000` |
| `negative-zero` | `0x80000000` | `0x00000000` |
| `smallest-subnormal` | `0x00000001` | `0x00000000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x00000000` |
| `largest-subnormal` | `0x007fffff` | `0x00000000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x00000000` |
| `smallest-normal` | `0x00800000` | `0x00800000` |
| `negative-smallest-normal` | `0x80800000` | `0x00000000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x00000000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x00000000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7f7f0000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x00000000` |
| `largest-finite` | `0x7f7fffff` | `0x7f7fffff` |
| `negative-largest-finite` | `0xff7fffff` | `0x00000000` |
| `positive-infinity` | `0x7f800000` | `0x7f800000` |
| `negative-infinity` | `0xff800000` | `0x00000000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3f800000` |
| `negative-one` | `0xbf800000` | `0x00000000` |
| `one-half` | `0x3f000000` | `0x3f000000` |
| `negative-one-half` | `0xbf000000` | `0x00000000` |

#### Class `composed/silu`

Composed SiLU. One case carries this class, `composed-silu`. Every case of the
class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x00000000` |
| `negative-zero` | `0x80000000` | `0x80000000` |
| `smallest-subnormal` | `0x00000001` | `0x00000000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x80000000` |
| `largest-subnormal` | `0x007fffff` | `0x00000000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x80000000` |
| `smallest-normal` | `0x00800000` | `0x00000000` |
| `negative-smallest-normal` | `0x80800000` | `0x80000000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x00000000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x80000000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7f7f0000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x80000000` |
| `largest-finite` | `0x7f7fffff` | `0x7f7fffff` |
| `negative-largest-finite` | `0xff7fffff` | `0x80000000` |
| `positive-infinity` | `0x7f800000` | `0x7f800000` |
| `negative-infinity` | `0xff800000` | `0x7fc00000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3f3b26a7` |
| `negative-one` | `0xbf800000` | `0xbe89b2b0` |
| `one-half` | `0x3f000000` | `0x3e9f597e` |
| `negative-one-half` | `0xbf000000` | `0xbe414d02` |

#### Class `composed/gelu`

Composed GELU. One case carries this class, `composed-gelu`. Every case of the
class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x00000000` |
| `negative-zero` | `0x80000000` | `0x80000000` |
| `smallest-subnormal` | `0x00000001` | `0x00000000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x80000000` |
| `largest-subnormal` | `0x007fffff` | `0x00000000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x80000000` |
| `smallest-normal` | `0x00800000` | `0x00000000` |
| `negative-smallest-normal` | `0x80800000` | `0x80000000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x00000000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x80000000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7f800000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x80000000` |
| `largest-finite` | `0x7f7fffff` | `0x7f800000` |
| `negative-largest-finite` | `0xff7fffff` | `0x80000000` |
| `positive-infinity` | `0x7f800000` | `0x7f800000` |
| `negative-infinity` | `0xff800000` | `0x7fc00000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3f57625e` |
| `negative-one` | `0xbf800000` | `0xbe227688` |
| `one-half` | `0x3f000000` | `0x3eb103af` |
| `negative-one-half` | `0xbf000000` | `0xbe1df8a2` |

#### Class `composed/mish`

Composed Mish. One case carries this class, `composed-mish`. Every case of the
class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x00000000` |
| `negative-zero` | `0x80000000` | `0x80000000` |
| `smallest-subnormal` | `0x00000001` | `0x00000000` |
| `negative-smallest-subnormal` | `0x80000001` | `0x80000000` |
| `largest-subnormal` | `0x007fffff` | `0x00000000` |
| `negative-largest-subnormal` | `0x807fffff` | `0x80000000` |
| `smallest-normal` | `0x00800000` | `0x00000000` |
| `negative-smallest-normal` | `0x80800000` | `0x80000000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x00000000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x80000000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7f7f0000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x80000000` |
| `largest-finite` | `0x7f7fffff` | `0x7f7fffff` |
| `negative-largest-finite` | `0xff7fffff` | `0x80000000` |
| `positive-infinity` | `0x7f800000` | `0x7f800000` |
| `negative-infinity` | `0xff800000` | `0x7fc00000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3f5d7716` |
| `negative-one` | `0xbf800000` | `0xbe9b576d` |
| `one-half` | `0x3f000000` | `0x3ec02023` |
| `negative-one-half` | `0xbf000000` | `0xbe620aa8` |

#### Class `composed/softplus`

Composed softplus. One case carries this class, `composed-softplus`. Every
case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x3f317218` |
| `negative-zero` | `0x80000000` | `0x3f317218` |
| `smallest-subnormal` | `0x00000001` | `0x3f317218` |
| `negative-smallest-subnormal` | `0x80000001` | `0x3f317218` |
| `largest-subnormal` | `0x007fffff` | `0x3f317218` |
| `negative-largest-subnormal` | `0x807fffff` | `0x3f317218` |
| `smallest-normal` | `0x00800000` | `0x3f317218` |
| `negative-smallest-normal` | `0x80800000` | `0x3f317218` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x3f317218` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0x3f317218` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x7f800000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x00000000` |
| `largest-finite` | `0x7f7fffff` | `0x7f800000` |
| `negative-largest-finite` | `0xff7fffff` | `0x00000000` |
| `positive-infinity` | `0x7f800000` | `0x7f800000` |
| `negative-infinity` | `0xff800000` | `0x00000000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3fa818f5` |
| `negative-one` | `0xbf800000` | `0x3ea063d4` |
| `one-half` | `0x3f000000` | `0x3f795d1b` |
| `negative-one-half` | `0xbf000000` | `0x3ef2ba38` |

#### Class `composed/reciprocal`

Composed reciprocal. One case carries this class, `composed-reciprocal`. Every
case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x7f800000` |
| `negative-zero` | `0x80000000` | `0xff800000` |
| `smallest-subnormal` | `0x00000001` | `0x7f800000` |
| `negative-smallest-subnormal` | `0x80000001` | `0xff800000` |
| `largest-subnormal` | `0x007fffff` | `0x7f800000` |
| `negative-largest-subnormal` | `0x807fffff` | `0xff800000` |
| `smallest-normal` | `0x00800000` | `0x7e800000` |
| `negative-smallest-normal` | `0x80800000` | `0xfe800000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x7f800000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0xff800000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x00000000` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x80000000` |
| `largest-finite` | `0x7f7fffff` | `0x00000000` |
| `negative-largest-finite` | `0xff7fffff` | `0x80000000` |
| `positive-infinity` | `0x7f800000` | `0x00000000` |
| `negative-infinity` | `0xff800000` | `0x80000000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3f800000` |
| `negative-one` | `0xbf800000` | `0xbf800000` |
| `one-half` | `0x3f000000` | `0x40000000` |
| `negative-one-half` | `0xbf000000` | `0xc0000000` |

#### Class `composed/rsqrt`

Composed reciprocal square root. One case carries this class,
`composed-rsqrt`. Every case of the class answers these words.

| Special value | Source word | Device word |
| --- | --- | --- |
| `positive-zero` | `0x00000000` | `0x7f800000` |
| `negative-zero` | `0x80000000` | `0xff800000` |
| `smallest-subnormal` | `0x00000001` | `0x7f800000` |
| `negative-smallest-subnormal` | `0x80000001` | `0xff800000` |
| `largest-subnormal` | `0x007fffff` | `0x7f800000` |
| `negative-largest-subnormal` | `0x807fffff` | `0xff800000` |
| `smallest-normal` | `0x00800000` | `0x5f000000` |
| `negative-smallest-normal` | `0x80800000` | `0x7fc00000` |
| `bf16-smallest-subnormal` | `0x00010000` | `0x7f800000` |
| `negative-bf16-smallest-subnormal` | `0x80010000` | `0xff800000` |
| `bf16-largest-finite` | `0x7f7f0000` | `0x1f804030` |
| `negative-bf16-largest-finite` | `0xff7f0000` | `0x7fc00000` |
| `largest-finite` | `0x7f7fffff` | `0x1f800001` |
| `negative-largest-finite` | `0xff7fffff` | `0x7fc00000` |
| `positive-infinity` | `0x7f800000` | `0x00000000` |
| `negative-infinity` | `0xff800000` | `0x7fc00000` |
| `quiet-nan` | `0x7fc00000` | `0x7fc00000` |
| `negative-quiet-nan` | `0xffc00000` | `0x7fc00000` |
| `signaling-nan` | `0x7f800001` | `0x7fc00000` |
| `negative-signaling-nan` | `0xff800001` | `0x7fc00000` |
| `one` | `0x3f800000` | `0x3f800000` |
| `negative-one` | `0xbf800000` | `0x7fc00000` |
| `one-half` | `0x3f000000` | `0x3fb504f3` |
| `negative-one-half` | `0xbf000000` | `0x7fc00000` |

### 5.6 Rules the answers establish

The tables above establish these rules, each one holding across every class
that reaches it:

1. An evaluating mode flushes a subnormal source to zero of the same
   sign. The pass-through classes stand outside that pipeline and
   return the subnormal word untouched, and the constant-zero class
   answers positive zero for every source, NaN included.
2. An evaluating mode answers the canonical quiet NaN `0x7fc00000` for
   a NaN source of either sign and either payload, and for a domain
   rejection. `activation.rs:322` names that word.
3. A converting commit answers the BF16 quiet NaN `0x7fc0` for a NaN
   source of either sign and any payload, `activation.rs:326`.
4. The rectifying commit class maps every negative source and negative
   zero onto positive zero.
5. A result below the smallest normal commits as zero, and a result
   above the FP32 range commits as infinity: the exponential answers
   positive zero for both negated finite maxima and for negative
   infinity, and positive infinity for both finite maxima and for
   positive infinity.
6. The natural logarithm answers negative infinity for a zero source of
   either sign, which carries every flushed subnormal with it, and the
   canonical quiet NaN for every negative source.
7. The square root answers negative zero for negative zero and for
   every negative subnormal, which flushes to negative zero ahead of
   it, and the canonical quiet NaN for every other negative source.

### 5.7 The rounding window

The unit sweeps record 768 observations. 750 of them carry the correctly
rounded FP32 word and 18 of them carry the neighbour one unit in the last
place below it in magnitude. No observation lands above the correctly rounded
word, which fixes the window on the toward-zero side alone.
`activation.rs:159` holds that window as `Agreement::UlpTowardZero`, and
`activation.rs:185` subtracts one from the magnitude alone, so the window
accepts no word above the correctly rounded one. The deviating observations
are:

| Case | Special value | Correctly rounded | Device word |
| --- | --- | --- | --- |
| `fpu-mode-4` | `negative-one` | `0x3ebc5ab2` | `0x3ebc5ab1` |
| `fpu-mode-4` | `negative-one-half` | `0x3f1b4598` | `0x3f1b4597` |
| `fpu-mode-5` | `one` | `0x3f42f7d6` | `0x3f42f7d5` |
| `fpu-mode-5` | `negative-one` | `0xbf42f7d6` | `0xbf42f7d5` |
| `fpu-mode-5` | `one-half` | `0x3eec9a9f` | `0x3eec9a9e` |
| `fpu-mode-5` | `negative-one-half` | `0xbeec9a9f` | `0xbeec9a9e` |
| `fpu-mode-6` | `one` | `0x3f3b26a8` | `0x3f3b26a7` |
| `fpu-mode-6` | `negative-one` | `0x3e89b2b1` | `0x3e89b2b0` |
| `fpu-mode-6` | `one-half` | `0x3f1f597f` | `0x3f1f597e` |
| `fpu-mode-6` | `negative-one-half` | `0x3ec14d03` | `0x3ec14d02` |
| `fpu-mode-7` | `smallest-normal` | `0x00906ebb` | `0x00906eba` |
| `fpu-mode-7` | `negative-smallest-normal` | `0x80906ebb` | `0x80906eba` |
| `fpu-mode-7` | `one-half` | `0x3f053f7b` | `0x3f053f7a` |
| `fpu-mode-7` | `negative-one-half` | `0xbf053f7b` | `0xbf053f7a` |
| `fpu-mode-8` | `smallest-normal` | `0xc2aeac50` | `0xc2aeac4f` |
| `fpu-mode-8` | `bf16-largest-finite` | `0x42b17017` | `0x42b17016` |
| `fpu-mode-8` | `largest-finite` | `0x42b17218` | `0x42b17217` |
| `fpu-mode-8` | `one-half` | `0xbf317218` | `0xbf317217` |

The commit sweeps record 6144 observations and 6144 of them carry the exact
word, so the commit conversion is exact over the whole selector byte. The
composed chains record 456 device steps, 432 of them exact and 24 of them one
unit in the last place toward zero. Every one of the 24 lands on a
transcendental step: 4 on the SiLU sigmoid, 4 on the GELU error function, 12
on the Mish hyperbolic tangent, 2 on the Mish logarithm and 2 on the softplus
logarithm. The ReLU, reciprocal and reciprocal square root chains carry no
deviation, and no algebraic step of any chain carries one.

### 5.8 The trigonometric reduction limit

`activation.rs:316` names the reduction limit 16777216, which is 2^24. The run
drives the sine and cosine modes with four finite magnitudes above that limit
and with both infinities, and each answers the canonical quiet NaN
`0x7fc00000`. It drives them with every magnitude inside the limit the
special-value list holds, and each answers a word whose magnitude stands at or
below one. The run establishes the answer on both sides of the limit and does
not drive the limit itself:

| Source | Magnitude | `fpu-mode-9` | `fpu-mode-10` |
| --- | --- | --- | --- |
| `one` | inside | `0x3f576aa4` | `0x3f0a5140` |
| `one-half` | inside | `0x3ef57744` | `0x3f60a940` |
| `smallest-normal` | inside | `0x00800000` | `0x3f800000` |
| `bf16-largest-finite` | above | `0x7fc00000` | `0x7fc00000` |
| `largest-finite` | above | `0x7fc00000` | `0x7fc00000` |
| `positive-infinity` | infinite | `0x7fc00000` | `0x7fc00000` |

<a id="section-6"></a>

## 6. Worked examples

Each example names the exact bytes the caller uploads, the exact word the
device wrote and the line of `nonlinear.jsonl` that carries it. Every word
below is read from that run.

### 6.1 Sine above the reduction limit

The caller builds `float::nonlinear_task_4` with the multi-function unit, mode
9 and immediate 1, so the operation word reads `0xf0000109`, which the run's
`fpu-mode-9` row carries as `operation_word` at unit offset `0x130`. The
cluster source word reads `0x00200060`, route 2 at bit 20 and cluster input
code 6 at shift 4. Launch 3 of the six uploads carries these 32 bytes to the
source window:

```
ff ff 7f 7f ff ff 7f ff 00 00 80 7f 00 00 80 ff
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

The first 16 bytes of the destination window hold four FP32 words, and lane 0
carries the answer for `largest-finite`, source `0x7f7fffff`. The device wrote
`0x7fc00000`, the canonical quiet NaN, because the magnitude 3.4028235e38
stands above the reduction limit 2^24.

| Case | Special value | Source word | Device word | Run line |
| --- | --- | --- | --- | ---: |
| `fpu-mode-9` | `largest-finite` | `0x7f7fffff` | `0x7fc00000` | 10 |

### 6.2 Natural logarithm of positive zero

The same builder with mode 8 gives the operation word `0xf0000108`, which the
run's `fpu-mode-8` row carries as `operation_word`. Launch 0 carries these 32
bytes:

```
00 00 00 00 00 00 00 80 01 00 00 00 01 00 00 80
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

Lane 0 answers for `positive-zero`, source `0x00000000`, and the device wrote
`0xff800000`, negative infinity. Lanes 2 and 3 of the same launch carry the
smallest subnormal and its negation, and both answer negative infinity as
well, because the pipeline flushes a subnormal source to zero of the same sign
ahead of the logarithm.

| Case | Special value | Source word | Device word | Run line |
| --- | --- | --- | --- | ---: |
| `fpu-mode-8` | `positive-zero` | `0x00000000` | `0xff800000` | 9 |

### 6.3 Negated exponential of positive infinity

The caller selects the exponential unit, mode 2, so the task writes the
operation word `0xf0000102` at arithmetic offset `0x148` and leaves the
immediate slot clear. The run's `exp-mode-2` row carries both as
`operation_word` and `unit_offset`, and the cluster source word reads
`0x00300600`, route 3 at bit 20 and cluster input code 6 at shift 8. Launch 3
carries these 32 bytes:

```
ff ff 7f 7f ff ff 7f ff 00 00 80 7f 00 00 80 ff
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

Lane 2 answers for `positive-infinity`, source `0x7f800000`, and the device
wrote `0x00000000`, positive zero: the unit negates the source ahead of the
exponential, and the result underflows the FP32 range. Lane 3 of the same
launch carries negative infinity and answers `0x7f800000`.

| Case | Special value | Source word | Device word | Run line |
| --- | --- | --- | --- | ---: |
| `exp-mode-2` | `positive-infinity` | `0x7f800000` | `0x00000000` | 19 |

### 6.4 Rectified BF16 commit of negative one

The caller writes selector code 2 into the commit configuration byte at
`config[0x100]`, so the low two bits read 10 and the engine rectifies ahead of
BF16 rounding. The class publishes two bytes per element, so the 16-byte
output window holds eight half words and the 24 special values ride three
launches. Launch 2 carries these 32 bytes to the source window:

```
00 00 c0 7f 00 00 c0 ff 01 00 80 7f 01 00 80 ff
00 00 80 3f 00 00 80 bf 00 00 00 3f 00 00 00 bf
```

The eight lanes fill the whole 32-byte packet, sixteen bytes to a line, and
the probe clears the destination window with a zero packet in the same launch.
Half word 5 answers for `negative-one`, source `0xbf800000`, and the device
wrote `0x0000`: the rectifier maps the negative source onto positive zero.
Half word 4 of the same launch carries `one` and answers `0x3f80`.

| Case | Special value | Source word | Device word | Run line |
| --- | --- | --- | --- | ---: |
| `commit-conversion-2` | `negative-one` | `0xbf800000` | `0x0000` | 35 |

### 6.5 Composed SiLU at the unit anchor

The chain fills all four lanes with the same source word, so the scalar
right-hand operand of the second step carries the intermediate that belongs to
that value. The upload is:

```
00 00 80 3f 00 00 80 3f 00 00 80 3f 00 00 80 3f
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

The two steps answer in turn:

| Step | Source word | Second operand | Device word |
| --- | --- | --- | --- |
| sigmoid | `0x3f800000` | `0x3f800000` | `0x3f3b26a7` |
| multiply | `0x3f800000` | `0x3f3b26a7` | `0x3f3b26a7` |

The sigmoid step answers `0x3f3b26a7`, one unit in the last place below the
correctly rounded `0x3f3b26a8`. The multiply step takes that device word as
its operand and answers `0x3f3b26a7` exactly, because the source is one. The
chain therefore answers `0x3f3b26a7` for the unit anchor.

| Case | Special value | Source word | Device word | Run line |
| --- | --- | --- | --- | ---: |
| `composed-silu` | `one` | `0x3f800000` | `0x3f3b26a7` | 290 |

### 6.6 Composed reciprocal square root at the finite maximum

The chain takes the square root on the multi-function unit and then divides
one by that root, with the root riding a window as the second operand. The
upload is:

```
ff ff 7f 7f ff ff 7f 7f ff ff 7f 7f ff ff 7f 7f
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
```

| Step | Source word | Second operand | Device word |
| --- | --- | --- | --- |
| sqrt | `0x7f7fffff` | `0x7f7fffff` | `0x5f7fffff` |
| divide | `0x3f800000` | `0x5f7fffff` | `0x1f800001` |

Both steps are exact. The chain answers `0x1f800001` for the largest finite
FP32 magnitude.

| Case | Special value | Source word | Device word | Run line |
| --- | --- | --- | --- | ---: |
| `composed-rsqrt` | `largest-finite` | `0x7f7fffff` | `0x1f800001` | 295 |

<a id="section-7"></a>

## 7. Evidence

| Item | Value |
| --- | --- |
| Run file | `nonlinear.jsonl` |
| Run lines | 296 |
| Cases | 295 |
| Special values per case | 24 |
| Session reopens | 0 |
| Failures | 0 |
| Verifier | `hack/polytime/furiosa-npu/verify-rngd-nonlinear.py` |
| Evidence | `tests/reference/rngd-nonlinear.json` |
| Driver | `examples/rngd-nonlinear-probe.rs` |
| Implementation | `src/arch/furiosa/rngd/float.rs` |
| Implementation | `src/arch/furiosa/rngd/activation.rs` |

The run digest is

`0dff57d75e794543be92eda8ff182c776d23208de81349a15af6eebaeb99f9e5`

The line numbers section 5.1 and section 6 cite are the line numbers of
`nonlinear.jsonl`, and they follow the case order the verifier pins in
`required_cases`: the 16 multi-function modes, the 16 exponential modes, the
256 selector codes and the 7 composed chains, in that order. A case at
position `n` of that list is line `n + 1` of the run.
