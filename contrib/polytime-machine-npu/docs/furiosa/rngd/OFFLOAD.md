# Offloading one matrix product to RNGD

One PolyASM bytecode runs on many devices. A guest names the function it wants
offloaded and the target it wants it on; the host verifies that claim for
itself and JITs the function only when its own proof stands. This document
specifies that path for the RNGD contraction: the hint, the proof, the
placement rule, the opcode pattern the selector reads, the task the pattern
lowers to with every descriptor field, the register and window bindings, and
the command lines that run it.

## 1. The hint

A guest marks the function and the target it asks for. The marker is a
value-level wrapper: it takes the function item itself, so a function
pointer — which has lost body identity — cannot be marked, and it answers
that same callable back, so the request is written into the expression that
names the body and cannot be left behind pointing at a body that moved.

```rust
use polyasm::property::{Accelerator, arch, offload};

/// A function satisfying `Always<Accelerator, arch::Npu>`.
pub async fn project_for_npu(input: &[f32; 16], weights: &Weights<'_, BFloat16>)
    -> [f32; 8] { … }

let project_for_npu = offload::<Accelerator, arch::Npu, _>(project_for_npu);
let outputs = project_for_npu(input, weights).await;
```

The marker's shape is `contrib/polyasm/src/property/function.rs:70-81`:
named `__polyasm_compiler_offload`, `#[doc(hidden)]`, `#[inline(never)]`,
the diagnostic item `polyasm_offload` declared only under
`#[cfg_attr(target_abi = "polyasm", …)]`, a body that answers its argument,
and the proof carried by the bound `F: Always<P, Arch>`. `require_always`
at :6-19 carries the same bound as a statement of its own, with an empty
body and no answer.

`contrib/polyasm/src/property.rs:99-111` generates the architecture rows.
**There are thirteen of them** — `Aarch64`, `Cxl`, `Dpu`, `Ebpf`, `Fpga`,
`Gpu`, `Host`, `Npu`, `Polyasm`, `Riscv64`, `Wasm32`, `X86_64`, `Xdp` — and
`polyasm_for_each_fpga_board!` generates three board rows beside them.
`arch::Npu` stands at :106. The compiler fork carries the same thirteen in
each of the three places that name an architecture: the symbol list at
`rustc_span/src/symbol.rs:1602-1614`, the `Architecture` enum at
`rustc_trait_selection/src/traits/select/polyasm.rs:71-86`, and the
diagnostic-item table at :4563-4575. `Architecture::Dpu | Gpu | Npu` is one
arm of `accepts()` at :4599, and it admits `ACCELERATOR`, `STATIC_CLOCK`,
`STATIC_MEMORY` and `STATIC_MEMORY_UPPER`.

**The hint is a request and never a permission**, and it is a request the
image does not yet carry. The call is proved where the source stands and
lowers to nothing: the compiler records the named body as an offload root,
the Cranelift linker keeps that root alive
(`rustc_codegen_cranelift/src/driver/polyasm/object/link.rs:170`), and no
architecture and no property byte is written onto any record. The field a
request travels in is `Demands::requested`, which
`contrib/polytime-core/src/placement.rs:140-171` describes as zero trust:
whoever produced the image wrote those bits and whoever holds the file may
rewrite them. A policy reads them to decide which machines are worth
weighing and never to decide that a machine accepts the record.
`Demands::met_by` does not read the field at all, which is the enforcement
rather than the convention. The one writer of that byte in this tree is
`contrib/polyasm/examples/offload-request.rs`, run over a finished
container by hand, so a host reading a container a build produced finds
`Attributes::NONE` there. Section 9 states that as open.

## 2. The host's proof

Two walks in this tree grant `Attributes::STATIC_MEMORY`, and
`Demands::met_by` reads one bit without asking which of them wrote it. This
section states what each one checks and what its grant is worth.

**The walk this lane is placed on is `machine::proves`.** It reads a record's
own steps and checks the rules `lower` itself reads, so a record it grants is
a record `lower` writes a task for. A record reaches the lane by one of two
paths and each carries its own rule set: the contraction path of section 2.1
and the scalar layer path of section 2.2. Both are complete before a byte is
emitted, and each refusal is a value naming what it saw.

**The other walk is `polytime_core::prover::ContractionProver`.**
`ContractionProver::census` grants the bit on `ContractionProver::lowers`,
which is four readings taken in the order this lane takes them.

1. The vocabulary. Every step is held against the five rows
   `polytime_core::prover::SPELLED` names — `XLoad32LeO32`, `XStore32LeO32`,
   `Xmul32S32`, `Xadd32U32` and `Ret` — which is the list `scalar` at
   `machine.rs:261-286` answers a selection for and `selected` at
   `machine.rs:288-290` turns into a refusal for every other row. A record
   carrying one step outside it answers `Lowering::Unspelled`.
2. The addresses. Every base stood before the record was entered, no memory
   step reads a register written only below it, every address through one
   base lands on an element boundary of that base's window, the addresses
   through one base lie inside one window, no register is both a base and an
   index, a base a counted run reaches through carries no other access, the
   record returns, and no step follows that return. The window is
   `prover::window_reach()` at
   `contrib/polytime-core/src/prover.rs:1131-1133`, which is
   `TENSOR_BYTES - ELEMENT_BYTES`, the same 28 bytes `machine.rs:1599` holds
   a lane to. A record that passes all of it answers `Addressing::Fixed`,
   and a record that fails one is named by the rule it failed.
3. The layers. `Layers` in `prover.rs` is `Layering` at `machine.rs:1242`
   transplanted, and it reads every rule that lives inside one layer and
   between the three windows: the arithmetic one layer folds over its eight
   lanes, the order a multiply and an add stand in, the element a store
   carries, the path a record's layers take through the bound input, scratch
   and output windows, and the distances two windows the record fixes lie
   apart. A record breaking one answers `Lowering::Layered` carrying the
   rule.
4. The lane count. The lane ties the layer walk counted are read as
   `tied / 8` layers and `tied % 8` lanes, which are the second and third
   conjuncts of the `!self.returned || self.lane != 0 || self.layers == 0`
   that `Layering::complete` reads at `machine.rs:1554`; the first of the
   three is the return that reading 2 already holds. A record that left its
   last layer open, or closed none, answers `Lowering::Open`.
   `prover::tests::a_layer_left_open_earns_nothing` measures one, and it
   answers `Lowering::Open(7)`.

A record all four reach the end of earns `Attributes::STATIC_MEMORY` and a
record that stops on any of them earns `Attributes::NONE`.

Carrying the opcode multiset `prover::CONTRACTION` names earns nothing.
`ContractionProver::identifies` answers whether a record is that multiset and
`ContractionProver::IDENTIFIED` names what reading the source is worth;
neither reaches a verdict a machine is chosen on. No record of any container
this tree builds is that multiset:
`contrib/polytime-core/tests/adv_container_grants.rs` counts
`identified_as_the_census` as 0 over 22 containers and 66,692 records. The
census body holds `Xconst32`, which `prover::SPELLED` does not name, so the
host's own census fixture stops at the first reading.

The rules that live inside one layer are read by both walks. `Layering` was
transplanted into `prover.rs` as `Layers`, so the two bodies that once stood
on one side of the bit stand on neither.
`prover::tests::every_shape_the_address_walk_grants_is_refused_by_its_own_rule`
measures nine shapes whose addresses all answer `Addressing::Fixed`, and each
is named by the layer rule it breaks:

| shape | steps | `lowers` |
| --- | --- | --- |
| `C1-copy-one-layer` | 17 | `Layered(Copied(R3))` |
| `C2-copy-four-layers` | 65 | `Layered(Copied(R3))` |
| `C3-one-lane-scaled-apart` | 33 | `Layered(Mismatched(R3))` |
| `C4-added-twice` | 33 | `Layered(Added(R3))` |
| `C5-summed-before-it-multiplies` | 33 | `Layered(Ordered(R3))` |
| `C9-scratch-is-the-input` | 65 | `Layered(Windows)` |
| `CA-scratch-is-the-output` | 65 | `Layered(Windows)` |
| `O3-store-into-the-load` | 33 | `Layered(Windows)` |
| `CB-arithmetic-over-no-element` | 33 | `Layered(Unloaded(R20))` |

`ContractionProver::census` answers `Attributes(0x0)` for all nine.

`C5-summed-before-it-multiplies` is the layer whose add stands above its
multiply, which the lane refuses as `tensor multiplication must precede
addition` at `machine.rs:1403`, and `O3-store-into-the-load` is the layer
whose stores land on the window its loads read, which the lane refuses as
`tensor layer does not follow the bound input/scratch/output path` at
`machine.rs:1584`. The harness carries the first of those as
`O2-add-then-multiply` and measures
`host=Attributes(0x0) machine=Attributes(0x0) addressing=Fixed steps=33
agree-refuse`.

`the_lane_reads_rules_inside_a_layer_the_host_walk_does_not` in
`contrib/polytime-machine-npu/tests/offload_agreement.rs` was written against
the gap and is red because the gap closed: it fails at
`offload_agreement.rs:1671` with `the host walk states nothing about the rule
O2-add-then-multiply breaks, so it grants it`. That file is not this
document's to change and section 9 names the test as the one thing left to
retire.

The walk holds no machine, so the three windows it reads are the numbers
`NpuMachine::new` admits rather than the bases one machine bound, and what it
answers is a property of the record's own steps. Section 2.3 states what the
two walks answer over every body this tree makes, and what each grant is
worth.

### 2.1 The contraction path

`machine::contraction` reads the run, and five things must hold.

1. **The steps are a matrix product.** `machine::contraction` walks the run
   and accepts it only when the run retires whole rows of one product: row `r`
   is the sum of `columns` products, product `k` multiplying weight element
   `r * columns + k` by input element `k`, and row `r` lands four bytes past
   row `r - 1`. Section 4 states the pattern.
2. **The run does not write its own operands.** A run that stores through the
   register holding the input base or the weight base is refused, because the
   bytes the product reads are then bytes the pattern cannot vouch for.
3. **The shape is the geometry the task is verified for.** `dot::task` is
   verified for eight rows of sixteen BF16 elements. A pattern proving any
   other shape is refused by the shape it proved, and no task is written.
4. **Every address resolves to exactly a bound window.** The pattern names
   three registers; the lowering resolves each against the record's staged
   address arguments and requires the input to be the bound input window, the
   weights to be the bound weight window, and the output to be the bound
   output window. Nothing else is accepted, and a record with no weight window
   bound is refused before any address is read.
5. **Every extent stays inside the window it resolves to and clear of the
   others.** The lowering multiplies the shape the walk proved by the element
   width the walk followed: `columns` input elements, `rows * columns` weight
   elements and `rows` output elements, four guest bytes each. An extent that
   leaves its own window is refused in bytes — `the contraction reads its
   input over [0x0, 0x80) and that leaves the bound input window [0x0,
   0x40)` — and an extent that reaches into another bound window is refused
   the same way, by the window it collided with. Section 6 gives the widths.

Only when all five stand does `lower_contraction` call `dot::task` and write
the image. The refusals are values, not panics, and each one names what it
saw: the shape it proved, or the address it resolved beside the window it was
held to.

The guest's decoded-f32 contraction and the device's BF16 contraction are one
computation because the checkpoint holds BF16 and `Weights::decode_range`
widens each element to f32 without rounding. The host places the same elements
into the packed block through `dot::pack_weights`, which moves raw BF16 bits
unchanged.

The input carries that correspondence too, and this is the whole of it. The
guest's input vector holds sixteen f32 elements four bytes apart, which is
`machine::CONTRACTION_INPUT_BYTES` and sixty-four guest bytes; the device
window the fetch descriptor moves holds the same sixteen elements as BF16 two
bytes apart, which is `machine::TENSOR_BYTES` and thirty-two device bytes.
The element the guest reads at `input + 4k` and the element the device
contracts at column `k` are one number, because `dot::configuration` is
verified for finite, exactly represented fixtures and such a value widens from
BF16 to f32 and narrows back unchanged. The two windows differ by the element
width and by nothing else.

### 2.2 The scalar layer path

A record that closes complete tensor layers reaches the lane through
`machine::layered`, which reads the record through `Layering` — the one rule
set `lower` itself reads while it writes the task. Every rule is about where
the record's own steps address, and every one is settled by the record alone:
no binding of the three guest windows and no staging of the register file
moves the answer, because a distance between two addresses taken through one
register is the difference of the two displacements whatever the register
holds. `Relation` keeps every such distance for a whole record, and a record
stating one distance twice over to two numbers is refused.

A window holds `machine::TENSOR_BYTES`, which is eight lanes of four bytes.
Five rules hold.

1. **The loads of one layer are consecutive elements of one window.** Each
   store ties the register its element was loaded through to the window its
   layer reads, at the lane the store fills, so a layer whose loads skip a
   lane or read one twice fixes two distances between one pair of addresses
   and is refused: `tensor input lanes are not contiguous or have a stale
   dependency`.
2. **The stores of one layer are consecutive elements of one window.** The
   same statement on the store side, tying the store's base register to the
   window the layer writes: `tensor lane outputs are not contiguous`.
3. **Every load lands inside the eight lanes of its layer's window.** A load
   whose offset from the window its layer reads is negative, past the eighth
   lane, or off an element boundary is refused by `tensor load is outside the
   current layer input window`; two loads the record roots at one address are
   held to each other the same way, by the element residue they share and by
   the span between them.
4. **No lane depends on a stale write.** A step whose destination is a
   register some load or store addresses through is refused before the
   record's first step is read: `tensor data overwrites an address argument`.
   The address registers of the whole record are collected in a pass of their
   own, so a register a later step addresses through is protected from a
   write above it.
5. **Two windows the record fixes lie a distance apart a binding offers.**
   `NpuMachine::new` admits only pairwise distinct, `TENSOR_BYTES` aligned
   guest bases inside the guest address space, so two bound windows lie a
   nonzero multiple of `TENSOR_BYTES` apart, at most the `WINDOW_REACH` that
   `machine.rs` computes from those two admissions. A record whose own
   displacements force any other distance names a binding that does not exist
   and is refused by `tensor record holds two bound windows a distance apart
   no binding offers`.

`Layering::complete` reads the four rules that wait for the whole record: the
window a layer stores into is the bound scratch window for every layer but
the last and the bound output window for the last, the three bound windows
are pairwise distinct and reachable from each other, every load lies inside
the lanes of the window its layer reads, and the loads rooted at one address
are held against each other. A record that opened a layer it never filled,
closed no layer, or never returned is refused there too.

### 2.3 What a grant is worth

`contrib/polytime-machine-npu/tests/offload_agreement.rs` asks both walks
about one record, through the `Guard::proven` pair a placement reads them
through, and requires the two to agree. It is run over the census body, the
seven shapes that carry that body's opcode multiset and move memory
differently, bodies written against section 2.2's rules, bodies written to
break one of those rules each, and every record of every container named in
`POLYTIME_OFFLOAD_AGREEMENT_IMAGES`.

The census body is expanded from `polytime_core::prover::CONTRACTION` by the
two rules `polytime_core::prover::fixture` expands it by. The slot a row
writes holds one register and every other slot holds a register no row
writes, which is `contrib/polytime-core/src/prover/fixture.rs:84-122`. The
return is moved to the end, which is
`contrib/polytime-core/src/prover/fixture.rs:304-323`, and the reason that
fixture states at `contrib/polytime-core/src/prover/fixture.rs:296-299` is
that the address walk refuses a record carrying a step after its return. The
table spells `XBor32`, `XStore64LeO32`, `Xadd64U32`, `Xshr32UU6`, `Xsub32`
and `Xsub32U8` below `Opcode::Ret`, so an expansion in the table's own order
carries six steps after its return and earns `Addressing::Trailing` whatever
its addresses are. The harness carries that expansion beside the census body
as `T0-census-in-table-order`, so the reading states the table order's answer
instead of inheriting it.

Over the twenty-one records the harness writes, the reading is every line it
counts:

| axis | records |
| --- | --- |
| records asked | 21 |
| written here | 21 |
| read out of a container | 0 |
| agree | 21 |
| both grant | 4 |
| both refuse | 17 |
| host grants, `machine::proves` refuses | 0 |
| `machine::proves` grants, host refuses | 0 |
| `ContractionProver::addressing` answers `Fixed` | 7 |
| of those, this machine refuses | 3 |
| `met_by(NPU)` on the host's verdict | 4 |
| of those, this machine refuses | 0 |
| `met_by(NPU)` on this lane's verdict | 4 |
| `FirstFit` places on a demanding lane | 4 |
| of those, this machine refuses | 0 |

Pointing `POLYTIME_OFFLOAD_AGREEMENT_IMAGES` at a directory adds every record
of every `.poly` container under it that links. That directory is a scratch
tree and its contents are not a fixture, so what reproduces is the shape of
the answer and not a record count: one reading over
`/mnt/build/polytime-npu-work` found 1,335 containers, read 128 of them, and
asked about 395,847 records, of which 395,826 came out of a container. It
answered the same three lines — `agree` equals `records asked` at 395,847,
`host grants, machine refuses` is zero, and `machine grants, host refuses` is
zero. `host address walk answers Fixed` is 26,018 there and the lane refuses
26,014 of them, so the four records either walk grants are the four written
here and **no record of any container reaches this lane**. That reading takes
59 seconds.

Read that as five statements.

- **The seven shapes earn the bit from neither walk.** Each of them carries
  the census body's opcode multiset and moves memory differently, and each is
  refused at the first of the four readings, on `Xconst32`. The address walk
  underneath still separates them: `S2-displacement-scattered` answers
  `Misaligned(R17)`, `S3-displacement-outside` answers `Scattered(R17)`,
  `S4-base-index-swapped` and `S7-everything-at-once` answer `Roles(R17)`,
  `S5-a-second-address-through-the-run` answers `Running(R16)` and
  `S6-two-steps-swapped` answers `Trailing`. `S1-renamed-file` answers
  `Fixed`, which is what the census body answers: renaming every register to
  another register no row writes leaves the multiset of opcodes and the
  relation between writes and bases alone, so no sound walk tells the two
  apart, and it stands there as the one shape that separates nothing.
- **The census body itself earns nothing.** `F0-fixture-census` is the body
  `polytime_core::prover::fixture` spells. Its addresses answer
  `Addressing::Fixed`, this machine spells 144 of its 521 steps, and both
  walks refuse it, because the 377 steps this machine has no selection for
  are 377 steps `prover::SPELLED` does not name either.
- **The four records both walks grant are the four affine-layer bodies.**
  `L1`, `L2`, `L4` and `L16-affine-layers` close one, two, four and sixteen
  complete eight-lane layers in 33, 65, 129 and 513 steps. Every step is
  spelled, the addresses answer `Fixed`, both verdicts reach
  `Capabilities::NPU`, and `FirstFit` places all four on `Machine(0)`.
- **Every body written to break a rule is refused by both.**
  `X1-load-outside-the-window` and `X2-store-outside-the-window` answer
  `Scattered`, `X3-data-in-the-address-register` answers `Written`,
  `X5-no-return` and `X7-empty-record` answer `Unreturned`,
  `X6-step-after-the-return` answers `Trailing`, and `X4-layer-left-open`
  answers `Fixed` and is refused on the fourth reading, which is the lane
  count `Layering::complete` states. None of the seven reaches the lane on
  either verdict.
- **A grant by `machine::proves` says this machine lowers the record whole.**
  Every step is one of the five rows the selector spells, the record closes
  complete eight-lane layers, it returns, and the arithmetic and the windows
  inside each layer are what `Layering` reads. The host reads all four, so
  the two walks answer one question. What separates them is the binding and
  not a rule: the lane holds a record to the three windows `NpuMachine::new`
  admits, and the host holds it to `OUTPUT_WINDOW`, `SCRATCH_WINDOW` and
  `WINDOW_REACH` written in `prover.rs` as the numbers that admission
  allows, because a walk in `polytime-core` is handed no machine. Over the
  395,847 records section 2.3 measures, the two disagree about none.

## 3. The placement rule

`contrib/polytime-core/src/placement.rs` carries the vocabulary:
`Demands { record, needs, widest_access, steps, requested, proven }`,
`Placed { Interpreted, Machine(usize) }`, `Asked { program, record, demands,
offers, from }` and `trait Placement { name, machine_for }`.

**The one rule.** `proven` for this lane is `Attributes::STATIC_MEMORY`, and
the walk whose statement of it is about this lane is the lane's own selection
walk: one pass over a record, read twice. `machine::coverage` reads the count
a policy weighs and `machine::proves` reads the attribute the demand is met
by, and both come out of `machine::walked`, so a record proven here is exactly
a record whose `spelled` count is its whole `steps` count and whose emits are
one lowering `lower` writes. A record one step short of that is proven of
nothing and never reaches the machine, and it is refused, step by step, by the
opcode the selector cannot spell. The count and the verdict cannot disagree
because they are one walk.

**A bit, not a name.** `Demands::met_by` reads `proven` as a set of bits and
never asks which walk filled it, so a build that assembles some other plugin
granting `Attributes::STATIC_MEMORY` places on that plugin's rules and not on
these. Section 2.3 measures the one other walk in this tree that grants the
bit, and over the 395,847 records it asks about the two answer alike on every
one.

From that rule the rest follows:

- A policy may weigh `requested` when it chooses **which** machines to ask.
  What it reads there is the property and never the architecture:
  `Accelerator::REQUEST` is `Attributes::ACCELERATOR`, and `arch::Npu` and
  `arch::Gpu` arrive as that one bit. A container a build produced carries
  `Attributes::NONE`, which section 9 states as open.
- A policy decides that this machine takes the record from `proven` alone.
  `Demands::met_by` reads `proven` and never `requested`.
- `machine::TensorProver` is that walk assembled as a
  `polytime_core::plugin::Plugin`. It names `Role::Bounds`, which
  `Capabilities::NPU.requires` names, so a build that offers this lane without
  assembling the walk is refused by the plugin's name rather than placing
  nothing and saying why nowhere.
- What `proves` grounds `Attributes::STATIC_MEMORY` on is the record's own
  steps. Inside a proved contraction every base the pattern accepts is the
  value a register held at entry and every element index is folded out of
  immediates, because `Walk` ends the run at every other shape of address. On
  the scalar path the walk keeps two register masks and answers nothing when
  a step writes a register another step addresses through, which is the rule
  `lower` enforces before it emits a layer.
- What the walk does not state is the binding. The three guest windows are the
  machine's own state and not a fact about the record, so `lower_contraction`
  holds every proved extent to them and refuses by naming the window.
- `NpuMachine::capabilities` states what the lowering reads. The instruction
  set is `Instructions::FOLD_IMMEDIATE` beside `Instructions::FLOATING`,
  because the contraction pattern reads `FConst32`, `Fload32LeO32`, `Fmul32`,
  `Fadd32` and `Fstore32LeO32`: a machine answering less than that is never
  handed the contraction it exists to lower. The register banks say the same
  thing, a floating file of thirty-two registers and no packed file. The
  widest access is **four bytes**, because every guest access the emitted task
  carries out is thirty-two bits wide.
- `polytime_core::prover::ContractionProver` grants the same bit on the four
  readings of section 2 and not on this machine's ability to lower.
  `ContractionProver::identifies` answers whether a record is the multiset
  `prover::CONTRACTION` names, and that reading licenses no attribute: this
  machine spells 144 of the dumped projection's 521 steps, and the remaining
  377 are branches, calls, traps and the sixty-four-bit rows that
  `emit_label`, `emit_call_foreign`, `emit_trap` and `machine::unsupported`
  each refuse by name, which are 377 steps `prover::SPELLED` does not name
  either, so the host stops at the first reading too. The multiset itself
  reaches no container: `identified_as_the_census` is 0 over the 22
  containers and 66,692 records
  `contrib/polytime-core/tests/adv_container_grants.rs` reads. What the bit
  carries is now the same on both sides, including the rules inside a layer,
  which is what section 2.3 measures over 395,847 records with zero
  disagreement.
- The linear window `NpuMachine::capabilities` answers is the length of the
  guest memory the machine holds and nothing wider, because a check reads it
  to decide that an access below it needs no bound test. A machine built by
  `NpuMachine::new` holds none and answers zero, which leaves every access
  tested. `NpuMachine::with_memory` is where guest memory arrives; it refuses
  any bound window those bytes do not cover, the input at
  `machine::CONTRACTION_INPUT_BYTES`, the output at
  `machine::CONTRACTION_OUTPUT_BYTES`, the scratch at `machine::TENSOR_BYTES`
  and the weight block at `dot::PACKED_WEIGHT_BYTES`, so every window the
  machine holds sits inside the number it answers.

## 4. The opcode pattern

The selector reads one lane of the contraction as a dataflow shape, not as a
fixed step order, so the interleaving a compiled nest emits does not change
the answer. One lane is:

| step | what it does | what the walk reads out of it |
| --- | --- | --- |
| `Xconst32 k` / `Xadd32U8 k, +n` / `Xbor32S8 k, \|n` | the element index | `Index(k)` |
| `XLoad32LeX32 v, weights, k, scale 2, disp 4·d` | the weight element's bits | `Weight { weights, k + d }` |
| `BitcastFloatFromInt32 f, v` | the weight element | `Weight { weights, element }` |
| `Xshl32U6 o, k, by 2` | scales the index by the element width | `Offset(k)` |
| `Xadd32 a, input, o` | the input element's address | `Element { input, k }` |
| `Fload32LeO32 i, a, 0` | the input element, four bytes wide | `Input { input, k }` |
| `Fmul32 p, f, i` | one product | `Product { weights, input, element, k }` |
| `Fadd32 s, s, p` | the accumulation | `Sum { weights, input, first, count + 1 }` |

The accumulator starts at a proved zero, which `FConst32 s, 0` writes, and a
row retires at `Fstore32LeO32 s, output, 4·r`.

The shift is `ELEMENT_SHIFT` and the load is `ELEMENT_BYTES` wide, the two
constants `machine.rs` keeps to itself, so one guest element of either vector
is four bytes. The walk keeps the element index `k` out of those steps and
never a byte extent; the lowering multiplies the index back out into the
extents condition 5 holds, so the widths in section 6 are the pattern's own
arithmetic and not a second statement of it.

Beside those, the walk follows `Xmov`, which copies a register's role and
touches no guest byte. Those thirteen rows are the whole of the pattern's
alphabet, and the walk ends at the first step outside it.

**The walk follows no guest access the task does not carry out.** A task this
machine emits performs exactly one guest write, the output vector
`lower_contraction` names, and reads exactly the weight block and the input
vector. The walk once followed `XStore32LeO32`/`XLoad32LeO32` and
`Fstore64LeO32`/`Fload64LeO32` into sixty-four frame slots, which meant a
guest store it recorded there left no trace in the image: splicing
`Fstore64LeO32` and its reload in front of the verified projection wrote the
same 3584 bytes, and the guest's eight-byte store vanished. Those four arms
are gone. Every store but the retiring one and every load the task does not
make now ends the run, and the scalar selector refuses the step by its own
name.

**A step outside a proved run is refused by its own name.** The scalar
selector spells exactly five rows — `XLoad32LeO32`, `XStore32LeO32`,
`Xmul32S32`, `Xadd32U32`, `Ret` — and every other step is answered with
`RNGD tensor selection does not support <Opcode>`. Those words are written in
one place, `machine::unsupported`, and both the step selector and the close of
an unproved run read them from there. Widening the selector to accept an
opcode it cannot lower is the defect the zero-trust placement design exists to
prevent, and nothing in this path accepts a step on the strength of its
spelling.

Both directions of the machine prove the same pattern. `Machine::region` is
handed a whole record and walks it; `Emitter::open`/`emit`/`close` is handed
one step at a time and walks it as the steps arrive. A step only the pattern
reads is held while the run may still prove a contraction, and `close` refuses
it with the selector's own words when the run proves none.

## 5. The RNGD task, field by field

A proved contraction lowers to `dot::task(input, weights, output)`: 3584 bytes
holding 640 bytes of ARM control words, four tensor DMA descriptors, one main
map and reserved-word fill, in the order the table below gives. The image
loads at a 256-byte aligned device address and needs exclusive PE0, TUC
registers 0 through 19, and local SRAM `[0, 64)` and `[0x1000, 0x1020)` on
every active slice. Status is 0 success, 1 busy, 2 bounded timeout, 3
unsuitable stack.

| range | bytes | contents |
| --- | --- | --- |
| `0x000`–`0x280` | 640 | ARM control words |
| `0x280`–`0x400` | 384 | `0xd503201f` reserved-word fill |
| `0x400`–`0x500` | 256 | fetch descriptor: input into local SRAM |
| `0x500`–`0x600` | 256 | retire descriptor: local SRAM into output |
| `0x600`–`0xb28` | 1320 | main map |
| `0xb28`–`0xc00` | 216 | `0xd503201f` reserved-word fill |
| `0xc00`–`0xd00` | 256 | readback descriptor: output into local SRAM |
| `0xd00`–`0xe00` | 256 | weight descriptor: weight block into local SRAM |

### Descriptor fields

Every descriptor is one `tuc::TensorDma`, encoded by `tuc.rs:146-166`:

| offset | width | field |
| --- | --- | --- |
| `+0x00` | 8 | metadata, zero for a direct descriptor |
| `+0x08` | 8 | indirect access, zero for a direct descriptor |
| `+0x10` | 8 | source address |
| `+0x18` | 8 | destination address |
| `+0x20` | 8 × 2 | source limits |
| `+0x30` | 8 × 4 | source strides |
| `+0x50` | 8 × 2 | destination limits |
| `+0x60` | 8 × 4 | destination strides |
| `+0x80` | 128 | indirect indices, zero for a direct descriptor |

The four descriptors of one task, for bound windows `input`, `weights` and
`output`:

| descriptor | source | destination | source limits | source strides | destination limits | destination strides |
| --- | --- | --- | --- | --- | --- | --- |
| fetch `0x400` | `input` | `0x10000000` | `1,64,1,1,1,1,1,1` | `32,0,…` | `1,64,1,1,1,1,1,1` | `32,0x400000,0,…` |
| retire `0x500` | `0x10001000` | `output` | `1,1,1,1,1,1,1,1` | `32,0,…` | `1,1,1,1,1,1,1,1` | `32,0,…` |
| readback `0xc00` | `output` | `0x10001000` | `1,64,1,1,1,1,1,1` | `32,0,…` | `1,64,1,1,1,1,1,1` | `32,0x400000,0,…` |
| weights `0xd00` | `weights` | `0x10000020` | `1,64,1,1,1,1,1,1` | `32,32,0,…` | `1,64,1,1,1,1,1,1` | `32,0x400000,0,…` |

`input`, `weights` and `output` name the device addresses of the bound
windows and never their guest addresses. One run of 32 bytes is what the
fetch descriptor moves — a first limit of 1 at a stride of 32 — which is the
BF16 side of the input row in section 6, sixteen elements two bytes apart.

The second limit of 64 with a destination stride of `0x400000` is the
broadcast across the sixty-four slices. The weight descriptor is the one that
also advances its source by 32 bytes per slice, because each slice holds its
own 32-byte block of the packed image.

### Main map fields

The main map sits at `0x600` and is `dot::configuration(0, 0x1000)`, so its
local SRAM source is 0 and its local SRAM destination is `0x1000`. Offsets
below are from `0x600`.

| offset | value | field |
| --- | --- | --- |
| `+0x0e` | `0` | fetch type conversion; the low nibble carries the contraction mode |
| `+0x1c` | `32` | fetch window bytes |
| `+0x20` | `1` | fetch count |
| `+0x30` | `32` | fetch stride |
| `+0x54` | `8` | output lanes, which is the row count |
| `+0x80` | `9` | operation |
| `+0x90`…`+0x98` | `2,1,8,1,1,1,0,3` | descriptor program; `+0x97` is the DPE feed data type |
| `+0xa0`…`+0xb0` | eight halfwords of `1` | per-dimension counts |
| `+0xb0` | `16` | contracted elements, which is the column count |
| `+0xe0` | `0x10010001` | accumulator columns; a zero here stalls `WAIT_TU` |
| `+0xe8`…`+0xf0` | `0,4,4,8,0,0,0,0` | lane offsets; `+0xea` is the DPE MAC tree type |
| `+0xf0`…`+0xf4` | `3,4,0,0` | retire; `+0xf0` is the DPE register type |
| `+0x164` | `63` | active slice mask |
| `+0x1c8` | `0x50000` | TUC base |
| `+0x230`… | `vector::arithmetic_defaults()` | rounding and special-value defaults |

### One concrete image

`dot::task(0xc010300000, 0xc010600000, 0xc010400000)` — input at
`0xc010300000`, weights at `0xc010600000`, output at `0xc010400000` — writes
3584 bytes whose first eight control words are `d2a1800a f940114b f940154c
eb0c017f 54001301 d114c3ff 910003e3 d358fc64`, whose reserved-word fill begins
at `0x280`, and whose descriptors carry exactly the addresses above.

## 6. Register and window bindings

The record stages its address arguments in the integer file before it is
lowered, and the machine reads them there. `Bindings` names the input, the
output and the scratch window, and `NpuMachine::with_weights` names the
fourth.

**A contraction's input window is sixty-four guest bytes, not thirty-two.**
The pattern proves that width and takes it from nowhere else: the shift
scales the element index by four, the load reads four bytes, and one row
contracts sixteen of them, which is what `machine::CONTRACTION_INPUT_BYTES`
multiplies out. Thirty-two is the other side of the same vector, where the
elements are BF16 — the width `dot::configuration` fetches and the width
`machine::TENSOR_BYTES` names — and thirty-two is also the eight-lane layer
the scalar path writes, which is why the two numbers sit side by side here
and nowhere else.

| window | element | stride | elements | guest bytes | device bytes | bound by |
| --- | --- | --- | --- | --- | --- | --- |
| input | FP32 in guest memory, BF16 on the device | 4 guest bytes, 2 device bytes | 16 | 64 | 32 | `Bindings::input` |
| output | FP32 on both sides | 4 bytes | 8 | 32 | 32 | `Bindings::output` |
| scratch | the integer pipeline's 32-bit lanes | 4 bytes | 8 | 32 | 32 | `Bindings::scratch` |
| weights | FP32 in guest memory, BF16 on the device | 4 guest bytes, one 32-byte slice block a device row | 8 rows of 16 | 2048 bound, 512 read | 2048 | `NpuMachine::with_weights` |

The guest bytes of the input are `machine::CONTRACTION_INPUT_BYTES` and the
guest bytes of the output are `machine::CONTRACTION_OUTPUT_BYTES`, and a
contraction reads and writes every one of them. The weight window is bound at
`dot::PACKED_WEIGHT_BYTES`, which is the block the fourth descriptor fetches,
and the pattern reads 128 elements — 512 guest bytes — from its base;
condition 5 of section 2 holds those 512 bytes inside the 2048 the binding
names. The scratch window is bound and a contraction never touches it, so it
stands there to be stayed out of.

Every window is 32-byte aligned and non-wrapping, and no two share a guest or
a device address. A caller that lends guest memory lends enough for the last
byte of every bound window, which `NpuMachine::with_memory` reads over each
one as it arrives. The registers the pattern names carry the guest addresses:

| register | holds | held to |
| --- | --- | --- |
| the pattern's `input` register | the input vector's guest address | `Bindings::input.guest` |
| the pattern's `weights` register | the weight block's guest address | the weight window's `guest` |
| the pattern's `output` register | the output vector's guest address, displaced by the first row's store | `Bindings::output.guest` |

The device addresses never reach the guest. They are what the task's
descriptors carry, and they come from the bindings alone.

## 7. Command lines

Build `wasm-direct` with the machine target and lower one PolyASM container
to a directly encoded RNGD task image:

```
cargo build --offline -p wasm-direct --no-default-features \
  --features machine-targets,dylib-polytime
./target/debug/wasm-direct build --machine rngd \
  --machine-output /mnt/build/polytime-npu-work/project.rngd \
  --machine-register r0=0 --machine-register r1=64 --machine-register r2=128 \
  --machine-npu-guest-input 0 \
  --machine-npu-guest-output 64 \
  --machine-npu-guest-scratch 96 \
  --machine-npu-guest-weights 128 \
  --machine-npu-device-input 0x00c010300000 \
  --machine-npu-device-output 0x00c010400000 \
  --machine-npu-device-scratch 0x00c010500000 \
  --machine-npu-device-weights 0x00c010600000 \
  target/polyasm32-unknown-unknown/debug/project.poly
```

`project.poly` names a compiled PolyASM container with an entry that the RNGD
machine selector accepts. The command writes `project.rngd` through
`machine::Selection::build`; `--machine-output` belongs to `build`.
Those are the addresses `wasm-direct` binds when the flags are left off: the
input at guest 0 over sixty-four bytes, the output at 64, the scratch at 96
and the packed weight block at 128 over two kilobytes. A layout that puts one
window inside another is refused by condition 5 of section 2 before a byte is
written.

Run the container through a reserved RNGD session in a Linux guest that
exposes the RNGD management and PE device nodes, overlaying the input vector
and the packed weight block into guest memory and saving the device readback:

```
wasm-direct run --machine rngd \
  --machine-npu-chip 0 \
  --machine-npu-bootloader /mnt/build/rngd/bootloader.bin \
  --machine-npu-firmware /mnt/build/rngd/firmware.bin \
  --machine-npu-timeout-s 10 \
  --machine-register r0=0 --machine-register r1=64 --machine-register r2=128 \
  --machine-npu-guest-weights 128 \
  --machine-npu-device-weights 0x00c010600000 \
  --machine-memory /mnt/build/polytime-npu-work/project.in \
  --machine-memory-output /mnt/build/polytime-npu-work/project.out \
  target/polyasm32-unknown-unknown/debug/project.poly
```

The execution path is `run --machine rngd` → `npu::Options::bound` →
`Session::open`. It requires an RNGD function presented to the guest, the
vendor driver nodes `/dev/rngd/npu0dmar`, `npu0ch0`, `npu0mgmt`, `npu0pe0`
and `npu0ch4`, an idle chip in `rngd_mgmt`, and bootloader and firmware files
whose hashes match `runtime::BOOTLOADER_SHA256` and
`runtime::FIRMWARE_SHA256`. The current x86_64 QEMU test guest presents no
RNGD function or RNGD device model, so this execution precondition remains
open in that VM. The separate `Session::open_virt` path performs PCI binding,
bridge identity, link and channel quiescence; it currently answers at
`virt::StageBootloader` while bootloader staging and the remaining direct PCI
bring-up contracts are established.

Serve the guest over HTTP, watching a directory for compiled artifacts:

```
wasm-direct gateway \
  --addr 127.0.0.1:9000 \
  --backlog 128 \
  --watcher-dir target/polyasm32-unknown-unknown/debug
```

The gateway loads each artifact it finds and routes by the `#[offload(route =
…, method = …, protocol = "L7/http")]` the guest declares. `gateway` has no
`--machine` option; RNGD placement inside the served record requires the
Polytime runtime to instantiate the RNGD machine and bind a device session.

## 8. What the pattern proves, and what it does not

`machine::coverage` answers what the selector spells, and the cases in
`contrib/polytime-machine-npu/tests/matmul_selection.rs` hold it to the two
records that matter.

- **The verified projection.** Eight rows of sixteen elements, straight-line:
  1169 steps, 1169 spelled, one contraction covering 1168 of them, and the
  1169th is the return. The whole record becomes one 3584-byte task.
- **The gpt-oss-120b projection, as the stored dump carries it.** The
  BFloat16 monomorphisation of
  `wasm_direct_core::math::linear::project_dynamic`: 521 steps,
  **144 spelled**, no contraction proved, so `machine::proves` answers
  `Attributes::NONE` and the lane never sees the record. The dump decodes
  361 of the 521 steps into rows this machine has a name for, and they fall
  into three disjoint classes: 144 the scalar selector spells, 183 the
  contraction pattern follows, and 34 sixty-four-bit floating accesses
  neither reads. `the_two_vocabularies_reach_what_the_projection_leaves_them`
  counts all four numbers over the dumped record, asserts that the three
  classes partition the 361, and holds the 144 to what `machine::coverage`
  answers, so they are one count and not four claims.
- **The same body as the compiler emits it now.** The dump above is a stored
  reference and the compiler has moved under it. Record 129 of
  `polyasm32-unknown-unknown/debug/a9guest.poly`, the one record of that
  image whose symbol names `project_dynamic` with `BFloat16`, carries
  **436 steps over 47 distinct opcodes**, not 521.
  `ContractionProver::addressing` answers `Scattered(R30)` for it,
  `ContractionProver::lowers` answers `Unspelled(PushFrameSave)` on its very
  first step, `ContractionProver::identifies` answers `false`, and
  `ContractionProver::census` answers `Attributes(0x0)`. Ninety-nine of its
  436 steps are rows `prover::SPELLED` names — `XLoad32LeO32` 64,
  `XStore32LeO32` 34 and one `Ret` — and the two arithmetic rows `SPELLED`
  carries, `Xmul32S32` and `Xadd32U32`, do not occur in it at all. The
  largest rows outside the five are `Xmov` 45, `Jump` 44, `Xconst32` 34 and
  `BrIf` 21.

The gap between the 183 steps the pattern follows and the 144 the selector
spells is one fact: `project_dynamic` takes its row and column counts as
runtime lengths, so the nest keeps them in memory and closes over a back
edge. The shape a contraction needs is therefore not in the steps, and a walk
that stops at the first step outside its alphabet cannot reach across the back
edge to find it. Two things close that gap, and
each is a separate piece of work:

1. A guest that pins the shape. `linear::project` takes `INPUT`, `OUTPUT` and
   `BLOCK` as const generics, so a hint naming a pinned monomorphisation
   presents the straight-line nest the pattern already proves whole.
2. A walk that reaches a fixpoint over the record's control flow rather than
   stopping at the first branch, which is what would let the loop form of the
   same product be proved without pinning the shape.

## 9. What stands, and what is open

**What stands.**

- The compiler knows `arch::Npu`. A guest naming it in `require_always` or
  in `offload` builds for `polyasm32-unknown-unknown`, and the three
  registry places and the `accepts()` arm of section 1 are the whole of what
  makes that true.
- The request costs the image nothing. The offload marker reaches no emitted
  record, and `examples/polyasm-examples/runner/src/bin/validate.rs:85-94`
  judges that: `PROOF_MARKERS` names `__polyasm_compiler_offload` beside the
  seven markers it already named, and an image carrying any of the eight is
  refused with status 12.
- The guest that instantiates every compiler-owned proof boundary carries an
  `arch::Npu` row and an `arch::Npu` request:
  `examples/polyasm-examples/guest/src/lib.rs:704` and `:708`.
- The host proves for itself. `machine::proves` grounds
  `Attributes::STATIC_MEMORY` on the selector's own walk, `Demands::met_by`
  reads `proven` and never `requested`, and the twenty-eight cases of
  `contrib/polytime-machine-npu/tests/matmul_selection.rs` hold the walk,
  the refusals and the emitted task to what sections 2 through 6 state. Two
  of the twenty-eight read a refusal's words out of a child process's
  stderr — `refusal_words` at `matmul_selection.rs:1108-1120` — and an
  `Error` carries its kind as a value and writes its words only where
  `wasm-direct-core`'s own `std` feature is on, so those two are run with
  `--features polyasm,std,wasm-direct-core/std` and are refused for want of
  words without it.
- The two walks are held to each other.
  `contrib/polytime-machine-npu/tests/offload_agreement.rs` asks
  `machine::proves` and `polytime_core::prover::ContractionProver` about the
  same record, through the `Guard::proven` pair a placement reads them
  through, and requires the two to agree. It names every record they answer
  differently, and section 2.3 is its reading. Each of the four records
  `machine::proves` grants there is a body written against section 2.2's
  rules, every body written to break one of those rules is refused by both
  walks, and no record the harness asks about reaches this lane on the host's
  verdict that this machine refuses. Over 395,847 records, 395,826 of them
  read out of 128 containers, the three family tables the harness prints —
  the host grants and the lane refuses, the lane grants and the host refuses,
  and reaches `Capabilities::NPU` on the host's verdict and the lane refuses
  — are all empty.
- The rules inside a layer are on both sides of the bit. `Layering` at
  `machine.rs:1242` is transplanted into `prover.rs` as `Layers`, so a layer
  whose add stands above its multiply and a layer whose stores land on the
  window its loads read are refused by the host walk as well as by this lane.
  The nine shapes of section 2 measure it, each answering
  `Addressing::Fixed` and `Attributes(0x0)`.
- The twenty-eight cases of `matmul_selection.rs` are green as the paragraph
  above describes them: `cargo test --offline -p polytime-machine-npu
  --features polyasm,std,wasm-direct-core/std --test matmul_selection`
  answers `test result: ok. 28 passed; 0 failed`. Without
  `wasm-direct-core/std` the two that read a refusal's words answer
  `test result: FAILED. 26 passed; 2 failed`, which is the refusal for want
  of words and not a defect in the walk.

**What is open.**

1. **The request does not travel.** A build writes the offload root and no
   requested byte, so `Demands::requested` is `Attributes::NONE` for every
   record of a container a compiler produced. Carrying it needs the link
   step to call `Image::request_offload` with the body's name and
   `Property::REQUEST`, which is what
   `contrib/polyasm/examples/offload-request.rs` does by hand today.
2. **The architecture never travels, by design.** `Demands::requested` is
   one declared byte of properties, so `arch::Npu` and `arch::Gpu` arrive as
   the same `Attributes::ACCELERATOR`. A request therefore names a kind of
   target, and which accelerator a record reaches is the host's own choice
   among the machines it offers.
3. **No caller assembles this lane's guard.** `machine::TensorProver` is
   named nowhere outside `contrib/polytime-machine-npu`, so a settlement
   stands on the guard its caller states, which is `Census` naming
   `Role::Loops` where the caller states none, and `Capabilities::NPU`
   requires `Role::Bounds`. Until a build assembles the walk beside the
   machine, `wasm-direct run --machine rngd` reaches this machine by the
   command line of section 7 and not by a placement.
4. **The loop form is not proved.** Section 8 names the two separate pieces
   of work that close the gap between the 183 steps the pattern follows in
   the dumped `project_dynamic` and the 144 the selector spells. The body
   the compiler emits today is shorter still — 436 steps, 99 of them rows
   `prover::SPELLED` names — and `ContractionProver::lowers` stops on its
   first step, `PushFrameSave`.
5. **No container body reaches this lane, and that is the whole feature.**
   Both walks grant `Attributes::STATIC_MEMORY` to the four affine-layer
   bodies written in the harness and to nothing else. Measured over the
   1,104 distinct images this machine holds, the 22 that this revision reads
   carry 66,692 records; the address walk answers `Addressing::Fixed` for
   4,508 of them and the census grants none. The first reading takes 4,456
   of those 4,508 across thirty-four distinct opcodes — `Xconst32` 2,065,
   `PushFrameSave` 498, `Xshl64U6` 363, `XLoad8U32O32` 349,
   `FunctionAddress` 267, `Xmov` 181 — the layer walk takes 48 and the lane
   count takes 4. `prover::SPELLED` carries five rows and the compiler emits
   forty-seven, so the lane's own vocabulary is what stands between a
   compiled body and this machine. Section 8 names the two pieces of work
   that close it.
   `contrib/polytime-core/tests/adv_container_grants.rs` is the judge and
   prints that tally.
6. **One harness case is written against a gap that closed.**
   `the_lane_reads_rules_inside_a_layer_the_host_walk_does_not` in
   `contrib/polytime-machine-npu/tests/offload_agreement.rs` asserts that the
   host walk grants `O2-add-then-multiply`, and the host walk now refuses it,
   so the case fails at `offload_agreement.rs:1671` with `the host walk
   states nothing about the rule O2-add-then-multiply breaks, so it grants
   it`. Measured: `O2-add-then-multiply host=Attributes(0x0)
   machine=Attributes(0x0) addressing=Fixed steps=33 agree-refuse`. Retiring
   that case is what makes `cargo test -p polytime-machine-npu --test
   offload_agreement` green;
   `no_record_reaches_this_lane_that_this_lane_refuses` already holds over
   every record the file asks about.
