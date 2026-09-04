# One opcode, one emission method

`polytime_core::machine::Emitter` carries one method per row of the PolyASM
opcode registry. A machine that spells three instructions of a family and
declines the fourth says exactly that, and the compiler names every machine
that has answered no row.

## Where the methods come from

`polyasm_format::opcode_registry!` hands the whole row list to a macro of the
caller's naming. `polytime-core` names `declared_emitters` inside the trait and
`forwarded_emitters` inside the `&mut T` and `Box<T>` blanket
implementations, so one row states the signature once and the wrappers repeat
it by expansion.

Both go through `polytime_core::emitter_methods!`, which is exported, and
which hands each row to `polyasm_format::operand_signature!`. That macro is
the one statement of what operands a row carries: a parameter's name, its
type, and the field of the step the decoder read it into. A consumer writes
its own shape and gets the **parameter list** of a declaration and the
**argument list** of a call out of the same statement, so no crate answering
this trait writes a schema-to-parameter table of its own.

A method name is the row's own spelling with `emit_` in front: the row
`Xadd32` becomes `emit_Xadd32`, and `MemoryCopy` becomes `emit_MemoryCopy`.
`macro_rules` joins two identifiers through `${concat(...)}` and re-cases
neither, so the row's spelling travels through whole. Reading the method name
as the row name is the one way to read it.

## What each row answers

| registry column | what the method takes from it |
| --- | --- |
| name | the method name, behind `emit_` |
| `OperandLayout` | the parameter list, one per operand slot the decoder fills |
| memory column | the narrowing where the schema alone holds two readings |

Every row gets a method, and the registry holds no row that gets none. A row
naming no operand list is a row no step carries and no machine takes a
directive for, so the registry names none and `OperandLayout` spells no
schema for one. The count of rows is the count of methods.

### The parameter list, by operand schema

| schema | parameters |
| --- | --- |
| `None` | none, except `Trap`, which takes `site: u32` |
| `Target` | `target: u32`, except `Call`, which takes `record: u32` |
| `RegistersTarget(n)` | `first: u8` … up to `fourth: u8`, `record: u32` |
| `Register` | `first: u8` |
| `RegisterTarget` | `first: u8, target: u32` |
| `TwoRegistersTarget` | `first: u8, second: u8, target: u32` |
| `RegisterImmediate8Target` | `first: u8, immediate: u8, target: u32` |
| `RegisterImmediate32Target` | `first: u8, immediate: u32, target: u32` |
| `JumpTable` | `first: u8, arms: &[u32]` |
| `TwoRegisters` | `first: u8, second: u8` |
| `RegisterI8` / `I16` / `I32` / `I64` | `first: u8, immediate: i8` … `i64` |
| `PackedRegisters` | `first: u8, second: u8, third: u8` |
| `PackedU6` | `first: u8, second: u8, by: u8` |
| `TwoRegistersU8` / `I8` / `U32` | `first: u8, second: u8, immediate: u8` … `u32` |
| `ThreeRegisters` | `first: u8, second: u8, third: u8` |
| `ThreeRegistersU8` | `first: u8, second: u8, third: u8, immediate: u8` |
| `ThreeRegistersU128` | `first: u8, second: u8, third: u8, mask: u128` |
| `FourRegisters` | `first: u8` … `fourth: u8` |
| `SixRegisters` | `first: u8` … `sixth: u8` |
| `RegisterU32` | `into: u8, value: u32` |
| `RegisterU128` | `first: u8, value: u128` |
| `U32` | `word: u32`, except the two frame-save rows, which take `extent: u32, preserved: u32` |
| `Byte` | `ordinal: u8` |
| `AddressOffset` | `value: u8, base: u8, displacement: i32` |
| `AddressGuarded` | `value: u8, memory: u8, bound: u8, address: u8, displacement: u32` |
| `Atomic` | see below |

Two schemas hold more than one reading, and the memory column decides which:

* `RegisterU32` and `U32Register` carry a guarded access as well as a plain
  constant, and only the guarded one packs three registers into its word. A
  row whose memory column names the `Guarded` family takes the five parameters
  `AddressGuarded` takes; the rest take the constant form.
* `Atomic` carries a load, a store and twelve read-modify-writes. A row naming
  `AtomicOperation::Load` takes `into, base, displacement`; a row naming
  `AtomicOperation::Store` takes `base, displacement, operand`; every other
  atomic row takes all four. `AtomicFence` names no access and takes none.

## The directives beside the rows

Five methods stand outside the derivation, because no row spells them:

* `select` and `finish`, which turn one step into instructions and a selection
  into bytes.
* `open` and `close`, which bracket one record.
* `emit_label`, which marks the step a transfer lands on.
* `emit_call_foreign`, which hands a record placed on another machine to
  whatever owns both.
* `emit_trap`, which is the site a `Guard` decides to close.

Beside them stand the permissions a walk hands down, each with a no-op
default: `live`, `reaching`, `resident`, `promote`, `at_cell`, `pressure`,
`joined`, `counted`, `chained`, `at_pc`. Each grants a machine leave to write
less, so a machine that ignores every one of them stays correct.

## Defaults

Every method that emits is required. A default answers on behalf of a machine
whose author saw none of it, and it compiles whether or not the machine took
the question; requiring the method means the compiler names each machine that
holds no answer, at the moment a row joins the registry.

The permissions above keep their no-op defaults, because each one is leave to
do less and never an instruction to do differently.

## The size of the surface

| count | what it counts |
| --- | --- |
| 529 | rows in the registry |
| 529 | emission methods the trait declares |
| 497 | rows the sixteen tag-taking methods covered between them |

The two counts are one number, and nothing stands between them to subtract.

The sixteen and the rows each covered:

| method | rows | operand schemas it spanned |
| --- | --- | --- |
| `emit_atomic` | 98 | 1 |
| `emit_binary` | 74 | 2 |
| `emit_unary` | 69 | 1 |
| `emit_load` | 67 | 3 |
| `emit_branch` | 54 | 4 |
| `emit_store` | 41 | 3 |
| `emit_binary_constant` | 30 | 4 |
| `emit_vector` | 26 | 1 |
| `emit_lane` | 12 | 2 |
| `emit_const` | 9 | 7 |
| `emit_select` | 4 | 1 |
| `emit_shuffle` | 4 | 1 |
| `emit_move` | 3 | 2 |
| `emit_add_wide` | 2 | 1 |
| `emit_multiply_add` | 2 | 1 |
| `emit_multiply_wide` | 2 | 1 |

`emit_const` spans seven operand schemas, which is the widest of the sixteen:
one method took a register and a number for `Xzero`, for `Xconst64`, for
`FConst32` and for `Xpcadd` alike, and the tag carried the whole difference.

## What each machine owes

Every `Emitter` implementation answers 529 row methods, `emit_call_foreign`,
`select` and `finish`. The compiler names the whole set for each one, so the
work order per crate reads off `cargo check -p <crate>`.

| crate | missing trait items | methods that name no trait member |
| --- | --- | --- |
| `polytime-backend-jit` | 2 impls × 530 | 46 |
| `polytime-machine-host` | 2 impls × 530 | 42 |
| `polytime-machine-wasm` | 529 | 28 |
| `polytime-machine-ebpf` | 529 | 23 |
| `polytime-machine-polyasm` | 530 | 22 |
| `polytime-machine-verilog` | 530 | 21 |
| `polytime-machine-dpu` | 530 | 19 |
| `polytime-machine-gpu` | 530 | 19 |

`polytime-machine-ubpf`, `polytime-backend-aot`, `polytime-backend-interpret`,
`polytime-backend-pulley`, `polytime-frontend-c`,
`polytime-frontend-cranelift`, `polytime-frontend-llvm` and
`wasm-direct-dylib-polytime` build after the crates above, so each reports its
own set once its dependencies stand.

## The unit machine

`()` holds no `Emitter` implementation. A body that took every directive and
answered `Ok(())` compiles through any widening of the trait and writes
nothing, which makes it the one machine the compiler stays silent about. Each
site that wants a machine writing nothing names a type of its own and says so
in the type's name.

## The counted runs

`MemoryCopy`, `MemoryMove`, `MemorySet` and `MemoryCompare` each hold one
method, and the registry's memory column states their overlap promise through
`polyasm_format::access::Run`. The operand order lives in the operand schema
and in the four methods' parameters, so the registry states it once.
