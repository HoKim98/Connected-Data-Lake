//! The machine WebAssembly is.
//!
//! A [`Machine`] is where a directive stops being a decision and becomes an
//! instruction. This one's metal is an engine's: [`WasmMachine`] implements
//! `open`, `close` and the whole `emit_*` family by writing the WebAssembly
//! bytes each directive asks for, and [`WasmMachine::module`] lays every
//! opened record out as one module an embedder can instantiate.
//!
//! # It is the target that is furthest from a register machine
//!
//! Every other machine in this tree writes instructions that name registers
//! and jump to addresses. WebAssembly does neither, and two decisions follow
//! that nothing else in the tree has to make.
//!
//! The register file is module globals. WebAssembly's locals belong to one
//! function, and a PolyASM call passes its arguments and its answer in
//! registers, so a file held in locals would be marshalled at every call and a
//! file held in globals is the PolyASM calling convention spelled exactly.
//! There are three banks, integer, float and vector, because PolyASM names
//! three and the trait carries one; which bank a register belongs to is read
//! from `polyasm-format`'s own declaration and never from the opcode's name.
//! Two of them are `i64` globals and the third is `v128`, which is why the
//! third is declared only where the module has it.
//!
//! Invocation-private integer slots are Wasm function locals. Each referenced
//! slot has one full-width value and one validity local; sparse slot identities
//! consume only the locals actually used by that record. Calls and recursive
//! calls receive fresh locals automatically. A restore without a spill on the
//! executed path traps, and guest memory and frame operations cannot address
//! or reset this storage.
//!
//! A transfer is a dispatch. WebAssembly has no branch to an arbitrary
//! instruction; it has structured blocks a branch may only leave. A record
//! whose steps transfer is therefore written as a `loop` around a `br_table`
//! over the segments between its landings. That spells any control flow a
//! record can have and costs a store, a branch and a table lookup where a
//! native machine spends one jump. A record with no landing pays none of it.
//!
//! # What it cannot be asked for
//!
//! Each of these is a property of the target, and each
//! is stated in [`Machine::capabilities`] before it is met in an emission.
//!
//! * There is no vector step wider than a hundred and twenty-eight bits.
//!   `simd128` is one width and the format has no second, so PolyASM's
//!   two-hundred-and-fifty-six and five-hundred-and-twelve-bit families end
//!   with an error rather than expanding into pairs and quadruples: a machine
//!   that expanded them would report the wider flag and then run at a fraction
//!   of the rate a caller reading it had planned for.
//! * There is no vector step at all where the module declares no vector file.
//!   That is [`WasmMachineOptions::simd`]'s answer and not the step's, because
//!   an engine without the proposal fails a module with a `v128` global
//!   *whole*, taking every record in the module down with it.
//! * The fence, and every byte and little-endian load, store, addition,
//!   subtraction, conjunction, disjunction, exclusive disjunction, exchange and
//!   compare-exchange row, use the threads proposal's sequentially consistent
//!   instructions. Atomic families not mapped one-for-one (the big-endian rows,
//!   negated conjunction, minimum and maximum) end with an error rather than
//!   approximated with a racy load and store.
//! * There is no fused compare and branch: `br_if` reads a condition another
//!   instruction produced.
//! * There is no held register, because there are no registers.
//! * Memory compare is a structured byte loop, while memory copy and fill are
//!   each one instruction.
//! * There is no reachable return address and no program counter, so the
//!   PolyASM steps that read one cannot be spelled at all.
//!
//! # It allocates nothing
//!
//! A machine can be hardware, and hardware has no heap. Every buffer is a
//! const-generic array the caller sized and the module is written into a slice
//! the caller lends. There is no `extern crate alloc` here and nothing in the
//! [`Machine`] implementation reaches for a heap, a `Vec` or a `String`.
//!
//! The crate does name `std`, and for exactly one reason: the policy is a
//! `clap` struct, as every policy in this tree is, and `clap`'s derive spells
//! `std` paths. Nothing outside [`options`] touches it.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Every span goes through [`::wasm_direct_core::tracing`], which the
//! `tracing` feature switches on.

#![feature(macro_attr)]
#![no_std]

extern crate std;

pub mod consts;
pub mod emit;
pub mod leb;
pub mod module;
pub mod options;
pub mod select;

pub use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::Environment,
    machine::{Emitter, Machine},
};

pub use self::{
    consts::{
        ADDRESS_BITS, LINEAR_BYTES, PADDED_LEB_BYTES, PAGE_BYTES, STACK_BASE,
        STACK_BYTES, WIDE_ADDRESS_BITS,
    },
    emit::{Assembler, Fixup, Opened, WasmMachine},
    module::LinkedModule,
    options::WasmMachineOptions,
    select::Selected,
};
