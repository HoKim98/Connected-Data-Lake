//! One module per instruction set this machine can write, and nothing that
//! writes for two.
//!
//! Everything that knows how an instruction is *spelled* lives under here,
//! one file per architecture: the opcode bytes, the operand byte and the
//! prefixes around it, the register numbering, the direction flag a repeated
//! move reads, the byte order a store leaves behind. Those are facts about
//! the silicon and about nothing else.
//!
//! # Why a file and never a `cfg`
//!
//! A file that spelled two architectures would spell them apart with a
//! `cfg`, and a `cfg` is the same defect this tree keeps removing: one body
//! answering for two things and a branch inside it deciding which. Held
//! apart as files, a second architecture is [`x86_64`]'s sibling rather than
//! its `else`, and the answers it has not written are named by the compiler
//! at the boundary rather than silently taken from the first one.
//!
//! # What stays outside
//!
//! Everything that reads a *row* rather than a chip. Which registers a row
//! names, how wide it reads its operands, which schema it carries, which
//! landing it reaches, where a body is placed — those come from
//! `polyasm-format` and mean the same thing whatever writes the bytes. A
//! body that asks the registry a question belongs above this module, and a
//! body that writes a byte belongs inside it. [`crate::record`] is where the
//! first sort went: the step a jump lands on, the registers a record was
//! entered with, and the shape that entry was written in are the same three
//! answers on every processor.
//!
//! That line is also what makes the ban on hardcoded alignments, widths,
//! byte orders and register numbers checkable: inside here such a number is
//! the architecture's own fact and is stated once; outside here there is no
//! architecture to state it for, so it has to be asked for.

#[cfg(target_arch = "aarch64")]
pub(crate) mod aarch64;
#[cfg(target_arch = "riscv64")]
pub(crate) mod riscv64;
#[cfg(target_arch = "x86_64")]
pub(crate) mod x86_64;
