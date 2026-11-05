//! One module per operating system this machine runs under, and nothing that
//! writes for two.
//!
//! Everything the *kernel* answers lives under here, one module per system:
//! the system call numbers, the flag words an `mmap` or an `openat` is spelled
//! with, the protection bits a page carries, the clock a monotonic reading is
//! taken from, the permission bits a created file is given. Those are facts
//! about the operating system and about nothing else.
//!
//! # Why a module in place of a `cfg`
//!
//! The same reason [`crate::arch`] is files rather than branches. A module
//! that spelled two systems would spell them apart with a `cfg`, and a `cfg`
//! is one body answering for two things with a branch inside deciding which.
//! Held apart as modules, a second system is [`linux`]'s sibling rather than
//! its `else`, and the answers it leaves unwritten are named by the compiler
//! at the boundary rather than silently taken from the first one.
//!
//! # Where the line falls against [`crate::arch`]
//!
//! Two boundaries meet in this crate and they answer different questions.
//! [`crate::arch`] answers *what the silicon spells*: the register numbering,
//! the operand byte, the prefixes, the byte order a store leaves behind. This
//! answers *what the kernel promises*: which number a call is, which bit
//! permits a write, which sentinel means the current directory.
//!
//! A file that held both would be a `cfg` on two axes at once, and the number
//! it wrote would leave open which of the two it belonged to. So a system call
//! number is here even though Linux numbers it per architecture — the
//! architecture selects *within* the system's table, and the table is the
//! system's.

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "x86_64",
    ),
))]
pub mod linux;
