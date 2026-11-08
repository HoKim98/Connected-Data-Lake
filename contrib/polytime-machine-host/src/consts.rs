//! Every constant of this crate.

use ::core::mem::offset_of;
use ::polytime_core::ir::Families;

use crate::State;

/// The condition code of `above`.
pub(crate) const A: u8 = 0x7;

/// The status of a call that reaches a record outside this machine.
pub(crate) const ABSENT: u32 = 3;

/// The code of every record outside this machine: `mov eax, ABSENT` and
/// `ret`.
pub(crate) const ABSENT_CODE: [u8; 6] = {
    let [a, b, c, d] = ABSENT.to_le_bytes();
    [0xb8, a, b, c, d, 0xc3]
};

/// The families the machine spells with engines of its own.
pub(crate) const ACCELERATES: Families = Families::MEMORY
    .union(Families::ELEMENTARY)
    .union(Families::ARRAY)
    .union(Families::MATRIX)
    .intersection(SPELLS);

/// The condition code of `above or equal`.
pub(crate) const AE: u8 = 0x3;

/// The condition code of `below`.
pub(crate) const B: u8 = 0x2;

/// The condition code of `below or equal`.
pub(crate) const BE: u8 = 0x6;

/// The offset of the bytes of linear memory in the state.
pub(crate) const BYTES: usize = offset_of!(State, bytes);

/// The condition code of equality.
pub(crate) const E: u8 = 0x4;

/// The offset of the address of the code table in the state.
pub(crate) const ENTRIES: usize = offset_of!(State, entries);

/// The condition code of `greater`, signed.
pub(crate) const G: u8 = 0xf;

/// The condition code of `greater or equal`, signed.
pub(crate) const GE: u8 = 0xd;

/// The condition code of `less`, signed.
pub(crate) const L: u8 = 0xc;

/// The condition code of `less or equal`, signed.
pub(crate) const LE: u8 = 0xe;

/// The offset of the lowest frame address in the state.
pub(crate) const LIMIT: usize = offset_of!(State, limit);

/// The offset of the address of linear memory in the state.
pub(crate) const MEMORY: usize = offset_of!(State, memory);

/// The condition code of inequality.
pub(crate) const NE: u8 = 0x5;

/// The condition code of an ordered comparison.
pub(crate) const NP: u8 = 0xb;

/// The condition code of an unordered comparison.
pub(crate) const P: u8 = 0xa;

/// The number of the register `r14`, which holds the state.
pub(crate) const R14: u8 = 14;

/// The number of the register `r15`, which holds the address of linear
/// memory.
pub(crate) const R15: u8 = 15;

/// The number of the register `rax`.
pub(crate) const RAX: u8 = 0;

/// The number of the register `rbx`, which holds the frame.
pub(crate) const RBX: u8 = 3;

/// The number of the register `rcx`.
pub(crate) const RCX: u8 = 1;

/// The number of the register `rdi`.
pub(crate) const RDI: u8 = 7;

/// The number of the register `rdx`.
pub(crate) const RDX: u8 = 2;

/// The offset of the count of records in the state.
pub(crate) const RECORDS: usize = offset_of!(State, records);

/// The registers one frame spans at most.
pub(crate) const REGISTERS: u32 = 1 << 27;

/// The number of the register `rsi`, which holds each guest address.
pub(crate) const RSI: u8 = 6;

/// The number of the register `rsp`.
pub(crate) const RSP: u8 = 4;

/// The condition code of `sign`.
pub(crate) const S: u8 = 0x8;

/// The offset of the engine entry in the state.
pub(crate) const SERVE: usize = offset_of!(State, serve);

/// The bytes of stack the frames of one entry span at most.
pub(crate) const STACK: usize = 3 << 19;

/// The status of an engine that stops the run, the stop held in the state.
pub(crate) const STOP: u32 = 2;

/// The status of a trap of the guest.
pub(crate) const TRAP: u32 = 1;

/// The offset of the address of the passed words in the state.
pub(crate) const WORDS: usize = offset_of!(State, words);

/// The number of the register `xmm0`.
pub(crate) const XMM0: u8 = 0;

/// The number of the register `xmm1`.
pub(crate) const XMM1: u8 = 1;

cfg_select! {
    target_arch = "x86_64" => {
        /// The families the machine spells: every family on an x86-64 host.
        pub(crate) const SPELLS: Families = Families::all();
    }
    _ => {
        /// The families the machine spells: zero families on a host of
        /// another architecture.
        pub(crate) const SPELLS: Families = Families::empty();
    }
}
