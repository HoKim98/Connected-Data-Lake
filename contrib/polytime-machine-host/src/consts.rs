//! Every constant of this crate.

use ::core::mem::offset_of;
use ::polyasm_plugin_cipher as cipher;
use ::polyasm_plugin_math as math;
use ::polyasm_plugin_matrix as matrix;
use ::polyasm_plugin_vector::{self as vector, Binary, Unary};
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
pub(crate) const ACCELERATES: Families = Families::MEMORY.intersection(SPELLS);

/// The condition code of `above or equal`.
pub(crate) const AE: u8 = 0x3;

/// The condition code of `below`.
pub(crate) const B: u8 = 0x2;

/// The condition code of `below or equal`.
pub(crate) const BE: u8 = 0x6;

/// The operations of a zip or a reduce of the vector set, by the bits of the
/// parameter that names one.
pub(crate) const BINARY: [Binary; 7] = [
    Binary::Add,
    Binary::Sub,
    Binary::Mul,
    Binary::Div,
    Binary::Min,
    Binary::Max,
    Binary::Copysign,
];

/// The offset of the bytes of linear memory in the state.
pub(crate) const BYTES: usize = offset_of!(State, bytes);

/// The condition code of equality.
pub(crate) const E: u8 = 0x4;

/// The code that enters a record on the stack of the machine: `push rbp`,
/// `mov rbp, rsp`, `mov rsp, rdx`, `call rsi`, `mov rsp, rbp`, `pop rbp` and
/// `ret`.
pub(crate) const ENTER: [u8; 14] = [
    0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0xd4, 0xff, 0xd6, 0x48, 0x89, 0xec,
    0x5d, 0xc3,
];

/// The offset of the address of the code table in the state.
pub(crate) const ENTRIES: usize = offset_of!(State, entries);

/// The offset of the entry of the engines of extension functions in the
/// state.
pub(crate) const EXTEND: usize = offset_of!(State, extend);

/// The namespaces of the extension sets the machine accelerates.
pub(crate) const EXTENSIONS: &[&str] = &[
    math::consts::NAMESPACE,
    matrix::consts::NAMESPACE,
    cipher::consts::NAMESPACE,
    vector::consts::NAMESPACE,
];

/// The condition code of `greater`, signed.
pub(crate) const G: u8 = 0xf;

/// The condition code of `greater or equal`, signed.
pub(crate) const GE: u8 = 0xd;

/// The condition code of `less`, signed.
pub(crate) const L: u8 = 0xc;

/// The lanes of the two vectors a shuffle of the vector set reads.
pub(crate) const LANES: u8 = 32;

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

/// The parameters the record of an extension function hands its engine at
/// most.
pub(crate) const PARAMETERS: usize = 8;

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

/// The bytes the machine reserves once for linear memory, the span a 32-bit
/// address reaches, inside which linear memory grows in place.
pub(crate) const RESERVE: usize = 1 << 32;

/// The bytes at the bottom of the stack of the machine the engines and the
/// imports run in.
pub(crate) const ROOM: usize = 1 << 20;

/// The number of the register `rsi`, which holds each guest address.
pub(crate) const RSI: u8 = 6;

/// The number of the register `rsp`.
pub(crate) const RSP: u8 = 4;

/// The condition code of `sign`.
pub(crate) const S: u8 = 0x8;

/// The offset of the engine entry in the state.
pub(crate) const SERVE: usize = offset_of!(State, serve);

/// The bytes of the stack the machine maps for its runs, which the frames of
/// one entry span less `ROOM`.
pub(crate) const STACK: usize = 256 << 20;

/// The status of an engine that stops the run, the stop held in the state.
pub(crate) const STOP: u32 = 2;

/// The status of a trap of the guest.
pub(crate) const TRAP: u32 = 1;

/// The operations of a map of the vector set, by the bits of the parameter
/// that names one.
pub(crate) const UNARY: [Unary; 7] = [
    Unary::Abs,
    Unary::Neg,
    Unary::Sqrt,
    Unary::Ceil,
    Unary::Floor,
    Unary::Trunc,
    Unary::Nearest,
];

/// The offset of the address of the passed words in the state.
pub(crate) const WORDS: usize = offset_of!(State, words);

/// The number of the register `xmm0`.
pub(crate) const XMM0: u8 = 0;

/// The number of the register `xmm1`.
pub(crate) const XMM1: u8 = 1;

cfg_select! {
    target_arch = "x86_64" => {
        /// The families the machine spells on an x86-64 host: every family
        /// but the tables, the passive data segments and the waits.
        pub(crate) const SPELLS: Families = Families::all()
            .difference(Families::TABLE.union(Families::SEGMENT))
            .difference(Families::WAIT);
    }
    _ => {
        /// The families the machine spells: zero families on a host of
        /// another architecture.
        pub(crate) const SPELLS: Families = Families::empty();
    }
}
