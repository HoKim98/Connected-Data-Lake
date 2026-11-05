//! What a body becomes when something emits it for WebAssembly.
//!
//! WebAssembly is the one target in this tree with no registers and no
//! branches, so two things other machines leave undecided are decided here.
//!
//! # The register file is a set of globals
//!
//! A WebAssembly function's locals are its own, and PolyASM passes both its
//! arguments and its answer in registers, so a register held in a local would
//! have to be marshalled at every call. A module global is the one storage
//! WebAssembly shares between functions, so the guest register file is globals
//! and a call carries no operand at all, which is exactly the PolyASM calling
//! convention, spelled rather than translated.
//!
//! There are three banks rather than one. PolyASM names integer, float and
//! vector registers separately, and each typed operand names its bank
//! explicitly. The integer bank sits at global zero, the float bank directly
//! above it and the optional vector bank above both. The scalar banks are
//! `i64`, because a float register holds bits and nothing here interprets them
//! until an instruction does; the vector bank is `v128`.
//!
//! # A transfer is rebuilt as a dispatch
//!
//! WebAssembly has no instruction that transfers to an arbitrary point. It
//! has structured blocks a branch *leaves* and nothing more, which is enough
//! for a reducible loop and too little for a body of directed steps whose
//! transfers are settled by another machine's arithmetic. So a record that
//! transfers at all is written as one `loop` around one `br_table`: the steps
//! between two landings are a segment, a transfer writes the landing's segment
//! into a local and re-enters the loop, and the table sends the run to that
//! segment.
//!
//! This is total (it spells every control flow a record holds, reducible or
//! irreducible), and it has a price: every transfer costs a store, a branch and
//! a table lookup where a native machine spends one jump. A record with no
//! landing at all pays none of it and is written as a straight run.
//!
//! # It allocates nothing
//!
//! A machine is sometimes hardware, and hardware has no heap. Every buffer is a
//! const-generic array the caller sized, and the module bytes are written into
//! a slice the caller lends. There is no `extern crate alloc` here.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Every span goes through [`::wasm_direct_core::tracing`], which the
//! `tracing` feature of `wasm-direct-core` switches on.

use ::std::string::String;
use polyasm_format::ir::Program;
use polyasm_format::{operands::OpCode, register::Register, spill::Slot};
use polytime_core::{
    Result,
    capability::{
        Banks, Capabilities, Context, Instructions, Ordering, Windows,
    },
    environment::{Calling, Environment},
    machine::{
        Bounding, Called, Emitter, Finishing, Labeled, Machine, Selecting,
        Trapped,
    },
};
use wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive},
};

use crate::{
    consts::{
        ATOMIC_I64_RMW32_COMPARE_EXCHANGE_U, ATOMIC_I64_RMW32_EXCHANGE_U,
        ATOMIC_I64_RMW32_OR_U, BLOCK_TYPE_EMPTY, FUNCTION_FOREIGN,
        FUNCTION_HOST, FUNCTION_RUNTIME_WORK_ABORT, FUNCTION_RUNTIME_WORK_READ,
        FUNCTION_RUNTIME_WORK_WAKE, FUNCTION_RUNTIME_WORK_WAKE_CURRENT,
        FUNCTION_TRAP, HALF_WORD_BITS, HALF_WORD_MASK, LOCAL_DISPATCH,
        LOCAL_SCRATCH_HIGH, LOCAL_SCRATCH_LEFT, LOCAL_SCRATCH_LOW,
        LOCAL_SCRATCH_RIGHT, MISC_MEMORY_COPY, MISC_MEMORY_FILL, OP_BLOCK,
        OP_BR, OP_BR_IF, OP_BR_TABLE, OP_CALL, OP_CALL_INDIRECT, OP_END,
        OP_F32_ABS, OP_F32_ADD, OP_F32_CEIL, OP_F32_CONVERT_I32_S,
        OP_F32_CONVERT_I32_U, OP_F32_CONVERT_I64_S, OP_F32_CONVERT_I64_U,
        OP_F32_COPYSIGN, OP_F32_DEMOTE_F64, OP_F32_DIV, OP_F32_EQ,
        OP_F32_FLOOR, OP_F32_LE, OP_F32_LOAD, OP_F32_LT, OP_F32_MAX,
        OP_F32_MIN, OP_F32_MUL, OP_F32_NE, OP_F32_NEAREST, OP_F32_NEG,
        OP_F32_REINTERPRET_I32, OP_F32_SQRT, OP_F32_STORE, OP_F32_SUB,
        OP_F32_TRUNC, OP_F64_ABS, OP_F64_ADD, OP_F64_CEIL,
        OP_F64_CONVERT_I32_S, OP_F64_CONVERT_I32_U, OP_F64_CONVERT_I64_S,
        OP_F64_CONVERT_I64_U, OP_F64_COPYSIGN, OP_F64_DIV, OP_F64_EQ,
        OP_F64_FLOOR, OP_F64_LE, OP_F64_LOAD, OP_F64_LT, OP_F64_MAX,
        OP_F64_MIN, OP_F64_MUL, OP_F64_NE, OP_F64_NEAREST, OP_F64_NEG,
        OP_F64_PROMOTE_F32, OP_F64_REINTERPRET_I64, OP_F64_SQRT, OP_F64_STORE,
        OP_F64_SUB, OP_F64_TRUNC, OP_GLOBAL_GET, OP_GLOBAL_SET, OP_I32_ADD,
        OP_I32_AND, OP_I32_CLZ, OP_I32_CONST, OP_I32_CTZ, OP_I32_DIV_S,
        OP_I32_DIV_U, OP_I32_EQ, OP_I32_EQZ, OP_I32_GE_S, OP_I32_GE_U,
        OP_I32_GT_S, OP_I32_GT_U, OP_I32_LE_S, OP_I32_LE_U, OP_I32_LT_S,
        OP_I32_LT_U, OP_I32_MUL, OP_I32_NE, OP_I32_OR, OP_I32_POPCNT,
        OP_I32_REINTERPRET_F32, OP_I32_REM_S, OP_I32_REM_U, OP_I32_ROTL,
        OP_I32_ROTR, OP_I32_SHL, OP_I32_SHR_S, OP_I32_SHR_U, OP_I32_SUB,
        OP_I32_TRUNC_F32_S, OP_I32_TRUNC_F32_U, OP_I32_TRUNC_F64_S,
        OP_I32_TRUNC_F64_U, OP_I32_WRAP_I64, OP_I32_XOR, OP_I64_ADD,
        OP_I64_AND, OP_I64_CLZ, OP_I64_CONST, OP_I64_CTZ, OP_I64_DIV_S,
        OP_I64_DIV_U, OP_I64_EQ, OP_I64_EQZ, OP_I64_EXTEND_I32_U,
        OP_I64_EXTEND8_S, OP_I64_EXTEND16_S, OP_I64_EXTEND32_S, OP_I64_GE_S,
        OP_I64_GE_U, OP_I64_GT_S, OP_I64_GT_U, OP_I64_LE_S, OP_I64_LE_U,
        OP_I64_LOAD, OP_I64_LOAD8_S, OP_I64_LOAD8_U, OP_I64_LOAD16_S,
        OP_I64_LOAD16_U, OP_I64_LOAD32_S, OP_I64_LOAD32_U, OP_I64_LT_S,
        OP_I64_LT_U, OP_I64_MUL, OP_I64_NE, OP_I64_OR, OP_I64_POPCNT,
        OP_I64_REINTERPRET_F64, OP_I64_REM_S, OP_I64_REM_U, OP_I64_ROTL,
        OP_I64_ROTR, OP_I64_SHL, OP_I64_SHR_S, OP_I64_SHR_U, OP_I64_STORE,
        OP_I64_STORE8, OP_I64_STORE16, OP_I64_STORE32, OP_I64_SUB,
        OP_I64_TRUNC_F32_S, OP_I64_TRUNC_F32_U, OP_I64_TRUNC_F64_S,
        OP_I64_TRUNC_F64_U, OP_I64_XOR, OP_LOCAL_GET, OP_LOCAL_SET, OP_LOOP,
        OP_PREFIX_ATOMIC, OP_PREFIX_MISC, OP_PREFIX_VECTOR, OP_RETURN,
        OP_SELECT, OP_UNREACHABLE, PAGE_BYTES, PRIVATE_LOCAL_BASE,
        REGISTER_BANKS_NARROW, REGISTER_BYTES, RUNTIME_FUNCTIONS,
        SHUFFLE_LANE_BITS, SHUFFLE_REACH, SIGN_SHIFT, VECTOR_BYTES,
        VECTOR_I8X16_BITMASK, VECTOR_I8X16_EQ, VECTOR_I8X16_LE_S,
        VECTOR_I8X16_LE_U, VECTOR_I8X16_LT_S, VECTOR_I8X16_LT_U,
        VECTOR_I8X16_SHL, VECTOR_I8X16_SHR_S, VECTOR_I8X16_SHR_U,
        VECTOR_I8X16_SHUFFLE, VECTOR_I8X16_SPLAT, VECTOR_I8X16_SWIZZLE,
        VECTOR_V128_AND, VECTOR_V128_LOAD, VECTOR_V128_OR, VECTOR_V128_STORE,
        VECTOR_V128_XOR,
    },
    consts::{
        VECTOR_F32X4_EXTRACT_LANE, VECTOR_F32X4_REPLACE_LANE,
        VECTOR_F64X2_EXTRACT_LANE, VECTOR_F64X2_REPLACE_LANE,
        VECTOR_I8X16_EXTRACT_LANE_U, VECTOR_I8X16_REPLACE_LANE,
        VECTOR_I16X8_EXTRACT_LANE_U, VECTOR_I16X8_REPLACE_LANE,
        VECTOR_I32X4_EXTRACT_LANE, VECTOR_I32X4_REPLACE_LANE,
        VECTOR_I64X2_EXTRACT_LANE, VECTOR_I64X2_REPLACE_LANE,
        VECTOR_V128_CONST, VECTOR_V128_LOAD8X8_S, VECTOR_V128_LOAD8X8_U,
        VECTOR_V128_LOAD16X4_S, VECTOR_V128_LOAD16X4_U, VECTOR_V128_LOAD32X2_S,
        VECTOR_V128_LOAD32X2_U,
    },
    leb,
    options::WasmMachineOptions,
    select::Selected,
};

/// Which register file a step names.
///
/// PolyASM has three, and typed operands say which one a register number
/// belongs to without inferring it from an opcode name.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Bank {
    /// The integer file, which is where every address and every count lives.
    Integer,
    /// The float file, whose registers hold bits until an instruction reads
    /// them as a number.
    Float,
    /// The vector file, whose registers are `v128` globals rather than `i64`
    /// ones.
    ///
    /// The one bank whose globals a module declares on a condition: an
    /// engine without the simd proposal fails a module carrying a `v128`
    /// global whole, so whether these exist is
    /// [`WasmMachine::simd`]'s answer and every reader of a vector
    /// global asks it first.
    Vector,
}

/// What a value is while it sits on the operand stack.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A thirty-two-bit integer, which a register widens into and narrows
    /// from.
    I32,
    /// A sixty-four-bit integer, which is a register as it stands.
    I64,
    /// A thirty-two-bit float, held in the low half of a float register.
    F32,
    /// A sixty-four-bit float, which is a float register as it stands.
    F64,
    /// A hundred-and-twenty-eight-bit vector, which is a vector register as
    /// it stands.
    ///
    /// Alone among these it stays unconverted on the way in and out. The other
    /// four all live in an `i64` global and are reinterpreted or narrowed at
    /// the boundary; a vector lives in a `v128` global, which holds exactly
    /// what a vector instruction reads.
    V128,
}

/// One transfer whose landing is unknown when it is written.
///
/// Two fields of the instruction stream are patched from this. The segment the
/// transfer names is known once the record closes, because the step it
/// reaches is directed later at times; and the depth of the `loop` is
/// known once the segments are counted, because a branch leaves as many
/// structures as there are segments after the one it sits in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Fixup {
    /// Where the segment index is written.
    pub segment_at: u32,
    /// Where the branch depth is written.
    pub depth_at: u32,
    /// The directed step this transfer reaches.
    pub step: u32,
    /// The segment this transfer is written in.
    pub within: u32,
}

impl Fixup {
    /// The note a slot holds before anything is written into it.
    ///
    /// Zero in every field, like [`Opened::EMPTY`]: the arena is fixed and
    /// `fixup_count` says how much of it is live, so a slot past the count
    /// stays unread and needs no value that means "absent". A reserved
    /// ordinal here would be one, and anything walking the array rather than
    /// the count would read it as a step this record transfers to.
    pub const EMPTY: Self = Self {
        segment_at: 0,
        depth_at: 0,
        step: 0,
        within: 0,
    };
}

/// Where one record's body sits in the arena.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The record that is opened.
    pub record: u32,
    /// Where its instructions begin.
    pub first: u32,
    /// How many bytes of instruction it took, including the `end` that closes
    /// its expression.
    pub bytes: u32,
    /// How many segments its transfers are rebuilt over, absent where the
    /// record holds zero transfers.
    ///
    /// An `Option`, because a record that
    /// lands nowhere is written as a straight run with no dispatch at all,
    /// which is a different fact from a dispatch that came out empty, and a
    /// reader that subtracted one from a count would turn the first into the
    /// second.
    pub segments: Option<u32>,
    /// Invocation-local value and validity pairs used by this record.
    pub private_slots: u32,
}

impl Opened {
    /// The record that stays unopened.
    pub const EMPTY: Self = Self {
        record: 0,
        first: 0,
        bytes: 0,
        segments: None,
        private_slots: 0,
    };
}

/// The machine WebAssembly is.
///
/// `REGISTERS` is the guest file the trait carries, and this machine declares
/// twice that many globals: the integer bank and the float bank. `CODE` bounds
/// every instruction byte of every record together, `RECORDS` how many records
/// open, and `STEPS` bounds the landings, transfers, and distinct
/// private slot identities one record carries. A private identity consumes
/// one value local and one validity local, independently of its numeric ID.
///
/// The fields a caller reads and sets are the policy one emission is asked
/// for. [`Default`] reads the machine under the default policy, a `wasm32`
/// module, and [`From`] that policy reads the same machine in heap storage.
#[derive(Clone, Debug, ::clap::Parser)]
#[command(next_help_heading = "Polytime WebAssembly machine")]
pub struct WasmMachine<
    const REGISTERS: usize = { crate::consts::OFFER_REGISTERS },
    const CODE: usize = { crate::consts::OFFER_CODE },
    const RECORDS: usize = { crate::consts::OFFER_RECORDS },
    const STEPS: usize = { crate::consts::OFFER_STEPS },
> {
    /// How wide an address the module is written against.
    ///
    /// Thirty-two is `wasm32` and sixty-four is `wasm64`. Nothing else is a
    /// WebAssembly architecture, so any other answer ends with an error and
    /// stays unrounded.
    #[arg(
        long = "machine-wasm-address-bits",
        env = "POLYTIME_MACHINE_WASM_ADDRESS_BITS",
        default_value_t = crate::consts::ADDRESS_BITS
    )]
    pub address_bits: u32,

    /// Whether every record is exported under its ordinal.
    ///
    /// The runtime that instantiates this module has to reach the record a
    /// run begins at, and an export is the only handle a module offers.
    #[arg(
        long = "machine-wasm-export-records",
        env = "POLYTIME_MACHINE_WASM_EXPORT_RECORDS",
        default_value = "true",
        action = ::clap::ArgAction::Set
    )]
    pub export_records: bool,

    /// Bytes of linear memory the module declares.
    ///
    /// Rounded up to whole pages when the memory is declared, because
    /// [`PAGE_BYTES`] is the only granularity the format has.
    #[arg(
        long = "machine-wasm-linear-bytes",
        env = "POLYTIME_MACHINE_WASM_LINEAR_BYTES",
        default_value_t = crate::consts::LINEAR_BYTES
    )]
    pub linear_bytes: u64,

    /// Whether the module declares a vector file and spells vector steps.
    ///
    /// On by default. `simd128` is part of the language rather than a
    /// proposal and every engine in general use carries it, and
    /// PolyASM's own vector instruction set is one this target spells
    /// one-for-one: a splat, a byte compare, an and, an or, a bitmask, a
    /// swizzle, three shifts and a shuffle are twelve steps and twelve
    /// instructions.
    ///
    /// Turning it off writes a different module rather than a different
    /// policy. The vector file is `v128` globals, and an engine without the
    /// proposal fails to load a module declaring one *whole*, so a body free
    /// of vector steps fails to load beside one that holds them. That is why
    /// the option exists at all rather than the machine simply spelling what
    /// the format has.
    #[arg(
        long = "machine-wasm-simd",
        env = "POLYTIME_MACHINE_WASM_SIMD",
        default_value = "true",
        action = ::clap::ArgAction::Set
    )]
    pub simd: bool,

    /// Lowest address the guest stack pointer names.
    #[arg(
        long = "machine-wasm-stack-base",
        env = "POLYTIME_MACHINE_WASM_STACK_BASE",
        default_value_t = crate::consts::STACK_BASE
    )]
    pub stack_base: u64,

    /// Bytes of stack above that base.
    ///
    /// The guest stack lives in the same linear memory as everything else,
    /// because WebAssembly gives a module no second address space to put it
    /// in: the value stack is the engine's and holds no guest data.
    #[arg(
        long = "machine-wasm-stack-bytes",
        env = "POLYTIME_MACHINE_WASM_STACK_BYTES",
        default_value_t = crate::consts::STACK_BYTES
    )]
    pub stack_bytes: u64,

    #[arg(skip = [0; CODE])]
    code: [u8; CODE],
    #[arg(skip)]
    written: usize,
    #[arg(skip = [Opened::EMPTY; RECORDS])]
    opened: [Opened; RECORDS],
    #[arg(skip)]
    opened_count: usize,
    #[arg(skip = [0; STEPS])]
    segments: [u32; STEPS],
    #[arg(skip)]
    segment_count: usize,
    #[arg(skip = [Fixup::EMPTY; STEPS])]
    fixups: [Fixup; STEPS],
    #[arg(skip)]
    fixup_count: usize,
    #[arg(skip)]
    open: Option<u32>,
    #[arg(skip)]
    body: usize,
    #[arg(skip)]
    landed: bool,
    #[arg(skip)]
    indirect: bool,
    #[arg(skip)]
    records: u32,
    #[arg(skip)]
    frame_bytes: u32,
    #[arg(skip = [Slot { index: 0 }; STEPS])]
    private_slots: [Slot; STEPS],
    #[arg(skip)]
    private_count: usize,
    #[arg(skip)]
    linear: [u8; 0],
    #[arg(skip = [0; REGISTERS])]
    registers: [u64; REGISTERS],
}

impl<
    const REGISTERS: usize,
    const CODE: usize,
    const RECORDS: usize,
    const STEPS: usize,
> Default for WasmMachine<REGISTERS, CODE, RECORDS, STEPS>
{
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "std")]
impl<
    const REGISTERS: usize,
    const CODE: usize,
    const RECORDS: usize,
    const STEPS: usize,
    const SETTING_REGISTERS: usize,
    const SETTING_CODE: usize,
    const SETTING_RECORDS: usize,
    const SETTING_STEPS: usize,
>
    From<
        &WasmMachine<
            SETTING_REGISTERS,
            SETTING_CODE,
            SETTING_RECORDS,
            SETTING_STEPS,
        >,
    > for ::std::boxed::Box<WasmMachine<REGISTERS, CODE, RECORDS, STEPS>>
{
    /// Reads a machine directly into heap storage, under the policy
    /// `settings` holds.
    ///
    /// A build-time compiler ordinarily gives this machine arenas measured in
    /// mebibytes, unlike the small arrays an embedded caller keeps on its
    /// stack. Constructing the machine and only then moving it into a box
    /// would therefore make the compiler process reserve the whole arena on
    /// its stack first. Every field is written in its final allocation here,
    /// including the two arrays whose element types hold a nonzero
    /// representation.
    fn from(
        settings: &WasmMachine<
            SETTING_REGISTERS,
            SETTING_CODE,
            SETTING_RECORDS,
            SETTING_STEPS,
        >,
    ) -> Self {
        let mut machine = ::std::boxed::Box::<
            WasmMachine<REGISTERS, CODE, RECORDS, STEPS>,
        >::new_uninit();
        let pointer = machine.as_mut_ptr();
        // SAFETY: `pointer` owns one properly aligned allocation for the
        // machine. Every field is initialised exactly once below without
        // first making a reference to its uninitialised value. The resulting
        // value is the same value [`Default`] constructs with the policy of
        // `settings`, and no panic-capable operation occurs between the first
        // write and `assume_init`.
        unsafe {
            ::core::ptr::addr_of_mut!((*pointer).address_bits)
                .write(settings.address_bits);
            ::core::ptr::addr_of_mut!((*pointer).export_records)
                .write(settings.export_records);
            ::core::ptr::addr_of_mut!((*pointer).linear_bytes)
                .write(settings.linear_bytes);
            ::core::ptr::addr_of_mut!((*pointer).simd).write(settings.simd);
            ::core::ptr::addr_of_mut!((*pointer).stack_base)
                .write(settings.stack_base);
            ::core::ptr::addr_of_mut!((*pointer).stack_bytes)
                .write(settings.stack_bytes);
            ::core::ptr::addr_of_mut!((*pointer).code)
                .cast::<u8>()
                .write_bytes(0, CODE);
            ::core::ptr::addr_of_mut!((*pointer).written).write(0);
            let opened =
                ::core::ptr::addr_of_mut!((*pointer).opened).cast::<Opened>();
            for index in 0..RECORDS {
                opened.add(index).write(Opened::EMPTY);
            }
            ::core::ptr::addr_of_mut!((*pointer).opened_count).write(0);
            ::core::ptr::addr_of_mut!((*pointer).segments)
                .cast::<u32>()
                .write_bytes(0, STEPS);
            ::core::ptr::addr_of_mut!((*pointer).segment_count).write(0);
            let fixups =
                ::core::ptr::addr_of_mut!((*pointer).fixups).cast::<Fixup>();
            for index in 0..STEPS {
                fixups.add(index).write(Fixup::EMPTY);
            }
            ::core::ptr::addr_of_mut!((*pointer).fixup_count).write(0);
            ::core::ptr::addr_of_mut!((*pointer).open).write(None);
            ::core::ptr::addr_of_mut!((*pointer).body).write(0);
            ::core::ptr::addr_of_mut!((*pointer).landed).write(false);
            ::core::ptr::addr_of_mut!((*pointer).indirect).write(false);
            ::core::ptr::addr_of_mut!((*pointer).records).write(0);
            ::core::ptr::addr_of_mut!((*pointer).frame_bytes).write(0);
            ::core::ptr::addr_of_mut!((*pointer).private_slots)
                .cast::<Slot>()
                .write_bytes(0, STEPS);
            ::core::ptr::addr_of_mut!((*pointer).private_count).write(0);
            ::core::ptr::addr_of_mut!((*pointer).linear).write([]);
            ::core::ptr::addr_of_mut!((*pointer).registers)
                .cast::<u64>()
                .write_bytes(0, REGISTERS);
            machine.assume_init()
        }
    }
}

impl<
    const REGISTERS: usize,
    const CODE: usize,
    const RECORDS: usize,
    const STEPS: usize,
> WasmMachine<REGISTERS, CODE, RECORDS, STEPS>
{
    /// Reads a machine under the default policy, a `wasm32` module.
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            address_bits: crate::consts::ADDRESS_BITS,
            export_records: true,
            linear_bytes: crate::consts::LINEAR_BYTES,
            simd: true,
            stack_base: crate::consts::STACK_BASE,
            stack_bytes: crate::consts::STACK_BYTES,
            code: [0; CODE],
            written: 0,
            opened: [Opened::EMPTY; RECORDS],
            opened_count: 0,
            segments: [0; STEPS],
            segment_count: 0,
            fixups: [Fixup::EMPTY; STEPS],
            fixup_count: 0,
            open: None,
            body: 0,
            landed: false,
            indirect: false,
            records: 0,
            frame_bytes: 0,
            private_slots: [Slot { index: 0 }; STEPS],
            private_count: 0,
            linear: [],
            registers: [0; REGISTERS],
        }
    }

    /// Answers every instruction byte written, in the order it is written.
    #[inline]
    pub fn instructions(&self) -> &[u8] {
        self.code.get(..self.written).unwrap_or_default()
    }

    /// Answers every record that is opened, in the order it is opened.
    #[inline]
    pub(crate) fn opened(&self) -> &[Opened] {
        self.opened.get(..self.opened_count).unwrap_or_default()
    }

    /// Answers one record's body, or `None` where it stays unopened.
    #[inline]
    pub(crate) fn record(&self, record: u32) -> Option<&[u8]> {
        let opened = self
            .opened()
            .iter()
            .find(|opened| opened.record == record)?;
        let first = usize::try_from(opened.first).ok()?;
        let bytes = usize::try_from(opened.bytes).ok()?;
        self.instructions().get(first..first.checked_add(bytes)?)
    }

    /// Answers how many records this module has to declare.
    ///
    /// One past the highest ordinal anything named, which differs from how
    /// many are opened: a call names a record this machine left unseen at
    /// times, and the module still carries a function at that index so that
    /// the call loads.
    #[inline]
    pub const fn declared(&self) -> u32 {
        self.records
    }

    /// Answers whether any record reached a function through the table.
    #[inline]
    pub(crate) const fn indirect(&self) -> bool {
        self.indirect
    }

    /// Answers the policy this machine writes by, lent from its fields.
    #[inline]
    pub(crate) const fn options(&self) -> WasmMachineOptions {
        WasmMachineOptions {
            address_bits: self.address_bits,
            export_records: self.export_records,
            linear_bytes: self.linear_bytes,
            simd: self.simd,
            stack_base: self.stack_base,
            stack_bytes: self.stack_bytes,
        }
    }

    /// Forgets everything written, keeping the policy it is built with.
    pub(crate) fn forget(&mut self) {
        self.written = 0;
        self.opened_count = 0;
        self.segment_count = 0;
        self.fixup_count = 0;
        self.open = None;
        self.body = 0;
        self.landed = false;
        self.indirect = false;
        self.records = 0;
        self.frame_bytes = 0;
        self.private_count = 0;
    }

    /// Lends this machine's own arena to the lowering and takes it back.
    ///
    /// The one difference between the two roads into this machine. Every
    /// instruction WebAssembly is written as is written by [`Assembler`], and a
    /// directive stream lands in the arena this machine holds while a selection
    /// lands in the bytes a caller lent. Nothing else about the lowering
    /// differs, so a spelling this target forced (a transfer that is a
    /// dispatch, a byte swap that is eight shifts) is chosen once whichever
    /// road reached it.
    fn assemble<T>(
        &mut self,
        act: impl FnOnce(&mut Assembler<'_>) -> Result<T>,
    ) -> Result<T> {
        let options = &self.options();
        let Self {
            code,
            written,
            segments,
            segment_count,
            fixups,
            fixup_count,
            open,
            body,
            landed,
            indirect,
            records,
            frame_bytes,
            ..
        } = self;
        let mut assembler = Assembler {
            options,
            registers: REGISTERS,
            code: &mut code[..],
            segments: &mut segments[..],
            fixups: &mut fixups[..],
            written: *written,
            body: *body,
            segment_count: *segment_count,
            fixup_count: *fixup_count,
            open: open.is_some(),
            landed: *landed,
            indirect: *indirect,
            records: *records,
            frame_bytes: *frame_bytes,
        };
        let answer = act(&mut assembler);
        *written = assembler.written;
        *body = assembler.body;
        *segment_count = assembler.segment_count;
        *fixup_count = assembler.fixup_count;
        *landed = assembler.landed;
        *indirect = assembler.indirect;
        *records = assembler.records;
        *frame_bytes = assembler.frame_bytes;
        answer
    }
}

impl<
    const REGISTERS: usize,
    const CODE: usize,
    const RECORDS: usize,
    const STEPS: usize,
> Environment for WasmMachine<REGISTERS, CODE, RECORDS, STEPS>
{
    /// Answers what WebAssembly is, rather than what would be convenient.
    ///
    /// The vector answers are the module's rather than the language's. This
    /// machine writes `simd128` when [`WasmMachine::simd`] says to, and
    /// then a hundred-and-twenty-eight-bit step and a lane mask are each one
    /// instruction, which is what
    /// [`Instructions::VECTOR128`] and [`Instructions::VECTOR_BITMASK`] state.
    /// Nothing wider is claimed: the two-hundred-and-fifty-six-bit family
    /// runs as pairs of these at best, and a machine that said so would answer
    /// `vector256` and then go at half the rate a caller reading that flag had
    /// planned for. The flag exists so the caller picks the width, so the
    /// width this target has is the width it reports.
    ///
    /// Two answers are errors and each is a property of the target. There is
    /// no fused branch: a comparison and a `br_if` are two instructions and
    /// always are. And no register is held, because there are no registers,
    /// `held_registers` is zero because the file is globals and an engine
    /// decides for itself which of them reach silicon.
    ///
    /// # The banks are the guest file, once per bank the module declares
    ///
    /// `banks` answering nothing at all here, for the float bank or the
    /// vector one, is a different claim from the one the module makes.
    /// [`crate::module`] declares the guest file once per bank, so a module
    /// of this machine's carries `REGISTERS` float globals always and
    /// `REGISTERS` vector globals wherever the simd proposal is on, and
    /// selection and every typed emission method admit only steps whose banks
    /// the module declares. A placement
    /// weighing this against another machine read a target with no float bank
    /// and an `Instructions::FLOATING` beside it, which is a machine with zero
    /// existence, and the two answers contradict each other.
    ///
    /// `vector_over_floating` stays absent, and that is a separate decision.
    /// It says a packed register is numbered *above* the floating
    /// ones inside one file a guest addresses as one, so a number in one bank
    /// says something about the other. Here each bank is its own run of
    /// globals at its own fixed base and a guest register is numbered from
    /// that base, which is the host machine's answer for the same reason: one
    /// storage, two offsets a file map fixes, and every bank beginning at its
    /// own zero.
    ///
    /// A file too wide to count in the width this field carries answers the
    /// absence, and nothing reads it: [`crate::module`] ends such a file with
    /// an error before it declares a global for it, so no module reaches the
    /// machine that answers it.
    ///
    /// Two are affirmative and worth saying. A bulk copy is one instruction,
    /// which almost nothing else in this tree claims. And the ordering is
    /// [`Ordering::Sequential`]: the threads proposal gives every directly
    /// mapped atomic its strongest WebAssembly ordering even when this
    /// particular module keeps its memory unshared.
    ///
    /// # What it requires of a plugin chain, and why that is nothing
    ///
    /// `requires` is empty, and this is the one target in the tree where that
    /// is a claim rather than an omission. WebAssembly's linear memory is
    /// checked by the engine on every access: an address past the declared
    /// memory traps, and there is no instruction and no encoding that reaches
    /// past it. So the guarantee the `bounds` plugin exists to establish is
    /// one the target gives on its own, and a machine naming the plugin
    /// anyway asks for a second, weaker copy of a check the engine
    /// makes regardless.
    ///
    /// Nothing is required of `loops` either, and for the opposite reason from
    /// eBPF's: no loader here demands that a loop be shown to end, so naming
    /// the plugin would ask for a bound nothing reads.
    /// `cost` and `fuel` are a caller's policy rather than this machine's
    /// correctness, so neither is named.
    ///
    /// # What takes a body away, and why that is nothing
    ///
    /// [`Context::None`]. A record is one WebAssembly function and the engine
    /// runs it to its `end`; there is no yield instruction without the stack
    /// proposal and nothing beneath a plain module suspends it. The state
    /// that would have to survive a switch lies outside every name here: the
    /// operand stack a step's temporaries live on belongs to the engine and
    /// stays out of every module's reach. A machine that answered wider would
    /// be promising something no embedder delivers.
    fn capabilities(&self) -> Capabilities {
        let file = u32::try_from_usize(REGISTERS);
        Capabilities {
            ordering: Ordering::Sequential,
            instructions: Instructions::FOLD_IMMEDIATE
                .union(Instructions::INTEGER_DIVIDE)
                .union(Instructions::FLOATING)
                .union(if self.simd {
                    Instructions::VECTOR128.union(Instructions::VECTOR_BITMASK)
                } else {
                    Instructions::empty()
                }),
            inline_copy_bytes: ::core::num::NonZeroU32::new(u32::MAX),
            held_registers: None,
            banks: Banks {
                floating: file,
                vector: if self.simd { file } else { None },
                vector_over_floating: None,
            },
            timing: None,
            context: Context::None,
            requires: &[],
            design: None,
            windows: Windows {
                linear_bytes: self.options().pages() * u64::from(PAGE_BYTES),
                stack_base: self.stack_base,
                stack_bytes: self.stack_bytes,
                read_only_bytes: 0,
                max_access_bytes: if self.simd {
                    VECTOR_BYTES
                } else {
                    REGISTER_BYTES
                },
            },
            ..if self.options().wide() {
                Capabilities::WASM64
            } else {
                Capabilities::WASM32
            }
        }
    }

    /// Answers no linear memory, because the memory this machine writes about
    /// is the module's and exists once something instantiates it.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Answers an error: the device runs what this machine writes.
    ///
    /// A WebAssembly module runs inside an engine, reached by instantiating
    /// it. That is a runtime's work rather than an emission, so the runtime
    /// answers it.
    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "this machine writes WebAssembly and leaves instantiation to the runtime"
        )
    }

    /// Answers a host call with an error, as `enter` answers a run.
    #[inline]
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        bail!(
            Unsupported,
            "this machine writes WebAssembly and serves no host call"
        )
    }
}

impl<
    const REGISTERS: usize,
    const CODE: usize,
    const RECORDS: usize,
    const STEPS: usize,
> Emitter for WasmMachine<REGISTERS, CODE, RECORDS, STEPS>
{
    type Emit = Selected;

    const REGISTERS: usize = REGISTERS;

    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        let Selecting { into, opcode } = selecting;
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for the row it retains"
            )
        };
        // An operator row is selected as the call it executes: this
        // machine has no engines for the operators, so it enters the body.
        *slot = match &::polyasm_format::operator::as_call(opcode) {
            OpCode::Nop(operands) => Selected::Nop(*operands),
            OpCode::Ret(operands) => Selected::Ret(*operands),
            OpCode::Call(_) => bail!(
                Unsupported,
                "Call requires the program's record placement"
            ),
            OpCode::Call1(_) => bail!(
                Unsupported,
                "Call1 requires the program's record placement"
            ),
            OpCode::Call2(_) => bail!(
                Unsupported,
                "Call2 requires the program's record placement"
            ),
            OpCode::Call3(_) => bail!(
                Unsupported,
                "Call3 requires the program's record placement"
            ),
            OpCode::Call4(_) => bail!(
                Unsupported,
                "Call4 requires the program's record placement"
            ),
            OpCode::CallIndirect(operands) => Selected::CallIndirect(*operands),
            OpCode::Jump(operands) => Selected::Jump(*operands),
            OpCode::BrIf(operands) => Selected::BrIf(*operands),
            OpCode::BrIfNot(operands) => Selected::BrIfNot(*operands),
            OpCode::BrIfXeq32(operands) => Selected::BrIfXeq32(*operands),
            OpCode::BrIfXneq32(operands) => Selected::BrIfXneq32(*operands),
            OpCode::BrIfXslt32(operands) => Selected::BrIfXslt32(*operands),
            OpCode::BrIfXslteq32(operands) => Selected::BrIfXslteq32(*operands),
            OpCode::BrIfXult32(operands) => Selected::BrIfXult32(*operands),
            OpCode::BrIfXulteq32(operands) => Selected::BrIfXulteq32(*operands),
            OpCode::BrIfXeq64(operands) => Selected::BrIfXeq64(*operands),
            OpCode::BrIfXneq64(operands) => Selected::BrIfXneq64(*operands),
            OpCode::BrIfXslt64(operands) => Selected::BrIfXslt64(*operands),
            OpCode::BrIfXslteq64(operands) => Selected::BrIfXslteq64(*operands),
            OpCode::BrIfXult64(operands) => Selected::BrIfXult64(*operands),
            OpCode::BrIfXulteq64(operands) => Selected::BrIfXulteq64(*operands),
            OpCode::BrIfXeq32I8(operands) => Selected::BrIfXeq32I8(*operands),
            OpCode::BrIfXeq32I32(operands) => Selected::BrIfXeq32I32(*operands),
            OpCode::BrIfXneq32I8(operands) => Selected::BrIfXneq32I8(*operands),
            OpCode::BrIfXneq32I32(operands) => {
                Selected::BrIfXneq32I32(*operands)
            }
            OpCode::BrIfXslt32I8(operands) => Selected::BrIfXslt32I8(*operands),
            OpCode::BrIfXslt32I32(operands) => {
                Selected::BrIfXslt32I32(*operands)
            }
            OpCode::BrIfXsgt32I8(operands) => Selected::BrIfXsgt32I8(*operands),
            OpCode::BrIfXsgt32I32(operands) => {
                Selected::BrIfXsgt32I32(*operands)
            }
            OpCode::BrIfXslteq32I8(operands) => {
                Selected::BrIfXslteq32I8(*operands)
            }
            OpCode::BrIfXslteq32I32(operands) => {
                Selected::BrIfXslteq32I32(*operands)
            }
            OpCode::BrIfXsgteq32I8(operands) => {
                Selected::BrIfXsgteq32I8(*operands)
            }
            OpCode::BrIfXsgteq32I32(operands) => {
                Selected::BrIfXsgteq32I32(*operands)
            }
            OpCode::BrIfXult32U8(operands) => Selected::BrIfXult32U8(*operands),
            OpCode::BrIfXult32U32(operands) => {
                Selected::BrIfXult32U32(*operands)
            }
            OpCode::BrIfXulteq32U8(operands) => {
                Selected::BrIfXulteq32U8(*operands)
            }
            OpCode::BrIfXulteq32U32(operands) => {
                Selected::BrIfXulteq32U32(*operands)
            }
            OpCode::BrIfXugt32U8(operands) => Selected::BrIfXugt32U8(*operands),
            OpCode::BrIfXugt32U32(operands) => {
                Selected::BrIfXugt32U32(*operands)
            }
            OpCode::BrIfXugteq32U8(operands) => {
                Selected::BrIfXugteq32U8(*operands)
            }
            OpCode::BrIfXugteq32U32(operands) => {
                Selected::BrIfXugteq32U32(*operands)
            }
            OpCode::BrIfXeq64I8(operands) => Selected::BrIfXeq64I8(*operands),
            OpCode::BrIfXeq64I32(operands) => Selected::BrIfXeq64I32(*operands),
            OpCode::BrIfXneq64I8(operands) => Selected::BrIfXneq64I8(*operands),
            OpCode::BrIfXneq64I32(operands) => {
                Selected::BrIfXneq64I32(*operands)
            }
            OpCode::BrIfXslt64I8(operands) => Selected::BrIfXslt64I8(*operands),
            OpCode::BrIfXslt64I32(operands) => {
                Selected::BrIfXslt64I32(*operands)
            }
            OpCode::BrIfXsgt64I8(operands) => Selected::BrIfXsgt64I8(*operands),
            OpCode::BrIfXsgt64I32(operands) => {
                Selected::BrIfXsgt64I32(*operands)
            }
            OpCode::BrIfXslteq64I8(operands) => {
                Selected::BrIfXslteq64I8(*operands)
            }
            OpCode::BrIfXslteq64I32(operands) => {
                Selected::BrIfXslteq64I32(*operands)
            }
            OpCode::BrIfXsgteq64I8(operands) => {
                Selected::BrIfXsgteq64I8(*operands)
            }
            OpCode::BrIfXsgteq64I32(operands) => {
                Selected::BrIfXsgteq64I32(*operands)
            }
            OpCode::BrIfXult64U8(operands) => Selected::BrIfXult64U8(*operands),
            OpCode::BrIfXult64U32(operands) => {
                Selected::BrIfXult64U32(*operands)
            }
            OpCode::BrIfXulteq64U8(operands) => {
                Selected::BrIfXulteq64U8(*operands)
            }
            OpCode::BrIfXulteq64U32(operands) => {
                Selected::BrIfXulteq64U32(*operands)
            }
            OpCode::BrIfXugt64U8(operands) => Selected::BrIfXugt64U8(*operands),
            OpCode::BrIfXugt64U32(operands) => {
                Selected::BrIfXugt64U32(*operands)
            }
            OpCode::BrIfXugteq64U8(operands) => {
                Selected::BrIfXugteq64U8(*operands)
            }
            OpCode::BrIfXugteq64U32(operands) => {
                Selected::BrIfXugteq64U32(*operands)
            }
            OpCode::BrTable32(_) => bail!(
                Unsupported,
                "BrTable32 is the record dispatch rather than a standalone step"
            ),
            OpCode::Xmov(operands) => Selected::Xmov(*operands),
            OpCode::Xzero(operands) => Selected::Xzero(*operands),
            OpCode::Xone(operands) => Selected::Xone(*operands),
            OpCode::Xconst8(operands) => Selected::Xconst8(*operands),
            OpCode::Xconst16(operands) => Selected::Xconst16(*operands),
            OpCode::Xconst32(operands) => Selected::Xconst32(*operands),
            OpCode::Xconst64(operands) => Selected::Xconst64(*operands),
            OpCode::Xadd32(operands) => Selected::Xadd32(*operands),
            OpCode::Xadd32U8(operands) => Selected::Xadd32U8(*operands),
            OpCode::Xadd32U32(operands) => Selected::Xadd32U32(*operands),
            OpCode::Xadd64(operands) => Selected::Xadd64(*operands),
            OpCode::Xadd64U8(operands) => Selected::Xadd64U8(*operands),
            OpCode::Xadd64U32(operands) => Selected::Xadd64U32(*operands),
            OpCode::Xmadd32(operands) => Selected::Xmadd32(*operands),
            OpCode::Xmadd64(operands) => Selected::Xmadd64(*operands),
            OpCode::Xsub32(operands) => Selected::Xsub32(*operands),
            OpCode::Xsub32U8(operands) => Selected::Xsub32U8(*operands),
            OpCode::Xsub32U32(operands) => Selected::Xsub32U32(*operands),
            OpCode::Xsub64(operands) => Selected::Xsub64(*operands),
            OpCode::Xsub64U8(operands) => Selected::Xsub64U8(*operands),
            OpCode::Xsub64U32(operands) => Selected::Xsub64U32(*operands),
            OpCode::XMul32(operands) => Selected::XMul32(*operands),
            OpCode::Xmul32S8(operands) => Selected::Xmul32S8(*operands),
            OpCode::Xmul32S32(operands) => Selected::Xmul32S32(*operands),
            OpCode::XMul64(operands) => Selected::XMul64(*operands),
            OpCode::Xmul64S8(operands) => Selected::Xmul64S8(*operands),
            OpCode::Xmul64S32(operands) => Selected::Xmul64S32(*operands),
            OpCode::Xctz32(operands) => Selected::Xctz32(*operands),
            OpCode::Xctz64(operands) => Selected::Xctz64(*operands),
            OpCode::Xclz32(operands) => Selected::Xclz32(*operands),
            OpCode::Xclz64(operands) => Selected::Xclz64(*operands),
            OpCode::Xpopcnt32(operands) => Selected::Xpopcnt32(*operands),
            OpCode::Xpopcnt64(operands) => Selected::Xpopcnt64(*operands),
            OpCode::Xrotl32(operands) => Selected::Xrotl32(*operands),
            OpCode::Xrotl64(operands) => Selected::Xrotl64(*operands),
            OpCode::Xrotr32(operands) => Selected::Xrotr32(*operands),
            OpCode::Xrotr64(operands) => Selected::Xrotr64(*operands),
            OpCode::Xshl32(operands) => Selected::Xshl32(*operands),
            OpCode::Xshr32S(operands) => Selected::Xshr32S(*operands),
            OpCode::Xshr32U(operands) => Selected::Xshr32U(*operands),
            OpCode::Xshl64(operands) => Selected::Xshl64(*operands),
            OpCode::Xshr64S(operands) => Selected::Xshr64S(*operands),
            OpCode::Xshr64U(operands) => Selected::Xshr64U(*operands),
            OpCode::Xshl32U6(operands) => Selected::Xshl32U6(*operands),
            OpCode::Xshr32SU6(operands) => Selected::Xshr32SU6(*operands),
            OpCode::Xshr32UU6(operands) => Selected::Xshr32UU6(*operands),
            OpCode::Xshl64U6(operands) => Selected::Xshl64U6(*operands),
            OpCode::Xshr64SU6(operands) => Selected::Xshr64SU6(*operands),
            OpCode::Xshr64UU6(operands) => Selected::Xshr64UU6(*operands),
            OpCode::Xneg32(operands) => Selected::Xneg32(*operands),
            OpCode::Xneg64(operands) => Selected::Xneg64(*operands),
            OpCode::Xeq64(operands) => Selected::Xeq64(*operands),
            OpCode::Xneq64(operands) => Selected::Xneq64(*operands),
            OpCode::Xslt64(operands) => Selected::Xslt64(*operands),
            OpCode::Xslteq64(operands) => Selected::Xslteq64(*operands),
            OpCode::Xult64(operands) => Selected::Xult64(*operands),
            OpCode::Xulteq64(operands) => Selected::Xulteq64(*operands),
            OpCode::Xeq32(operands) => Selected::Xeq32(*operands),
            OpCode::Xneq32(operands) => Selected::Xneq32(*operands),
            OpCode::Xslt32(operands) => Selected::Xslt32(*operands),
            OpCode::Xslteq32(operands) => Selected::Xslteq32(*operands),
            OpCode::Xult32(operands) => Selected::Xult32(*operands),
            OpCode::Xulteq32(operands) => Selected::Xulteq32(*operands),
            OpCode::XLoad8U32O32(operands) => Selected::XLoad8U32O32(*operands),
            OpCode::XLoad8S32O32(operands) => Selected::XLoad8S32O32(*operands),
            OpCode::XLoad16LeU32O32(operands) => {
                Selected::XLoad16LeU32O32(*operands)
            }
            OpCode::XLoad16LeS32O32(operands) => {
                Selected::XLoad16LeS32O32(*operands)
            }
            OpCode::XLoad32LeO32(operands) => Selected::XLoad32LeO32(*operands),
            OpCode::XLoad64LeO32(operands) => Selected::XLoad64LeO32(*operands),
            OpCode::XStore8O32(operands) => Selected::XStore8O32(*operands),
            OpCode::XStore16LeO32(operands) => {
                Selected::XStore16LeO32(*operands)
            }
            OpCode::XStore32LeO32(operands) => {
                Selected::XStore32LeO32(*operands)
            }
            OpCode::XStore64LeO32(operands) => {
                Selected::XStore64LeO32(*operands)
            }
            OpCode::XLoad8U32Z(operands) => Selected::XLoad8U32Z(*operands),
            OpCode::XLoad8S32Z(operands) => Selected::XLoad8S32Z(*operands),
            OpCode::XLoad16LeU32Z(operands) => {
                Selected::XLoad16LeU32Z(*operands)
            }
            OpCode::XLoad16LeS32Z(operands) => {
                Selected::XLoad16LeS32Z(*operands)
            }
            OpCode::XLoad32LeZ(operands) => Selected::XLoad32LeZ(*operands),
            OpCode::XLoad64LeZ(operands) => Selected::XLoad64LeZ(*operands),
            OpCode::XStore8Z(operands) => Selected::XStore8Z(*operands),
            OpCode::XStore16LeZ(operands) => Selected::XStore16LeZ(*operands),
            OpCode::XStore32LeZ(operands) => Selected::XStore32LeZ(*operands),
            OpCode::XStore64LeZ(operands) => Selected::XStore64LeZ(*operands),
            OpCode::XLoad8U32G32(operands) => Selected::XLoad8U32G32(*operands),
            OpCode::XLoad8S32G32(operands) => Selected::XLoad8S32G32(*operands),
            OpCode::XLoad16LeU32G32(operands) => {
                Selected::XLoad16LeU32G32(*operands)
            }
            OpCode::XLoad16LeS32G32(operands) => {
                Selected::XLoad16LeS32G32(*operands)
            }
            OpCode::XLoad32LeG32(operands) => Selected::XLoad32LeG32(*operands),
            OpCode::XLoad64LeG32(operands) => Selected::XLoad64LeG32(*operands),
            OpCode::XStore8G32(operands) => Selected::XStore8G32(*operands),
            OpCode::XStore16LeG32(operands) => {
                Selected::XStore16LeG32(*operands)
            }
            OpCode::XStore32LeG32(operands) => {
                Selected::XStore32LeG32(*operands)
            }
            OpCode::XStore64LeG32(operands) => {
                Selected::XStore64LeG32(*operands)
            }
            OpCode::XLoad8U32G32Bne(operands) => {
                Selected::XLoad8U32G32Bne(*operands)
            }
            OpCode::XLoad8S32G32Bne(operands) => {
                Selected::XLoad8S32G32Bne(*operands)
            }
            OpCode::XLoad16LeU32G32Bne(operands) => {
                Selected::XLoad16LeU32G32Bne(*operands)
            }
            OpCode::XLoad16LeS32G32Bne(operands) => {
                Selected::XLoad16LeS32G32Bne(*operands)
            }
            OpCode::XLoad32LeG32Bne(operands) => {
                Selected::XLoad32LeG32Bne(*operands)
            }
            OpCode::XLoad64LeG32Bne(operands) => {
                Selected::XLoad64LeG32Bne(*operands)
            }
            OpCode::XStore8G32Bne(operands) => {
                Selected::XStore8G32Bne(*operands)
            }
            OpCode::XStore16LeG32Bne(operands) => {
                Selected::XStore16LeG32Bne(*operands)
            }
            OpCode::XStore32LeG32Bne(operands) => {
                Selected::XStore32LeG32Bne(*operands)
            }
            OpCode::XStore64LeG32Bne(operands) => {
                Selected::XStore64LeG32Bne(*operands)
            }
            OpCode::PushFrame(operands) => Selected::PushFrame(*operands),
            OpCode::PopFrame(operands) => Selected::PopFrame(*operands),
            OpCode::PushFrameSave(operands) => {
                Selected::PushFrameSave(*operands)
            }
            OpCode::PopFrameRestore(operands) => {
                Selected::PopFrameRestore(*operands)
            }
            OpCode::StackAlloc32(operands) => Selected::StackAlloc32(*operands),
            OpCode::StackFree32(operands) => Selected::StackFree32(*operands),
            OpCode::Zext8(operands) => Selected::Zext8(*operands),
            OpCode::Zext16(operands) => Selected::Zext16(*operands),
            OpCode::Zext32(operands) => Selected::Zext32(*operands),
            OpCode::Sext8(operands) => Selected::Sext8(*operands),
            OpCode::Sext16(operands) => Selected::Sext16(*operands),
            OpCode::Sext32(operands) => Selected::Sext32(*operands),
            OpCode::XAbs32(operands) => Selected::XAbs32(*operands),
            OpCode::XAbs64(operands) => Selected::XAbs64(*operands),
            OpCode::XDiv32S(operands) => Selected::XDiv32S(*operands),
            OpCode::XDiv64S(operands) => Selected::XDiv64S(*operands),
            OpCode::XDiv32U(operands) => Selected::XDiv32U(*operands),
            OpCode::XDiv64U(operands) => Selected::XDiv64U(*operands),
            OpCode::XRem32S(operands) => Selected::XRem32S(*operands),
            OpCode::XRem64S(operands) => Selected::XRem64S(*operands),
            OpCode::XRem32U(operands) => Selected::XRem32U(*operands),
            OpCode::XRem64U(operands) => Selected::XRem64U(*operands),
            OpCode::XBand32(operands) => Selected::XBand32(*operands),
            OpCode::Xband32S8(operands) => Selected::Xband32S8(*operands),
            OpCode::Xband32S32(operands) => Selected::Xband32S32(*operands),
            OpCode::XBand64(operands) => Selected::XBand64(*operands),
            OpCode::Xband64S8(operands) => Selected::Xband64S8(*operands),
            OpCode::Xband64S32(operands) => Selected::Xband64S32(*operands),
            OpCode::XBor32(operands) => Selected::XBor32(*operands),
            OpCode::Xbor32S8(operands) => Selected::Xbor32S8(*operands),
            OpCode::Xbor32S32(operands) => Selected::Xbor32S32(*operands),
            OpCode::XBor64(operands) => Selected::XBor64(*operands),
            OpCode::Xbor64S8(operands) => Selected::Xbor64S8(*operands),
            OpCode::Xbor64S32(operands) => Selected::Xbor64S32(*operands),
            OpCode::XBxor32(operands) => Selected::XBxor32(*operands),
            OpCode::Xbxor32S8(operands) => Selected::Xbxor32S8(*operands),
            OpCode::Xbxor32S32(operands) => Selected::Xbxor32S32(*operands),
            OpCode::XBxor64(operands) => Selected::XBxor64(*operands),
            OpCode::Xbxor64S8(operands) => Selected::Xbxor64S8(*operands),
            OpCode::Xbxor64S32(operands) => Selected::Xbxor64S32(*operands),
            OpCode::XBnot32(operands) => Selected::XBnot32(*operands),
            OpCode::XBnot64(operands) => Selected::XBnot64(*operands),
            OpCode::Xmin32U(operands) => Selected::Xmin32U(*operands),
            OpCode::Xmin32S(operands) => Selected::Xmin32S(*operands),
            OpCode::Xmax32U(operands) => Selected::Xmax32U(*operands),
            OpCode::Xmax32S(operands) => Selected::Xmax32S(*operands),
            OpCode::Xmin64U(operands) => Selected::Xmin64U(*operands),
            OpCode::Xmin64S(operands) => Selected::Xmin64S(*operands),
            OpCode::Xmax64U(operands) => Selected::Xmax64U(*operands),
            OpCode::Xmax64S(operands) => Selected::Xmax64S(*operands),
            OpCode::XSelect32(operands) => Selected::XSelect32(*operands),
            OpCode::XSelect64(operands) => Selected::XSelect64(*operands),
            OpCode::Trap(operands) => Selected::Trap(*operands),
            OpCode::CallIndirectHost(operands) => {
                Selected::CallIndirectHost(*operands)
            }
            OpCode::Xpcadd(operands) => Selected::Xpcadd(*operands),
            OpCode::XmovFp(operands) => Selected::XmovFp(*operands),
            OpCode::XmovLr(operands) => Selected::XmovLr(*operands),
            OpCode::Bswap16(operands) => Selected::Bswap16(*operands),
            OpCode::XSpill64(operands) => Selected::XSpill64(*operands),
            OpCode::XRestore64(operands) => Selected::XRestore64(*operands),
            OpCode::Bswap32(operands) => Selected::Bswap32(*operands),
            OpCode::Bswap64(operands) => Selected::Bswap64(*operands),
            OpCode::Xadd32UoverflowTrap(operands) => {
                Selected::Xadd32UoverflowTrap(*operands)
            }
            OpCode::Xadd64UoverflowTrap(operands) => {
                Selected::Xadd64UoverflowTrap(*operands)
            }
            OpCode::XMulHi64S(operands) => Selected::XMulHi64S(*operands),
            OpCode::XMulHi64U(operands) => Selected::XMulHi64U(*operands),
            OpCode::Xbmask32(operands) => Selected::Xbmask32(*operands),
            OpCode::Xbmask64(operands) => Selected::Xbmask64(*operands),
            OpCode::XLoad16BeU32O32(operands) => {
                Selected::XLoad16BeU32O32(*operands)
            }
            OpCode::XLoad16BeS32O32(operands) => {
                Selected::XLoad16BeS32O32(*operands)
            }
            OpCode::XLoad32BeO32(operands) => Selected::XLoad32BeO32(*operands),
            OpCode::XLoad64BeO32(operands) => Selected::XLoad64BeO32(*operands),
            OpCode::XStore16BeO32(operands) => {
                Selected::XStore16BeO32(*operands)
            }
            OpCode::XStore32BeO32(operands) => {
                Selected::XStore32BeO32(*operands)
            }
            OpCode::XStore64BeO32(operands) => {
                Selected::XStore64BeO32(*operands)
            }
            OpCode::Fload32BeO32(operands) => Selected::Fload32BeO32(*operands),
            OpCode::Fload64BeO32(operands) => Selected::Fload64BeO32(*operands),
            OpCode::Fstore32BeO32(operands) => {
                Selected::Fstore32BeO32(*operands)
            }
            OpCode::Fstore64BeO32(operands) => {
                Selected::Fstore64BeO32(*operands)
            }
            OpCode::Fload32LeO32(operands) => Selected::Fload32LeO32(*operands),
            OpCode::Fload64LeO32(operands) => Selected::Fload64LeO32(*operands),
            OpCode::Fstore32LeO32(operands) => {
                Selected::Fstore32LeO32(*operands)
            }
            OpCode::Fstore64LeO32(operands) => {
                Selected::Fstore64LeO32(*operands)
            }
            OpCode::Fload32LeO64(operands) => Selected::Fload32LeO64(*operands),
            OpCode::Fload64LeO64(operands) => Selected::Fload64LeO64(*operands),
            OpCode::Fstore32LeO64(operands) => {
                Selected::Fstore32LeO64(*operands)
            }
            OpCode::Fstore64LeO64(operands) => {
                Selected::Fstore64LeO64(*operands)
            }
            OpCode::Fload32LeZ(operands) => Selected::Fload32LeZ(*operands),
            OpCode::Fload64LeZ(operands) => Selected::Fload64LeZ(*operands),
            OpCode::Fstore32LeZ(operands) => Selected::Fstore32LeZ(*operands),
            OpCode::Fstore64LeZ(operands) => Selected::Fstore64LeZ(*operands),
            OpCode::Fload32LeG32(operands) => Selected::Fload32LeG32(*operands),
            OpCode::Fload64LeG32(operands) => Selected::Fload64LeG32(*operands),
            OpCode::Fstore32LeG32(operands) => {
                Selected::Fstore32LeG32(*operands)
            }
            OpCode::Fstore64LeG32(operands) => {
                Selected::Fstore64LeG32(*operands)
            }
            OpCode::VLoad128O32(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VLoad128O32 names the vector file, and this module declares none"
                    )
                }
                Selected::VLoad128O32(*operands)
            }
            OpCode::Vstore128LeO32(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "Vstore128LeO32 names the vector file, and this module declares none"
                    )
                }
                Selected::Vstore128LeO32(*operands)
            }
            OpCode::VLoad128Z(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VLoad128Z names the vector file, and this module declares none"
                    )
                }
                Selected::VLoad128Z(*operands)
            }
            OpCode::Vstore128LeZ(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "Vstore128LeZ names the vector file, and this module declares none"
                    )
                }
                Selected::Vstore128LeZ(*operands)
            }
            OpCode::VLoad128G32(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VLoad128G32 names the vector file, and this module declares none"
                    )
                }
                Selected::VLoad128G32(*operands)
            }
            OpCode::Vstore128LeG32(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "Vstore128LeG32 names the vector file, and this module declares none"
                    )
                }
                Selected::Vstore128LeG32(*operands)
            }
            OpCode::Fmov(operands) => Selected::Fmov(*operands),
            OpCode::Vmov(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "Vmov names the vector file, and this module declares none"
                    )
                }
                Selected::Vmov(*operands)
            }
            OpCode::BitcastIntFromFloat32(operands) => {
                Selected::BitcastIntFromFloat32(*operands)
            }
            OpCode::BitcastIntFromFloat64(operands) => {
                Selected::BitcastIntFromFloat64(*operands)
            }
            OpCode::BitcastFloatFromInt32(operands) => {
                Selected::BitcastFloatFromInt32(*operands)
            }
            OpCode::BitcastFloatFromInt64(operands) => {
                Selected::BitcastFloatFromInt64(*operands)
            }
            OpCode::FConst32(operands) => Selected::FConst32(*operands),
            OpCode::FConst64(operands) => Selected::FConst64(*operands),
            OpCode::Feq32(operands) => Selected::Feq32(*operands),
            OpCode::Fneq32(operands) => Selected::Fneq32(*operands),
            OpCode::Flt32(operands) => Selected::Flt32(*operands),
            OpCode::Flteq32(operands) => Selected::Flteq32(*operands),
            OpCode::Feq64(operands) => Selected::Feq64(*operands),
            OpCode::Fneq64(operands) => Selected::Fneq64(*operands),
            OpCode::Flt64(operands) => Selected::Flt64(*operands),
            OpCode::Flteq64(operands) => Selected::Flteq64(*operands),
            OpCode::FSelect32(operands) => Selected::FSelect32(*operands),
            OpCode::FSelect64(operands) => Selected::FSelect64(*operands),
            OpCode::F32FromF64(operands) => Selected::F32FromF64(*operands),
            OpCode::F64FromF32(operands) => Selected::F64FromF32(*operands),
            OpCode::F32FromX32S(operands) => Selected::F32FromX32S(*operands),
            OpCode::F32FromX32U(operands) => Selected::F32FromX32U(*operands),
            OpCode::F32FromX64S(operands) => Selected::F32FromX64S(*operands),
            OpCode::F32FromX64U(operands) => Selected::F32FromX64U(*operands),
            OpCode::F64FromX32S(operands) => Selected::F64FromX32S(*operands),
            OpCode::F64FromX32U(operands) => Selected::F64FromX32U(*operands),
            OpCode::F64FromX64S(operands) => Selected::F64FromX64S(*operands),
            OpCode::F64FromX64U(operands) => Selected::F64FromX64U(*operands),
            OpCode::X32FromF32S(operands) => Selected::X32FromF32S(*operands),
            OpCode::X32FromF32U(operands) => Selected::X32FromF32U(*operands),
            OpCode::X32FromF64S(operands) => Selected::X32FromF64S(*operands),
            OpCode::X32FromF64U(operands) => Selected::X32FromF64U(*operands),
            OpCode::X64FromF32S(operands) => Selected::X64FromF32S(*operands),
            OpCode::X64FromF32U(operands) => Selected::X64FromF32U(*operands),
            OpCode::X64FromF64S(operands) => Selected::X64FromF64S(*operands),
            OpCode::X64FromF64U(operands) => Selected::X64FromF64U(*operands),
            OpCode::X32FromF32SSat(operands) => {
                Selected::X32FromF32SSat(*operands)
            }
            OpCode::X32FromF32USat(operands) => {
                Selected::X32FromF32USat(*operands)
            }
            OpCode::X32FromF64SSat(operands) => {
                Selected::X32FromF64SSat(*operands)
            }
            OpCode::X32FromF64USat(operands) => {
                Selected::X32FromF64USat(*operands)
            }
            OpCode::X64FromF32SSat(operands) => {
                Selected::X64FromF32SSat(*operands)
            }
            OpCode::X64FromF32USat(operands) => {
                Selected::X64FromF32USat(*operands)
            }
            OpCode::X64FromF64SSat(operands) => {
                Selected::X64FromF64SSat(*operands)
            }
            OpCode::X64FromF64USat(operands) => {
                Selected::X64FromF64USat(*operands)
            }
            OpCode::FCopySign32(operands) => Selected::FCopySign32(*operands),
            OpCode::FCopySign64(operands) => Selected::FCopySign64(*operands),
            OpCode::Fadd32(operands) => Selected::Fadd32(*operands),
            OpCode::Fsub32(operands) => Selected::Fsub32(*operands),
            OpCode::Fmul32(operands) => Selected::Fmul32(*operands),
            OpCode::Fdiv32(operands) => Selected::Fdiv32(*operands),
            OpCode::Fmaximum32(operands) => Selected::Fmaximum32(*operands),
            OpCode::Fminimum32(operands) => Selected::Fminimum32(*operands),
            OpCode::Ftrunc32(operands) => Selected::Ftrunc32(*operands),
            OpCode::Ffloor32(operands) => Selected::Ffloor32(*operands),
            OpCode::Fceil32(operands) => Selected::Fceil32(*operands),
            OpCode::Fnearest32(operands) => Selected::Fnearest32(*operands),
            OpCode::Fsqrt32(operands) => Selected::Fsqrt32(*operands),
            OpCode::Fexp32(operands) => Selected::Fexp32(*operands),
            OpCode::Fexp64(operands) => Selected::Fexp64(*operands),
            OpCode::Flog32(operands) => Selected::Flog32(*operands),
            OpCode::Flog64(operands) => Selected::Flog64(*operands),
            OpCode::Fsin32(operands) => Selected::Fsin32(*operands),
            OpCode::Fsin64(operands) => Selected::Fsin64(*operands),
            OpCode::Fcos32(operands) => Selected::Fcos32(*operands),
            OpCode::Fcos64(operands) => Selected::Fcos64(*operands),
            OpCode::Ftanh32(operands) => Selected::Ftanh32(*operands),
            OpCode::Ftanh64(operands) => Selected::Ftanh64(*operands),
            OpCode::Ferf32(operands) => Selected::Ferf32(*operands),
            OpCode::Ferf64(operands) => Selected::Ferf64(*operands),
            OpCode::Fround32(operands) => Selected::Fround32(*operands),
            OpCode::Fround64(operands) => Selected::Fround64(*operands),
            OpCode::Fpow32(operands) => Selected::Fpow32(*operands),
            OpCode::Fpow64(operands) => Selected::Fpow64(*operands),
            OpCode::F32FromF16(operands) => Selected::F32FromF16(*operands),
            OpCode::F32FromBf16(operands) => Selected::F32FromBf16(*operands),
            OpCode::F32FromF8E4m3(operands) => {
                Selected::F32FromF8E4m3(*operands)
            }
            OpCode::F32FromF8E5m2(operands) => {
                Selected::F32FromF8E5m2(*operands)
            }
            OpCode::F16FromF32(operands) => Selected::F16FromF32(*operands),
            OpCode::Bf16FromF32(operands) => Selected::Bf16FromF32(*operands),
            OpCode::F8E4m3FromF32(operands) => {
                Selected::F8E4m3FromF32(*operands)
            }
            OpCode::F8E5m2FromF32(operands) => {
                Selected::F8E5m2FromF32(*operands)
            }
            OpCode::Fneg32(operands) => Selected::Fneg32(*operands),
            OpCode::Fabs32(operands) => Selected::Fabs32(*operands),
            OpCode::Fadd64(operands) => Selected::Fadd64(*operands),
            OpCode::Fsub64(operands) => Selected::Fsub64(*operands),
            OpCode::Fmul64(operands) => Selected::Fmul64(*operands),
            OpCode::Fdiv64(operands) => Selected::Fdiv64(*operands),
            OpCode::Fmaximum64(operands) => Selected::Fmaximum64(*operands),
            OpCode::Fminimum64(operands) => Selected::Fminimum64(*operands),
            OpCode::Ftrunc64(operands) => Selected::Ftrunc64(*operands),
            OpCode::Ffloor64(operands) => Selected::Ffloor64(*operands),
            OpCode::Fceil64(operands) => Selected::Fceil64(*operands),
            OpCode::Fnearest64(operands) => Selected::Fnearest64(*operands),
            OpCode::Fsqrt64(operands) => Selected::Fsqrt64(*operands),
            OpCode::Fneg64(operands) => Selected::Fneg64(*operands),
            OpCode::Fabs64(operands) => Selected::Fabs64(*operands),
            OpCode::Vconst128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "Vconst128 names the vector file, and this module declares none"
                    )
                }
                Selected::Vconst128(*operands)
            }
            OpCode::VLoad8x8SZ(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VLoad8x8SZ names the vector file, and this module declares none"
                    )
                }
                Selected::VLoad8x8SZ(*operands)
            }
            OpCode::VLoad8x8UZ(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VLoad8x8UZ names the vector file, and this module declares none"
                    )
                }
                Selected::VLoad8x8UZ(*operands)
            }
            OpCode::VLoad16x4LeSZ(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VLoad16x4LeSZ names the vector file, and this module declares none"
                    )
                }
                Selected::VLoad16x4LeSZ(*operands)
            }
            OpCode::VLoad16x4LeUZ(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VLoad16x4LeUZ names the vector file, and this module declares none"
                    )
                }
                Selected::VLoad16x4LeUZ(*operands)
            }
            OpCode::VLoad32x2LeSZ(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VLoad32x2LeSZ names the vector file, and this module declares none"
                    )
                }
                Selected::VLoad32x2LeSZ(*operands)
            }
            OpCode::VLoad32x2LeUZ(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VLoad32x2LeUZ names the vector file, and this module declares none"
                    )
                }
                Selected::VLoad32x2LeUZ(*operands)
            }
            OpCode::XExtractV8x16(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "XExtractV8x16 names the vector file, and this module declares none"
                    )
                }
                Selected::XExtractV8x16(*operands)
            }
            OpCode::XExtractV16x8(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "XExtractV16x8 names the vector file, and this module declares none"
                    )
                }
                Selected::XExtractV16x8(*operands)
            }
            OpCode::XExtractV32x4(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "XExtractV32x4 names the vector file, and this module declares none"
                    )
                }
                Selected::XExtractV32x4(*operands)
            }
            OpCode::XExtractV64x2(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "XExtractV64x2 names the vector file, and this module declares none"
                    )
                }
                Selected::XExtractV64x2(*operands)
            }
            OpCode::FExtractV32x4(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "FExtractV32x4 names the vector file, and this module declares none"
                    )
                }
                Selected::FExtractV32x4(*operands)
            }
            OpCode::FExtractV64x2(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "FExtractV64x2 names the vector file, and this module declares none"
                    )
                }
                Selected::FExtractV64x2(*operands)
            }
            OpCode::VInsertX8(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VInsertX8 names the vector file, and this module declares none"
                    )
                }
                Selected::VInsertX8(*operands)
            }
            OpCode::VInsertX16(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VInsertX16 names the vector file, and this module declares none"
                    )
                }
                Selected::VInsertX16(*operands)
            }
            OpCode::VInsertX32(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VInsertX32 names the vector file, and this module declares none"
                    )
                }
                Selected::VInsertX32(*operands)
            }
            OpCode::VInsertX64(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VInsertX64 names the vector file, and this module declares none"
                    )
                }
                Selected::VInsertX64(*operands)
            }
            OpCode::VInsertF32(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VInsertF32 names the vector file, and this module declares none"
                    )
                }
                Selected::VInsertF32(*operands)
            }
            OpCode::VInsertF64(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VInsertF64 names the vector file, and this module declares none"
                    )
                }
                Selected::VInsertF64(*operands)
            }
            OpCode::VShuffle(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VShuffle names the vector file, and this module declares none"
                    )
                }
                Selected::VShuffle(*operands)
            }
            OpCode::Xadd128(operands) => Selected::Xadd128(*operands),
            OpCode::Xsub128(operands) => Selected::Xsub128(*operands),
            OpCode::Xwidemul64S(operands) => Selected::Xwidemul64S(*operands),
            OpCode::Xwidemul64U(operands) => Selected::Xwidemul64U(*operands),
            OpCode::AtomicLoadI8(operands) => Selected::AtomicLoadI8(*operands),
            OpCode::AtomicLoadI16Little(operands) => {
                Selected::AtomicLoadI16Little(*operands)
            }
            OpCode::AtomicLoadI16Big(operands) => {
                Selected::AtomicLoadI16Big(*operands)
            }
            OpCode::AtomicLoadI32Little(operands) => {
                Selected::AtomicLoadI32Little(*operands)
            }
            OpCode::AtomicLoadI32Big(operands) => {
                Selected::AtomicLoadI32Big(*operands)
            }
            OpCode::AtomicLoadI64Little(operands) => {
                Selected::AtomicLoadI64Little(*operands)
            }
            OpCode::AtomicLoadI64Big(operands) => {
                Selected::AtomicLoadI64Big(*operands)
            }
            OpCode::AtomicStoreI8(operands) => {
                Selected::AtomicStoreI8(*operands)
            }
            OpCode::AtomicStoreI16Little(operands) => {
                Selected::AtomicStoreI16Little(*operands)
            }
            OpCode::AtomicStoreI16Big(operands) => {
                Selected::AtomicStoreI16Big(*operands)
            }
            OpCode::AtomicStoreI32Little(operands) => {
                Selected::AtomicStoreI32Little(*operands)
            }
            OpCode::AtomicStoreI32Big(operands) => {
                Selected::AtomicStoreI32Big(*operands)
            }
            OpCode::AtomicStoreI64Little(operands) => {
                Selected::AtomicStoreI64Little(*operands)
            }
            OpCode::AtomicStoreI64Big(operands) => {
                Selected::AtomicStoreI64Big(*operands)
            }
            OpCode::AtomicCompareAndSwapI8(operands) => {
                Selected::AtomicCompareAndSwapI8(*operands)
            }
            OpCode::AtomicCompareAndSwapI16Little(operands) => {
                Selected::AtomicCompareAndSwapI16Little(*operands)
            }
            OpCode::AtomicCompareAndSwapI16Big(operands) => {
                Selected::AtomicCompareAndSwapI16Big(*operands)
            }
            OpCode::AtomicCompareAndSwapI32Little(operands) => {
                Selected::AtomicCompareAndSwapI32Little(*operands)
            }
            OpCode::AtomicCompareAndSwapI32Big(operands) => {
                Selected::AtomicCompareAndSwapI32Big(*operands)
            }
            OpCode::AtomicCompareAndSwapI64Little(operands) => {
                Selected::AtomicCompareAndSwapI64Little(*operands)
            }
            OpCode::AtomicCompareAndSwapI64Big(operands) => {
                Selected::AtomicCompareAndSwapI64Big(*operands)
            }
            OpCode::AtomicAddI8(operands) => Selected::AtomicAddI8(*operands),
            OpCode::AtomicAddI16Little(operands) => {
                Selected::AtomicAddI16Little(*operands)
            }
            OpCode::AtomicAddI16Big(operands) => {
                Selected::AtomicAddI16Big(*operands)
            }
            OpCode::AtomicAddI32Little(operands) => {
                Selected::AtomicAddI32Little(*operands)
            }
            OpCode::AtomicAddI32Big(operands) => {
                Selected::AtomicAddI32Big(*operands)
            }
            OpCode::AtomicAddI64Little(operands) => {
                Selected::AtomicAddI64Little(*operands)
            }
            OpCode::AtomicAddI64Big(operands) => {
                Selected::AtomicAddI64Big(*operands)
            }
            OpCode::AtomicSubI8(operands) => Selected::AtomicSubI8(*operands),
            OpCode::AtomicSubI16Little(operands) => {
                Selected::AtomicSubI16Little(*operands)
            }
            OpCode::AtomicSubI16Big(operands) => {
                Selected::AtomicSubI16Big(*operands)
            }
            OpCode::AtomicSubI32Little(operands) => {
                Selected::AtomicSubI32Little(*operands)
            }
            OpCode::AtomicSubI32Big(operands) => {
                Selected::AtomicSubI32Big(*operands)
            }
            OpCode::AtomicSubI64Little(operands) => {
                Selected::AtomicSubI64Little(*operands)
            }
            OpCode::AtomicSubI64Big(operands) => {
                Selected::AtomicSubI64Big(*operands)
            }
            OpCode::AtomicAndI8(operands) => Selected::AtomicAndI8(*operands),
            OpCode::AtomicAndI16Little(operands) => {
                Selected::AtomicAndI16Little(*operands)
            }
            OpCode::AtomicAndI16Big(operands) => {
                Selected::AtomicAndI16Big(*operands)
            }
            OpCode::AtomicAndI32Little(operands) => {
                Selected::AtomicAndI32Little(*operands)
            }
            OpCode::AtomicAndI32Big(operands) => {
                Selected::AtomicAndI32Big(*operands)
            }
            OpCode::AtomicAndI64Little(operands) => {
                Selected::AtomicAndI64Little(*operands)
            }
            OpCode::AtomicAndI64Big(operands) => {
                Selected::AtomicAndI64Big(*operands)
            }
            OpCode::AtomicNandI8(operands) => Selected::AtomicNandI8(*operands),
            OpCode::AtomicNandI16Little(operands) => {
                Selected::AtomicNandI16Little(*operands)
            }
            OpCode::AtomicNandI16Big(operands) => {
                Selected::AtomicNandI16Big(*operands)
            }
            OpCode::AtomicNandI32Little(operands) => {
                Selected::AtomicNandI32Little(*operands)
            }
            OpCode::AtomicNandI32Big(operands) => {
                Selected::AtomicNandI32Big(*operands)
            }
            OpCode::AtomicNandI64Little(operands) => {
                Selected::AtomicNandI64Little(*operands)
            }
            OpCode::AtomicNandI64Big(operands) => {
                Selected::AtomicNandI64Big(*operands)
            }
            OpCode::AtomicOrI8(operands) => Selected::AtomicOrI8(*operands),
            OpCode::AtomicOrI16Little(operands) => {
                Selected::AtomicOrI16Little(*operands)
            }
            OpCode::AtomicOrI16Big(operands) => {
                Selected::AtomicOrI16Big(*operands)
            }
            OpCode::AtomicOrI32Little(operands) => {
                Selected::AtomicOrI32Little(*operands)
            }
            OpCode::AtomicOrI32Big(operands) => {
                Selected::AtomicOrI32Big(*operands)
            }
            OpCode::AtomicOrI64Little(operands) => {
                Selected::AtomicOrI64Little(*operands)
            }
            OpCode::AtomicOrI64Big(operands) => {
                Selected::AtomicOrI64Big(*operands)
            }
            OpCode::AtomicXorI8(operands) => Selected::AtomicXorI8(*operands),
            OpCode::AtomicXorI16Little(operands) => {
                Selected::AtomicXorI16Little(*operands)
            }
            OpCode::AtomicXorI16Big(operands) => {
                Selected::AtomicXorI16Big(*operands)
            }
            OpCode::AtomicXorI32Little(operands) => {
                Selected::AtomicXorI32Little(*operands)
            }
            OpCode::AtomicXorI32Big(operands) => {
                Selected::AtomicXorI32Big(*operands)
            }
            OpCode::AtomicXorI64Little(operands) => {
                Selected::AtomicXorI64Little(*operands)
            }
            OpCode::AtomicXorI64Big(operands) => {
                Selected::AtomicXorI64Big(*operands)
            }
            OpCode::AtomicExchangeI8(operands) => {
                Selected::AtomicExchangeI8(*operands)
            }
            OpCode::AtomicExchangeI16Little(operands) => {
                Selected::AtomicExchangeI16Little(*operands)
            }
            OpCode::AtomicExchangeI16Big(operands) => {
                Selected::AtomicExchangeI16Big(*operands)
            }
            OpCode::AtomicExchangeI32Little(operands) => {
                Selected::AtomicExchangeI32Little(*operands)
            }
            OpCode::AtomicExchangeI32Big(operands) => {
                Selected::AtomicExchangeI32Big(*operands)
            }
            OpCode::AtomicExchangeI64Little(operands) => {
                Selected::AtomicExchangeI64Little(*operands)
            }
            OpCode::AtomicExchangeI64Big(operands) => {
                Selected::AtomicExchangeI64Big(*operands)
            }
            OpCode::AtomicSignedMinI8(operands) => {
                Selected::AtomicSignedMinI8(*operands)
            }
            OpCode::AtomicSignedMinI16Little(operands) => {
                Selected::AtomicSignedMinI16Little(*operands)
            }
            OpCode::AtomicSignedMinI16Big(operands) => {
                Selected::AtomicSignedMinI16Big(*operands)
            }
            OpCode::AtomicSignedMinI32Little(operands) => {
                Selected::AtomicSignedMinI32Little(*operands)
            }
            OpCode::AtomicSignedMinI32Big(operands) => {
                Selected::AtomicSignedMinI32Big(*operands)
            }
            OpCode::AtomicSignedMinI64Little(operands) => {
                Selected::AtomicSignedMinI64Little(*operands)
            }
            OpCode::AtomicSignedMinI64Big(operands) => {
                Selected::AtomicSignedMinI64Big(*operands)
            }
            OpCode::AtomicSignedMaxI8(operands) => {
                Selected::AtomicSignedMaxI8(*operands)
            }
            OpCode::AtomicSignedMaxI16Little(operands) => {
                Selected::AtomicSignedMaxI16Little(*operands)
            }
            OpCode::AtomicSignedMaxI16Big(operands) => {
                Selected::AtomicSignedMaxI16Big(*operands)
            }
            OpCode::AtomicSignedMaxI32Little(operands) => {
                Selected::AtomicSignedMaxI32Little(*operands)
            }
            OpCode::AtomicSignedMaxI32Big(operands) => {
                Selected::AtomicSignedMaxI32Big(*operands)
            }
            OpCode::AtomicSignedMaxI64Little(operands) => {
                Selected::AtomicSignedMaxI64Little(*operands)
            }
            OpCode::AtomicSignedMaxI64Big(operands) => {
                Selected::AtomicSignedMaxI64Big(*operands)
            }
            OpCode::AtomicUnsignedMinI8(operands) => {
                Selected::AtomicUnsignedMinI8(*operands)
            }
            OpCode::AtomicUnsignedMinI16Little(operands) => {
                Selected::AtomicUnsignedMinI16Little(*operands)
            }
            OpCode::AtomicUnsignedMinI16Big(operands) => {
                Selected::AtomicUnsignedMinI16Big(*operands)
            }
            OpCode::AtomicUnsignedMinI32Little(operands) => {
                Selected::AtomicUnsignedMinI32Little(*operands)
            }
            OpCode::AtomicUnsignedMinI32Big(operands) => {
                Selected::AtomicUnsignedMinI32Big(*operands)
            }
            OpCode::AtomicUnsignedMinI64Little(operands) => {
                Selected::AtomicUnsignedMinI64Little(*operands)
            }
            OpCode::AtomicUnsignedMinI64Big(operands) => {
                Selected::AtomicUnsignedMinI64Big(*operands)
            }
            OpCode::AtomicUnsignedMaxI8(operands) => {
                Selected::AtomicUnsignedMaxI8(*operands)
            }
            OpCode::AtomicUnsignedMaxI16Little(operands) => {
                Selected::AtomicUnsignedMaxI16Little(*operands)
            }
            OpCode::AtomicUnsignedMaxI16Big(operands) => {
                Selected::AtomicUnsignedMaxI16Big(*operands)
            }
            OpCode::AtomicUnsignedMaxI32Little(operands) => {
                Selected::AtomicUnsignedMaxI32Little(*operands)
            }
            OpCode::AtomicUnsignedMaxI32Big(operands) => {
                Selected::AtomicUnsignedMaxI32Big(*operands)
            }
            OpCode::AtomicUnsignedMaxI64Little(operands) => {
                Selected::AtomicUnsignedMaxI64Little(*operands)
            }
            OpCode::AtomicUnsignedMaxI64Big(operands) => {
                Selected::AtomicUnsignedMaxI64Big(*operands)
            }
            OpCode::AtomicFence(operands) => Selected::AtomicFence(*operands),
            OpCode::VectorSplat8X128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorSplat8X128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorSplat8X128(*operands)
            }
            OpCode::VectorLoadX128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorLoadX128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorLoadX128(*operands)
            }
            OpCode::VectorStoreX128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorStoreX128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorStoreX128(*operands)
            }
            OpCode::VectorCompareEq8X128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorCompareEq8X128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorCompareEq8X128(*operands)
            }
            OpCode::VectorAndX128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorAndX128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorAndX128(*operands)
            }
            OpCode::VectorOrX128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorOrX128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorOrX128(*operands)
            }
            OpCode::VectorBitmask8X128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorBitmask8X128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorBitmask8X128(*operands)
            }
            OpCode::VectorSwizzle8X128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorSwizzle8X128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorSwizzle8X128(*operands)
            }
            OpCode::VectorShiftLeft8X128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorShiftLeft8X128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorShiftLeft8X128(*operands)
            }
            OpCode::VectorShiftRightUnsigned8X128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorShiftRightUnsigned8X128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorShiftRightUnsigned8X128(*operands)
            }
            OpCode::VectorShiftRightSigned8X128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorShiftRightSigned8X128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorShiftRightSigned8X128(*operands)
            }
            OpCode::VectorShuffle8X128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorShuffle8X128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorShuffle8X128(*operands)
            }
            OpCode::VectorCompareSlt8X128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorCompareSlt8X128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorCompareSlt8X128(*operands)
            }
            OpCode::VectorCompareSlteq8X128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorCompareSlteq8X128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorCompareSlteq8X128(*operands)
            }
            OpCode::VectorCompareUlt8X128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorCompareUlt8X128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorCompareUlt8X128(*operands)
            }
            OpCode::VectorCompareUlteq8X128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorCompareUlteq8X128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorCompareUlteq8X128(*operands)
            }
            OpCode::VectorSplat8X256(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorSplat8X256 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorSplat8X256(*operands)
            }
            OpCode::VectorLoadX256(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorLoadX256 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorLoadX256(*operands)
            }
            OpCode::VectorStoreX256(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorStoreX256 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorStoreX256(*operands)
            }
            OpCode::VectorCompareEq8X256(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorCompareEq8X256 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorCompareEq8X256(*operands)
            }
            OpCode::VectorAndX256(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorAndX256 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorAndX256(*operands)
            }
            OpCode::VectorOrX256(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorOrX256 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorOrX256(*operands)
            }
            OpCode::VectorBitmask8X256(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorBitmask8X256 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorBitmask8X256(*operands)
            }
            OpCode::VectorSwizzle8X256(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorSwizzle8X256 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorSwizzle8X256(*operands)
            }
            OpCode::VectorShiftLeft8X256(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorShiftLeft8X256 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorShiftLeft8X256(*operands)
            }
            OpCode::VectorShiftRightUnsigned8X256(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorShiftRightUnsigned8X256 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorShiftRightUnsigned8X256(*operands)
            }
            OpCode::VectorShiftRightSigned8X256(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorShiftRightSigned8X256 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorShiftRightSigned8X256(*operands)
            }
            OpCode::VectorShuffle8X256(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorShuffle8X256 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorShuffle8X256(*operands)
            }
            OpCode::VectorSplat8X512(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorSplat8X512 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorSplat8X512(*operands)
            }
            OpCode::VectorLoadX512(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorLoadX512 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorLoadX512(*operands)
            }
            OpCode::VectorStoreX512(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorStoreX512 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorStoreX512(*operands)
            }
            OpCode::VectorCompareEq8X512(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorCompareEq8X512 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorCompareEq8X512(*operands)
            }
            OpCode::VectorAndX512(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorAndX512 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorAndX512(*operands)
            }
            OpCode::VectorOrX512(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorOrX512 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorOrX512(*operands)
            }
            OpCode::VectorBitmask8X512(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorBitmask8X512 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorBitmask8X512(*operands)
            }
            OpCode::VectorSwizzle8X512(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorSwizzle8X512 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorSwizzle8X512(*operands)
            }
            OpCode::VectorShiftLeft8X512(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorShiftLeft8X512 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorShiftLeft8X512(*operands)
            }
            OpCode::VectorShiftRightUnsigned8X512(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorShiftRightUnsigned8X512 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorShiftRightUnsigned8X512(*operands)
            }
            OpCode::VectorShiftRightSigned8X512(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorShiftRightSigned8X512 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorShiftRightSigned8X512(*operands)
            }
            OpCode::VectorShuffle8X512(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorShuffle8X512 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorShuffle8X512(*operands)
            }
            OpCode::VectorLoadX128O64(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorLoadX128O64 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorLoadX128O64(*operands)
            }
            OpCode::VectorStoreX128O64(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorStoreX128O64 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorStoreX128O64(*operands)
            }
            OpCode::VectorLoadX256O64(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorLoadX256O64 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorLoadX256O64(*operands)
            }
            OpCode::VectorStoreX256O64(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorStoreX256O64 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorStoreX256O64(*operands)
            }
            OpCode::VectorLoadX512O64(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorLoadX512O64 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorLoadX512O64(*operands)
            }
            OpCode::VectorStoreX512O64(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorStoreX512O64 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorStoreX512O64(*operands)
            }
            OpCode::XLoad8U32O64(operands) => Selected::XLoad8U32O64(*operands),
            OpCode::XLoad8S32O64(operands) => Selected::XLoad8S32O64(*operands),
            OpCode::XLoad16LeU32O64(operands) => {
                Selected::XLoad16LeU32O64(*operands)
            }
            OpCode::XLoad16LeS32O64(operands) => {
                Selected::XLoad16LeS32O64(*operands)
            }
            OpCode::XLoad32LeO64(operands) => Selected::XLoad32LeO64(*operands),
            OpCode::XLoad64LeO64(operands) => Selected::XLoad64LeO64(*operands),
            OpCode::XStore8O64(operands) => Selected::XStore8O64(*operands),
            OpCode::XStore16LeO64(operands) => {
                Selected::XStore16LeO64(*operands)
            }
            OpCode::XStore32LeO64(operands) => {
                Selected::XStore32LeO64(*operands)
            }
            OpCode::XStore64LeO64(operands) => {
                Selected::XStore64LeO64(*operands)
            }
            OpCode::XLoad8U32G64(operands) => Selected::XLoad8U32G64(*operands),
            OpCode::XLoad8S32G64(operands) => Selected::XLoad8S32G64(*operands),
            OpCode::XLoad16LeU32G64(operands) => {
                Selected::XLoad16LeU32G64(*operands)
            }
            OpCode::XLoad16LeS32G64(operands) => {
                Selected::XLoad16LeS32G64(*operands)
            }
            OpCode::XLoad32LeG64(operands) => Selected::XLoad32LeG64(*operands),
            OpCode::XLoad64LeG64(operands) => Selected::XLoad64LeG64(*operands),
            OpCode::XStore8G64(operands) => Selected::XStore8G64(*operands),
            OpCode::XStore16LeG64(operands) => {
                Selected::XStore16LeG64(*operands)
            }
            OpCode::XStore32LeG64(operands) => {
                Selected::XStore32LeG64(*operands)
            }
            OpCode::XStore64LeG64(operands) => {
                Selected::XStore64LeG64(*operands)
            }
            OpCode::XLoad32LeS64O32(operands) => {
                Selected::XLoad32LeS64O32(*operands)
            }
            OpCode::XLoad32LeS64Z(operands) => {
                Selected::XLoad32LeS64Z(*operands)
            }
            OpCode::XLoad32LeS64G32(operands) => {
                Selected::XLoad32LeS64G32(*operands)
            }
            OpCode::XLoad32LeS64G32Bne(operands) => {
                Selected::XLoad32LeS64G32Bne(*operands)
            }
            OpCode::XLoad32LeS64O64(operands) => {
                Selected::XLoad32LeS64O64(*operands)
            }
            OpCode::XLoad32LeS64G64(operands) => {
                Selected::XLoad32LeS64G64(*operands)
            }
            OpCode::XLoad32BeS64O32(operands) => {
                Selected::XLoad32BeS64O32(*operands)
            }
            OpCode::VectorXorX128(operands) => {
                if !self.simd {
                    bail!(
                        Unsupported,
                        "VectorXorX128 names the vector file, and this module declares none"
                    )
                }
                Selected::VectorXorX128(*operands)
            }
            OpCode::XLoad8U32X32(operands) => Selected::XLoad8U32X32(*operands),
            OpCode::XLoad8S32X32(operands) => Selected::XLoad8S32X32(*operands),
            OpCode::XLoad16LeU32X32(operands) => {
                Selected::XLoad16LeU32X32(*operands)
            }
            OpCode::XLoad16LeS32X32(operands) => {
                Selected::XLoad16LeS32X32(*operands)
            }
            OpCode::XLoad32LeX32(operands) => Selected::XLoad32LeX32(*operands),
            OpCode::XLoad64LeX32(operands) => Selected::XLoad64LeX32(*operands),
            OpCode::XLoad32LeS64X32(operands) => {
                Selected::XLoad32LeS64X32(*operands)
            }
            OpCode::XStore8X32(operands) => Selected::XStore8X32(*operands),
            OpCode::XStore16LeX32(operands) => {
                Selected::XStore16LeX32(*operands)
            }
            OpCode::XStore32LeX32(operands) => {
                Selected::XStore32LeX32(*operands)
            }
            OpCode::XStore64LeX32(operands) => {
                Selected::XStore64LeX32(*operands)
            }
            OpCode::XLoad8U32X64(operands) => Selected::XLoad8U32X64(*operands),
            OpCode::XLoad8S32X64(operands) => Selected::XLoad8S32X64(*operands),
            OpCode::XLoad16LeU32X64(operands) => {
                Selected::XLoad16LeU32X64(*operands)
            }
            OpCode::XLoad16LeS32X64(operands) => {
                Selected::XLoad16LeS32X64(*operands)
            }
            OpCode::XLoad32LeX64(operands) => Selected::XLoad32LeX64(*operands),
            OpCode::XLoad64LeX64(operands) => Selected::XLoad64LeX64(*operands),
            OpCode::XLoad32LeS64X64(operands) => {
                Selected::XLoad32LeS64X64(*operands)
            }
            OpCode::XStore8X64(operands) => Selected::XStore8X64(*operands),
            OpCode::XStore16LeX64(operands) => {
                Selected::XStore16LeX64(*operands)
            }
            OpCode::XStore32LeX64(operands) => {
                Selected::XStore32LeX64(*operands)
            }
            OpCode::XStore64LeX64(operands) => {
                Selected::XStore64LeX64(*operands)
            }
            OpCode::Xsgt32(operands) => Selected::Xsgt32(*operands),
            OpCode::Xsgteq32(operands) => Selected::Xsgteq32(*operands),
            OpCode::Xugt32(operands) => Selected::Xugt32(*operands),
            OpCode::Xugteq32(operands) => Selected::Xugteq32(*operands),
            OpCode::Xsgt64(operands) => Selected::Xsgt64(*operands),
            OpCode::Xsgteq64(operands) => Selected::Xsgteq64(*operands),
            OpCode::Xugt64(operands) => Selected::Xugt64(*operands),
            OpCode::Xugteq64(operands) => Selected::Xugteq64(*operands),
            OpCode::BrIfXsgt32(operands) => Selected::BrIfXsgt32(*operands),
            OpCode::BrIfXsgteq32(operands) => Selected::BrIfXsgteq32(*operands),
            OpCode::BrIfXugt32(operands) => Selected::BrIfXugt32(*operands),
            OpCode::BrIfXugteq32(operands) => Selected::BrIfXugteq32(*operands),
            OpCode::BrIfXsgt64(operands) => Selected::BrIfXsgt64(*operands),
            OpCode::BrIfXsgteq64(operands) => Selected::BrIfXsgteq64(*operands),
            OpCode::BrIfXugt64(operands) => Selected::BrIfXugt64(*operands),
            OpCode::BrIfXugteq64(operands) => Selected::BrIfXugteq64(*operands),
            OpCode::MemoryCopy(operands) => Selected::MemoryCopy(*operands),
            OpCode::MemoryMove(operands) => Selected::MemoryMove(*operands),
            OpCode::MemorySet(operands) => Selected::MemorySet(*operands),
            OpCode::MemoryCompare(operands) => {
                Selected::MemoryCompare(*operands)
            }
            OpCode::MemoryCopy8(operands) => Selected::MemoryCopy8(*operands),
            OpCode::MemoryCopy64(operands) => Selected::MemoryCopy64(*operands),
            OpCode::DataAddress(operands) => Selected::DataAddress(*operands),
            OpCode::FunctionAddress(operands) => {
                Selected::FunctionAddress(*operands)
            }
            OpCode::Xlowbits32U6(operands) => Selected::Xlowbits32U6(*operands),
            OpCode::Xlowbits64U6(operands) => Selected::Xlowbits64U6(*operands),
            OpCode::XaddBrIfXneq32I32(operands) => {
                Selected::XaddBrIfXneq32I32(*operands)
            }
            OpCode::XaddBrIfXneq64I32(operands) => {
                Selected::XaddBrIfXneq64I32(*operands)
            }
            OpCode::Xacc32U32(operands) => Selected::Xacc32U32(*operands),
            OpCode::Xacc64U32(operands) => Selected::Xacc64U32(*operands),
            OpCode::Xand32U32(operands) => Selected::Xand32U32(*operands),
            OpCode::Xand64U32(operands) => Selected::Xand64U32(*operands),
            OpCode::EpipeRunHost(operands) => Selected::EpipeRunHost(*operands),
            OpCode::RuntimeWorkRead(operands) => {
                Selected::RuntimeWorkRead(*operands)
            }
            OpCode::RuntimeWorkAbort(operands) => {
                Selected::RuntimeWorkAbort(*operands)
            }
            OpCode::RuntimeWorkWake(operands) => {
                Selected::RuntimeWorkWake(*operands)
            }
            OpCode::RuntimeWorkWakeCurrent(operands) => {
                Selected::RuntimeWorkWakeCurrent(*operands)
            }
            OpCode::PacketDataLoad8Abs(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketDataLoad16BeAbs(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketDataLoad32BeAbs(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketDataLoad8Ind(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketDataLoad16BeInd(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketDataLoad32BeInd(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketMacLoad8Abs(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketMacLoad16BeAbs(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketMacLoad32BeAbs(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketMacLoad8Ind(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketMacLoad16BeInd(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketMacLoad32BeInd(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketNetworkLoad8Abs(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketNetworkLoad16BeAbs(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketNetworkLoad32BeAbs(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketNetworkLoad8Ind(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketNetworkLoad16BeInd(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketNetworkLoad32BeInd(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketDataStart(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketDataEnd(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            OpCode::PacketDataRange(operands) => {
                let _ = operands;
                bail!(Unsupported, "WebAssembly has no packet-context ABI")
            }
            ::polyasm_format::operator_codes!() => bail!(
                InvalidInput,
                "an operator row reaches selection as the call it executes"
            ),
        };
        Ok(1)
    }

    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        let Finishing { emits, into } = finishing;
        let mut machine = (*self).clone();
        machine.forget();
        Emitter::open(&mut machine, 0)?;
        for (index, emit) in emits.iter().enumerate() {
            let Some(at) = u32::try_from_usize(index) else {
                bail!(
                    InvalidData,
                    "a selection holds more rows than an index counts"
                )
            };
            let landed = emits.iter().any(|candidate| {
                (match candidate {
                    Selected::Jump(operands) => Some(operands.target),
                    Selected::BrIf(operands) => Some(operands.target),
                    Selected::BrIfNot(operands) => Some(operands.target),
                    Selected::BrIfXeq32(operands) => Some(operands.target),
                    Selected::BrIfXneq32(operands) => Some(operands.target),
                    Selected::BrIfXslt32(operands) => Some(operands.target),
                    Selected::BrIfXslteq32(operands) => Some(operands.target),
                    Selected::BrIfXult32(operands) => Some(operands.target),
                    Selected::BrIfXulteq32(operands) => Some(operands.target),
                    Selected::BrIfXeq64(operands) => Some(operands.target),
                    Selected::BrIfXneq64(operands) => Some(operands.target),
                    Selected::BrIfXslt64(operands) => Some(operands.target),
                    Selected::BrIfXslteq64(operands) => Some(operands.target),
                    Selected::BrIfXult64(operands) => Some(operands.target),
                    Selected::BrIfXulteq64(operands) => Some(operands.target),
                    Selected::BrIfXeq32I8(operands) => Some(operands.target),
                    Selected::BrIfXeq32I32(operands) => Some(operands.target),
                    Selected::BrIfXneq32I8(operands) => Some(operands.target),
                    Selected::BrIfXneq32I32(operands) => Some(operands.target),
                    Selected::BrIfXslt32I8(operands) => Some(operands.target),
                    Selected::BrIfXslt32I32(operands) => Some(operands.target),
                    Selected::BrIfXsgt32I8(operands) => Some(operands.target),
                    Selected::BrIfXsgt32I32(operands) => Some(operands.target),
                    Selected::BrIfXslteq32I8(operands) => Some(operands.target),
                    Selected::BrIfXslteq32I32(operands) => {
                        Some(operands.target)
                    }
                    Selected::BrIfXsgteq32I8(operands) => Some(operands.target),
                    Selected::BrIfXsgteq32I32(operands) => {
                        Some(operands.target)
                    }
                    Selected::BrIfXult32U8(operands) => Some(operands.target),
                    Selected::BrIfXult32U32(operands) => Some(operands.target),
                    Selected::BrIfXulteq32U8(operands) => Some(operands.target),
                    Selected::BrIfXulteq32U32(operands) => {
                        Some(operands.target)
                    }
                    Selected::BrIfXugt32U8(operands) => Some(operands.target),
                    Selected::BrIfXugt32U32(operands) => Some(operands.target),
                    Selected::BrIfXugteq32U8(operands) => Some(operands.target),
                    Selected::BrIfXugteq32U32(operands) => {
                        Some(operands.target)
                    }
                    Selected::BrIfXeq64I8(operands) => Some(operands.target),
                    Selected::BrIfXeq64I32(operands) => Some(operands.target),
                    Selected::BrIfXneq64I8(operands) => Some(operands.target),
                    Selected::BrIfXneq64I32(operands) => Some(operands.target),
                    Selected::BrIfXslt64I8(operands) => Some(operands.target),
                    Selected::BrIfXslt64I32(operands) => Some(operands.target),
                    Selected::BrIfXsgt64I8(operands) => Some(operands.target),
                    Selected::BrIfXsgt64I32(operands) => Some(operands.target),
                    Selected::BrIfXslteq64I8(operands) => Some(operands.target),
                    Selected::BrIfXslteq64I32(operands) => {
                        Some(operands.target)
                    }
                    Selected::BrIfXsgteq64I8(operands) => Some(operands.target),
                    Selected::BrIfXsgteq64I32(operands) => {
                        Some(operands.target)
                    }
                    Selected::BrIfXult64U8(operands) => Some(operands.target),
                    Selected::BrIfXult64U32(operands) => Some(operands.target),
                    Selected::BrIfXulteq64U8(operands) => Some(operands.target),
                    Selected::BrIfXulteq64U32(operands) => {
                        Some(operands.target)
                    }
                    Selected::BrIfXugt64U8(operands) => Some(operands.target),
                    Selected::BrIfXugt64U32(operands) => Some(operands.target),
                    Selected::BrIfXugteq64U8(operands) => Some(operands.target),
                    Selected::BrIfXugteq64U32(operands) => {
                        Some(operands.target)
                    }
                    Selected::BrIfXsgt32(operands) => Some(operands.target),
                    Selected::BrIfXsgteq32(operands) => Some(operands.target),
                    Selected::BrIfXugt32(operands) => Some(operands.target),
                    Selected::BrIfXugteq32(operands) => Some(operands.target),
                    Selected::BrIfXsgt64(operands) => Some(operands.target),
                    Selected::BrIfXsgteq64(operands) => Some(operands.target),
                    Selected::BrIfXugt64(operands) => Some(operands.target),
                    Selected::BrIfXugteq64(operands) => Some(operands.target),
                    Selected::XaddBrIfXneq32I32(operands) => {
                        Some(operands.landing)
                    }
                    Selected::XaddBrIfXneq64I32(operands) => {
                        Some(operands.landing)
                    }
                    _ => None,
                }) == Some(at)
            });
            if landed {
                machine.emit_label(Labeled { step: at })?;
            }
            match emit {
                Selected::Nop(operands) => {
                    machine.emit(&OpCode::Nop(*operands))
                }
                Selected::Ret(operands) => {
                    machine.emit(&OpCode::Ret(*operands))
                }
                Selected::Call(operands) => {
                    machine.emit(&OpCode::Call(*operands))
                }
                Selected::Call1(operands) => {
                    machine.emit(&OpCode::Call1(*operands))
                }
                Selected::Call2(operands) => {
                    machine.emit(&OpCode::Call2(*operands))
                }
                Selected::Call3(operands) => {
                    machine.emit(&OpCode::Call3(*operands))
                }
                Selected::Call4(operands) => {
                    machine.emit(&OpCode::Call4(*operands))
                }
                Selected::CallIndirect(operands) => {
                    machine.emit(&OpCode::CallIndirect(*operands))
                }
                Selected::Jump(operands) => {
                    machine.emit(&OpCode::Jump(*operands))
                }
                Selected::BrIf(operands) => {
                    machine.emit(&OpCode::BrIf(*operands))
                }
                Selected::BrIfNot(operands) => {
                    machine.emit(&OpCode::BrIfNot(*operands))
                }
                Selected::BrIfXeq32(operands) => {
                    machine.emit(&OpCode::BrIfXeq32(*operands))
                }
                Selected::BrIfXneq32(operands) => {
                    machine.emit(&OpCode::BrIfXneq32(*operands))
                }
                Selected::BrIfXslt32(operands) => {
                    machine.emit(&OpCode::BrIfXslt32(*operands))
                }
                Selected::BrIfXslteq32(operands) => {
                    machine.emit(&OpCode::BrIfXslteq32(*operands))
                }
                Selected::BrIfXult32(operands) => {
                    machine.emit(&OpCode::BrIfXult32(*operands))
                }
                Selected::BrIfXulteq32(operands) => {
                    machine.emit(&OpCode::BrIfXulteq32(*operands))
                }
                Selected::BrIfXeq64(operands) => {
                    machine.emit(&OpCode::BrIfXeq64(*operands))
                }
                Selected::BrIfXneq64(operands) => {
                    machine.emit(&OpCode::BrIfXneq64(*operands))
                }
                Selected::BrIfXslt64(operands) => {
                    machine.emit(&OpCode::BrIfXslt64(*operands))
                }
                Selected::BrIfXslteq64(operands) => {
                    machine.emit(&OpCode::BrIfXslteq64(*operands))
                }
                Selected::BrIfXult64(operands) => {
                    machine.emit(&OpCode::BrIfXult64(*operands))
                }
                Selected::BrIfXulteq64(operands) => {
                    machine.emit(&OpCode::BrIfXulteq64(*operands))
                }
                Selected::BrIfXeq32I8(operands) => {
                    machine.emit(&OpCode::BrIfXeq32I8(*operands))
                }
                Selected::BrIfXeq32I32(operands) => {
                    machine.emit(&OpCode::BrIfXeq32I32(*operands))
                }
                Selected::BrIfXneq32I8(operands) => {
                    machine.emit(&OpCode::BrIfXneq32I8(*operands))
                }
                Selected::BrIfXneq32I32(operands) => {
                    machine.emit(&OpCode::BrIfXneq32I32(*operands))
                }
                Selected::BrIfXslt32I8(operands) => {
                    machine.emit(&OpCode::BrIfXslt32I8(*operands))
                }
                Selected::BrIfXslt32I32(operands) => {
                    machine.emit(&OpCode::BrIfXslt32I32(*operands))
                }
                Selected::BrIfXsgt32I8(operands) => {
                    machine.emit(&OpCode::BrIfXsgt32I8(*operands))
                }
                Selected::BrIfXsgt32I32(operands) => {
                    machine.emit(&OpCode::BrIfXsgt32I32(*operands))
                }
                Selected::BrIfXslteq32I8(operands) => {
                    machine.emit(&OpCode::BrIfXslteq32I8(*operands))
                }
                Selected::BrIfXslteq32I32(operands) => {
                    machine.emit(&OpCode::BrIfXslteq32I32(*operands))
                }
                Selected::BrIfXsgteq32I8(operands) => {
                    machine.emit(&OpCode::BrIfXsgteq32I8(*operands))
                }
                Selected::BrIfXsgteq32I32(operands) => {
                    machine.emit(&OpCode::BrIfXsgteq32I32(*operands))
                }
                Selected::BrIfXult32U8(operands) => {
                    machine.emit(&OpCode::BrIfXult32U8(*operands))
                }
                Selected::BrIfXult32U32(operands) => {
                    machine.emit(&OpCode::BrIfXult32U32(*operands))
                }
                Selected::BrIfXulteq32U8(operands) => {
                    machine.emit(&OpCode::BrIfXulteq32U8(*operands))
                }
                Selected::BrIfXulteq32U32(operands) => {
                    machine.emit(&OpCode::BrIfXulteq32U32(*operands))
                }
                Selected::BrIfXugt32U8(operands) => {
                    machine.emit(&OpCode::BrIfXugt32U8(*operands))
                }
                Selected::BrIfXugt32U32(operands) => {
                    machine.emit(&OpCode::BrIfXugt32U32(*operands))
                }
                Selected::BrIfXugteq32U8(operands) => {
                    machine.emit(&OpCode::BrIfXugteq32U8(*operands))
                }
                Selected::BrIfXugteq32U32(operands) => {
                    machine.emit(&OpCode::BrIfXugteq32U32(*operands))
                }
                Selected::BrIfXeq64I8(operands) => {
                    machine.emit(&OpCode::BrIfXeq64I8(*operands))
                }
                Selected::BrIfXeq64I32(operands) => {
                    machine.emit(&OpCode::BrIfXeq64I32(*operands))
                }
                Selected::BrIfXneq64I8(operands) => {
                    machine.emit(&OpCode::BrIfXneq64I8(*operands))
                }
                Selected::BrIfXneq64I32(operands) => {
                    machine.emit(&OpCode::BrIfXneq64I32(*operands))
                }
                Selected::BrIfXslt64I8(operands) => {
                    machine.emit(&OpCode::BrIfXslt64I8(*operands))
                }
                Selected::BrIfXslt64I32(operands) => {
                    machine.emit(&OpCode::BrIfXslt64I32(*operands))
                }
                Selected::BrIfXsgt64I8(operands) => {
                    machine.emit(&OpCode::BrIfXsgt64I8(*operands))
                }
                Selected::BrIfXsgt64I32(operands) => {
                    machine.emit(&OpCode::BrIfXsgt64I32(*operands))
                }
                Selected::BrIfXslteq64I8(operands) => {
                    machine.emit(&OpCode::BrIfXslteq64I8(*operands))
                }
                Selected::BrIfXslteq64I32(operands) => {
                    machine.emit(&OpCode::BrIfXslteq64I32(*operands))
                }
                Selected::BrIfXsgteq64I8(operands) => {
                    machine.emit(&OpCode::BrIfXsgteq64I8(*operands))
                }
                Selected::BrIfXsgteq64I32(operands) => {
                    machine.emit(&OpCode::BrIfXsgteq64I32(*operands))
                }
                Selected::BrIfXult64U8(operands) => {
                    machine.emit(&OpCode::BrIfXult64U8(*operands))
                }
                Selected::BrIfXult64U32(operands) => {
                    machine.emit(&OpCode::BrIfXult64U32(*operands))
                }
                Selected::BrIfXulteq64U8(operands) => {
                    machine.emit(&OpCode::BrIfXulteq64U8(*operands))
                }
                Selected::BrIfXulteq64U32(operands) => {
                    machine.emit(&OpCode::BrIfXulteq64U32(*operands))
                }
                Selected::BrIfXugt64U8(operands) => {
                    machine.emit(&OpCode::BrIfXugt64U8(*operands))
                }
                Selected::BrIfXugt64U32(operands) => {
                    machine.emit(&OpCode::BrIfXugt64U32(*operands))
                }
                Selected::BrIfXugteq64U8(operands) => {
                    machine.emit(&OpCode::BrIfXugteq64U8(*operands))
                }
                Selected::BrIfXugteq64U32(operands) => {
                    machine.emit(&OpCode::BrIfXugteq64U32(*operands))
                }
                Selected::BrTable32 => bail!(
                    Unsupported,
                    "BrTable32 is the record dispatch rather than a standalone step"
                ),
                Selected::Xmov(operands) => {
                    machine.emit(&OpCode::Xmov(*operands))
                }
                Selected::Xzero(operands) => {
                    machine.emit(&OpCode::Xzero(*operands))
                }
                Selected::Xone(operands) => {
                    machine.emit(&OpCode::Xone(*operands))
                }
                Selected::Xconst8(operands) => {
                    machine.emit(&OpCode::Xconst8(*operands))
                }
                Selected::Xconst16(operands) => {
                    machine.emit(&OpCode::Xconst16(*operands))
                }
                Selected::Xconst32(operands) => {
                    machine.emit(&OpCode::Xconst32(*operands))
                }
                Selected::Xconst64(operands) => {
                    machine.emit(&OpCode::Xconst64(*operands))
                }
                Selected::Xadd32(operands) => {
                    machine.emit(&OpCode::Xadd32(*operands))
                }
                Selected::Xadd32U8(operands) => {
                    machine.emit(&OpCode::Xadd32U8(*operands))
                }
                Selected::Xadd32U32(operands) => {
                    machine.emit(&OpCode::Xadd32U32(*operands))
                }
                Selected::Xadd64(operands) => {
                    machine.emit(&OpCode::Xadd64(*operands))
                }
                Selected::Xadd64U8(operands) => {
                    machine.emit(&OpCode::Xadd64U8(*operands))
                }
                Selected::Xadd64U32(operands) => {
                    machine.emit(&OpCode::Xadd64U32(*operands))
                }
                Selected::Xmadd32(operands) => {
                    machine.emit(&OpCode::Xmadd32(*operands))
                }
                Selected::Xmadd64(operands) => {
                    machine.emit(&OpCode::Xmadd64(*operands))
                }
                Selected::Xsub32(operands) => {
                    machine.emit(&OpCode::Xsub32(*operands))
                }
                Selected::Xsub32U8(operands) => {
                    machine.emit(&OpCode::Xsub32U8(*operands))
                }
                Selected::Xsub32U32(operands) => {
                    machine.emit(&OpCode::Xsub32U32(*operands))
                }
                Selected::Xsub64(operands) => {
                    machine.emit(&OpCode::Xsub64(*operands))
                }
                Selected::Xsub64U8(operands) => {
                    machine.emit(&OpCode::Xsub64U8(*operands))
                }
                Selected::Xsub64U32(operands) => {
                    machine.emit(&OpCode::Xsub64U32(*operands))
                }
                Selected::XMul32(operands) => {
                    machine.emit(&OpCode::XMul32(*operands))
                }
                Selected::Xmul32S8(operands) => {
                    machine.emit(&OpCode::Xmul32S8(*operands))
                }
                Selected::Xmul32S32(operands) => {
                    machine.emit(&OpCode::Xmul32S32(*operands))
                }
                Selected::XMul64(operands) => {
                    machine.emit(&OpCode::XMul64(*operands))
                }
                Selected::Xmul64S8(operands) => {
                    machine.emit(&OpCode::Xmul64S8(*operands))
                }
                Selected::Xmul64S32(operands) => {
                    machine.emit(&OpCode::Xmul64S32(*operands))
                }
                Selected::Xctz32(operands) => {
                    machine.emit(&OpCode::Xctz32(*operands))
                }
                Selected::Xctz64(operands) => {
                    machine.emit(&OpCode::Xctz64(*operands))
                }
                Selected::Xclz32(operands) => {
                    machine.emit(&OpCode::Xclz32(*operands))
                }
                Selected::Xclz64(operands) => {
                    machine.emit(&OpCode::Xclz64(*operands))
                }
                Selected::Xpopcnt32(operands) => {
                    machine.emit(&OpCode::Xpopcnt32(*operands))
                }
                Selected::Xpopcnt64(operands) => {
                    machine.emit(&OpCode::Xpopcnt64(*operands))
                }
                Selected::Xrotl32(operands) => {
                    machine.emit(&OpCode::Xrotl32(*operands))
                }
                Selected::Xrotl64(operands) => {
                    machine.emit(&OpCode::Xrotl64(*operands))
                }
                Selected::Xrotr32(operands) => {
                    machine.emit(&OpCode::Xrotr32(*operands))
                }
                Selected::Xrotr64(operands) => {
                    machine.emit(&OpCode::Xrotr64(*operands))
                }
                Selected::Xshl32(operands) => {
                    machine.emit(&OpCode::Xshl32(*operands))
                }
                Selected::Xshr32S(operands) => {
                    machine.emit(&OpCode::Xshr32S(*operands))
                }
                Selected::Xshr32U(operands) => {
                    machine.emit(&OpCode::Xshr32U(*operands))
                }
                Selected::Xshl64(operands) => {
                    machine.emit(&OpCode::Xshl64(*operands))
                }
                Selected::Xshr64S(operands) => {
                    machine.emit(&OpCode::Xshr64S(*operands))
                }
                Selected::Xshr64U(operands) => {
                    machine.emit(&OpCode::Xshr64U(*operands))
                }
                Selected::Xshl32U6(operands) => {
                    machine.emit(&OpCode::Xshl32U6(*operands))
                }
                Selected::Xshr32SU6(operands) => {
                    machine.emit(&OpCode::Xshr32SU6(*operands))
                }
                Selected::Xshr32UU6(operands) => {
                    machine.emit(&OpCode::Xshr32UU6(*operands))
                }
                Selected::Xshl64U6(operands) => {
                    machine.emit(&OpCode::Xshl64U6(*operands))
                }
                Selected::Xshr64SU6(operands) => {
                    machine.emit(&OpCode::Xshr64SU6(*operands))
                }
                Selected::Xshr64UU6(operands) => {
                    machine.emit(&OpCode::Xshr64UU6(*operands))
                }
                Selected::Xneg32(operands) => {
                    machine.emit(&OpCode::Xneg32(*operands))
                }
                Selected::Xneg64(operands) => {
                    machine.emit(&OpCode::Xneg64(*operands))
                }
                Selected::Xeq64(operands) => {
                    machine.emit(&OpCode::Xeq64(*operands))
                }
                Selected::Xneq64(operands) => {
                    machine.emit(&OpCode::Xneq64(*operands))
                }
                Selected::Xslt64(operands) => {
                    machine.emit(&OpCode::Xslt64(*operands))
                }
                Selected::Xslteq64(operands) => {
                    machine.emit(&OpCode::Xslteq64(*operands))
                }
                Selected::Xult64(operands) => {
                    machine.emit(&OpCode::Xult64(*operands))
                }
                Selected::Xulteq64(operands) => {
                    machine.emit(&OpCode::Xulteq64(*operands))
                }
                Selected::Xeq32(operands) => {
                    machine.emit(&OpCode::Xeq32(*operands))
                }
                Selected::Xneq32(operands) => {
                    machine.emit(&OpCode::Xneq32(*operands))
                }
                Selected::Xslt32(operands) => {
                    machine.emit(&OpCode::Xslt32(*operands))
                }
                Selected::Xslteq32(operands) => {
                    machine.emit(&OpCode::Xslteq32(*operands))
                }
                Selected::Xult32(operands) => {
                    machine.emit(&OpCode::Xult32(*operands))
                }
                Selected::Xulteq32(operands) => {
                    machine.emit(&OpCode::Xulteq32(*operands))
                }
                Selected::XLoad8U32O32(operands) => {
                    machine.emit(&OpCode::XLoad8U32O32(*operands))
                }
                Selected::XLoad8S32O32(operands) => {
                    machine.emit(&OpCode::XLoad8S32O32(*operands))
                }
                Selected::XLoad16LeU32O32(operands) => {
                    machine.emit(&OpCode::XLoad16LeU32O32(*operands))
                }
                Selected::XLoad16LeS32O32(operands) => {
                    machine.emit(&OpCode::XLoad16LeS32O32(*operands))
                }
                Selected::XLoad32LeO32(operands) => {
                    machine.emit(&OpCode::XLoad32LeO32(*operands))
                }
                Selected::XLoad64LeO32(operands) => {
                    machine.emit(&OpCode::XLoad64LeO32(*operands))
                }
                Selected::XStore8O32(operands) => {
                    machine.emit(&OpCode::XStore8O32(*operands))
                }
                Selected::XStore16LeO32(operands) => {
                    machine.emit(&OpCode::XStore16LeO32(*operands))
                }
                Selected::XStore32LeO32(operands) => {
                    machine.emit(&OpCode::XStore32LeO32(*operands))
                }
                Selected::XStore64LeO32(operands) => {
                    machine.emit(&OpCode::XStore64LeO32(*operands))
                }
                Selected::XLoad8U32Z(operands) => {
                    machine.emit(&OpCode::XLoad8U32Z(*operands))
                }
                Selected::XLoad8S32Z(operands) => {
                    machine.emit(&OpCode::XLoad8S32Z(*operands))
                }
                Selected::XLoad16LeU32Z(operands) => {
                    machine.emit(&OpCode::XLoad16LeU32Z(*operands))
                }
                Selected::XLoad16LeS32Z(operands) => {
                    machine.emit(&OpCode::XLoad16LeS32Z(*operands))
                }
                Selected::XLoad32LeZ(operands) => {
                    machine.emit(&OpCode::XLoad32LeZ(*operands))
                }
                Selected::XLoad64LeZ(operands) => {
                    machine.emit(&OpCode::XLoad64LeZ(*operands))
                }
                Selected::XStore8Z(operands) => {
                    machine.emit(&OpCode::XStore8Z(*operands))
                }
                Selected::XStore16LeZ(operands) => {
                    machine.emit(&OpCode::XStore16LeZ(*operands))
                }
                Selected::XStore32LeZ(operands) => {
                    machine.emit(&OpCode::XStore32LeZ(*operands))
                }
                Selected::XStore64LeZ(operands) => {
                    machine.emit(&OpCode::XStore64LeZ(*operands))
                }
                Selected::XLoad8U32G32(operands) => {
                    machine.emit(&OpCode::XLoad8U32G32(*operands))
                }
                Selected::XLoad8S32G32(operands) => {
                    machine.emit(&OpCode::XLoad8S32G32(*operands))
                }
                Selected::XLoad16LeU32G32(operands) => {
                    machine.emit(&OpCode::XLoad16LeU32G32(*operands))
                }
                Selected::XLoad16LeS32G32(operands) => {
                    machine.emit(&OpCode::XLoad16LeS32G32(*operands))
                }
                Selected::XLoad32LeG32(operands) => {
                    machine.emit(&OpCode::XLoad32LeG32(*operands))
                }
                Selected::XLoad64LeG32(operands) => {
                    machine.emit(&OpCode::XLoad64LeG32(*operands))
                }
                Selected::XStore8G32(operands) => {
                    machine.emit(&OpCode::XStore8G32(*operands))
                }
                Selected::XStore16LeG32(operands) => {
                    machine.emit(&OpCode::XStore16LeG32(*operands))
                }
                Selected::XStore32LeG32(operands) => {
                    machine.emit(&OpCode::XStore32LeG32(*operands))
                }
                Selected::XStore64LeG32(operands) => {
                    machine.emit(&OpCode::XStore64LeG32(*operands))
                }
                Selected::XLoad8U32G32Bne(operands) => {
                    machine.emit(&OpCode::XLoad8U32G32Bne(*operands))
                }
                Selected::XLoad8S32G32Bne(operands) => {
                    machine.emit(&OpCode::XLoad8S32G32Bne(*operands))
                }
                Selected::XLoad16LeU32G32Bne(operands) => {
                    machine.emit(&OpCode::XLoad16LeU32G32Bne(*operands))
                }
                Selected::XLoad16LeS32G32Bne(operands) => {
                    machine.emit(&OpCode::XLoad16LeS32G32Bne(*operands))
                }
                Selected::XLoad32LeG32Bne(operands) => {
                    machine.emit(&OpCode::XLoad32LeG32Bne(*operands))
                }
                Selected::XLoad64LeG32Bne(operands) => {
                    machine.emit(&OpCode::XLoad64LeG32Bne(*operands))
                }
                Selected::XStore8G32Bne(operands) => {
                    machine.emit(&OpCode::XStore8G32Bne(*operands))
                }
                Selected::XStore16LeG32Bne(operands) => {
                    machine.emit(&OpCode::XStore16LeG32Bne(*operands))
                }
                Selected::XStore32LeG32Bne(operands) => {
                    machine.emit(&OpCode::XStore32LeG32Bne(*operands))
                }
                Selected::XStore64LeG32Bne(operands) => {
                    machine.emit(&OpCode::XStore64LeG32Bne(*operands))
                }
                Selected::PushFrame(operands) => {
                    machine.emit(&OpCode::PushFrame(*operands))
                }
                Selected::PopFrame(operands) => {
                    machine.emit(&OpCode::PopFrame(*operands))
                }
                Selected::PushFrameSave(operands) => {
                    machine.emit(&OpCode::PushFrameSave(*operands))
                }
                Selected::PopFrameRestore(operands) => {
                    machine.emit(&OpCode::PopFrameRestore(*operands))
                }
                Selected::StackAlloc32(operands) => {
                    machine.emit(&OpCode::StackAlloc32(*operands))
                }
                Selected::StackFree32(operands) => {
                    machine.emit(&OpCode::StackFree32(*operands))
                }
                Selected::Zext8(operands) => {
                    machine.emit(&OpCode::Zext8(*operands))
                }
                Selected::Zext16(operands) => {
                    machine.emit(&OpCode::Zext16(*operands))
                }
                Selected::Zext32(operands) => {
                    machine.emit(&OpCode::Zext32(*operands))
                }
                Selected::Sext8(operands) => {
                    machine.emit(&OpCode::Sext8(*operands))
                }
                Selected::Sext16(operands) => {
                    machine.emit(&OpCode::Sext16(*operands))
                }
                Selected::Sext32(operands) => {
                    machine.emit(&OpCode::Sext32(*operands))
                }
                Selected::XAbs32(operands) => {
                    machine.emit(&OpCode::XAbs32(*operands))
                }
                Selected::XAbs64(operands) => {
                    machine.emit(&OpCode::XAbs64(*operands))
                }
                Selected::XDiv32S(operands) => {
                    machine.emit(&OpCode::XDiv32S(*operands))
                }
                Selected::XDiv64S(operands) => {
                    machine.emit(&OpCode::XDiv64S(*operands))
                }
                Selected::XDiv32U(operands) => {
                    machine.emit(&OpCode::XDiv32U(*operands))
                }
                Selected::XDiv64U(operands) => {
                    machine.emit(&OpCode::XDiv64U(*operands))
                }
                Selected::XRem32S(operands) => {
                    machine.emit(&OpCode::XRem32S(*operands))
                }
                Selected::XRem64S(operands) => {
                    machine.emit(&OpCode::XRem64S(*operands))
                }
                Selected::XRem32U(operands) => {
                    machine.emit(&OpCode::XRem32U(*operands))
                }
                Selected::XRem64U(operands) => {
                    machine.emit(&OpCode::XRem64U(*operands))
                }
                Selected::XBand32(operands) => {
                    machine.emit(&OpCode::XBand32(*operands))
                }
                Selected::Xband32S8(operands) => {
                    machine.emit(&OpCode::Xband32S8(*operands))
                }
                Selected::Xband32S32(operands) => {
                    machine.emit(&OpCode::Xband32S32(*operands))
                }
                Selected::XBand64(operands) => {
                    machine.emit(&OpCode::XBand64(*operands))
                }
                Selected::Xband64S8(operands) => {
                    machine.emit(&OpCode::Xband64S8(*operands))
                }
                Selected::Xband64S32(operands) => {
                    machine.emit(&OpCode::Xband64S32(*operands))
                }
                Selected::XBor32(operands) => {
                    machine.emit(&OpCode::XBor32(*operands))
                }
                Selected::Xbor32S8(operands) => {
                    machine.emit(&OpCode::Xbor32S8(*operands))
                }
                Selected::Xbor32S32(operands) => {
                    machine.emit(&OpCode::Xbor32S32(*operands))
                }
                Selected::XBor64(operands) => {
                    machine.emit(&OpCode::XBor64(*operands))
                }
                Selected::Xbor64S8(operands) => {
                    machine.emit(&OpCode::Xbor64S8(*operands))
                }
                Selected::Xbor64S32(operands) => {
                    machine.emit(&OpCode::Xbor64S32(*operands))
                }
                Selected::XBxor32(operands) => {
                    machine.emit(&OpCode::XBxor32(*operands))
                }
                Selected::Xbxor32S8(operands) => {
                    machine.emit(&OpCode::Xbxor32S8(*operands))
                }
                Selected::Xbxor32S32(operands) => {
                    machine.emit(&OpCode::Xbxor32S32(*operands))
                }
                Selected::XBxor64(operands) => {
                    machine.emit(&OpCode::XBxor64(*operands))
                }
                Selected::Xbxor64S8(operands) => {
                    machine.emit(&OpCode::Xbxor64S8(*operands))
                }
                Selected::Xbxor64S32(operands) => {
                    machine.emit(&OpCode::Xbxor64S32(*operands))
                }
                Selected::XBnot32(operands) => {
                    machine.emit(&OpCode::XBnot32(*operands))
                }
                Selected::XBnot64(operands) => {
                    machine.emit(&OpCode::XBnot64(*operands))
                }
                Selected::Xmin32U(operands) => {
                    machine.emit(&OpCode::Xmin32U(*operands))
                }
                Selected::Xmin32S(operands) => {
                    machine.emit(&OpCode::Xmin32S(*operands))
                }
                Selected::Xmax32U(operands) => {
                    machine.emit(&OpCode::Xmax32U(*operands))
                }
                Selected::Xmax32S(operands) => {
                    machine.emit(&OpCode::Xmax32S(*operands))
                }
                Selected::Xmin64U(operands) => {
                    machine.emit(&OpCode::Xmin64U(*operands))
                }
                Selected::Xmin64S(operands) => {
                    machine.emit(&OpCode::Xmin64S(*operands))
                }
                Selected::Xmax64U(operands) => {
                    machine.emit(&OpCode::Xmax64U(*operands))
                }
                Selected::Xmax64S(operands) => {
                    machine.emit(&OpCode::Xmax64S(*operands))
                }
                Selected::XSelect32(operands) => {
                    machine.emit(&OpCode::XSelect32(*operands))
                }
                Selected::XSelect64(operands) => {
                    machine.emit(&OpCode::XSelect64(*operands))
                }
                Selected::Trap(operands) => {
                    machine.emit(&OpCode::Trap(*operands))
                }
                Selected::CallIndirectHost(operands) => {
                    machine.emit(&OpCode::CallIndirectHost(*operands))
                }
                Selected::Xpcadd(operands) => {
                    machine.emit(&OpCode::Xpcadd(*operands))
                }
                Selected::XmovFp(operands) => {
                    machine.emit(&OpCode::XmovFp(*operands))
                }
                Selected::XmovLr(operands) => {
                    machine.emit(&OpCode::XmovLr(*operands))
                }
                Selected::Bswap16(operands) => {
                    machine.emit(&OpCode::Bswap16(*operands))
                }
                Selected::XSpill64(operands) => {
                    machine.emit(&OpCode::XSpill64(*operands))
                }
                Selected::XRestore64(operands) => {
                    machine.emit(&OpCode::XRestore64(*operands))
                }
                Selected::Bswap32(operands) => {
                    machine.emit(&OpCode::Bswap32(*operands))
                }
                Selected::Bswap64(operands) => {
                    machine.emit(&OpCode::Bswap64(*operands))
                }
                Selected::Xadd32UoverflowTrap(operands) => {
                    machine.emit(&OpCode::Xadd32UoverflowTrap(*operands))
                }
                Selected::Xadd64UoverflowTrap(operands) => {
                    machine.emit(&OpCode::Xadd64UoverflowTrap(*operands))
                }
                Selected::XMulHi64S(operands) => {
                    machine.emit(&OpCode::XMulHi64S(*operands))
                }
                Selected::XMulHi64U(operands) => {
                    machine.emit(&OpCode::XMulHi64U(*operands))
                }
                Selected::Xbmask32(operands) => {
                    machine.emit(&OpCode::Xbmask32(*operands))
                }
                Selected::Xbmask64(operands) => {
                    machine.emit(&OpCode::Xbmask64(*operands))
                }
                Selected::XLoad16BeU32O32(operands) => {
                    machine.emit(&OpCode::XLoad16BeU32O32(*operands))
                }
                Selected::XLoad16BeS32O32(operands) => {
                    machine.emit(&OpCode::XLoad16BeS32O32(*operands))
                }
                Selected::XLoad32BeO32(operands) => {
                    machine.emit(&OpCode::XLoad32BeO32(*operands))
                }
                Selected::XLoad64BeO32(operands) => {
                    machine.emit(&OpCode::XLoad64BeO32(*operands))
                }
                Selected::XStore16BeO32(operands) => {
                    machine.emit(&OpCode::XStore16BeO32(*operands))
                }
                Selected::XStore32BeO32(operands) => {
                    machine.emit(&OpCode::XStore32BeO32(*operands))
                }
                Selected::XStore64BeO32(operands) => {
                    machine.emit(&OpCode::XStore64BeO32(*operands))
                }
                Selected::Fload32BeO32(operands) => {
                    machine.emit(&OpCode::Fload32BeO32(*operands))
                }
                Selected::Fload64BeO32(operands) => {
                    machine.emit(&OpCode::Fload64BeO32(*operands))
                }
                Selected::Fstore32BeO32(operands) => {
                    machine.emit(&OpCode::Fstore32BeO32(*operands))
                }
                Selected::Fstore64BeO32(operands) => {
                    machine.emit(&OpCode::Fstore64BeO32(*operands))
                }
                Selected::Fload32LeO32(operands) => {
                    machine.emit(&OpCode::Fload32LeO32(*operands))
                }
                Selected::Fload64LeO32(operands) => {
                    machine.emit(&OpCode::Fload64LeO32(*operands))
                }
                Selected::Fstore32LeO32(operands) => {
                    machine.emit(&OpCode::Fstore32LeO32(*operands))
                }
                Selected::Fstore64LeO32(operands) => {
                    machine.emit(&OpCode::Fstore64LeO32(*operands))
                }
                Selected::Fload32LeO64(operands) => {
                    machine.emit(&OpCode::Fload32LeO64(*operands))
                }
                Selected::Fload64LeO64(operands) => {
                    machine.emit(&OpCode::Fload64LeO64(*operands))
                }
                Selected::Fstore32LeO64(operands) => {
                    machine.emit(&OpCode::Fstore32LeO64(*operands))
                }
                Selected::Fstore64LeO64(operands) => {
                    machine.emit(&OpCode::Fstore64LeO64(*operands))
                }
                Selected::Fload32LeZ(operands) => {
                    machine.emit(&OpCode::Fload32LeZ(*operands))
                }
                Selected::Fload64LeZ(operands) => {
                    machine.emit(&OpCode::Fload64LeZ(*operands))
                }
                Selected::Fstore32LeZ(operands) => {
                    machine.emit(&OpCode::Fstore32LeZ(*operands))
                }
                Selected::Fstore64LeZ(operands) => {
                    machine.emit(&OpCode::Fstore64LeZ(*operands))
                }
                Selected::Fload32LeG32(operands) => {
                    machine.emit(&OpCode::Fload32LeG32(*operands))
                }
                Selected::Fload64LeG32(operands) => {
                    machine.emit(&OpCode::Fload64LeG32(*operands))
                }
                Selected::Fstore32LeG32(operands) => {
                    machine.emit(&OpCode::Fstore32LeG32(*operands))
                }
                Selected::Fstore64LeG32(operands) => {
                    machine.emit(&OpCode::Fstore64LeG32(*operands))
                }
                Selected::VLoad128O32(operands) => {
                    machine.emit(&OpCode::VLoad128O32(*operands))
                }
                Selected::Vstore128LeO32(operands) => {
                    machine.emit(&OpCode::Vstore128LeO32(*operands))
                }
                Selected::VLoad128Z(operands) => {
                    machine.emit(&OpCode::VLoad128Z(*operands))
                }
                Selected::Vstore128LeZ(operands) => {
                    machine.emit(&OpCode::Vstore128LeZ(*operands))
                }
                Selected::VLoad128G32(operands) => {
                    machine.emit(&OpCode::VLoad128G32(*operands))
                }
                Selected::Vstore128LeG32(operands) => {
                    machine.emit(&OpCode::Vstore128LeG32(*operands))
                }
                Selected::Fmov(operands) => {
                    machine.emit(&OpCode::Fmov(*operands))
                }
                Selected::Vmov(operands) => {
                    machine.emit(&OpCode::Vmov(*operands))
                }
                Selected::BitcastIntFromFloat32(operands) => {
                    machine.emit(&OpCode::BitcastIntFromFloat32(*operands))
                }
                Selected::BitcastIntFromFloat64(operands) => {
                    machine.emit(&OpCode::BitcastIntFromFloat64(*operands))
                }
                Selected::BitcastFloatFromInt32(operands) => {
                    machine.emit(&OpCode::BitcastFloatFromInt32(*operands))
                }
                Selected::BitcastFloatFromInt64(operands) => {
                    machine.emit(&OpCode::BitcastFloatFromInt64(*operands))
                }
                Selected::FConst32(operands) => {
                    machine.emit(&OpCode::FConst32(*operands))
                }
                Selected::FConst64(operands) => {
                    machine.emit(&OpCode::FConst64(*operands))
                }
                Selected::Feq32(operands) => {
                    machine.emit(&OpCode::Feq32(*operands))
                }
                Selected::Fneq32(operands) => {
                    machine.emit(&OpCode::Fneq32(*operands))
                }
                Selected::Flt32(operands) => {
                    machine.emit(&OpCode::Flt32(*operands))
                }
                Selected::Flteq32(operands) => {
                    machine.emit(&OpCode::Flteq32(*operands))
                }
                Selected::Feq64(operands) => {
                    machine.emit(&OpCode::Feq64(*operands))
                }
                Selected::Fneq64(operands) => {
                    machine.emit(&OpCode::Fneq64(*operands))
                }
                Selected::Flt64(operands) => {
                    machine.emit(&OpCode::Flt64(*operands))
                }
                Selected::Flteq64(operands) => {
                    machine.emit(&OpCode::Flteq64(*operands))
                }
                Selected::FSelect32(operands) => {
                    machine.emit(&OpCode::FSelect32(*operands))
                }
                Selected::FSelect64(operands) => {
                    machine.emit(&OpCode::FSelect64(*operands))
                }
                Selected::F32FromF64(operands) => {
                    machine.emit(&OpCode::F32FromF64(*operands))
                }
                Selected::F64FromF32(operands) => {
                    machine.emit(&OpCode::F64FromF32(*operands))
                }
                Selected::F32FromX32S(operands) => {
                    machine.emit(&OpCode::F32FromX32S(*operands))
                }
                Selected::F32FromX32U(operands) => {
                    machine.emit(&OpCode::F32FromX32U(*operands))
                }
                Selected::F32FromX64S(operands) => {
                    machine.emit(&OpCode::F32FromX64S(*operands))
                }
                Selected::F32FromX64U(operands) => {
                    machine.emit(&OpCode::F32FromX64U(*operands))
                }
                Selected::F64FromX32S(operands) => {
                    machine.emit(&OpCode::F64FromX32S(*operands))
                }
                Selected::F64FromX32U(operands) => {
                    machine.emit(&OpCode::F64FromX32U(*operands))
                }
                Selected::F64FromX64S(operands) => {
                    machine.emit(&OpCode::F64FromX64S(*operands))
                }
                Selected::F64FromX64U(operands) => {
                    machine.emit(&OpCode::F64FromX64U(*operands))
                }
                Selected::X32FromF32S(operands) => {
                    machine.emit(&OpCode::X32FromF32S(*operands))
                }
                Selected::X32FromF32U(operands) => {
                    machine.emit(&OpCode::X32FromF32U(*operands))
                }
                Selected::X32FromF64S(operands) => {
                    machine.emit(&OpCode::X32FromF64S(*operands))
                }
                Selected::X32FromF64U(operands) => {
                    machine.emit(&OpCode::X32FromF64U(*operands))
                }
                Selected::X64FromF32S(operands) => {
                    machine.emit(&OpCode::X64FromF32S(*operands))
                }
                Selected::X64FromF32U(operands) => {
                    machine.emit(&OpCode::X64FromF32U(*operands))
                }
                Selected::X64FromF64S(operands) => {
                    machine.emit(&OpCode::X64FromF64S(*operands))
                }
                Selected::X64FromF64U(operands) => {
                    machine.emit(&OpCode::X64FromF64U(*operands))
                }
                Selected::X32FromF32SSat(operands) => {
                    machine.emit(&OpCode::X32FromF32SSat(*operands))
                }
                Selected::X32FromF32USat(operands) => {
                    machine.emit(&OpCode::X32FromF32USat(*operands))
                }
                Selected::X32FromF64SSat(operands) => {
                    machine.emit(&OpCode::X32FromF64SSat(*operands))
                }
                Selected::X32FromF64USat(operands) => {
                    machine.emit(&OpCode::X32FromF64USat(*operands))
                }
                Selected::X64FromF32SSat(operands) => {
                    machine.emit(&OpCode::X64FromF32SSat(*operands))
                }
                Selected::X64FromF32USat(operands) => {
                    machine.emit(&OpCode::X64FromF32USat(*operands))
                }
                Selected::X64FromF64SSat(operands) => {
                    machine.emit(&OpCode::X64FromF64SSat(*operands))
                }
                Selected::X64FromF64USat(operands) => {
                    machine.emit(&OpCode::X64FromF64USat(*operands))
                }
                Selected::FCopySign32(operands) => {
                    machine.emit(&OpCode::FCopySign32(*operands))
                }
                Selected::FCopySign64(operands) => {
                    machine.emit(&OpCode::FCopySign64(*operands))
                }
                Selected::Fadd32(operands) => {
                    machine.emit(&OpCode::Fadd32(*operands))
                }
                Selected::Fsub32(operands) => {
                    machine.emit(&OpCode::Fsub32(*operands))
                }
                Selected::Fmul32(operands) => {
                    machine.emit(&OpCode::Fmul32(*operands))
                }
                Selected::Fdiv32(operands) => {
                    machine.emit(&OpCode::Fdiv32(*operands))
                }
                Selected::Fmaximum32(operands) => {
                    machine.emit(&OpCode::Fmaximum32(*operands))
                }
                Selected::Fminimum32(operands) => {
                    machine.emit(&OpCode::Fminimum32(*operands))
                }
                Selected::Ftrunc32(operands) => {
                    machine.emit(&OpCode::Ftrunc32(*operands))
                }
                Selected::Ffloor32(operands) => {
                    machine.emit(&OpCode::Ffloor32(*operands))
                }
                Selected::Fceil32(operands) => {
                    machine.emit(&OpCode::Fceil32(*operands))
                }
                Selected::Fnearest32(operands) => {
                    machine.emit(&OpCode::Fnearest32(*operands))
                }
                Selected::Fsqrt32(operands) => {
                    machine.emit(&OpCode::Fsqrt32(*operands))
                }
                Selected::Fexp32(operands) => {
                    machine.emit(&OpCode::Fexp32(*operands))
                }
                Selected::Fexp64(operands) => {
                    machine.emit(&OpCode::Fexp64(*operands))
                }
                Selected::Flog32(operands) => {
                    machine.emit(&OpCode::Flog32(*operands))
                }
                Selected::Flog64(operands) => {
                    machine.emit(&OpCode::Flog64(*operands))
                }
                Selected::Fsin32(operands) => {
                    machine.emit(&OpCode::Fsin32(*operands))
                }
                Selected::Fsin64(operands) => {
                    machine.emit(&OpCode::Fsin64(*operands))
                }
                Selected::Fcos32(operands) => {
                    machine.emit(&OpCode::Fcos32(*operands))
                }
                Selected::Fcos64(operands) => {
                    machine.emit(&OpCode::Fcos64(*operands))
                }
                Selected::Ftanh32(operands) => {
                    machine.emit(&OpCode::Ftanh32(*operands))
                }
                Selected::Ftanh64(operands) => {
                    machine.emit(&OpCode::Ftanh64(*operands))
                }
                Selected::Ferf32(operands) => {
                    machine.emit(&OpCode::Ferf32(*operands))
                }
                Selected::Ferf64(operands) => {
                    machine.emit(&OpCode::Ferf64(*operands))
                }
                Selected::Fround32(operands) => {
                    machine.emit(&OpCode::Fround32(*operands))
                }
                Selected::Fround64(operands) => {
                    machine.emit(&OpCode::Fround64(*operands))
                }
                Selected::Fpow32(operands) => {
                    machine.emit(&OpCode::Fpow32(*operands))
                }
                Selected::Fpow64(operands) => {
                    machine.emit(&OpCode::Fpow64(*operands))
                }
                Selected::F32FromF16(operands) => {
                    machine.emit(&OpCode::F32FromF16(*operands))
                }
                Selected::F32FromBf16(operands) => {
                    machine.emit(&OpCode::F32FromBf16(*operands))
                }
                Selected::F32FromF8E4m3(operands) => {
                    machine.emit(&OpCode::F32FromF8E4m3(*operands))
                }
                Selected::F32FromF8E5m2(operands) => {
                    machine.emit(&OpCode::F32FromF8E5m2(*operands))
                }
                Selected::F16FromF32(operands) => {
                    machine.emit(&OpCode::F16FromF32(*operands))
                }
                Selected::Bf16FromF32(operands) => {
                    machine.emit(&OpCode::Bf16FromF32(*operands))
                }
                Selected::F8E4m3FromF32(operands) => {
                    machine.emit(&OpCode::F8E4m3FromF32(*operands))
                }
                Selected::F8E5m2FromF32(operands) => {
                    machine.emit(&OpCode::F8E5m2FromF32(*operands))
                }
                Selected::Fneg32(operands) => {
                    machine.emit(&OpCode::Fneg32(*operands))
                }
                Selected::Fabs32(operands) => {
                    machine.emit(&OpCode::Fabs32(*operands))
                }
                Selected::Fadd64(operands) => {
                    machine.emit(&OpCode::Fadd64(*operands))
                }
                Selected::Fsub64(operands) => {
                    machine.emit(&OpCode::Fsub64(*operands))
                }
                Selected::Fmul64(operands) => {
                    machine.emit(&OpCode::Fmul64(*operands))
                }
                Selected::Fdiv64(operands) => {
                    machine.emit(&OpCode::Fdiv64(*operands))
                }
                Selected::Fmaximum64(operands) => {
                    machine.emit(&OpCode::Fmaximum64(*operands))
                }
                Selected::Fminimum64(operands) => {
                    machine.emit(&OpCode::Fminimum64(*operands))
                }
                Selected::Ftrunc64(operands) => {
                    machine.emit(&OpCode::Ftrunc64(*operands))
                }
                Selected::Ffloor64(operands) => {
                    machine.emit(&OpCode::Ffloor64(*operands))
                }
                Selected::Fceil64(operands) => {
                    machine.emit(&OpCode::Fceil64(*operands))
                }
                Selected::Fnearest64(operands) => {
                    machine.emit(&OpCode::Fnearest64(*operands))
                }
                Selected::Fsqrt64(operands) => {
                    machine.emit(&OpCode::Fsqrt64(*operands))
                }
                Selected::Fneg64(operands) => {
                    machine.emit(&OpCode::Fneg64(*operands))
                }
                Selected::Fabs64(operands) => {
                    machine.emit(&OpCode::Fabs64(*operands))
                }
                Selected::Vconst128(operands) => {
                    machine.emit(&OpCode::Vconst128(*operands))
                }
                Selected::VLoad8x8SZ(operands) => {
                    machine.emit(&OpCode::VLoad8x8SZ(*operands))
                }
                Selected::VLoad8x8UZ(operands) => {
                    machine.emit(&OpCode::VLoad8x8UZ(*operands))
                }
                Selected::VLoad16x4LeSZ(operands) => {
                    machine.emit(&OpCode::VLoad16x4LeSZ(*operands))
                }
                Selected::VLoad16x4LeUZ(operands) => {
                    machine.emit(&OpCode::VLoad16x4LeUZ(*operands))
                }
                Selected::VLoad32x2LeSZ(operands) => {
                    machine.emit(&OpCode::VLoad32x2LeSZ(*operands))
                }
                Selected::VLoad32x2LeUZ(operands) => {
                    machine.emit(&OpCode::VLoad32x2LeUZ(*operands))
                }
                Selected::XExtractV8x16(operands) => {
                    machine.emit(&OpCode::XExtractV8x16(*operands))
                }
                Selected::XExtractV16x8(operands) => {
                    machine.emit(&OpCode::XExtractV16x8(*operands))
                }
                Selected::XExtractV32x4(operands) => {
                    machine.emit(&OpCode::XExtractV32x4(*operands))
                }
                Selected::XExtractV64x2(operands) => {
                    machine.emit(&OpCode::XExtractV64x2(*operands))
                }
                Selected::FExtractV32x4(operands) => {
                    machine.emit(&OpCode::FExtractV32x4(*operands))
                }
                Selected::FExtractV64x2(operands) => {
                    machine.emit(&OpCode::FExtractV64x2(*operands))
                }
                Selected::VInsertX8(operands) => {
                    machine.emit(&OpCode::VInsertX8(*operands))
                }
                Selected::VInsertX16(operands) => {
                    machine.emit(&OpCode::VInsertX16(*operands))
                }
                Selected::VInsertX32(operands) => {
                    machine.emit(&OpCode::VInsertX32(*operands))
                }
                Selected::VInsertX64(operands) => {
                    machine.emit(&OpCode::VInsertX64(*operands))
                }
                Selected::VInsertF32(operands) => {
                    machine.emit(&OpCode::VInsertF32(*operands))
                }
                Selected::VInsertF64(operands) => {
                    machine.emit(&OpCode::VInsertF64(*operands))
                }
                Selected::VShuffle(operands) => {
                    machine.emit(&OpCode::VShuffle(*operands))
                }
                Selected::Xadd128(operands) => {
                    machine.emit(&OpCode::Xadd128(*operands))
                }
                Selected::Xsub128(operands) => {
                    machine.emit(&OpCode::Xsub128(*operands))
                }
                Selected::Xwidemul64S(operands) => {
                    machine.emit(&OpCode::Xwidemul64S(*operands))
                }
                Selected::Xwidemul64U(operands) => {
                    machine.emit(&OpCode::Xwidemul64U(*operands))
                }
                Selected::AtomicLoadI8(operands) => {
                    machine.emit(&OpCode::AtomicLoadI8(*operands))
                }
                Selected::AtomicLoadI16Little(operands) => {
                    machine.emit(&OpCode::AtomicLoadI16Little(*operands))
                }
                Selected::AtomicLoadI16Big(operands) => {
                    machine.emit(&OpCode::AtomicLoadI16Big(*operands))
                }
                Selected::AtomicLoadI32Little(operands) => {
                    machine.emit(&OpCode::AtomicLoadI32Little(*operands))
                }
                Selected::AtomicLoadI32Big(operands) => {
                    machine.emit(&OpCode::AtomicLoadI32Big(*operands))
                }
                Selected::AtomicLoadI64Little(operands) => {
                    machine.emit(&OpCode::AtomicLoadI64Little(*operands))
                }
                Selected::AtomicLoadI64Big(operands) => {
                    machine.emit(&OpCode::AtomicLoadI64Big(*operands))
                }
                Selected::AtomicStoreI8(operands) => {
                    machine.emit(&OpCode::AtomicStoreI8(*operands))
                }
                Selected::AtomicStoreI16Little(operands) => {
                    machine.emit(&OpCode::AtomicStoreI16Little(*operands))
                }
                Selected::AtomicStoreI16Big(operands) => {
                    machine.emit(&OpCode::AtomicStoreI16Big(*operands))
                }
                Selected::AtomicStoreI32Little(operands) => {
                    machine.emit(&OpCode::AtomicStoreI32Little(*operands))
                }
                Selected::AtomicStoreI32Big(operands) => {
                    machine.emit(&OpCode::AtomicStoreI32Big(*operands))
                }
                Selected::AtomicStoreI64Little(operands) => {
                    machine.emit(&OpCode::AtomicStoreI64Little(*operands))
                }
                Selected::AtomicStoreI64Big(operands) => {
                    machine.emit(&OpCode::AtomicStoreI64Big(*operands))
                }
                Selected::AtomicCompareAndSwapI8(operands) => {
                    machine.emit(&OpCode::AtomicCompareAndSwapI8(*operands))
                }
                Selected::AtomicCompareAndSwapI16Little(operands) => machine
                    .emit(&OpCode::AtomicCompareAndSwapI16Little(*operands)),
                Selected::AtomicCompareAndSwapI16Big(operands) => {
                    machine.emit(&OpCode::AtomicCompareAndSwapI16Big(*operands))
                }
                Selected::AtomicCompareAndSwapI32Little(operands) => machine
                    .emit(&OpCode::AtomicCompareAndSwapI32Little(*operands)),
                Selected::AtomicCompareAndSwapI32Big(operands) => {
                    machine.emit(&OpCode::AtomicCompareAndSwapI32Big(*operands))
                }
                Selected::AtomicCompareAndSwapI64Little(operands) => machine
                    .emit(&OpCode::AtomicCompareAndSwapI64Little(*operands)),
                Selected::AtomicCompareAndSwapI64Big(operands) => {
                    machine.emit(&OpCode::AtomicCompareAndSwapI64Big(*operands))
                }
                Selected::AtomicAddI8(operands) => {
                    machine.emit(&OpCode::AtomicAddI8(*operands))
                }
                Selected::AtomicAddI16Little(operands) => {
                    machine.emit(&OpCode::AtomicAddI16Little(*operands))
                }
                Selected::AtomicAddI16Big(operands) => {
                    machine.emit(&OpCode::AtomicAddI16Big(*operands))
                }
                Selected::AtomicAddI32Little(operands) => {
                    machine.emit(&OpCode::AtomicAddI32Little(*operands))
                }
                Selected::AtomicAddI32Big(operands) => {
                    machine.emit(&OpCode::AtomicAddI32Big(*operands))
                }
                Selected::AtomicAddI64Little(operands) => {
                    machine.emit(&OpCode::AtomicAddI64Little(*operands))
                }
                Selected::AtomicAddI64Big(operands) => {
                    machine.emit(&OpCode::AtomicAddI64Big(*operands))
                }
                Selected::AtomicSubI8(operands) => {
                    machine.emit(&OpCode::AtomicSubI8(*operands))
                }
                Selected::AtomicSubI16Little(operands) => {
                    machine.emit(&OpCode::AtomicSubI16Little(*operands))
                }
                Selected::AtomicSubI16Big(operands) => {
                    machine.emit(&OpCode::AtomicSubI16Big(*operands))
                }
                Selected::AtomicSubI32Little(operands) => {
                    machine.emit(&OpCode::AtomicSubI32Little(*operands))
                }
                Selected::AtomicSubI32Big(operands) => {
                    machine.emit(&OpCode::AtomicSubI32Big(*operands))
                }
                Selected::AtomicSubI64Little(operands) => {
                    machine.emit(&OpCode::AtomicSubI64Little(*operands))
                }
                Selected::AtomicSubI64Big(operands) => {
                    machine.emit(&OpCode::AtomicSubI64Big(*operands))
                }
                Selected::AtomicAndI8(operands) => {
                    machine.emit(&OpCode::AtomicAndI8(*operands))
                }
                Selected::AtomicAndI16Little(operands) => {
                    machine.emit(&OpCode::AtomicAndI16Little(*operands))
                }
                Selected::AtomicAndI16Big(operands) => {
                    machine.emit(&OpCode::AtomicAndI16Big(*operands))
                }
                Selected::AtomicAndI32Little(operands) => {
                    machine.emit(&OpCode::AtomicAndI32Little(*operands))
                }
                Selected::AtomicAndI32Big(operands) => {
                    machine.emit(&OpCode::AtomicAndI32Big(*operands))
                }
                Selected::AtomicAndI64Little(operands) => {
                    machine.emit(&OpCode::AtomicAndI64Little(*operands))
                }
                Selected::AtomicAndI64Big(operands) => {
                    machine.emit(&OpCode::AtomicAndI64Big(*operands))
                }
                Selected::AtomicNandI8(operands) => {
                    machine.emit(&OpCode::AtomicNandI8(*operands))
                }
                Selected::AtomicNandI16Little(operands) => {
                    machine.emit(&OpCode::AtomicNandI16Little(*operands))
                }
                Selected::AtomicNandI16Big(operands) => {
                    machine.emit(&OpCode::AtomicNandI16Big(*operands))
                }
                Selected::AtomicNandI32Little(operands) => {
                    machine.emit(&OpCode::AtomicNandI32Little(*operands))
                }
                Selected::AtomicNandI32Big(operands) => {
                    machine.emit(&OpCode::AtomicNandI32Big(*operands))
                }
                Selected::AtomicNandI64Little(operands) => {
                    machine.emit(&OpCode::AtomicNandI64Little(*operands))
                }
                Selected::AtomicNandI64Big(operands) => {
                    machine.emit(&OpCode::AtomicNandI64Big(*operands))
                }
                Selected::AtomicOrI8(operands) => {
                    machine.emit(&OpCode::AtomicOrI8(*operands))
                }
                Selected::AtomicOrI16Little(operands) => {
                    machine.emit(&OpCode::AtomicOrI16Little(*operands))
                }
                Selected::AtomicOrI16Big(operands) => {
                    machine.emit(&OpCode::AtomicOrI16Big(*operands))
                }
                Selected::AtomicOrI32Little(operands) => {
                    machine.emit(&OpCode::AtomicOrI32Little(*operands))
                }
                Selected::AtomicOrI32Big(operands) => {
                    machine.emit(&OpCode::AtomicOrI32Big(*operands))
                }
                Selected::AtomicOrI64Little(operands) => {
                    machine.emit(&OpCode::AtomicOrI64Little(*operands))
                }
                Selected::AtomicOrI64Big(operands) => {
                    machine.emit(&OpCode::AtomicOrI64Big(*operands))
                }
                Selected::AtomicXorI8(operands) => {
                    machine.emit(&OpCode::AtomicXorI8(*operands))
                }
                Selected::AtomicXorI16Little(operands) => {
                    machine.emit(&OpCode::AtomicXorI16Little(*operands))
                }
                Selected::AtomicXorI16Big(operands) => {
                    machine.emit(&OpCode::AtomicXorI16Big(*operands))
                }
                Selected::AtomicXorI32Little(operands) => {
                    machine.emit(&OpCode::AtomicXorI32Little(*operands))
                }
                Selected::AtomicXorI32Big(operands) => {
                    machine.emit(&OpCode::AtomicXorI32Big(*operands))
                }
                Selected::AtomicXorI64Little(operands) => {
                    machine.emit(&OpCode::AtomicXorI64Little(*operands))
                }
                Selected::AtomicXorI64Big(operands) => {
                    machine.emit(&OpCode::AtomicXorI64Big(*operands))
                }
                Selected::AtomicExchangeI8(operands) => {
                    machine.emit(&OpCode::AtomicExchangeI8(*operands))
                }
                Selected::AtomicExchangeI16Little(operands) => {
                    machine.emit(&OpCode::AtomicExchangeI16Little(*operands))
                }
                Selected::AtomicExchangeI16Big(operands) => {
                    machine.emit(&OpCode::AtomicExchangeI16Big(*operands))
                }
                Selected::AtomicExchangeI32Little(operands) => {
                    machine.emit(&OpCode::AtomicExchangeI32Little(*operands))
                }
                Selected::AtomicExchangeI32Big(operands) => {
                    machine.emit(&OpCode::AtomicExchangeI32Big(*operands))
                }
                Selected::AtomicExchangeI64Little(operands) => {
                    machine.emit(&OpCode::AtomicExchangeI64Little(*operands))
                }
                Selected::AtomicExchangeI64Big(operands) => {
                    machine.emit(&OpCode::AtomicExchangeI64Big(*operands))
                }
                Selected::AtomicSignedMinI8(operands) => {
                    machine.emit(&OpCode::AtomicSignedMinI8(*operands))
                }
                Selected::AtomicSignedMinI16Little(operands) => {
                    machine.emit(&OpCode::AtomicSignedMinI16Little(*operands))
                }
                Selected::AtomicSignedMinI16Big(operands) => {
                    machine.emit(&OpCode::AtomicSignedMinI16Big(*operands))
                }
                Selected::AtomicSignedMinI32Little(operands) => {
                    machine.emit(&OpCode::AtomicSignedMinI32Little(*operands))
                }
                Selected::AtomicSignedMinI32Big(operands) => {
                    machine.emit(&OpCode::AtomicSignedMinI32Big(*operands))
                }
                Selected::AtomicSignedMinI64Little(operands) => {
                    machine.emit(&OpCode::AtomicSignedMinI64Little(*operands))
                }
                Selected::AtomicSignedMinI64Big(operands) => {
                    machine.emit(&OpCode::AtomicSignedMinI64Big(*operands))
                }
                Selected::AtomicSignedMaxI8(operands) => {
                    machine.emit(&OpCode::AtomicSignedMaxI8(*operands))
                }
                Selected::AtomicSignedMaxI16Little(operands) => {
                    machine.emit(&OpCode::AtomicSignedMaxI16Little(*operands))
                }
                Selected::AtomicSignedMaxI16Big(operands) => {
                    machine.emit(&OpCode::AtomicSignedMaxI16Big(*operands))
                }
                Selected::AtomicSignedMaxI32Little(operands) => {
                    machine.emit(&OpCode::AtomicSignedMaxI32Little(*operands))
                }
                Selected::AtomicSignedMaxI32Big(operands) => {
                    machine.emit(&OpCode::AtomicSignedMaxI32Big(*operands))
                }
                Selected::AtomicSignedMaxI64Little(operands) => {
                    machine.emit(&OpCode::AtomicSignedMaxI64Little(*operands))
                }
                Selected::AtomicSignedMaxI64Big(operands) => {
                    machine.emit(&OpCode::AtomicSignedMaxI64Big(*operands))
                }
                Selected::AtomicUnsignedMinI8(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMinI8(*operands))
                }
                Selected::AtomicUnsignedMinI16Little(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMinI16Little(*operands))
                }
                Selected::AtomicUnsignedMinI16Big(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMinI16Big(*operands))
                }
                Selected::AtomicUnsignedMinI32Little(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMinI32Little(*operands))
                }
                Selected::AtomicUnsignedMinI32Big(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMinI32Big(*operands))
                }
                Selected::AtomicUnsignedMinI64Little(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMinI64Little(*operands))
                }
                Selected::AtomicUnsignedMinI64Big(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMinI64Big(*operands))
                }
                Selected::AtomicUnsignedMaxI8(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMaxI8(*operands))
                }
                Selected::AtomicUnsignedMaxI16Little(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMaxI16Little(*operands))
                }
                Selected::AtomicUnsignedMaxI16Big(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMaxI16Big(*operands))
                }
                Selected::AtomicUnsignedMaxI32Little(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMaxI32Little(*operands))
                }
                Selected::AtomicUnsignedMaxI32Big(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMaxI32Big(*operands))
                }
                Selected::AtomicUnsignedMaxI64Little(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMaxI64Little(*operands))
                }
                Selected::AtomicUnsignedMaxI64Big(operands) => {
                    machine.emit(&OpCode::AtomicUnsignedMaxI64Big(*operands))
                }
                Selected::AtomicFence(operands) => {
                    machine.emit(&OpCode::AtomicFence(*operands))
                }
                Selected::VectorSplat8X128(operands) => {
                    machine.emit(&OpCode::VectorSplat8X128(*operands))
                }
                Selected::VectorLoadX128(operands) => {
                    machine.emit(&OpCode::VectorLoadX128(*operands))
                }
                Selected::VectorStoreX128(operands) => {
                    machine.emit(&OpCode::VectorStoreX128(*operands))
                }
                Selected::VectorCompareEq8X128(operands) => {
                    machine.emit(&OpCode::VectorCompareEq8X128(*operands))
                }
                Selected::VectorAndX128(operands) => {
                    machine.emit(&OpCode::VectorAndX128(*operands))
                }
                Selected::VectorOrX128(operands) => {
                    machine.emit(&OpCode::VectorOrX128(*operands))
                }
                Selected::VectorBitmask8X128(operands) => {
                    machine.emit(&OpCode::VectorBitmask8X128(*operands))
                }
                Selected::VectorSwizzle8X128(operands) => {
                    machine.emit(&OpCode::VectorSwizzle8X128(*operands))
                }
                Selected::VectorShiftLeft8X128(operands) => {
                    machine.emit(&OpCode::VectorShiftLeft8X128(*operands))
                }
                Selected::VectorShiftRightUnsigned8X128(operands) => machine
                    .emit(&OpCode::VectorShiftRightUnsigned8X128(*operands)),
                Selected::VectorShiftRightSigned8X128(operands) => machine
                    .emit(&OpCode::VectorShiftRightSigned8X128(*operands)),
                Selected::VectorShuffle8X128(operands) => {
                    machine.emit(&OpCode::VectorShuffle8X128(*operands))
                }
                Selected::VectorCompareSlt8X128(operands) => {
                    machine.emit(&OpCode::VectorCompareSlt8X128(*operands))
                }
                Selected::VectorCompareSlteq8X128(operands) => {
                    machine.emit(&OpCode::VectorCompareSlteq8X128(*operands))
                }
                Selected::VectorCompareUlt8X128(operands) => {
                    machine.emit(&OpCode::VectorCompareUlt8X128(*operands))
                }
                Selected::VectorCompareUlteq8X128(operands) => {
                    machine.emit(&OpCode::VectorCompareUlteq8X128(*operands))
                }
                Selected::VectorSplat8X256(operands) => {
                    machine.emit(&OpCode::VectorSplat8X256(*operands))
                }
                Selected::VectorLoadX256(operands) => {
                    machine.emit(&OpCode::VectorLoadX256(*operands))
                }
                Selected::VectorStoreX256(operands) => {
                    machine.emit(&OpCode::VectorStoreX256(*operands))
                }
                Selected::VectorCompareEq8X256(operands) => {
                    machine.emit(&OpCode::VectorCompareEq8X256(*operands))
                }
                Selected::VectorAndX256(operands) => {
                    machine.emit(&OpCode::VectorAndX256(*operands))
                }
                Selected::VectorOrX256(operands) => {
                    machine.emit(&OpCode::VectorOrX256(*operands))
                }
                Selected::VectorBitmask8X256(operands) => {
                    machine.emit(&OpCode::VectorBitmask8X256(*operands))
                }
                Selected::VectorSwizzle8X256(operands) => {
                    machine.emit(&OpCode::VectorSwizzle8X256(*operands))
                }
                Selected::VectorShiftLeft8X256(operands) => {
                    machine.emit(&OpCode::VectorShiftLeft8X256(*operands))
                }
                Selected::VectorShiftRightUnsigned8X256(operands) => machine
                    .emit(&OpCode::VectorShiftRightUnsigned8X256(*operands)),
                Selected::VectorShiftRightSigned8X256(operands) => machine
                    .emit(&OpCode::VectorShiftRightSigned8X256(*operands)),
                Selected::VectorShuffle8X256(operands) => {
                    machine.emit(&OpCode::VectorShuffle8X256(*operands))
                }
                Selected::VectorSplat8X512(operands) => {
                    machine.emit(&OpCode::VectorSplat8X512(*operands))
                }
                Selected::VectorLoadX512(operands) => {
                    machine.emit(&OpCode::VectorLoadX512(*operands))
                }
                Selected::VectorStoreX512(operands) => {
                    machine.emit(&OpCode::VectorStoreX512(*operands))
                }
                Selected::VectorCompareEq8X512(operands) => {
                    machine.emit(&OpCode::VectorCompareEq8X512(*operands))
                }
                Selected::VectorAndX512(operands) => {
                    machine.emit(&OpCode::VectorAndX512(*operands))
                }
                Selected::VectorOrX512(operands) => {
                    machine.emit(&OpCode::VectorOrX512(*operands))
                }
                Selected::VectorBitmask8X512(operands) => {
                    machine.emit(&OpCode::VectorBitmask8X512(*operands))
                }
                Selected::VectorSwizzle8X512(operands) => {
                    machine.emit(&OpCode::VectorSwizzle8X512(*operands))
                }
                Selected::VectorShiftLeft8X512(operands) => {
                    machine.emit(&OpCode::VectorShiftLeft8X512(*operands))
                }
                Selected::VectorShiftRightUnsigned8X512(operands) => machine
                    .emit(&OpCode::VectorShiftRightUnsigned8X512(*operands)),
                Selected::VectorShiftRightSigned8X512(operands) => machine
                    .emit(&OpCode::VectorShiftRightSigned8X512(*operands)),
                Selected::VectorShuffle8X512(operands) => {
                    machine.emit(&OpCode::VectorShuffle8X512(*operands))
                }
                Selected::VectorLoadX128O64(operands) => {
                    machine.emit(&OpCode::VectorLoadX128O64(*operands))
                }
                Selected::VectorStoreX128O64(operands) => {
                    machine.emit(&OpCode::VectorStoreX128O64(*operands))
                }
                Selected::VectorLoadX256O64(operands) => {
                    machine.emit(&OpCode::VectorLoadX256O64(*operands))
                }
                Selected::VectorStoreX256O64(operands) => {
                    machine.emit(&OpCode::VectorStoreX256O64(*operands))
                }
                Selected::VectorLoadX512O64(operands) => {
                    machine.emit(&OpCode::VectorLoadX512O64(*operands))
                }
                Selected::VectorStoreX512O64(operands) => {
                    machine.emit(&OpCode::VectorStoreX512O64(*operands))
                }
                Selected::XLoad8U32O64(operands) => {
                    machine.emit(&OpCode::XLoad8U32O64(*operands))
                }
                Selected::XLoad8S32O64(operands) => {
                    machine.emit(&OpCode::XLoad8S32O64(*operands))
                }
                Selected::XLoad16LeU32O64(operands) => {
                    machine.emit(&OpCode::XLoad16LeU32O64(*operands))
                }
                Selected::XLoad16LeS32O64(operands) => {
                    machine.emit(&OpCode::XLoad16LeS32O64(*operands))
                }
                Selected::XLoad32LeO64(operands) => {
                    machine.emit(&OpCode::XLoad32LeO64(*operands))
                }
                Selected::XLoad64LeO64(operands) => {
                    machine.emit(&OpCode::XLoad64LeO64(*operands))
                }
                Selected::XStore8O64(operands) => {
                    machine.emit(&OpCode::XStore8O64(*operands))
                }
                Selected::XStore16LeO64(operands) => {
                    machine.emit(&OpCode::XStore16LeO64(*operands))
                }
                Selected::XStore32LeO64(operands) => {
                    machine.emit(&OpCode::XStore32LeO64(*operands))
                }
                Selected::XStore64LeO64(operands) => {
                    machine.emit(&OpCode::XStore64LeO64(*operands))
                }
                Selected::XLoad8U32G64(operands) => {
                    machine.emit(&OpCode::XLoad8U32G64(*operands))
                }
                Selected::XLoad8S32G64(operands) => {
                    machine.emit(&OpCode::XLoad8S32G64(*operands))
                }
                Selected::XLoad16LeU32G64(operands) => {
                    machine.emit(&OpCode::XLoad16LeU32G64(*operands))
                }
                Selected::XLoad16LeS32G64(operands) => {
                    machine.emit(&OpCode::XLoad16LeS32G64(*operands))
                }
                Selected::XLoad32LeG64(operands) => {
                    machine.emit(&OpCode::XLoad32LeG64(*operands))
                }
                Selected::XLoad64LeG64(operands) => {
                    machine.emit(&OpCode::XLoad64LeG64(*operands))
                }
                Selected::XStore8G64(operands) => {
                    machine.emit(&OpCode::XStore8G64(*operands))
                }
                Selected::XStore16LeG64(operands) => {
                    machine.emit(&OpCode::XStore16LeG64(*operands))
                }
                Selected::XStore32LeG64(operands) => {
                    machine.emit(&OpCode::XStore32LeG64(*operands))
                }
                Selected::XStore64LeG64(operands) => {
                    machine.emit(&OpCode::XStore64LeG64(*operands))
                }
                Selected::XLoad32LeS64O32(operands) => {
                    machine.emit(&OpCode::XLoad32LeS64O32(*operands))
                }
                Selected::XLoad32LeS64Z(operands) => {
                    machine.emit(&OpCode::XLoad32LeS64Z(*operands))
                }
                Selected::XLoad32LeS64G32(operands) => {
                    machine.emit(&OpCode::XLoad32LeS64G32(*operands))
                }
                Selected::XLoad32LeS64G32Bne(operands) => {
                    machine.emit(&OpCode::XLoad32LeS64G32Bne(*operands))
                }
                Selected::XLoad32LeS64O64(operands) => {
                    machine.emit(&OpCode::XLoad32LeS64O64(*operands))
                }
                Selected::XLoad32LeS64G64(operands) => {
                    machine.emit(&OpCode::XLoad32LeS64G64(*operands))
                }
                Selected::XLoad32BeS64O32(operands) => {
                    machine.emit(&OpCode::XLoad32BeS64O32(*operands))
                }
                Selected::VectorXorX128(operands) => {
                    machine.emit(&OpCode::VectorXorX128(*operands))
                }
                Selected::XLoad8U32X32(operands) => {
                    machine.emit(&OpCode::XLoad8U32X32(*operands))
                }
                Selected::XLoad8S32X32(operands) => {
                    machine.emit(&OpCode::XLoad8S32X32(*operands))
                }
                Selected::XLoad16LeU32X32(operands) => {
                    machine.emit(&OpCode::XLoad16LeU32X32(*operands))
                }
                Selected::XLoad16LeS32X32(operands) => {
                    machine.emit(&OpCode::XLoad16LeS32X32(*operands))
                }
                Selected::XLoad32LeX32(operands) => {
                    machine.emit(&OpCode::XLoad32LeX32(*operands))
                }
                Selected::XLoad64LeX32(operands) => {
                    machine.emit(&OpCode::XLoad64LeX32(*operands))
                }
                Selected::XLoad32LeS64X32(operands) => {
                    machine.emit(&OpCode::XLoad32LeS64X32(*operands))
                }
                Selected::XStore8X32(operands) => {
                    machine.emit(&OpCode::XStore8X32(*operands))
                }
                Selected::XStore16LeX32(operands) => {
                    machine.emit(&OpCode::XStore16LeX32(*operands))
                }
                Selected::XStore32LeX32(operands) => {
                    machine.emit(&OpCode::XStore32LeX32(*operands))
                }
                Selected::XStore64LeX32(operands) => {
                    machine.emit(&OpCode::XStore64LeX32(*operands))
                }
                Selected::XLoad8U32X64(operands) => {
                    machine.emit(&OpCode::XLoad8U32X64(*operands))
                }
                Selected::XLoad8S32X64(operands) => {
                    machine.emit(&OpCode::XLoad8S32X64(*operands))
                }
                Selected::XLoad16LeU32X64(operands) => {
                    machine.emit(&OpCode::XLoad16LeU32X64(*operands))
                }
                Selected::XLoad16LeS32X64(operands) => {
                    machine.emit(&OpCode::XLoad16LeS32X64(*operands))
                }
                Selected::XLoad32LeX64(operands) => {
                    machine.emit(&OpCode::XLoad32LeX64(*operands))
                }
                Selected::XLoad64LeX64(operands) => {
                    machine.emit(&OpCode::XLoad64LeX64(*operands))
                }
                Selected::XLoad32LeS64X64(operands) => {
                    machine.emit(&OpCode::XLoad32LeS64X64(*operands))
                }
                Selected::XStore8X64(operands) => {
                    machine.emit(&OpCode::XStore8X64(*operands))
                }
                Selected::XStore16LeX64(operands) => {
                    machine.emit(&OpCode::XStore16LeX64(*operands))
                }
                Selected::XStore32LeX64(operands) => {
                    machine.emit(&OpCode::XStore32LeX64(*operands))
                }
                Selected::XStore64LeX64(operands) => {
                    machine.emit(&OpCode::XStore64LeX64(*operands))
                }
                Selected::Xsgt32(operands) => {
                    machine.emit(&OpCode::Xsgt32(*operands))
                }
                Selected::Xsgteq32(operands) => {
                    machine.emit(&OpCode::Xsgteq32(*operands))
                }
                Selected::Xugt32(operands) => {
                    machine.emit(&OpCode::Xugt32(*operands))
                }
                Selected::Xugteq32(operands) => {
                    machine.emit(&OpCode::Xugteq32(*operands))
                }
                Selected::Xsgt64(operands) => {
                    machine.emit(&OpCode::Xsgt64(*operands))
                }
                Selected::Xsgteq64(operands) => {
                    machine.emit(&OpCode::Xsgteq64(*operands))
                }
                Selected::Xugt64(operands) => {
                    machine.emit(&OpCode::Xugt64(*operands))
                }
                Selected::Xugteq64(operands) => {
                    machine.emit(&OpCode::Xugteq64(*operands))
                }
                Selected::BrIfXsgt32(operands) => {
                    machine.emit(&OpCode::BrIfXsgt32(*operands))
                }
                Selected::BrIfXsgteq32(operands) => {
                    machine.emit(&OpCode::BrIfXsgteq32(*operands))
                }
                Selected::BrIfXugt32(operands) => {
                    machine.emit(&OpCode::BrIfXugt32(*operands))
                }
                Selected::BrIfXugteq32(operands) => {
                    machine.emit(&OpCode::BrIfXugteq32(*operands))
                }
                Selected::BrIfXsgt64(operands) => {
                    machine.emit(&OpCode::BrIfXsgt64(*operands))
                }
                Selected::BrIfXsgteq64(operands) => {
                    machine.emit(&OpCode::BrIfXsgteq64(*operands))
                }
                Selected::BrIfXugt64(operands) => {
                    machine.emit(&OpCode::BrIfXugt64(*operands))
                }
                Selected::BrIfXugteq64(operands) => {
                    machine.emit(&OpCode::BrIfXugteq64(*operands))
                }
                Selected::MemoryCopy(operands) => {
                    machine.emit(&OpCode::MemoryCopy(*operands))
                }
                Selected::MemoryMove(operands) => {
                    machine.emit(&OpCode::MemoryMove(*operands))
                }
                Selected::MemorySet(operands) => {
                    machine.emit(&OpCode::MemorySet(*operands))
                }
                Selected::MemoryCompare(operands) => {
                    machine.emit(&OpCode::MemoryCompare(*operands))
                }
                Selected::MemoryCopy8(operands) => {
                    machine.emit(&OpCode::MemoryCopy8(*operands))
                }
                Selected::MemoryCopy64(operands) => {
                    machine.emit(&OpCode::MemoryCopy64(*operands))
                }
                Selected::DataAddress(operands) => {
                    machine.emit(&OpCode::DataAddress(*operands))
                }
                Selected::FunctionAddress(operands) => {
                    machine.emit(&OpCode::FunctionAddress(*operands))
                }
                Selected::Xlowbits32U6(operands) => {
                    machine.emit(&OpCode::Xlowbits32U6(*operands))
                }
                Selected::Xlowbits64U6(operands) => {
                    machine.emit(&OpCode::Xlowbits64U6(*operands))
                }
                Selected::XaddBrIfXneq32I32(operands) => {
                    machine.emit(&OpCode::XaddBrIfXneq32I32(*operands))
                }
                Selected::XaddBrIfXneq64I32(operands) => {
                    machine.emit(&OpCode::XaddBrIfXneq64I32(*operands))
                }
                Selected::Xacc32U32(operands) => {
                    machine.emit(&OpCode::Xacc32U32(*operands))
                }
                Selected::Xacc64U32(operands) => {
                    machine.emit(&OpCode::Xacc64U32(*operands))
                }
                Selected::Xand32U32(operands) => {
                    machine.emit(&OpCode::Xand32U32(*operands))
                }
                Selected::Xand64U32(operands) => {
                    machine.emit(&OpCode::Xand64U32(*operands))
                }
                Selected::EpipeRunHost(operands) => {
                    machine.emit(&OpCode::EpipeRunHost(*operands))
                }
                Selected::RuntimeWorkRead(operands) => {
                    machine.emit(&OpCode::RuntimeWorkRead(*operands))
                }
                Selected::RuntimeWorkAbort(operands) => {
                    machine.emit(&OpCode::RuntimeWorkAbort(*operands))
                }
                Selected::RuntimeWorkWake(operands) => {
                    machine.emit(&OpCode::RuntimeWorkWake(*operands))
                }
                Selected::RuntimeWorkWakeCurrent(operands) => {
                    machine.emit(&OpCode::RuntimeWorkWakeCurrent(*operands))
                }
            }?;
        }
        Emitter::close(&mut machine)?;
        let Some(bytes) = machine.record(0) else {
            bail!(InvalidData, "the selected record went unretained")
        };
        let Some(destination) = into.get_mut(..bytes.len()) else {
            bail!(OutOfMemory, "the selected record outgrew its output")
        };
        destination.copy_from_slice(bytes);
        Ok(bytes.len())
    }

    #[::wasm_direct_core::tracing::instrument(
        name = "wasm_open",
        level = Level::INFO,
        fields(record = ?record),
        err(Display),
    )]
    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opens while another stands open")
        }
        if self.opened_count == RECORDS {
            bail!(OutOfMemory, "this machine holds no further record")
        }
        self.assemble(|assembler| {
            assembler.declares(record);
            assembler.open()
        })?;
        self.private_count = 0;
        self.open = Some(record);
        Ok(())
    }

    #[::wasm_direct_core::tracing::instrument(
        name = "wasm_close",
        level = Level::INFO,
        err(Display),
    )]
    #[inline]
    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open else {
            bail!(InvalidInput, "a record closed with none open")
        };
        let Some(first) = u32::try_from_usize(self.body) else {
            bail!(OutOfMemory, "a record begins past what an index names")
        };
        let (bytes, segments) = self.assemble(|assembler| assembler.close())?;
        let Some(slot) = self.opened.get_mut(self.opened_count) else {
            bail!(OutOfMemory, "this machine holds no further record")
        };
        *slot = Opened {
            record,
            first,
            bytes,
            segments,
            private_slots: u32::try_from(self.private_count).map_err(|_| {
                error!(
                    OutOfMemory,
                    "private locals exceed the function index space"
                )
            })?,
        };
        self.opened_count += 1;
        self.open = None;
        self.fixup_count = 0;
        usize::try_from(bytes).map_err(|_| {
            error!(OutOfMemory, "a record outgrew what a length names")
        })
    }

    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        self.assemble(|assembler| assembler.write_label(labeled.step))
    }

    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        let Called { record, machine } = called;
        self.assemble(|assembler| assembler.write_call_foreign(record, machine))
    }

    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        let Trapped { reason, site } = trapped;
        self.assemble(|assembler| assembler.write_trap(reason.code(), site.pc))
    }

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Nop {} = *operands;
        Ok(())
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Ret {} = *operands;
        self.assemble(|assembler| assembler.put(OP_RETURN))
    }

    #[inline]
    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Call { record } = *operands;
        self.assemble(|assembler| {
            assembler.declares(record);
            assembler.put_indexed(OP_CALL, RUNTIME_FUNCTIONS + record)
        })
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Call1 { argument0, record } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, argument0.register, Kind::I64)?;
            assembler.pop(Bank::Integer, Register::R0, Kind::I64)?;
            assembler.declares(record);
            assembler.put_indexed(OP_CALL, RUNTIME_FUNCTIONS + record)
        })
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Call2 {
            argument0,
            argument1,
            record,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, argument0.register, Kind::I64)?;
            assembler.push(Bank::Integer, argument1.register, Kind::I64)?;
            assembler.pop(Bank::Integer, Register::R1, Kind::I64)?;
            assembler.pop(Bank::Integer, Register::R0, Kind::I64)?;
            assembler.declares(record);
            assembler.put_indexed(OP_CALL, RUNTIME_FUNCTIONS + record)
        })
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Call3 {
            argument0,
            argument1,
            argument2,
            record,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, argument0.register, Kind::I64)?;
            assembler.push(Bank::Integer, argument1.register, Kind::I64)?;
            assembler.push(Bank::Integer, argument2.register, Kind::I64)?;
            assembler.pop(Bank::Integer, Register::R2, Kind::I64)?;
            assembler.pop(Bank::Integer, Register::R1, Kind::I64)?;
            assembler.pop(Bank::Integer, Register::R0, Kind::I64)?;
            assembler.declares(record);
            assembler.put_indexed(OP_CALL, RUNTIME_FUNCTIONS + record)
        })
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Call4 {
            argument0,
            argument1,
            argument2,
            argument3,
            record,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, argument0.register, Kind::I64)?;
            assembler.push(Bank::Integer, argument1.register, Kind::I64)?;
            assembler.push(Bank::Integer, argument2.register, Kind::I64)?;
            assembler.push(Bank::Integer, argument3.register, Kind::I64)?;
            assembler.pop(Bank::Integer, Register::R3, Kind::I64)?;
            assembler.pop(Bank::Integer, Register::R2, Kind::I64)?;
            assembler.pop(Bank::Integer, Register::R1, Kind::I64)?;
            assembler.pop(Bank::Integer, Register::R0, Kind::I64)?;
            assembler.declares(record);
            assembler.put_indexed(OP_CALL, RUNTIME_FUNCTIONS + record)
        })
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::CallIndirect { target } =
            *operands;
        self.assemble(|assembler| {
            assembler.indirect = true;
            assembler.push(Bank::Integer, target.register, Kind::I32)?;
            assembler.put(OP_CALL_INDIRECT)?;
            assembler
                .put_unsigned(u64::from(crate::consts::SIGNATURE_RECORD))?;
            assembler.put_unsigned(0)
        })
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Jump { target } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.put(OP_BR)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIf { condition, target } =
            *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, condition.register, Kind::I64)?;
            assembler.put(OP_I64_EQZ)?;
            assembler.put(OP_I32_EQZ)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfNot { condition, target } =
            *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, condition.register, Kind::I64)?;
            assembler.put(OP_I64_EQZ)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXeq32 { lhs, rhs, target } =
            *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_EQ)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXneq32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_NE)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslt32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_LT_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslteq32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_LE_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXult32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_LT_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXulteq32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_LE_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXeq64 { lhs, rhs, target } =
            *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_EQ)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXneq64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_NE)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslt64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_LT_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslteq64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_LE_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXult64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_LT_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXulteq64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_LE_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXeq32I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_EQ)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXeq32I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_EQ)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXneq32I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_NE)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXneq32I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_NE)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslt32I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_LT_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslt32I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_LT_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgt32I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_GT_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgt32I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_GT_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslteq32I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_LE_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslteq32I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_LE_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgteq32I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_GE_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgteq32I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_GE_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXult32U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_LT_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXult32U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_LT_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXulteq32U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_LE_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXulteq32U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_LE_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugt32U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_GT_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugt32U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_GT_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugteq32U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_GE_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugteq32U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs), Kind::I32)?;
            assembler.put(OP_I32_GE_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXeq64I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_EQ)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXeq64I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_EQ)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXneq64I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_NE)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXneq64I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_NE)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslt64I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_LT_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslt64I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_LT_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgt64I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_GT_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgt64I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_GT_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslteq64I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_LE_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslteq64I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_LE_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgteq64I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_GE_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgteq64I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_GE_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXult64U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_LT_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXult64U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_LT_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXulteq64U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_LE_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXulteq64U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_LE_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugt64U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_GT_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugt64U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_GT_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugteq64U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_GE_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugteq64U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_GE_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrTable32 { index, arms } =
            *operands;
        let _ = (index, arms);
        bail!(
            Unsupported,
            "BrTable32 is the record dispatch rather than a standalone step"
        )
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmov { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xzero { into } = *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(0)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xone { into } = *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(1)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xconst8 { into, immediate } =
            *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(i64::from(immediate))?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xconst16 { into, immediate } =
            *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(i64::from(immediate))?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xconst32 { into, immediate } =
            *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(i64::from(immediate))?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xconst64 { into, immediate } =
            *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(immediate)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_ADD)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd32U8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.constant(i64::from(immediate), Kind::I32)?;
            assembler.put(OP_I32_ADD)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd32U32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.constant(i64::from(immediate), Kind::I32)?;
            assembler.put(OP_I32_ADD)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_ADD)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd64U8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.constant(i64::from(immediate), Kind::I64)?;
            assembler.put(OP_I64_ADD)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd64U32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.constant(i64::from(immediate), Kind::I64)?;
            assembler.put(OP_I64_ADD)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmadd32 {
            into,
            lhs,
            rhs,
            addend,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_MUL)?;
            assembler.push(Bank::Integer, addend.register, Kind::I32)?;
            assembler.put(OP_I32_ADD)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmadd64 {
            into,
            lhs,
            rhs,
            addend,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_MUL)?;
            assembler.push(Bank::Integer, addend.register, Kind::I64)?;
            assembler.put(OP_I64_ADD)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_SUB)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub32U8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.constant(i64::from(immediate), Kind::I32)?;
            assembler.put(OP_I32_SUB)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub32U32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.constant(i64::from(immediate), Kind::I32)?;
            assembler.put(OP_I32_SUB)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_SUB)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub64U8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.constant(i64::from(immediate), Kind::I64)?;
            assembler.put(OP_I64_SUB)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub64U32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.constant(i64::from(immediate), Kind::I64)?;
            assembler.put(OP_I64_SUB)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XMul32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_MUL)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmul32S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.constant(i64::from(immediate), Kind::I32)?;
            assembler.put(OP_I32_MUL)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmul32S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler
                .constant(i64::from(immediate.cast_signed()), Kind::I32)?;
            assembler.put(OP_I32_MUL)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XMul64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_MUL)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmul64S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.constant(i64::from(immediate), Kind::I64)?;
            assembler.put(OP_I64_MUL)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmul64S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler
                .constant(i64::from(immediate.cast_signed()), Kind::I64)?;
            assembler.put(OP_I64_MUL)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xctz32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.put(OP_I32_CTZ)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xctz64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_I64_CTZ)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xclz32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.put(OP_I32_CLZ)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xclz64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_I64_CLZ)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xpopcnt32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.put(OP_I32_POPCNT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xpopcnt64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_I64_POPCNT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xrotl32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_ROTL)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xrotl64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_ROTL)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xrotr32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_ROTR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xrotr64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_ROTR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshl32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_SHL)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr32S { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_SHR_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr32U { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_SHR_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshl64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_SHL)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr64S { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_SHR_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr64U { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshl32U6 { into, from, by } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.constant(i64::from(by), Kind::I32)?;
            assembler.put(OP_I32_SHL)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr32SU6 { into, from, by } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.constant(i64::from(by), Kind::I32)?;
            assembler.put(OP_I32_SHR_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr32UU6 { into, from, by } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.constant(i64::from(by), Kind::I32)?;
            assembler.put(OP_I32_SHR_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshl64U6 { into, from, by } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.constant(i64::from(by), Kind::I64)?;
            assembler.put(OP_I64_SHL)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr64SU6 { into, from, by } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.constant(i64::from(by), Kind::I64)?;
            assembler.put(OP_I64_SHR_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr64UU6 { into, from, by } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.constant(i64::from(by), Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xneg32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.constant(0, Kind::I32)?;
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.put(OP_I32_SUB)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xneg64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.constant(0, Kind::I64)?;
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_I64_SUB)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xeq64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_EQ)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xneq64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_NE)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xslt64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_LT_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xslteq64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_LE_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xult64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_LT_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xulteq64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_LE_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xeq32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_EQ)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xneq32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_NE)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xslt32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_LT_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xslteq32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_LE_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xult32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_LT_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xulteq32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_LE_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD8_U)?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD8_S)?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD16_U)?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD16_S)?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD32_U)?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD)?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, value.register, Kind::I64)?;
            assembler.put(OP_I64_STORE8)?;
            assembler.memory_argument(1, placed)
        })
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, value.register, Kind::I64)?;
            assembler.put(OP_I64_STORE16)?;
            assembler.memory_argument(2, placed)
        })
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, value.register, Kind::I64)?;
            assembler.put(OP_I64_STORE32)?;
            assembler.memory_argument(4, placed)
        })
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, value.register, Kind::I64)?;
            assembler.put(OP_I64_STORE)?;
            assembler.memory_argument(8, placed)
        })
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD8_U)?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD8_S)?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD16_U)?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD16_S)?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD32_U)?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD)?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, value.register, Kind::I64)?;
            assembler.put(OP_I64_STORE8)?;
            assembler.memory_argument(1, placed)
        })
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, value.register, Kind::I64)?;
            assembler.put(OP_I64_STORE16)?;
            assembler.memory_argument(2, placed)
        })
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, value.register, Kind::I64)?;
            assembler.put(OP_I64_STORE32)?;
            assembler.memory_argument(4, placed)
        })
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, value.register, Kind::I64)?;
            assembler.put(OP_I64_STORE)?;
            assembler.memory_argument(8, placed)
        })
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad8U32G32"
        )
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad8S32G32"
        )
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad16LeU32G32"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad16LeS32G32"
        )
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad32LeG32"
        )
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad64LeG32"
        )
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore8G32"
        )
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore16LeG32"
        )
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore32LeG32"
        )
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore64LeG32"
        )
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad8U32G32Bne"
        )
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad8S32G32Bne"
        )
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad16LeU32G32Bne"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad16LeS32G32Bne"
        )
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad32LeG32Bne"
        )
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad64LeG32Bne"
        )
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore8G32Bne"
        )
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore16LeG32Bne"
        )
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore32LeG32Bne"
        )
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore64LeG32Bne"
        )
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::PushFrame {} = *operands;
        self.assemble(|assembler| {
            let bytes = 0;
            let held = ::polyasm_format::frame::reserved(
                ::polyasm_format::frame::Move {
                    bytes,
                    held: assembler.frame_bytes,
                },
            )
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a frame reservation outran its own counter"
                )
            })?;
            let pointer = assembler.stack_pointer()?;
            assembler.put_indexed(OP_GLOBAL_GET, pointer)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(i64::from(bytes))?;
            assembler.put(OP_I64_SUB)?;
            assembler.put_indexed(OP_GLOBAL_SET, pointer)?;
            assembler.frame_bytes = held;
            Ok(())
        })
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::PopFrame {} = *operands;
        self.assemble(|assembler| {
            let bytes = 0;
            let held = assembler.released_frame(bytes)?;
            let pointer = assembler.stack_pointer()?;
            assembler.put_indexed(OP_GLOBAL_GET, pointer)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(i64::from(bytes))?;
            assembler.put(OP_I64_ADD)?;
            assembler.put_indexed(OP_GLOBAL_SET, pointer)?;
            assembler.frame_bytes = held;
            Ok(())
        })
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::PushFrameSave {
            extent,
            preserved,
        } = *operands;
        self.assemble(|assembler| {
            let bytes = extent.map(::core::num::NonZeroU32::get).unwrap_or(0);
            let held = ::polyasm_format::frame::reserved(
                ::polyasm_format::frame::Move {
                    bytes,
                    held: assembler.frame_bytes,
                },
            )
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a frame reservation outran its own counter"
                )
            })?;
            assembler.walked_saved(preserved, Assembler::save_register)?;
            let pointer = assembler.stack_pointer()?;
            assembler.put_indexed(OP_GLOBAL_GET, pointer)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(i64::from(bytes))?;
            assembler.put(OP_I64_SUB)?;
            assembler.put_indexed(OP_GLOBAL_SET, pointer)?;
            assembler.frame_bytes = held;
            Ok(())
        })
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::PopFrameRestore {
            extent,
            preserved,
        } = *operands;
        self.assemble(|assembler| {
            let bytes = extent.map(::core::num::NonZeroU32::get).unwrap_or(0);
            let held = assembler.released_frame(bytes)?;
            let pointer = assembler.stack_pointer()?;
            assembler.put_indexed(OP_GLOBAL_GET, pointer)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(i64::from(bytes))?;
            assembler.put(OP_I64_ADD)?;
            assembler.put_indexed(OP_GLOBAL_SET, pointer)?;
            assembler.walked_saved(preserved, Assembler::restore_register)?;
            assembler.frame_bytes = held;
            Ok(())
        })
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::StackAlloc32 { word } =
            *operands;
        self.assemble(|assembler| {
            let bytes = word;
            let held = ::polyasm_format::frame::reserved(
                ::polyasm_format::frame::Move {
                    bytes,
                    held: assembler.frame_bytes,
                },
            )
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "a frame reservation outran its own counter"
                )
            })?;
            let pointer = assembler.stack_pointer()?;
            assembler.put_indexed(OP_GLOBAL_GET, pointer)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(i64::from(bytes))?;
            assembler.put(OP_I64_SUB)?;
            assembler.put_indexed(OP_GLOBAL_SET, pointer)?;
            assembler.frame_bytes = held;
            Ok(())
        })
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::StackFree32 { word } =
            *operands;
        self.assemble(|assembler| {
            let bytes = word;
            let held = assembler.released_frame(bytes)?;
            let pointer = assembler.stack_pointer()?;
            assembler.put_indexed(OP_GLOBAL_GET, pointer)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(i64::from(bytes))?;
            assembler.put(OP_I64_ADD)?;
            assembler.put_indexed(OP_GLOBAL_SET, pointer)?;
            assembler.frame_bytes = held;
            Ok(())
        })
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Zext8 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0xff_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Zext16 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0xffff_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Zext32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0xffff_ffff_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Sext8 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_I64_EXTEND8_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Sext16 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_I64_EXTEND16_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Sext32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_I64_EXTEND32_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XAbs32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I32_CONST)?;
            assembler.put_signed(0)?;
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.put(OP_I32_SUB)?;
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.put(OP_I32_CONST)?;
            assembler.put_signed(0)?;
            assembler.put(OP_I32_LT_S)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XAbs64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(0)?;
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_I64_SUB)?;
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(0)?;
            assembler.put(OP_I64_LT_S)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XDiv32S { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_DIV_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XDiv64S { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_DIV_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XDiv32U { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_DIV_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XDiv64U { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_DIV_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XRem32S { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_REM_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XRem64S { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_REM_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XRem32U { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_REM_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XRem64U { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_REM_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBand32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_AND)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xband32S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.constant(i64::from(immediate), Kind::I32)?;
            assembler.put(OP_I32_AND)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xband32S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler
                .constant(i64::from(immediate.cast_signed()), Kind::I32)?;
            assembler.put(OP_I32_AND)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBand64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xband64S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.constant(i64::from(immediate), Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xband64S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler
                .constant(i64::from(immediate.cast_signed()), Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBor32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_OR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbor32S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.constant(i64::from(immediate), Kind::I32)?;
            assembler.put(OP_I32_OR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbor32S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler
                .constant(i64::from(immediate.cast_signed()), Kind::I32)?;
            assembler.put(OP_I32_OR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBor64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_OR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbor64S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.constant(i64::from(immediate), Kind::I64)?;
            assembler.put(OP_I64_OR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbor64S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler
                .constant(i64::from(immediate.cast_signed()), Kind::I64)?;
            assembler.put(OP_I64_OR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBxor32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_XOR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbxor32S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.constant(i64::from(immediate), Kind::I32)?;
            assembler.put(OP_I32_XOR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbxor32S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler
                .constant(i64::from(immediate.cast_signed()), Kind::I32)?;
            assembler.put(OP_I32_XOR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBxor64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_XOR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbxor64S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.constant(i64::from(immediate), Kind::I64)?;
            assembler.put(OP_I64_XOR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbxor64S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler
                .constant(i64::from(immediate.cast_signed()), Kind::I64)?;
            assembler.put(OP_I64_XOR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBnot32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.constant(-1, Kind::I32)?;
            assembler.put(OP_I32_XOR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBnot64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.constant(-1, Kind::I64)?;
            assembler.put(OP_I64_XOR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmin32U { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_LT_U)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmin32S { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_LT_S)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmax32U { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_GT_U)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmax32S { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_GT_S)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmin64U { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_LT_U)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmin64S { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_LT_S)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmax64U { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_GT_U)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmax64S { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_GT_S)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XSelect32 {
            into,
            condition,
            if_true,
            if_false,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, if_true.register, Kind::I32)?;
            assembler.push(Bank::Integer, if_false.register, Kind::I32)?;
            assembler.push(Bank::Integer, condition.register, Kind::I32)?;
            assembler.put(OP_I32_EQZ)?;
            assembler.put(OP_I32_EQZ)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XSelect64 {
            into,
            condition,
            if_true,
            if_false,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, if_true.register, Kind::I64)?;
            assembler.push(Bank::Integer, if_false.register, Kind::I64)?;
            assembler.push(Bank::Integer, condition.register, Kind::I64)?;
            assembler.put(OP_I64_EQZ)?;
            assembler.put(OP_I32_EQZ)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Trap { site } = *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I32_CONST)?;
            assembler.put_signed(i64::from(crate::consts::ERROR_KIND))?;
            assembler.put(OP_I32_CONST)?;
            assembler.put_signed(i64::from(site))?;
            assembler.put_indexed(OP_CALL, FUNCTION_TRAP)?;
            assembler.put(OP_UNREACHABLE)
        })
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::CallIndirectHost { syscall } =
            *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I32_CONST)?;
            assembler.put_signed(i64::from(syscall))?;
            assembler.put_indexed(OP_CALL, FUNCTION_HOST)
        })
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xpcadd { into, address } =
            *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(i64::from(address))?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XmovFp { into } = *operands;
        self.assemble(|assembler| {
            let pointer = assembler.stack_pointer()?;
            assembler.put_indexed(OP_GLOBAL_GET, pointer)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XmovLr { into } = *operands;
        let _ = into;
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XmovLr"
        )
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Bswap16 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "a byte swap needs an open record")
        })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "the byte swap source is outside the register file"
                )
            })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "the byte swap destination is outside the register file"
                )
            })?;
        self.written = leb::byte(&mut self.code, self.written, OP_GLOBAL_GET)?;
        self.written = leb::unsigned(
            &mut self.code,
            self.written,
            u64::from(from.register.number()),
        )?;
        self.written = leb::bytes(
            &mut self.code,
            self.written,
            &[OP_I64_CONST, 8, OP_I64_SHR_U, OP_I64_CONST],
        )?;
        self.written = leb::signed(&mut self.code, self.written, 255)?;
        self.written = leb::bytes(
            &mut self.code,
            self.written,
            &[OP_I64_AND, OP_GLOBAL_GET],
        )?;
        self.written = leb::unsigned(
            &mut self.code,
            self.written,
            u64::from(from.register.number()),
        )?;
        self.written = leb::byte(&mut self.code, self.written, OP_I64_CONST)?;
        self.written = leb::signed(&mut self.code, self.written, 255)?;
        self.written = leb::bytes(
            &mut self.code,
            self.written,
            &[
                OP_I64_AND,
                OP_I64_CONST,
                8,
                OP_I64_SHL,
                OP_I64_OR,
                OP_GLOBAL_SET,
            ],
        )?;
        self.written = leb::unsigned(
            &mut self.code,
            self.written,
            u64::from(into.register.number()),
        )?;
        Ok(())
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XSpill64 { slot, value } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "private storage needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "private storage names a register outside the file"
                )
            })?;
        let position = self.private_slots[..self.private_count]
            .iter()
            .position(|held| *held == slot)
            .unwrap_or(self.private_count);
        let value_local = u32::try_from(position)
            .ok()
            .and_then(|position| position.checked_mul(2))
            .and_then(|position| position.checked_add(PRIVATE_LOCAL_BASE))
            .ok_or_else(|| {
                error!(
                    OutOfMemory,
                    "private locals exceed the function index space"
                )
            })?;
        let validity_local = value_local.checked_add(1).ok_or_else(|| {
            error!(
                OutOfMemory,
                "private validity exceeds the function index space"
            )
        })?;
        *self.private_slots.get_mut(position).ok_or_else(|| {
            error!(
                OutOfMemory,
                "this record exhausted its private slot capacity"
            )
        })? = slot;
        self.private_count = self.private_count.max(position + 1);
        self.written = leb::byte(&mut self.code, self.written, OP_GLOBAL_GET)?;
        self.written = leb::unsigned(
            &mut self.code,
            self.written,
            u64::from(value.register.number()),
        )?;
        self.written = leb::byte(&mut self.code, self.written, OP_LOCAL_SET)?;
        self.written = leb::unsigned(
            &mut self.code,
            self.written,
            u64::from(value_local),
        )?;
        self.written = leb::bytes(
            &mut self.code,
            self.written,
            &[OP_I64_CONST, 1, OP_LOCAL_SET],
        )?;
        self.written = leb::unsigned(
            &mut self.code,
            self.written,
            u64::from(validity_local),
        )?;
        Ok(())
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XRestore64 { slot, answer } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "private storage needs an open record")
        })?;
        self.registers
            .get(usize::from(answer.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "private storage names a register outside the file"
                )
            })?;
        let position = self.private_slots[..self.private_count]
            .iter()
            .position(|held| *held == slot)
            .unwrap_or(self.private_count);
        let value_local = u32::try_from(position)
            .ok()
            .and_then(|position| position.checked_mul(2))
            .and_then(|position| position.checked_add(PRIVATE_LOCAL_BASE))
            .ok_or_else(|| {
                error!(
                    OutOfMemory,
                    "private locals exceed the function index space"
                )
            })?;
        let validity_local = value_local.checked_add(1).ok_or_else(|| {
            error!(
                OutOfMemory,
                "private validity exceeds the function index space"
            )
        })?;
        *self.private_slots.get_mut(position).ok_or_else(|| {
            error!(
                OutOfMemory,
                "this record exhausted its private slot capacity"
            )
        })? = slot;
        self.private_count = self.private_count.max(position + 1);
        self.written = leb::bytes(
            &mut self.code,
            self.written,
            &[OP_BLOCK, BLOCK_TYPE_EMPTY, OP_LOCAL_GET],
        )?;
        self.written = leb::unsigned(
            &mut self.code,
            self.written,
            u64::from(validity_local),
        )?;
        self.written = leb::bytes(
            &mut self.code,
            self.written,
            &[
                OP_I32_WRAP_I64,
                OP_BR_IF,
                0,
                OP_UNREACHABLE,
                OP_END,
                OP_LOCAL_GET,
            ],
        )?;
        self.written = leb::unsigned(
            &mut self.code,
            self.written,
            u64::from(value_local),
        )?;
        self.written = leb::byte(&mut self.code, self.written, OP_GLOBAL_SET)?;
        self.written = leb::unsigned(
            &mut self.code,
            self.written,
            u64::from(answer.register.number()),
        )?;
        Ok(())
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Bswap32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LEFT)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(24)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0x00000000000000ff_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(8)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0x000000000000ff00_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_OR)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(8)?;
            assembler.put(OP_I64_SHL)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0x0000000000ff0000_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_OR)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(24)?;
            assembler.put(OP_I64_SHL)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0x00000000ff000000_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_OR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Bswap64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LEFT)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(56)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0x00000000000000ff_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(40)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0x000000000000ff00_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_OR)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(24)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0x0000000000ff0000_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_OR)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(8)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0x00000000ff000000_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_OR)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(8)?;
            assembler.put(OP_I64_SHL)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0x000000ff00000000_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_OR)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(24)?;
            assembler.put(OP_I64_SHL)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0x0000ff0000000000_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_OR)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(40)?;
            assembler.put(OP_I64_SHL)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0x00ff000000000000_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_OR)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(56)?;
            assembler.put(OP_I64_SHL)?;
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed((0xff00000000000000_u64).cast_signed())?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_OR)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd32UoverflowTrap {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for Xadd32UoverflowTrap"
        )
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd64UoverflowTrap {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for Xadd64UoverflowTrap"
        )
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XMulHi64S { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.multiply_high(lhs.register, rhs.register, true)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XMulHi64U { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.multiply_high(lhs.register, rhs.register, false)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbmask32 { into, from } =
            *operands;
        let _ = (into, from);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for Xbmask32"
        )
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbmask64 { into, from } =
            *operands;
        let _ = (into, from);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for Xbmask64"
        )
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16BeU32O32 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad16BeU32O32"
        )
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16BeS32O32 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad16BeS32O32"
        )
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad32BeO32"
        )
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad64BeO32"
        )
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore16BeO32"
        )
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore32BeO32"
        )
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore64BeO32"
        )
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload32BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for Fload32BeO32"
        )
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload64BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for Fload64BeO32"
        )
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore32BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for Fstore32BeO32"
        )
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore64BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for Fstore64BeO32"
        )
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload32LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_F32_LOAD)?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Float, value.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload64LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_F64_LOAD)?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Float, value.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore32LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Float, value.register, Kind::F32)?;
            assembler.put(OP_F32_STORE)?;
            assembler.memory_argument(4, placed)
        })
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore64LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Float, value.register, Kind::F64)?;
            assembler.put(OP_F64_STORE)?;
            assembler.memory_argument(8, placed)
        })
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        if !self.options().wide() {
            bail!(Unsupported, "a 64-bit float address requires memory64")
        }
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_F32_LOAD)?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Float, value.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        if !self.options().wide() {
            bail!(Unsupported, "a 64-bit float address requires memory64")
        }
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_F64_LOAD)?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Float, value.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        if !self.options().wide() {
            bail!(Unsupported, "a 64-bit float address requires memory64")
        }
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Float, value.register, Kind::F32)?;
            assembler.put(OP_F32_STORE)?;
            assembler.memory_argument(4, placed)
        })
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        if !self.options().wide() {
            bail!(Unsupported, "a 64-bit float address requires memory64")
        }
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Float, value.register, Kind::F64)?;
            assembler.put(OP_F64_STORE)?;
            assembler.memory_argument(8, placed)
        })
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload32LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_F32_LOAD)?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Float, value.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload64LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_F64_LOAD)?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Float, value.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore32LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Float, value.register, Kind::F32)?;
            assembler.put(OP_F32_STORE)?;
            assembler.memory_argument(4, placed)
        })
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore64LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Float, value.register, Kind::F64)?;
            assembler.put(OP_F64_STORE)?;
            assembler.memory_argument(8, placed)
        })
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload32LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for Fload32LeG32"
        )
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload64LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for Fload64LeG32"
        )
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore32LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for Fstore32LeG32"
        )
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore64LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for Fstore64LeG32"
        )
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VLoad128O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_LOAD))?;
            assembler.memory_argument(16, placed)?;
            assembler.pop(Bank::Vector, value.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Vstore128LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Vector, value.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_STORE))?;
            assembler.memory_argument(16, placed)
        })
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VLoad128Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_LOAD))?;
            assembler.memory_argument(16, placed)?;
            assembler.pop(Bank::Vector, value.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Vstore128LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Vector, value.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_STORE))?;
            assembler.memory_argument(16, placed)
        })
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VLoad128G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VLoad128G32"
        )
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Vstore128LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for Vstore128LeG32"
        )
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fmov { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::I64)?;
            assembler.pop(Bank::Float, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Vmov { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat32<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BitcastIntFromFloat32 {
            into,
            from,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_I32_REINTERPRET_F32)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat64<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BitcastIntFromFloat64 {
            into,
            from,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_I64_REINTERPRET_F64)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt32<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BitcastFloatFromInt32 {
            into,
            from,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.put(OP_F32_REINTERPRET_I32)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt64<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BitcastFloatFromInt64 {
            into,
            from,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_F64_REINTERPRET_I64)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FConst32 { into, value } =
            *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(i64::from(value.cast_signed()))?;
            assembler.pop(Bank::Float, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FConst64 { into, immediate } =
            *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(immediate)?;
            assembler.pop(Bank::Float, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Feq32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F32)?;
            assembler.push(Bank::Float, rhs.register, Kind::F32)?;
            assembler.put(OP_F32_EQ)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fneq32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F32)?;
            assembler.push(Bank::Float, rhs.register, Kind::F32)?;
            assembler.put(OP_F32_NE)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Flt32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F32)?;
            assembler.push(Bank::Float, rhs.register, Kind::F32)?;
            assembler.put(OP_F32_LT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Flteq32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F32)?;
            assembler.push(Bank::Float, rhs.register, Kind::F32)?;
            assembler.put(OP_F32_LE)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Feq64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F64)?;
            assembler.push(Bank::Float, rhs.register, Kind::F64)?;
            assembler.put(OP_F64_EQ)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fneq64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F64)?;
            assembler.push(Bank::Float, rhs.register, Kind::F64)?;
            assembler.put(OP_F64_NE)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Flt64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F64)?;
            assembler.push(Bank::Float, rhs.register, Kind::F64)?;
            assembler.put(OP_F64_LT)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Flteq64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F64)?;
            assembler.push(Bank::Float, rhs.register, Kind::F64)?;
            assembler.put(OP_F64_LE)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FSelect32 {
            into,
            condition,
            if_true,
            if_false,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, if_true.register, Kind::F32)?;
            assembler.push(Bank::Float, if_false.register, Kind::F32)?;
            assembler.push(Bank::Integer, condition.register, Kind::I64)?;
            assembler.put(OP_I64_EQZ)?;
            assembler.put(OP_I32_EQZ)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FSelect64 {
            into,
            condition,
            if_true,
            if_false,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, if_true.register, Kind::F64)?;
            assembler.push(Bank::Float, if_false.register, Kind::F64)?;
            assembler.push(Bank::Integer, condition.register, Kind::I64)?;
            assembler.put(OP_I64_EQZ)?;
            assembler.put(OP_I32_EQZ)?;
            assembler.put(OP_SELECT)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F32FromF64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_F32_DEMOTE_F64)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F64FromF32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_F64_PROMOTE_F32)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F32FromX32S { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.put(OP_F32_CONVERT_I32_S)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F32FromX32U { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.put(OP_F32_CONVERT_I32_U)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F32FromX64S { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_F32_CONVERT_I64_S)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F32FromX64U { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_F32_CONVERT_I64_U)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F64FromX32S { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.put(OP_F64_CONVERT_I32_S)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F64FromX32U { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.put(OP_F64_CONVERT_I32_U)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F64FromX64S { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_F64_CONVERT_I64_S)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F64FromX64U { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.put(OP_F64_CONVERT_I64_U)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X32FromF32S { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_I32_TRUNC_F32_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X32FromF32U { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_I32_TRUNC_F32_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X32FromF64S { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_I32_TRUNC_F64_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X32FromF64U { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_I32_TRUNC_F64_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X64FromF32S { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_I64_TRUNC_F32_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X64FromF32U { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_I64_TRUNC_F32_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X64FromF64S { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_I64_TRUNC_F64_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X64FromF64U { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_I64_TRUNC_F64_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X32FromF32SSat { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_PREFIX_MISC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::MISC_I32_TRUNC_SAT_F32_S,
            ))?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X32FromF32USat { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_PREFIX_MISC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::MISC_I32_TRUNC_SAT_F32_U,
            ))?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X32FromF64SSat { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_PREFIX_MISC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::MISC_I32_TRUNC_SAT_F64_S,
            ))?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X32FromF64USat { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_PREFIX_MISC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::MISC_I32_TRUNC_SAT_F64_U,
            ))?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X64FromF32SSat { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_PREFIX_MISC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::MISC_I64_TRUNC_SAT_F32_S,
            ))?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X64FromF32USat { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_PREFIX_MISC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::MISC_I64_TRUNC_SAT_F32_U,
            ))?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X64FromF64SSat { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_PREFIX_MISC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::MISC_I64_TRUNC_SAT_F64_S,
            ))?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X64FromF64USat { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_PREFIX_MISC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::MISC_I64_TRUNC_SAT_F64_U,
            ))?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FCopySign32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F32)?;
            assembler.push(Bank::Float, rhs.register, Kind::F32)?;
            assembler.put(OP_F32_COPYSIGN)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FCopySign64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F64)?;
            assembler.push(Bank::Float, rhs.register, Kind::F64)?;
            assembler.put(OP_F64_COPYSIGN)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fadd32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F32)?;
            assembler.push(Bank::Float, rhs.register, Kind::F32)?;
            assembler.put(OP_F32_ADD)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fsub32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F32)?;
            assembler.push(Bank::Float, rhs.register, Kind::F32)?;
            assembler.put(OP_F32_SUB)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fmul32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F32)?;
            assembler.push(Bank::Float, rhs.register, Kind::F32)?;
            assembler.put(OP_F32_MUL)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fdiv32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F32)?;
            assembler.push(Bank::Float, rhs.register, Kind::F32)?;
            assembler.put(OP_F32_DIV)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fmaximum32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F32)?;
            assembler.push(Bank::Float, rhs.register, Kind::F32)?;
            assembler.put(OP_F32_MAX)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fminimum32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F32)?;
            assembler.push(Bank::Float, rhs.register, Kind::F32)?;
            assembler.put(OP_F32_MIN)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Ftrunc32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_F32_TRUNC)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Ffloor32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_F32_FLOOR)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fceil32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_F32_CEIL)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fnearest32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_F32_NEAREST)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fsqrt32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_F32_SQRT)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fexp32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fexp32<'_>,
    ) -> Result<()> {
        use wasm_direct_core::{
            math::consts::{
                ELEMENTARY_EXP_LOWER, ELEMENTARY_EXP_TERMS,
                ELEMENTARY_EXP_UPPER, ELEMENTARY_F64_BIAS,
                ELEMENTARY_F64_SHIFT, ELEMENTARY_LN_2, ELEMENTARY_LOG2_E,
            },
            primitive::Primitive,
        };
        let ::polyasm_format::operands::carried::Fexp32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            let constant = |a: &mut Assembler<'_>, value: f64| -> Result<()> {
                a.constant(value.to_bits().cast_signed(), Kind::I64)?;
                a.put(OP_F64_REINTERPRET_I64)
            };
            let local = |a: &mut Assembler<'_>, index: u32| -> Result<()> {
                a.put_indexed(OP_LOCAL_GET, index)?;
                a.put(OP_F64_REINTERPRET_I64)
            };

            // Keep the input in a private local when both operands coincide.
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_F64_PROMOTE_F32)?;
            assembler.put(OP_I64_REINTERPRET_F64)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_BLOCK)?;
            assembler.put(BLOCK_TYPE_EMPTY)?;

            // Each terminal branch leaves the scalar destination populated.
            local(assembler, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_F32_DEMOTE_F64)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)?;
            local(assembler, LOCAL_SCRATCH_LEFT)?;
            local(assembler, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_F64_NE)?;
            assembler.put_indexed(OP_BR_IF, 0)?;

            constant(assembler, f64::INFINITY)?;
            assembler.put(OP_F32_DEMOTE_F64)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)?;
            constant(assembler, ELEMENTARY_EXP_UPPER)?;
            local(assembler, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_F64_LT)?;
            assembler.put_indexed(OP_BR_IF, 0)?;

            constant(assembler, 0.0)?;
            assembler.put(OP_F32_DEMOTE_F64)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)?;
            local(assembler, LOCAL_SCRATCH_LEFT)?;
            constant(assembler, ELEMENTARY_EXP_LOWER)?;
            assembler.put(OP_F64_LT)?;
            assembler.put_indexed(OP_BR_IF, 0)?;

            // Reduce x to n*ln(2)+r using the portable scalar convention.
            local(assembler, LOCAL_SCRATCH_LEFT)?;
            constant(assembler, ELEMENTARY_LOG2_E)?;
            assembler.put(OP_F64_MUL)?;
            assembler.put(OP_I64_REINTERPRET_F64)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LOW)?;
            local(assembler, LOCAL_SCRATCH_LOW)?;
            constant(assembler, 0.5)?;
            local(assembler, LOCAL_SCRATCH_LOW)?;
            assembler.put(OP_F64_COPYSIGN)?;
            assembler.put(OP_F64_ADD)?;
            assembler.put(OP_I64_TRUNC_F64_S)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_RIGHT)?;
            local(assembler, LOCAL_SCRATCH_LEFT)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.put(OP_F64_CONVERT_I64_S)?;
            constant(assembler, ELEMENTARY_LN_2)?;
            assembler.put(OP_F64_MUL)?;
            assembler.put(OP_F64_SUB)?;
            assembler.put(OP_I64_REINTERPRET_F64)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LOW)?;

            constant(assembler, 1.0)?;
            assembler.put(OP_I64_REINTERPRET_F64)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_HIGH)?;
            constant(assembler, 1.0)?;
            for index in 1..=ELEMENTARY_EXP_TERMS {
                local(assembler, LOCAL_SCRATCH_HIGH)?;
                local(assembler, LOCAL_SCRATCH_LOW)?;
                constant(assembler, index.to_f64_rounded())?;
                assembler.put(OP_F64_DIV)?;
                assembler.put(OP_F64_MUL)?;
                assembler.put(OP_I64_REINTERPRET_F64)?;
                assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_HIGH)?;
                local(assembler, LOCAL_SCRATCH_HIGH)?;
                assembler.put(OP_F64_ADD)?;
            }
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.constant(i64::from(ELEMENTARY_F64_BIAS), Kind::I64)?;
            assembler.put(OP_I64_ADD)?;
            assembler.constant(i64::from(ELEMENTARY_F64_SHIFT), Kind::I64)?;
            assembler.put(OP_I64_SHL)?;
            assembler.put(OP_F64_REINTERPRET_I64)?;
            assembler.put(OP_F64_MUL)?;
            assembler.put(OP_F32_DEMOTE_F64)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)?;
            assembler.put(OP_END)
        })
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fneg32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_F32_NEG)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fabs32 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F32)?;
            assembler.put(OP_F32_ABS)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fadd64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F64)?;
            assembler.push(Bank::Float, rhs.register, Kind::F64)?;
            assembler.put(OP_F64_ADD)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fsub64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F64)?;
            assembler.push(Bank::Float, rhs.register, Kind::F64)?;
            assembler.put(OP_F64_SUB)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fmul64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F64)?;
            assembler.push(Bank::Float, rhs.register, Kind::F64)?;
            assembler.put(OP_F64_MUL)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fdiv64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F64)?;
            assembler.push(Bank::Float, rhs.register, Kind::F64)?;
            assembler.put(OP_F64_DIV)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fmaximum64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F64)?;
            assembler.push(Bank::Float, rhs.register, Kind::F64)?;
            assembler.put(OP_F64_MAX)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fminimum64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, lhs.register, Kind::F64)?;
            assembler.push(Bank::Float, rhs.register, Kind::F64)?;
            assembler.put(OP_F64_MIN)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Ftrunc64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_F64_TRUNC)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Ffloor64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_F64_FLOOR)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fceil64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_F64_CEIL)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fnearest64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_F64_NEAREST)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fsqrt64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_F64_SQRT)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fneg64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_F64_NEG)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fabs64 { into, from } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Float, from.register, Kind::F64)?;
            assembler.put(OP_F64_ABS)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Vconst128 { into, value } =
            *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_CONST))?;
            let [
                byte_0,
                byte_1,
                byte_2,
                byte_3,
                byte_4,
                byte_5,
                byte_6,
                byte_7,
                byte_8,
                byte_9,
                byte_10,
                byte_11,
                byte_12,
                byte_13,
                byte_14,
                byte_15,
            ] = value.to_le_bytes();
            assembler.put(byte_0)?;
            assembler.put(byte_1)?;
            assembler.put(byte_2)?;
            assembler.put(byte_3)?;
            assembler.put(byte_4)?;
            assembler.put(byte_5)?;
            assembler.put(byte_6)?;
            assembler.put(byte_7)?;
            assembler.put(byte_8)?;
            assembler.put(byte_9)?;
            assembler.put(byte_10)?;
            assembler.put(byte_11)?;
            assembler.put(byte_12)?;
            assembler.put(byte_13)?;
            assembler.put(byte_14)?;
            assembler.put(byte_15)?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VLoad8x8SZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_LOAD8X8_S))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Vector, value.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VLoad8x8UZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_LOAD8X8_U))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Vector, value.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VLoad16x4LeSZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_LOAD16X4_S))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Vector, value.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VLoad16x4LeUZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_LOAD16X4_U))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Vector, value.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VLoad32x2LeSZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_LOAD32X2_S))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Vector, value.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VLoad32x2LeUZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_LOAD32X2_U))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Vector, value.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XExtractV8x16 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let lane = assembler.lane_index(u32::from(immediate), 16)?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_EXTRACT_LANE_U))?;
            assembler.put(lane)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XExtractV16x8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let lane = assembler.lane_index(u32::from(immediate), 8)?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I16X8_EXTRACT_LANE_U))?;
            assembler.put(lane)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XExtractV32x4 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let lane = assembler.lane_index(u32::from(immediate), 4)?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I32X4_EXTRACT_LANE))?;
            assembler.put(lane)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XExtractV64x2 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let lane = assembler.lane_index(u32::from(immediate), 2)?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I64X2_EXTRACT_LANE))?;
            assembler.put(lane)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FExtractV32x4 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let lane = assembler.lane_index(u32::from(immediate), 4)?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_F32X4_EXTRACT_LANE))?;
            assembler.put(lane)?;
            assembler.pop(Bank::Float, into.register, Kind::F32)
        })
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FExtractV64x2 {
            into,
            from,
            immediate,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let lane = assembler.lane_index(u32::from(immediate), 2)?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_F64X2_EXTRACT_LANE))?;
            assembler.put(lane)?;
            assembler.pop(Bank::Float, into.register, Kind::F64)
        })
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VInsertX8 {
            into,
            from,
            lane_source,
            lane,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let lane = assembler.lane_index(u32::from(lane), 16)?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.push(Bank::Integer, lane_source.register, Kind::I32)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_REPLACE_LANE))?;
            assembler.put(lane)?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VInsertX16 {
            into,
            from,
            lane_source,
            lane,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let lane = assembler.lane_index(u32::from(lane), 8)?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.push(Bank::Integer, lane_source.register, Kind::I32)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I16X8_REPLACE_LANE))?;
            assembler.put(lane)?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VInsertX32 {
            into,
            from,
            lane_source,
            lane,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let lane = assembler.lane_index(u32::from(lane), 4)?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.push(Bank::Integer, lane_source.register, Kind::I32)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I32X4_REPLACE_LANE))?;
            assembler.put(lane)?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VInsertX64 {
            into,
            from,
            lane_source,
            lane,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let lane = assembler.lane_index(u32::from(lane), 2)?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.push(Bank::Integer, lane_source.register, Kind::I64)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I64X2_REPLACE_LANE))?;
            assembler.put(lane)?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VInsertF32 {
            into,
            from,
            lane_source,
            lane,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let lane = assembler.lane_index(u32::from(lane), 4)?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.push(Bank::Float, lane_source.register, Kind::F32)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_F32X4_REPLACE_LANE))?;
            assembler.put(lane)?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VInsertF64 {
            into,
            from,
            lane_source,
            lane,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let lane = assembler.lane_index(u32::from(lane), 2)?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.push(Bank::Float, lane_source.register, Kind::F64)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_F64X2_REPLACE_LANE))?;
            assembler.put(lane)?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VShuffle {
            into,
            lhs,
            rhs,
            mask,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Vector, rhs.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_SHUFFLE))?;
            assembler.put(assembler.shuffle_lane(mask, 0)?)?;
            assembler.put(assembler.shuffle_lane(mask, 1)?)?;
            assembler.put(assembler.shuffle_lane(mask, 2)?)?;
            assembler.put(assembler.shuffle_lane(mask, 3)?)?;
            assembler.put(assembler.shuffle_lane(mask, 4)?)?;
            assembler.put(assembler.shuffle_lane(mask, 5)?)?;
            assembler.put(assembler.shuffle_lane(mask, 6)?)?;
            assembler.put(assembler.shuffle_lane(mask, 7)?)?;
            assembler.put(assembler.shuffle_lane(mask, 8)?)?;
            assembler.put(assembler.shuffle_lane(mask, 9)?)?;
            assembler.put(assembler.shuffle_lane(mask, 10)?)?;
            assembler.put(assembler.shuffle_lane(mask, 11)?)?;
            assembler.put(assembler.shuffle_lane(mask, 12)?)?;
            assembler.put(assembler.shuffle_lane(mask, 13)?)?;
            assembler.put(assembler.shuffle_lane(mask, 14)?)?;
            assembler.put(assembler.shuffle_lane(mask, 15)?)?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd128 {
            into_low,
            into_high,
            lhs_low,
            lhs_high,
            rhs_low,
            rhs_high,
        } = *operands;
        self.assemble(|assembler| {
            assembler
                .distinct_answers(into_low.register, into_high.register)?;
            assembler.push(Bank::Integer, lhs_low.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs_low.register, Kind::I64)?;
            assembler.put(OP_I64_ADD)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LOW)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LOW)?;
            assembler.push(Bank::Integer, rhs_low.register, Kind::I64)?;
            assembler.put(OP_I64_LT_U)?;
            assembler.put(OP_I64_EXTEND_I32_U)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_HIGH)?;
            assembler.push(Bank::Integer, lhs_high.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs_high.register, Kind::I64)?;
            assembler.put(OP_I64_ADD)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_HIGH)?;
            assembler.put(OP_I64_ADD)?;
            assembler.pop(Bank::Integer, into_high.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LOW)?;
            assembler.pop(Bank::Integer, into_low.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub128 {
            into_low,
            into_high,
            lhs_low,
            lhs_high,
            rhs_low,
            rhs_high,
        } = *operands;
        self.assemble(|assembler| {
            assembler
                .distinct_answers(into_low.register, into_high.register)?;
            assembler.push(Bank::Integer, lhs_low.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs_low.register, Kind::I64)?;
            assembler.put(OP_I64_SUB)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LOW)?;
            assembler.push(Bank::Integer, lhs_low.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs_low.register, Kind::I64)?;
            assembler.put(OP_I64_LT_U)?;
            assembler.put(OP_I64_EXTEND_I32_U)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_HIGH)?;
            assembler.push(Bank::Integer, lhs_high.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs_high.register, Kind::I64)?;
            assembler.put(OP_I64_SUB)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_HIGH)?;
            assembler.put(OP_I64_SUB)?;
            assembler.pop(Bank::Integer, into_high.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LOW)?;
            assembler.pop(Bank::Integer, into_low.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xwidemul64S {
            into_low,
            into_high,
            lhs,
            rhs,
        } = *operands;
        self.assemble(|assembler| {
            assembler
                .distinct_answers(into_low.register, into_high.register)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LEFT)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_RIGHT)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.put(OP_I64_MUL)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LOW)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.constant(HALF_WORD_MASK, Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_MUL)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.constant(HALF_WORD_MASK, Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.constant(HALF_WORD_MASK, Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_MUL)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_ADD)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_HIGH)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_MUL)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_HIGH)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_ADD)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.constant(HALF_WORD_MASK, Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_MUL)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_HIGH)?;
            assembler.constant(HALF_WORD_MASK, Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_ADD)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_ADD)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.constant(SIGN_SHIFT, Kind::I64)?;
            assembler.put(OP_I64_SHR_S)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_SUB)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.constant(SIGN_SHIFT, Kind::I64)?;
            assembler.put(OP_I64_SHR_S)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_SUB)?;
            assembler.pop(Bank::Integer, into_high.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LOW)?;
            assembler.pop(Bank::Integer, into_low.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xwidemul64U {
            into_low,
            into_high,
            lhs,
            rhs,
        } = *operands;
        self.assemble(|assembler| {
            assembler
                .distinct_answers(into_low.register, into_high.register)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LEFT)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_RIGHT)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.put(OP_I64_MUL)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LOW)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.constant(HALF_WORD_MASK, Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_MUL)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.constant(HALF_WORD_MASK, Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.constant(HALF_WORD_MASK, Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_MUL)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_ADD)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_HIGH)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_MUL)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_HIGH)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_ADD)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.constant(HALF_WORD_MASK, Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_MUL)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_HIGH)?;
            assembler.constant(HALF_WORD_MASK, Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.put(OP_I64_ADD)?;
            assembler.constant(HALF_WORD_BITS, Kind::I64)?;
            assembler.put(OP_I64_SHR_U)?;
            assembler.put(OP_I64_ADD)?;
            assembler.pop(Bank::Integer, into_high.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LOW)?;
            assembler.pop(Bank::Integer, into_low.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI8 {
            into,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_LOAD8_U))?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI16Little {
            into,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_LOAD16_U))?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI16Big {
            into,
            base,
            displacement,
        } = *operands;
        let _ = (into, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicLoadI16Big"
        )
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI32Little {
            into,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_LOAD32_U))?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI32Big {
            into,
            base,
            displacement,
        } = *operands;
        let _ = (into, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicLoadI32Big"
        )
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI64Little {
            into,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_LOAD))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI64Big {
            into,
            base,
            displacement,
        } = *operands;
        let _ = (into, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicLoadI64Big"
        )
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI8 {
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_STORE8))?;
            assembler.memory_argument(1, placed)
        })
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI16Little {
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_STORE16))?;
            assembler.memory_argument(2, placed)
        })
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI16Big {
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicStoreI16Big"
        )
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI32Little {
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_STORE32))?;
            assembler.memory_argument(4, placed)
        })
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI32Big {
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicStoreI32Big"
        )
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI64Little {
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_STORE))?;
            assembler.memory_argument(8, placed)
        })
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI64Big {
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicStoreI64Big"
        )
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, into.register, Kind::I64)?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW8_COMPARE_EXCHANGE_U,
            ))?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little { into, base, displacement, operand } =
            *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, into.register, Kind::I64)?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW16_COMPARE_EXCHANGE_U,
            ))?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicCompareAndSwapI16Big"
        )
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little { into, base, displacement, operand } =
            *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, into.register, Kind::I64)?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(ATOMIC_I64_RMW32_COMPARE_EXCHANGE_U))?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicCompareAndSwapI32Big"
        )
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little { into, base, displacement, operand } =
            *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, into.register, Kind::I64)?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW_COMPARE_EXCHANGE,
            ))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicCompareAndSwapI64Big"
        )
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW8_ADD_U,
            ))?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW16_ADD_U,
            ))?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicAddI16Big"
        )
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW32_ADD_U,
            ))?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicAddI32Big"
        )
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_RMW_ADD))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicAddI64Big"
        )
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW8_SUB_U,
            ))?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW16_SUB_U,
            ))?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSubI16Big"
        )
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW32_SUB_U,
            ))?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSubI32Big"
        )
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_RMW_SUB))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSubI64Big"
        )
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW8_AND_U,
            ))?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW16_AND_U,
            ))?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicAndI16Big"
        )
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW32_AND_U,
            ))?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicAndI32Big"
        )
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_RMW_AND))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicAndI64Big"
        )
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicNandI8"
        )
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicNandI16Little"
        )
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicNandI16Big"
        )
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicNandI32Little"
        )
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicNandI32Big"
        )
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicNandI64Little"
        )
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicNandI64Big"
        )
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_RMW8_OR_U))?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW16_OR_U,
            ))?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicOrI16Big"
        )
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(ATOMIC_I64_RMW32_OR_U))?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicOrI32Big"
        )
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_RMW_OR))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicOrI64Big"
        )
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW8_XOR_U,
            ))?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW16_XOR_U,
            ))?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicXorI16Big"
        )
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW32_XOR_U,
            ))?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicXorI32Big"
        )
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler
                .put_unsigned(u64::from(crate::consts::ATOMIC_I64_RMW_XOR))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicXorI64Big"
        )
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW8_EXCHANGE_U,
            ))?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW16_EXCHANGE_U,
            ))?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicExchangeI16Big"
        )
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(ATOMIC_I64_RMW32_EXCHANGE_U))?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicExchangeI32Big"
        )
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Integer, operand.register, Kind::I64)?;
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(
                crate::consts::ATOMIC_I64_RMW_EXCHANGE,
            ))?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicExchangeI64Big"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMinI8"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMinI16Little"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMinI16Big"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMinI32Little"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMinI32Big"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMinI64Little"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMinI64Big"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMaxI8"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMaxI16Little"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMaxI16Big"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMaxI32Little"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMaxI32Big"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMaxI64Little"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicSignedMaxI64Big"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMinI8"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMinI16Little"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMinI16Big"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMinI32Little"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMinI32Big"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMinI64Little"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMinI64Big"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMaxI8"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMaxI16Little"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMaxI16Big"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMaxI32Little"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMaxI32Big"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMaxI64Little"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        let _ = (into, base, displacement, operand);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for AtomicUnsignedMaxI64Big"
        )
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicFence {} = *operands;
        self.assemble(|assembler| {
            assembler.put(OP_PREFIX_ATOMIC)?;
            assembler.put_unsigned(u64::from(crate::consts::ATOMIC_FENCE))?;
            assembler.put(0x00)
        })
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorSplat8X128 {
            into,
            from,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_SPLAT))?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorLoadX128 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_LOAD))?;
            assembler.memory_argument(16, placed)?;
            assembler.pop(Bank::Vector, value.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorStoreX128 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.push(Bank::Vector, value.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_STORE))?;
            assembler.memory_argument(16, placed)
        })
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X128<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorCompareEq8X128 {
            into,
            lhs,
            rhs,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Vector, rhs.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_EQ))?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorAndX128 {
            into,
            lhs,
            rhs,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Vector, rhs.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_AND))?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorOrX128 {
            into,
            lhs,
            rhs,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Vector, rhs.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_OR))?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorBitmask8X128 {
            into,
            from,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, from.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_BITMASK))?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorSwizzle8X128 {
            into,
            lhs,
            rhs,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Vector, rhs.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_SWIZZLE))?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X128<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorShiftLeft8X128 {
            into,
            lhs,
            rhs,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_SHL))?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_SHR_U))?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorShiftRightSigned8X128 {
            into,
            lhs,
            rhs,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_SHR_S))?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorShuffle8X128 {
            into,
            lhs,
            rhs,
            mask,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Vector, rhs.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_SHUFFLE))?;
            assembler.put(assembler.shuffle_lane(mask, 0)?)?;
            assembler.put(assembler.shuffle_lane(mask, 1)?)?;
            assembler.put(assembler.shuffle_lane(mask, 2)?)?;
            assembler.put(assembler.shuffle_lane(mask, 3)?)?;
            assembler.put(assembler.shuffle_lane(mask, 4)?)?;
            assembler.put(assembler.shuffle_lane(mask, 5)?)?;
            assembler.put(assembler.shuffle_lane(mask, 6)?)?;
            assembler.put(assembler.shuffle_lane(mask, 7)?)?;
            assembler.put(assembler.shuffle_lane(mask, 8)?)?;
            assembler.put(assembler.shuffle_lane(mask, 9)?)?;
            assembler.put(assembler.shuffle_lane(mask, 10)?)?;
            assembler.put(assembler.shuffle_lane(mask, 11)?)?;
            assembler.put(assembler.shuffle_lane(mask, 12)?)?;
            assembler.put(assembler.shuffle_lane(mask, 13)?)?;
            assembler.put(assembler.shuffle_lane(mask, 14)?)?;
            assembler.put(assembler.shuffle_lane(mask, 15)?)?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorCompareSlt8X128 {
            into,
            lhs,
            rhs,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Vector, rhs.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_LT_S))?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorCompareSlteq8X128 {
            into,
            lhs,
            rhs,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Vector, rhs.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_LE_S))?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorCompareUlt8X128 {
            into,
            lhs,
            rhs,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Vector, rhs.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_LT_U))?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorCompareUlteq8X128 {
            into,
            lhs,
            rhs,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Vector, rhs.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_I8X16_LE_U))?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorSplat8X256 {
            into,
            from,
        } = *operands;
        let _ = (into, from);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorSplat8X256"
        )
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorLoadX256 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorLoadX256"
        )
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorStoreX256 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorStoreX256"
        )
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X256<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorCompareEq8X256 {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorCompareEq8X256"
        )
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorAndX256 {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorAndX256"
        )
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorOrX256 {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorOrX256"
        )
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorBitmask8X256 {
            into,
            from,
        } = *operands;
        let _ = (into, from);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorBitmask8X256"
        )
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorSwizzle8X256 {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorSwizzle8X256"
        )
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X256<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorShiftLeft8X256 {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorShiftLeft8X256"
        )
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256 { into, lhs, rhs } =
            *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorShiftRightUnsigned8X256"
        )
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorShiftRightSigned8X256 {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorShiftRightSigned8X256"
        )
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorShuffle8X256 {
            into,
            lhs,
            rhs,
            mask,
        } = *operands;
        let _ = (into, lhs, rhs, mask);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorShuffle8X256"
        )
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorSplat8X512 {
            into,
            from,
        } = *operands;
        let _ = (into, from);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorSplat8X512"
        )
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorLoadX512 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorLoadX512"
        )
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorStoreX512 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorStoreX512"
        )
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X512<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorCompareEq8X512 {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorCompareEq8X512"
        )
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorAndX512 {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorAndX512"
        )
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorOrX512 {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorOrX512"
        )
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorBitmask8X512 {
            into,
            from,
        } = *operands;
        let _ = (into, from);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorBitmask8X512"
        )
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorSwizzle8X512 {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorSwizzle8X512"
        )
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X512<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorShiftLeft8X512 {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorShiftLeft8X512"
        )
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512 { into, lhs, rhs } =
            *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorShiftRightUnsigned8X512"
        )
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorShiftRightSigned8X512 {
            into,
            lhs,
            rhs,
        } = *operands;
        let _ = (into, lhs, rhs);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorShiftRightSigned8X512"
        )
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorShuffle8X512 {
            into,
            lhs,
            rhs,
            mask,
        } = *operands;
        let _ = (into, lhs, rhs, mask);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for VectorShuffle8X512"
        )
    }

    #[inline]
    fn emit_VectorLoadX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorLoadX128O64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly carries zero standalone instructions for VectorLoadX128O64"
        )
    }

    #[inline]
    fn emit_VectorStoreX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorStoreX128O64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly carries zero standalone instructions for VectorStoreX128O64"
        )
    }

    #[inline]
    fn emit_VectorLoadX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorLoadX256O64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly carries zero standalone instructions for VectorLoadX256O64"
        )
    }

    #[inline]
    fn emit_VectorStoreX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorStoreX256O64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly carries zero standalone instructions for VectorStoreX256O64"
        )
    }

    #[inline]
    fn emit_VectorLoadX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorLoadX512O64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly carries zero standalone instructions for VectorLoadX512O64"
        )
    }

    #[inline]
    fn emit_VectorStoreX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorStoreX512O64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly carries zero standalone instructions for VectorStoreX512O64"
        )
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32O64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad8U32O64"
        )
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32O64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad8S32O64"
        )
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32O64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad16LeU32O64"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32O64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad16LeS32O64"
        )
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad32LeO64"
        )
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad64LeO64"
        )
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8O64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore8O64"
        )
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore16LeO64"
        )
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore32LeO64"
        )
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore64LeO64"
        )
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad8U32G64"
        )
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad8S32G64"
        )
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad16LeU32G64"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad16LeS32G64"
        )
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad32LeG64"
        )
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad64LeG64"
        )
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore8G64"
        )
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore16LeG64"
        )
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore32LeG64"
        )
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore64LeG64"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD32_S)?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed =
                assembler.address(base.register, i64::from(displacement))?;
            assembler.put(OP_I64_LOAD32_S)?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad32LeS64G32"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad32LeS64G32Bne"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64O64 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad32LeS64O64"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad32LeS64G64"
        )
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32BeS64O32 {
            value,
            base,
            displacement,
        } = *operands;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad32BeS64O32"
        )
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::VectorXorX128 {
            into,
            lhs,
            rhs,
        } = *operands;
        self.assemble(|assembler| {
            assembler.vector_file()?;
            assembler.push(Bank::Vector, lhs.register, Kind::V128)?;
            assembler.push(Bank::Vector, rhs.register, Kind::V128)?;
            assembler.put(OP_PREFIX_VECTOR)?;
            assembler.put_unsigned(u64::from(VECTOR_V128_XOR))?;
            assembler.pop(Bank::Vector, into.register, Kind::V128)
        })
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed = assembler.indexed_address(
                base.register,
                index.register,
                scale,
                i64::from(displacement),
            )?;
            assembler.put(OP_I64_LOAD8_U)?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed = assembler.indexed_address(
                base.register,
                index.register,
                scale,
                i64::from(displacement),
            )?;
            assembler.put(OP_I64_LOAD8_S)?;
            assembler.memory_argument(1, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed = assembler.indexed_address(
                base.register,
                index.register,
                scale,
                i64::from(displacement),
            )?;
            assembler.put(OP_I64_LOAD16_U)?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed = assembler.indexed_address(
                base.register,
                index.register,
                scale,
                i64::from(displacement),
            )?;
            assembler.put(OP_I64_LOAD16_S)?;
            assembler.memory_argument(2, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed = assembler.indexed_address(
                base.register,
                index.register,
                scale,
                i64::from(displacement),
            )?;
            assembler.put(OP_I64_LOAD32_U)?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed = assembler.indexed_address(
                base.register,
                index.register,
                scale,
                i64::from(displacement),
            )?;
            assembler.put(OP_I64_LOAD)?;
            assembler.memory_argument(8, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed = assembler.indexed_address(
                base.register,
                index.register,
                scale,
                i64::from(displacement),
            )?;
            assembler.put(OP_I64_LOAD32_S)?;
            assembler.memory_argument(4, placed)?;
            assembler.pop(Bank::Integer, value.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed = assembler.indexed_address(
                base.register,
                index.register,
                scale,
                i64::from(displacement),
            )?;
            assembler.push(Bank::Integer, value.register, Kind::I64)?;
            assembler.put(OP_I64_STORE8)?;
            assembler.memory_argument(1, placed)
        })
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed = assembler.indexed_address(
                base.register,
                index.register,
                scale,
                i64::from(displacement),
            )?;
            assembler.push(Bank::Integer, value.register, Kind::I64)?;
            assembler.put(OP_I64_STORE16)?;
            assembler.memory_argument(2, placed)
        })
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed = assembler.indexed_address(
                base.register,
                index.register,
                scale,
                i64::from(displacement),
            )?;
            assembler.push(Bank::Integer, value.register, Kind::I64)?;
            assembler.put(OP_I64_STORE32)?;
            assembler.memory_argument(4, placed)
        })
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assemble(|assembler| {
            let placed = assembler.indexed_address(
                base.register,
                index.register,
                scale,
                i64::from(displacement),
            )?;
            assembler.push(Bank::Integer, value.register, Kind::I64)?;
            assembler.put(OP_I64_STORE)?;
            assembler.memory_argument(8, placed)
        })
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad8U32X64"
        )
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad8S32X64"
        )
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad16LeU32X64"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad16LeS32X64"
        )
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad32LeX64"
        )
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad64LeX64"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XLoad32LeS64X64"
        )
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore8X64"
        )
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore16LeX64"
        )
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore32LeX64"
        )
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "WebAssembly has no standalone instruction for XStore64LeX64"
        )
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsgt32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_GT_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsgteq32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_GE_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xugt32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_GT_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xugteq32 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_GE_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsgt64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_GT_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsgteq64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_GE_S)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xugt64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_GT_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xugteq64 { into, lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_GE_U)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgt32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_GT_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgteq32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_GE_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugt32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_GT_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugteq32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I32)?;
            assembler.put(OP_I32_GE_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgt64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_GT_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgteq64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_GE_S)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugt64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_GT_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugteq64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.assemble(|assembler| {
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put(OP_I64_GE_U)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: target,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::MemoryCopy {
            destination,
            source,
            count,
        } = *operands;
        self.assemble(|assembler| {
            let address = assembler.address_kind();
            assembler.push(Bank::Integer, destination.register, address)?;
            assembler.push(Bank::Integer, source.register, address)?;
            assembler.push(Bank::Integer, count.register, address)?;
            assembler.put(OP_PREFIX_MISC)?;
            assembler.put_unsigned(u64::from(MISC_MEMORY_COPY))?;
            assembler.put_unsigned(0)?;
            assembler.put_unsigned(0)
        })
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::MemoryMove {
            destination,
            source,
            count,
        } = *operands;
        self.assemble(|assembler| {
            let address = assembler.address_kind();
            assembler.push(Bank::Integer, destination.register, address)?;
            assembler.push(Bank::Integer, source.register, address)?;
            assembler.push(Bank::Integer, count.register, address)?;
            assembler.put(OP_PREFIX_MISC)?;
            assembler.put_unsigned(u64::from(MISC_MEMORY_COPY))?;
            assembler.put_unsigned(0)?;
            assembler.put_unsigned(0)
        })
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::MemorySet {
            destination,
            fill,
            count,
        } = *operands;
        self.assemble(|assembler| {
            let address = assembler.address_kind();
            assembler.push(Bank::Integer, destination.register, address)?;
            assembler.push(Bank::Integer, fill.register, Kind::I32)?;
            assembler.push(Bank::Integer, count.register, address)?;
            assembler.put(OP_PREFIX_MISC)?;
            assembler.put_unsigned(u64::from(MISC_MEMORY_FILL))?;
            assembler.put_unsigned(0)
        })
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::MemoryCompare {
            answer,
            lhs,
            rhs,
            count,
        } = *operands;
        self.assemble(|assembler| {
            // Stage every input before writing the answer, because the row
            // directs its answer at any one of the three input registers.
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LEFT)?;
            assembler.push(Bank::Integer, rhs.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_RIGHT)?;
            assembler.push(Bank::Integer, count.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LOW)?;
            assembler.constant(0, Kind::I64)?;
            assembler.pop(Bank::Integer, answer.register, Kind::I64)?;

            assembler.put(OP_BLOCK)?;
            assembler.put(BLOCK_TYPE_EMPTY)?;
            assembler.put(OP_LOOP)?;
            assembler.put(BLOCK_TYPE_EMPTY)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LOW)?;
            assembler.put(OP_I64_EQZ)?;
            assembler.put_indexed(OP_BR_IF, 1)?;

            assembler.local_address(LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I64_LOAD8_U)?;
            assembler.memory_argument(1, 0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_HIGH)?;
            assembler.local_address(LOCAL_SCRATCH_RIGHT)?;
            assembler.put(OP_I64_LOAD8_U)?;
            assembler.memory_argument(1, 0)?;
            assembler.pop(Bank::Integer, answer.register, Kind::I64)?;

            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_HIGH)?;
            assembler.push(Bank::Integer, answer.register, Kind::I64)?;
            assembler.put(OP_I64_GT_U)?;
            assembler.put(OP_I64_EXTEND_I32_U)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_HIGH)?;
            assembler.push(Bank::Integer, answer.register, Kind::I64)?;
            assembler.put(OP_I64_LT_U)?;
            assembler.put(OP_I64_EXTEND_I32_U)?;
            assembler.put(OP_I64_SUB)?;
            assembler.pop(Bank::Integer, answer.register, Kind::I64)?;
            assembler.push(Bank::Integer, answer.register, Kind::I64)?;
            assembler.put(OP_I64_EQZ)?;
            assembler.put(OP_I32_EQZ)?;
            assembler.put_indexed(OP_BR_IF, 1)?;

            for pointer in [LOCAL_SCRATCH_LEFT, LOCAL_SCRATCH_RIGHT] {
                assembler.put_indexed(OP_LOCAL_GET, pointer)?;
                assembler.constant(1, Kind::I64)?;
                assembler.put(OP_I64_ADD)?;
                assembler.put_indexed(OP_LOCAL_SET, pointer)?;
            }
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LOW)?;
            assembler.constant(1, Kind::I64)?;
            assembler.put(OP_I64_SUB)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LOW)?;
            assembler.put_indexed(OP_BR, 0)?;
            assembler.put(OP_END)?;
            assembler.put(OP_END)
        })
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::MemoryCopy8 {
            destination,
            source,
        } = *operands;
        self.assemble(|assembler| {
            let address = assembler.address_kind();
            assembler.push(Bank::Integer, destination.register, address)?;
            assembler.push(Bank::Integer, source.register, address)?;
            assembler.constant(8, address)?;
            assembler.put(OP_PREFIX_MISC)?;
            assembler.put_unsigned(u64::from(MISC_MEMORY_COPY))?;
            assembler.put_unsigned(0)?;
            assembler.put_unsigned(0)
        })
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::MemoryCopy64 {
            destination,
            source,
        } = *operands;
        self.assemble(|assembler| {
            let address = assembler.address_kind();
            assembler.push(Bank::Integer, destination.register, address)?;
            assembler.push(Bank::Integer, source.register, address)?;
            assembler.constant(64, address)?;
            assembler.put(OP_PREFIX_MISC)?;
            assembler.put_unsigned(u64::from(MISC_MEMORY_COPY))?;
            assembler.put_unsigned(0)?;
            assembler.put_unsigned(0)
        })
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::DataAddress {
            into,
            target_index,
            target_offset: _,
        } = *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(i64::from(target_index))?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FunctionAddress {
            into,
            target_index,
            target_offset: _,
        } = *operands;
        self.assemble(|assembler| {
            assembler.put(OP_I64_CONST)?;
            assembler.put_signed(i64::from(target_index))?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xlowbits32U6 {
            into,
            from,
            by,
        } = *operands;
        self.assemble(|assembler| {
            let surviving = u32::from(by) % u32::BITS;
            let mask = 1_u32.wrapping_shl(surviving).wrapping_sub(1);
            assembler.push(Bank::Integer, from.register, Kind::I32)?;
            assembler.constant(i64::from(mask.cast_signed()), Kind::I32)?;
            assembler.put(OP_I32_AND)?;
            assembler.pop(Bank::Integer, into.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xlowbits64U6 {
            into,
            from,
            by,
        } = *operands;
        self.assemble(|assembler| {
            let surviving = u32::from(by) % u64::BITS;
            let mask = 1_u64.wrapping_shl(surviving).wrapping_sub(1);
            assembler.push(Bank::Integer, from.register, Kind::I64)?;
            assembler.constant(mask.cast_signed(), Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.pop(Bank::Integer, into.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XaddBrIfXneq32I32 {
            lhs,
            by,
            rhs,
            landing,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(by), Kind::I32)?;
            assembler.put(OP_I32_ADD)?;
            assembler.put(OP_I64_EXTEND_I32_U)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LEFT)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.pop(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.put(OP_I32_WRAP_I64)?;
            assembler.constant(i64::from(rhs.cast_signed()), Kind::I32)?;
            assembler.put(OP_I32_NE)?;
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: landing,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XaddBrIfXneq64I32 {
            lhs,
            by,
            rhs,
            landing,
        } = *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(by), Kind::I64)?;
            assembler.put(OP_I64_ADD)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LEFT)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.pop(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            assembler.constant(i64::from(rhs.cast_signed()), Kind::I64)?;
            assembler.put(OP_I64_NE)?;
            assembler.fixups.get(assembler.fixup_count).ok_or_else(|| {
                error!(OutOfMemory, "this record holds no further transfer")
            })?;
            assembler.landed = true;
            assembler.put(OP_I32_CONST)?;
            let segment_at = assembler.put_padded(0)?;
            assembler.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
            assembler.put(OP_BR_IF)?;
            let depth_at = assembler.put_padded(0)?;
            let within = last_segment(assembler.segment_count)?;
            let slot = assembler
                .fixups
                .get_mut(assembler.fixup_count)
                .ok_or_else(|| {
                    error!(OutOfMemory, "this record holds no further transfer")
                })?;
            *slot = Fixup {
                segment_at,
                depth_at,
                step: landing,
                within,
            };
            assembler.fixup_count += 1;
            Ok(())
        })
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xacc32U32 { lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs.cast_signed()), Kind::I32)?;
            assembler.put(OP_I32_ADD)?;
            assembler.pop(Bank::Integer, lhs.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xacc64U32 { lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_ADD)?;
            assembler.pop(Bank::Integer, lhs.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xand32U32 { lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I32)?;
            assembler.constant(i64::from(rhs.cast_signed()), Kind::I32)?;
            assembler.put(OP_I32_AND)?;
            assembler.pop(Bank::Integer, lhs.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xand64U32 { lhs, rhs } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, lhs.register, Kind::I64)?;
            assembler.constant(i64::from(rhs), Kind::I64)?;
            assembler.put(OP_I64_AND)?;
            assembler.pop(Bank::Integer, lhs.register, Kind::I64)
        })
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::EpipeRunHost {
            answer,
            return_slot,
            command_pointer,
            command_length,
        } = *operands;
        let _ = (answer, return_slot, command_pointer, command_length);
        bail!(
            Unsupported,
            "EpipeRunHost requires a host runtime ABI that a standalone WebAssembly module leaves unimported"
        )
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::RuntimeWorkRead { answer } =
            *operands;
        self.assemble(|assembler| {
            assembler.put_indexed(OP_CALL, FUNCTION_RUNTIME_WORK_READ)?;
            assembler.pop(Bank::Integer, answer.register, Kind::I32)
        })
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::RuntimeWorkAbort { target } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, target.register, Kind::I32)?;
            assembler.put_indexed(OP_CALL, FUNCTION_RUNTIME_WORK_ABORT)
        })
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::RuntimeWorkWake { target } =
            *operands;
        self.assemble(|assembler| {
            assembler.push(Bank::Integer, target.register, Kind::I32)?;
            assembler.put_indexed(OP_CALL, FUNCTION_RUNTIME_WORK_WAKE)
        })
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::RuntimeWorkWakeCurrent {} =
            *operands;
        self.assemble(|assembler| {
            assembler.put_indexed(OP_CALL, FUNCTION_RUNTIME_WORK_WAKE_CURRENT)
        })
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "WebAssembly has no packet-context ABI")
    }
}

/// This machine walks the program it is handed, and nothing else here
/// reads one.
impl<
    P: Program + ?Sized,
    const REGISTERS: usize,
    const CODE: usize,
    const RECORDS: usize,
    const STEPS: usize,
> Machine<P> for WasmMachine<REGISTERS, CODE, RECORDS, STEPS>
{
    /// One selected step per step, because a selection carries names.
    ///
    /// Exact rather than generous: [`Emitter::select`] answers one emit for
    /// one step whatever WebAssembly then spells it as, so a caller that
    /// lends this lends neither too little nor room that goes unwritten. How
    /// many *instructions* those emits become is a different number entirely,
    /// and it is [`Emitter::finish`] that answers it, in bytes, once the whole
    /// selection is in hand.
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        let Bounding { program, record } = bounding;
        program.length(record).to_usize()
    }
}

/// Answers the innermost segment's index, which is the depth a branch to the
/// dispatch loop uses.
///
/// One less than the count, and an error where nothing is marked:
/// a fixup recorded before any segment exists would otherwise name the
/// segment before the first.
#[inline]
fn last_segment(count: usize) -> Result<u32> {
    count
        .checked_sub(1)
        .and_then(|last| u32::try_from(last).ok())
        .ok_or_else(|| {
            error!(InvalidData, "a transfer is noted before any segment")
        })
}

/// Answers a segment count or index as the LEB128 number a table carries.
#[inline]
fn segment_count(count: usize) -> Result<u64> {
    u64::try_from(count).map_err(|_| {
        error!(OutOfMemory, "more segments than a branch table names")
    })
}

/// Answers a register-file width as an index into the globals.
///
/// A width is a `usize` (a `const` parameter on one road and a field on the
/// other), and a global index is a `u32`. A width past `u32` ends with an
/// error, because a truncated width would index the float bank into the
/// integer one.
#[inline]
fn register_width(registers: usize) -> Result<u32> {
    u32::try_from(registers).map_err(|_| wide_file())
}

/// The error of a register file wider than the globals a module indexes.
#[inline]
fn wide_file() -> ::wasm_direct_core::error::Error {
    error!(
        OutOfMemory,
        "a register file outgrew the globals a module indexes"
    )
}

/// The lowering, over whatever arena a caller lends it.
///
/// Every instruction this machine writes is written by one of the methods
/// below, so a spelling WebAssembly forced (a transfer that is a `br_table`
/// dispatch, a byte swap that is eight shifts and a fold, a minimum that is a
/// comparison and a `select`) is chosen in exactly one place whichever road
/// reached it. A directive stream lends [`WasmMachine`]'s own arena and a
/// selection lends the caller's bytes; that is the whole of the difference.
///
/// It allocates nothing. A machine is sometimes hardware and hardware has no
/// heap, so the code, the segment list and the transfer list are all slices
/// somebody else owns and the rest is a cursor and two counts.
pub struct Assembler<'a> {
    /// The policy this lowering spells by.
    options: &'a WasmMachineOptions,

    /// How wide the guest register file is.
    ///
    /// A value rather than a const parameter, because one assembler serves a
    /// machine whose width is a const generic and a selection whose width is
    /// the trait's associated constant, and both are the same number.
    registers: usize,

    /// Where the instruction bytes go.
    code: &'a mut [u8],

    /// The step each segment of the dispatch begins at.
    segments: &'a mut [u32],

    /// Every transfer whose segment and depth are still owed a patch.
    fixups: &'a mut [Fixup],

    /// The next byte to be written.
    written: usize,

    /// The byte the record being written began at.
    body: usize,

    /// How many segments the dispatch holds.
    segment_count: usize,

    /// How many transfers are still owed a patch.
    fixup_count: usize,

    /// Whether a record is open for writing.
    open: bool,

    /// Whether this record has a landing, and so needs a dispatch at all.
    landed: bool,

    /// Whether this record reaches another through the table.
    indirect: bool,

    /// The lowest ordinal count a module holding these records must declare.
    records: u32,

    /// How many frame bytes the record being written has reserved and kept
    /// unreleased.
    ///
    /// Held because [`::polyasm_format::frame::released`] is a question about
    /// the body rather than about the row: the same release is a body's own
    /// after a matching reservation and is a stack pointer moved above
    /// where the frame began when it stands alone. A machine keeping no
    /// count has nowhere to ask it and writes the adjustment either way.
    frame_bytes: u32,
}

impl Assembler<'_> {
    /// Opens one record, which begins where the cursor stands.
    ///
    /// A record is written body-first and the dispatch is spelled into a gap
    /// at [`Assembler::close`], so all this does is mark where the body began
    /// and open the first segment.
    pub fn open(&mut self) -> Result<()> {
        let Some(first) = self.segments.first_mut() else {
            bail!(InvalidInput, "a record needs room for at least one segment")
        };
        *first = 0;
        self.segment_count = 1;
        self.fixup_count = 0;
        self.landed = false;
        self.body = self.written;
        self.open = true;
        self.frame_bytes = 0;
        Ok(())
    }

    /// Closes the record, rebuilding its transfers.
    ///
    /// Answers how many bytes the record took and how many segments its
    /// dispatch holds, which is absent where the record holds zero landings
    /// and so is written as a straight run.
    pub fn close(&mut self) -> Result<(u32, Option<u32>)> {
        if !self.open {
            bail!(InvalidInput, "a record closed with none open")
        }
        let shift = if self.landed { self.dispatch()? } else { 0 };
        if self.landed {
            self.put(OP_END)?;
        }
        self.put(OP_END)?;
        let count = last_segment(self.segment_count)?.saturating_add(1);
        for index in 0..self.fixup_count {
            let Some(fixup) = self.fixups.get(index).copied() else {
                bail!(InvalidData, "a fixup is noted past the fixup list")
            };
            let segment = self.segment_of(fixup.step)?;
            let depth = count
                .saturating_sub(1)
                .checked_sub(fixup.within)
                .ok_or_else(|| {
                    error!(
                        InvalidData,
                        "a transfer names a segment past the dispatch"
                    )
                })?;
            let (Some(segment_at), Some(depth_at)) = (
                usize::try_from(fixup.segment_at)
                    .ok()
                    .and_then(|at| at.checked_add(shift)),
                usize::try_from(fixup.depth_at)
                    .ok()
                    .and_then(|at| at.checked_add(shift)),
            ) else {
                bail!(OutOfMemory, "a patch names bytes outside the record")
            };
            leb::patch(self.code, segment_at, segment)?;
            leb::patch(self.code, depth_at, depth)?;
        }
        let Some(bytes) = self
            .written
            .checked_sub(self.body)
            .and_then(|bytes| u32::try_from(bytes).ok())
        else {
            bail!(InvalidData, "a record closed before where it opened")
        };
        let landed = self.landed;
        self.open = false;
        self.fixup_count = 0;
        Ok((bytes, landed.then_some(count)))
    }

    /// Notes that a record at this ordinal has to exist in the module.
    #[inline]
    pub(crate) fn declares(&mut self, record: u32) {
        if record >= self.records {
            self.records = record + 1;
        }
    }

    /// Requires the vector register file selected by this module's policy.
    #[inline]
    pub(crate) fn vector_file(&self) -> Result<()> {
        if !self.options.simd {
            bail!(
                Unsupported,
                "this module declares no vector file; an engine without the \
                 simd proposal fails a module carrying v128 globals whole"
            )
        }
        Ok(())
    }

    /// Answers the scalar integer type this module uses for linear addresses.
    #[inline]
    pub(crate) const fn address_kind(&self) -> Kind {
        if self.options.wide() {
            Kind::I64
        } else {
            Kind::I32
        }
    }

    /// Stops with an error at two halves of one answer directed at the same
    /// register.
    #[inline]
    pub(crate) fn distinct_answers(
        &self,
        low: Register,
        high: Register,
    ) -> Result<()> {
        if low == high {
            bail!(
                InvalidInput,
                "a two-register answer names register {low:?} twice"
            )
        }
        Ok(())
    }

    /// Places the high half of one sixty-four-bit product on the value stack.
    ///
    /// WebAssembly has no high-half multiply, so four thirty-two-bit partial
    /// products spell it. Both inputs are staged before any guest result is
    /// written, which also preserves the instruction's overlapping-register
    /// semantics. A signed product is the unsigned high half minus the other
    /// operand for each negative input.
    fn multiply_high(
        &mut self,
        lhs: Register,
        rhs: Register,
        signed: bool,
    ) -> Result<()> {
        self.push(Bank::Integer, lhs, Kind::I64)?;
        self.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LEFT)?;
        self.push(Bank::Integer, rhs, Kind::I64)?;
        self.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_RIGHT)?;

        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
        self.constant(HALF_WORD_BITS, Kind::I64)?;
        self.put(OP_I64_SHR_U)?;
        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
        self.constant(HALF_WORD_MASK, Kind::I64)?;
        self.put(OP_I64_AND)?;
        self.put(OP_I64_MUL)?;
        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
        self.constant(HALF_WORD_MASK, Kind::I64)?;
        self.put(OP_I64_AND)?;
        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
        self.constant(HALF_WORD_MASK, Kind::I64)?;
        self.put(OP_I64_AND)?;
        self.put(OP_I64_MUL)?;
        self.constant(HALF_WORD_BITS, Kind::I64)?;
        self.put(OP_I64_SHR_U)?;
        self.put(OP_I64_ADD)?;
        self.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_HIGH)?;

        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
        self.constant(HALF_WORD_BITS, Kind::I64)?;
        self.put(OP_I64_SHR_U)?;
        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
        self.constant(HALF_WORD_BITS, Kind::I64)?;
        self.put(OP_I64_SHR_U)?;
        self.put(OP_I64_MUL)?;
        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_HIGH)?;
        self.constant(HALF_WORD_BITS, Kind::I64)?;
        self.put(OP_I64_SHR_U)?;
        self.put(OP_I64_ADD)?;
        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
        self.constant(HALF_WORD_MASK, Kind::I64)?;
        self.put(OP_I64_AND)?;
        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
        self.constant(HALF_WORD_BITS, Kind::I64)?;
        self.put(OP_I64_SHR_U)?;
        self.put(OP_I64_MUL)?;
        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_HIGH)?;
        self.constant(HALF_WORD_MASK, Kind::I64)?;
        self.put(OP_I64_AND)?;
        self.put(OP_I64_ADD)?;
        self.constant(HALF_WORD_BITS, Kind::I64)?;
        self.put(OP_I64_SHR_U)?;
        self.put(OP_I64_ADD)?;

        if signed {
            self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            self.constant(SIGN_SHIFT, Kind::I64)?;
            self.put(OP_I64_SHR_S)?;
            self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            self.put(OP_I64_AND)?;
            self.put(OP_I64_SUB)?;
            self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
            self.constant(SIGN_SHIFT, Kind::I64)?;
            self.put(OP_I64_SHR_S)?;
            self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            self.put(OP_I64_AND)?;
            self.put(OP_I64_SUB)?;
        }
        Ok(())
    }

    /// Narrows and checks a vector lane immediate for its instruction byte.
    #[inline]
    pub(crate) fn lane_index(&self, index: u32, lanes: u32) -> Result<u8> {
        if index >= lanes {
            bail!(
                InvalidInput,
                "lane {index} lies past a vector holding {lanes} lanes"
            )
        }
        u8::try_from(index)
            .map_err(|_| error!(InvalidInput, "lane {index} outgrows one byte"))
    }

    /// Reads and checks one byte of a two-source `i8x16.shuffle` mask.
    #[inline]
    pub(crate) fn shuffle_lane(&self, mask: u128, lane: u32) -> Result<u8> {
        let shifted = mask >> (lane * SHUFFLE_LANE_BITS);
        let [index, ..] = shifted.to_le_bytes();
        if index >= SHUFFLE_REACH {
            bail!(
                InvalidInput,
                "shuffle lane {lane} reads byte {index}, past its two inputs"
            )
        }
        Ok(index)
    }

    /// Answers the global one register of one bank sits in.
    pub(crate) fn global(&self, bank: Bank, register: Register) -> Result<u32> {
        let register_number = register.number();
        let registers = self.registers;
        if usize::from(register_number) >= registers {
            bail!(
                InvalidInput,
                "a directive names guest register {register_number}, past a file of \
                 {registers}"
            )
        }
        let width = register_width(self.registers)?;
        Ok(match bank {
            Bank::Integer => u32::from(register_number),
            Bank::Float => width.saturating_add(u32::from(register_number)),
            Bank::Vector => {
                if !self.options.simd {
                    bail!(
                        Unsupported,
                        "this module declares no vector file, so guest \
                         register {register_number} of it names no global; an engine \
                         without the simd proposal fails a module carrying \
                         a v128 global whole"
                    )
                }
                width
                    .checked_mul(REGISTER_BANKS_NARROW)
                    .map(|above| {
                        above.saturating_add(u32::from(register_number))
                    })
                    .ok_or_else(wide_file)?
            }
        })
    }

    /// Answers the global the guest stack pointer sits in.
    #[inline]
    pub(crate) fn stack_pointer(&self) -> Result<u32> {
        let stack = ::polyasm_format::executable::STACK_POINTER;
        if usize::from(stack.number()) < self.registers {
            return self.global(Bank::Integer, stack);
        }
        register_width(self.registers)?
            .checked_mul(self.options.banks_narrow())
            .ok_or_else(wide_file)
    }

    /// Walks the integer registers one frame promises in their slot order.
    ///
    /// The mask is a saved-bank word rather than a register-file word: bit
    /// zero names the first register in the saved bank, `R0` aside.  Both
    /// directions therefore ask
    /// [`::polyasm_format::saved`] for the register and the descending slot
    /// rather than interpreting either here.  A bit that names nothing ends
    /// with an error before any access is written, so every later register
    /// keeps its slot.
    fn walked_saved(
        &mut self,
        preserved: u32,
        mut each: impl FnMut(&mut Self, Register, i64) -> Result<()>,
    ) -> Result<()> {
        if !::polyasm_format::saved::preservable(preserved) {
            bail!(
                InvalidInput,
                "a frame promises to preserve {preserved:#x}, which names a \
                 register outside the bodies' saved bank"
            )
        }
        let mut ordinal = 0_u32;
        for bit in 0..u32::BITS {
            if preserved & (1_u32 << bit) == 0 {
                continue;
            }
            let Some(register) = ::polyasm_format::saved::named(bit) else {
                bail!(
                    InvalidInput,
                    "a frame promises bit {bit}, which names no register of \
                     the saved bank"
                )
            };
            let Some(slot) = ::polyasm_format::saved::slot(ordinal) else {
                bail!(
                    InvalidInput,
                    "preserved register {ordinal} lies past a frame slot"
                )
            };
            each(self, register, slot)?;
            ordinal = ordinal.wrapping_add(1);
        }
        Ok(())
    }

    /// Places one address relative to the current guest stack pointer on the
    /// WebAssembly operand stack.
    fn stack_address(&mut self, displacement: i64) -> Result<()> {
        let pointer = self.stack_pointer()?;
        let kind = self.address_kind();
        self.put_indexed(OP_GLOBAL_GET, pointer)?;
        if matches!(kind, Kind::I32) {
            self.put(OP_I32_WRAP_I64)?;
        }
        self.constant(displacement, kind)?;
        self.put(if self.options.wide() {
            OP_I64_ADD
        } else {
            OP_I32_ADD
        })
    }

    /// Places one address held in an `i64` local on the operand stack at the
    /// width the module's linear memory takes.
    fn local_address(&mut self, local: u32) -> Result<()> {
        self.put_indexed(OP_LOCAL_GET, local)?;
        if self.options.wide() {
            Ok(())
        } else {
            self.put(OP_I32_WRAP_I64)
        }
    }

    /// Writes one promised integer register into its frame slot.
    fn save_register(&mut self, register: Register, slot: i64) -> Result<()> {
        self.stack_address(slot)?;
        self.push(Bank::Integer, register, Kind::I64)?;
        self.put(OP_I64_STORE)?;
        self.memory_argument(REGISTER_BYTES, 0)
    }

    /// Reads one promised integer register back out of its frame slot.
    fn restore_register(
        &mut self,
        register: Register,
        slot: i64,
    ) -> Result<()> {
        self.stack_address(slot)?;
        self.put(OP_I64_LOAD)?;
        self.memory_argument(REGISTER_BYTES, 0)?;
        self.pop(Bank::Integer, register, Kind::I64)
    }

    /// Answers the frame extent left after one runtime release.
    ///
    /// A straight body has one lexical path, so a release wider than its
    /// preceding reservation is malformed. A body with landings is written
    /// as a dispatch whose mutually exclusive segments stand beside one
    /// another in the output arena. Two well-formed exit segments therefore
    /// release the same reservation sequentially while being exclusive at
    /// runtime. The linear construction counter has no control-flow state to
    /// distinguish them, so an underflow after a landing closes that path's
    /// frame and the whole valid record goes through.
    fn released_frame(&self, bytes: u32) -> Result<u32> {
        match ::polyasm_format::frame::released(::polyasm_format::frame::Move {
            bytes,
            held: self.frame_bytes,
        }) {
            Some(held) => Ok(held),
            None if self.landed => Ok(0),
            None => {
                bail!(InvalidInput, "a frame release outran its own counter")
            }
        }
    }

    /// Writes one byte of instruction.
    #[inline]
    pub(crate) fn put(&mut self, value: u8) -> Result<()> {
        if !self.open {
            bail!(InvalidInput, "a directive arrived with no record open")
        }
        self.written = leb::byte(self.code, self.written, value)?;
        Ok(())
    }

    /// Writes one unsigned number in as few bytes as it takes.
    #[inline]
    pub(crate) fn put_unsigned(&mut self, value: u64) -> Result<()> {
        self.written = leb::unsigned(self.code, self.written, value)?;
        Ok(())
    }

    /// Writes one signed number in as few bytes as it takes.
    #[inline]
    pub(crate) fn put_signed(&mut self, value: i64) -> Result<()> {
        self.written = leb::signed(self.code, self.written, value)?;
        Ok(())
    }

    /// Writes one number at a width a later patch writes over, and answers
    /// where it went.
    #[inline]
    pub(crate) fn put_padded(&mut self, value: u32) -> Result<u32> {
        let at = self.written;
        self.written = leb::padded(self.code, at, value)?;
        u32::try_from(at).map_err(|_| {
            error!(OutOfMemory, "a record outgrew what a patch names")
        })
    }

    /// Writes one instruction that carries a single index.
    #[inline]
    pub(crate) fn put_indexed(&mut self, opcode: u8, index: u32) -> Result<()> {
        self.put(opcode)?;
        self.put_unsigned(u64::from(index))
    }

    /// Reads one register of one bank onto the stack as `kind`.
    pub(crate) fn push(
        &mut self,
        bank: Bank,
        register: Register,
        kind: Kind,
    ) -> Result<()> {
        let global = self.global(bank, register)?;
        self.put_indexed(OP_GLOBAL_GET, global)?;
        match kind {
            Kind::V128 | Kind::I64 => Ok(()),
            Kind::I32 => self.put(OP_I32_WRAP_I64),
            Kind::F64 => self.put(OP_F64_REINTERPRET_I64),
            Kind::F32 => {
                self.put(OP_I32_WRAP_I64)?;
                self.put(OP_F32_REINTERPRET_I32)
            }
        }
    }

    /// Writes the stack, read as `kind`, into one register of one bank.
    pub(crate) fn pop(
        &mut self,
        bank: Bank,
        register: Register,
        kind: Kind,
    ) -> Result<()> {
        match kind {
            Kind::V128 | Kind::I64 => {}
            Kind::I32 => self.put(OP_I64_EXTEND_I32_U)?,
            Kind::F64 => self.put(OP_I64_REINTERPRET_F64)?,
            Kind::F32 => {
                self.put(OP_I32_REINTERPRET_F32)?;
                self.put(OP_I64_EXTEND_I32_U)?;
            }
        }
        let global = self.global(bank, register)?;
        self.put_indexed(OP_GLOBAL_SET, global)
    }

    /// Places one constant on the stack as `kind`.
    pub(crate) fn constant(&mut self, value: i64, kind: Kind) -> Result<()> {
        match kind {
            Kind::I64 => {
                self.put(OP_I64_CONST)?;
                self.put_signed(value)
            }
            Kind::I32 => {
                self.put(OP_I32_CONST)?;
                let narrowed = match i32::try_from(value) {
                    Ok(narrowed) => narrowed,
                    Err(_) => {
                        let Ok(bits) = u32::try_from(value) else {
                            bail!(
                                InvalidInput,
                                "a thirty-two-bit step carries a wider \
                                 constant"
                            )
                        };
                        bits.cast_signed()
                    }
                };
                self.put_signed(i64::from(narrowed))
            }
            Kind::F32 | Kind::F64 | Kind::V128 => bail!(
                Unsupported,
                "{kind:?} carries no immediate a directive hands it: a \
                 float and a vector each name their constant with an \
                 instruction of their own"
            ),
        }
    }

    /// Places one address on the stack, at the width this module addresses by.
    pub(crate) fn address(
        &mut self,
        base: Register,
        offset: i64,
    ) -> Result<u64> {
        let kind = if self.options.wide() {
            Kind::I64
        } else {
            Kind::I32
        };
        self.push(Bank::Integer, base, kind)?;
        if offset >= 0 {
            return Ok(offset.cast_unsigned());
        }
        self.constant(offset, kind)?;
        self.put(if self.options.wide() {
            OP_I64_ADD
        } else {
            OP_I32_ADD
        })?;
        Ok(0)
    }

    /// Places a base-plus-scaled-index address on the operand stack.
    #[inline]
    pub(crate) fn indexed_address(
        &mut self,
        base: Register,
        index: Register,
        scale: u8,
        displacement: i64,
    ) -> Result<u64> {
        let kind = self.address_kind();
        self.push(Bank::Integer, base, kind)?;
        self.push(Bank::Integer, index, kind)?;
        self.constant(i64::from(scale), kind)?;
        self.put(if self.options.wide() {
            OP_I64_SHL
        } else {
            OP_I32_SHL
        })?;
        self.put(if self.options.wide() {
            OP_I64_ADD
        } else {
            OP_I32_ADD
        })?;
        if displacement >= 0 {
            return Ok(displacement.cast_unsigned());
        }
        self.constant(displacement, kind)?;
        self.put(if self.options.wide() {
            OP_I64_ADD
        } else {
            OP_I32_ADD
        })?;
        Ok(0)
    }

    /// Writes the alignment and offset every access carries.
    #[inline]
    pub(crate) fn memory_argument(
        &mut self,
        width: u32,
        offset: u64,
    ) -> Result<()> {
        let align = width.trailing_zeros();
        self.put_unsigned(u64::from(align))?;
        self.put_unsigned(offset)
    }

    /// Answers the segment one directed step begins.
    pub(crate) fn segment_of(&self, step: u32) -> Result<u32> {
        let opened =
            self.segments.get(..self.segment_count).unwrap_or_default();
        for (index, first) in opened.iter().enumerate() {
            if *first == step {
                return u32::try_from(index).map_err(|_| {
                    error!(OutOfMemory, "more segments than a depth names")
                });
            }
        }
        bail!(
            InvalidData,
            "a transfer reaches step {step}, which stays unmarked"
        )
    }

    /// Writes the loop and table a record's transfers are dispatched through.
    ///
    /// The body is written first and the dispatch is only spellable once the
    /// segments are counted, so the body moves up by exactly the bytes this
    /// takes and the dispatch is written into the gap.
    pub(crate) fn dispatch(&mut self) -> Result<usize> {
        let count = self.segment_count;
        let mut bytes =
            2 + 2 * count + 1 + leb::width(u64::from(LOCAL_DISPATCH));
        let arms = segment_count(count)?;
        bytes += 1 + leb::width(arms);
        for index in 0..count {
            bytes += leb::width(segment_count(index)?);
        }
        bytes += leb::width(arms.saturating_sub(1)) + 1;
        if self.written + bytes > self.code.len() {
            bail!(OutOfMemory, "this machine holds no further instruction")
        }
        self.code
            .copy_within(self.body..self.written, self.body + bytes);
        self.written += bytes;
        let mut at = self.body;
        at = leb::byte(self.code, at, OP_LOOP)?;
        at = leb::byte(self.code, at, BLOCK_TYPE_EMPTY)?;
        for _ in 0..count {
            at = leb::byte(self.code, at, OP_BLOCK)?;
            at = leb::byte(self.code, at, BLOCK_TYPE_EMPTY)?;
        }
        at = leb::byte(self.code, at, OP_LOCAL_GET)?;
        at = leb::unsigned(self.code, at, u64::from(LOCAL_DISPATCH))?;
        at = leb::byte(self.code, at, OP_BR_TABLE)?;
        at = leb::unsigned(self.code, at, arms)?;
        for index in 0..count {
            at = leb::unsigned(self.code, at, segment_count(index)?)?;
        }
        at = leb::unsigned(self.code, at, arms.saturating_sub(1))?;
        leb::byte(self.code, at, OP_END)?;
        Ok(bytes)
    }

    /// Marks a landing, which opens a segment of the dispatch.
    pub(crate) fn write_label(&mut self, step: u32) -> Result<()> {
        if !self.open {
            bail!(InvalidInput, "a landing arrived with no record open")
        }
        self.landed = true;
        if step == 0 && self.written == self.body {
            return Ok(());
        }
        if self.segments.get(self.segment_count).is_none() {
            bail!(OutOfMemory, "this record holds no further landing")
        }
        self.put(OP_END)?;
        let Some(slot) = self.segments.get_mut(self.segment_count) else {
            bail!(OutOfMemory, "this record holds no further landing")
        };
        *slot = step;
        self.segment_count += 1;
        Ok(())
    }

    /// Enters a record the placement put on another machine.
    ///
    /// WebAssembly enters neither an eBPF program nor a synthesised design, so
    /// a standalone module closes this seam with `unreachable`. The record
    /// and machine operands remain in the body so the instruction has its
    /// exact ABI shape, but reaching it deterministically traps instead of
    /// requiring a private linker. The registers stand where a PolyASM call
    /// leaves them because they are module globals.
    #[inline]
    pub(crate) fn write_call_foreign(
        &mut self,
        record: u32,
        machine: ::polytime_core::placement::Placed,
    ) -> Result<()> {
        let machine = match machine.machine() {
            None => u64::from(crate::consts::FOREIGN_INTERPRETED),
            Some(index) => u64::try_from(index).map_err(|_| {
                error!(
                    InvalidInput,
                    "a machine index wider than the seam spells"
                )
            })?,
        };
        let Ok(machine) = i64::try_from(machine) else {
            bail!(InvalidInput, "a machine index wider than the seam spells")
        };
        self.put(OP_I32_CONST)?;
        self.put_signed(i64::from(record))?;
        self.put(OP_I32_CONST)?;
        self.put_signed(machine)?;
        self.put_indexed(OP_CALL, FUNCTION_FOREIGN)
    }

    /// Writes an error as the host call that names it and the trap after it.
    ///
    /// `unreachable` alone would stop without saying why or where, and a guest
    /// shown a site is the whole point of carrying the program counter this
    /// far.
    pub(crate) fn write_trap(&mut self, kind: u32, pc: u32) -> Result<()> {
        self.put(OP_I32_CONST)?;
        self.put_signed(i64::from(kind))?;
        self.put(OP_I32_CONST)?;
        self.put_signed(i64::from(pc))?;
        self.put_indexed(OP_CALL, FUNCTION_TRAP)?;
        self.put(OP_UNREACHABLE)
    }
}
