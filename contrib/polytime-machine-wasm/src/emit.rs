//! What a body becomes when something emits it for WebAssembly.
//!
//! WebAssembly is the one target in this tree with no registers and no
//! branches, so two things a machine usually does not have to decide are
//! decided here.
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
//! There are two banks and not one. PolyASM names integer and float registers
//! separately, and [`Machine`] carries a single file, so which bank a step
//! means is read from its opcode: the integer bank sits at global zero and
//! the float bank directly above it. Both are `i64`, because a float register
//! holds bits and nothing here interprets them until an instruction does.
//!
//! # A transfer is rebuilt as a dispatch
//!
//! WebAssembly has no instruction that transfers to an arbitrary point. It
//! has structured blocks a branch may only *leave*, which is enough for a
//! reducible loop and not enough for a body of directed steps whose transfers
//! are settled by another machine's arithmetic. So a record that transfers at
//! all is written as one `loop` around one `br_table`: the steps between two
//! landings are a segment, a transfer writes the landing's segment into a
//! local and re-enters the loop, and the table sends the run to that segment.
//!
//! This is total (it spells any control flow a record can have, reducible or
//! not), and it is not free: every transfer costs a store, a branch and a table
//! lookup where a native machine spends one jump. A record with no landing at
//! all pays none of it and is written as a straight run.
//!
//! # It allocates nothing
//!
//! A machine can be hardware, and hardware has no heap. Every buffer is a
//! const-generic array the caller sized, and the module bytes are written into
//! a slice the caller lends. There is no `extern crate alloc` here.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Anything said is said through `tracing`, behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

use ::polyasm_format::ir::{Program, Step};
use ::polyasm_format::{
    access::{Access, AddressFamily, Direction, Value},
    bank::Bank as Declared,
    executable::{ByteOrder, Opcode},
    packed::{Lane, packed},
    place::{self, Placement},
};
use ::polytime_core::portable::decode::MemoryHelper;
use ::polytime_core::{
    Result,
    capability::{
        Arch, Banks, Cache, Capabilities, Context, Endian, Ground,
        Instructions, Ordering, Windows,
    },
    environment::Environment,
    machine::{Emitter, Machine},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive},
};

use crate::{
    consts::{
        ADDRESSED_BYTES, BLOCK_TYPE_EMPTY, DESTINATION_SLOT,
        FLOAT_NARROW_BYTES, FLOAT_WIDE_BYTES, FUNCTION_FOREIGN, FUNCTION_HOST,
        FUNCTION_TRAP, HALF_WORD_BITS, HALF_WORD_MASK, IMPORTED_FUNCTIONS,
        LOCAL_DISPATCH, LOCAL_SCRATCH_HIGH, LOCAL_SCRATCH_LEFT,
        LOCAL_SCRATCH_LOW, LOCAL_SCRATCH_RIGHT, MISC_MEMORY_COPY,
        MISC_MEMORY_FILL, OP_BLOCK, OP_BR, OP_BR_IF, OP_BR_TABLE, OP_CALL,
        OP_CALL_INDIRECT, OP_END, OP_F32_ABS, OP_F32_ADD, OP_F32_CEIL,
        OP_F32_CONVERT_I32_S, OP_F32_CONVERT_I32_U, OP_F32_CONVERT_I64_S,
        OP_F32_CONVERT_I64_U, OP_F32_COPYSIGN, OP_F32_DEMOTE_F64, OP_F32_DIV,
        OP_F32_EQ, OP_F32_FLOOR, OP_F32_LE, OP_F32_LOAD, OP_F32_LT, OP_F32_MAX,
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
        OP_PREFIX_MISC, OP_PREFIX_VECTOR, OP_RETURN, OP_SELECT, OP_UNREACHABLE,
        PAGE_BYTES, REGISTER_BANKS_NARROW, REGISTER_BYTES,
        SELECT_CONDITION_SLOT, SELECT_FALSE_SLOT, SELECT_TRUE_SLOT,
        SHUFFLE_LANE_BITS, SHUFFLE_LANES, SHUFFLE_REACH, SHUFFLE_RIGHT_SLOT,
        SIGN_SHIFT, SOURCE_SLOT, VECTOR_BYTES, VECTOR_F32X4_ABS,
        VECTOR_F32X4_ADD, VECTOR_F32X4_CEIL, VECTOR_F32X4_CONVERT_I32X4_S,
        VECTOR_F32X4_CONVERT_I32X4_U, VECTOR_F32X4_DEMOTE_F64X2_ZERO,
        VECTOR_F32X4_DIV, VECTOR_F32X4_EQ, VECTOR_F32X4_FLOOR, VECTOR_F32X4_LE,
        VECTOR_F32X4_LT, VECTOR_F32X4_MAX, VECTOR_F32X4_MIN, VECTOR_F32X4_MUL,
        VECTOR_F32X4_NE, VECTOR_F32X4_NEAREST, VECTOR_F32X4_NEG,
        VECTOR_F32X4_SPLAT, VECTOR_F32X4_SQRT, VECTOR_F32X4_SUB,
        VECTOR_F32X4_TRUNC, VECTOR_F64X2_ABS, VECTOR_F64X2_ADD,
        VECTOR_F64X2_CEIL, VECTOR_F64X2_DIV, VECTOR_F64X2_EQ,
        VECTOR_F64X2_FLOOR, VECTOR_F64X2_LE, VECTOR_F64X2_LT, VECTOR_F64X2_MAX,
        VECTOR_F64X2_MIN, VECTOR_F64X2_MUL, VECTOR_F64X2_NE,
        VECTOR_F64X2_NEAREST, VECTOR_F64X2_NEG, VECTOR_F64X2_PROMOTE_LOW_F32X4,
        VECTOR_F64X2_SPLAT, VECTOR_F64X2_SQRT, VECTOR_F64X2_SUB,
        VECTOR_F64X2_TRUNC, VECTOR_I8X16_ABS, VECTOR_I8X16_ADD,
        VECTOR_I8X16_ADD_SAT_S, VECTOR_I8X16_ADD_SAT_U, VECTOR_I8X16_ALL_TRUE,
        VECTOR_I8X16_AVGR_U, VECTOR_I8X16_BITMASK, VECTOR_I8X16_EQ,
        VECTOR_I8X16_LE_S, VECTOR_I8X16_LE_U, VECTOR_I8X16_LT_S,
        VECTOR_I8X16_LT_U, VECTOR_I8X16_MAX_S, VECTOR_I8X16_MAX_U,
        VECTOR_I8X16_MIN_S, VECTOR_I8X16_MIN_U, VECTOR_I8X16_NARROW_I16X8_S,
        VECTOR_I8X16_NARROW_I16X8_U, VECTOR_I8X16_NE, VECTOR_I8X16_NEG,
        VECTOR_I8X16_POPCNT, VECTOR_I8X16_SHL, VECTOR_I8X16_SHR_S,
        VECTOR_I8X16_SHR_U, VECTOR_I8X16_SHUFFLE, VECTOR_I8X16_SPLAT,
        VECTOR_I8X16_SUB, VECTOR_I8X16_SUB_SAT_S, VECTOR_I8X16_SUB_SAT_U,
        VECTOR_I8X16_SWIZZLE, VECTOR_I16X8_ABS, VECTOR_I16X8_ADD,
        VECTOR_I16X8_ADD_SAT_S, VECTOR_I16X8_ADD_SAT_U, VECTOR_I16X8_ALL_TRUE,
        VECTOR_I16X8_AVGR_U, VECTOR_I16X8_BITMASK, VECTOR_I16X8_EQ,
        VECTOR_I16X8_EXTADD_PAIRWISE_I8X16_S, VECTOR_I16X8_EXTEND_HIGH_I8X16_S,
        VECTOR_I16X8_EXTEND_HIGH_I8X16_U, VECTOR_I16X8_EXTEND_LOW_I8X16_S,
        VECTOR_I16X8_EXTEND_LOW_I8X16_U, VECTOR_I16X8_LE_S, VECTOR_I16X8_LE_U,
        VECTOR_I16X8_LT_S, VECTOR_I16X8_LT_U, VECTOR_I16X8_MAX_S,
        VECTOR_I16X8_MAX_U, VECTOR_I16X8_MIN_S, VECTOR_I16X8_MIN_U,
        VECTOR_I16X8_MUL, VECTOR_I16X8_NARROW_I32X4_S,
        VECTOR_I16X8_NARROW_I32X4_U, VECTOR_I16X8_NE, VECTOR_I16X8_NEG,
        VECTOR_I16X8_Q15MULR_SAT_S, VECTOR_I16X8_SHL, VECTOR_I16X8_SHR_S,
        VECTOR_I16X8_SHR_U, VECTOR_I16X8_SPLAT, VECTOR_I16X8_SUB,
        VECTOR_I16X8_SUB_SAT_S, VECTOR_I16X8_SUB_SAT_U, VECTOR_I32X4_ABS,
        VECTOR_I32X4_ADD, VECTOR_I32X4_ALL_TRUE, VECTOR_I32X4_BITMASK,
        VECTOR_I32X4_EQ, VECTOR_I32X4_EXTADD_PAIRWISE_I16X8_S,
        VECTOR_I32X4_EXTEND_HIGH_I16X8_S, VECTOR_I32X4_EXTEND_HIGH_I16X8_U,
        VECTOR_I32X4_EXTEND_LOW_I16X8_S, VECTOR_I32X4_EXTEND_LOW_I16X8_U,
        VECTOR_I32X4_LE_S, VECTOR_I32X4_LE_U, VECTOR_I32X4_LT_S,
        VECTOR_I32X4_LT_U, VECTOR_I32X4_MAX_S, VECTOR_I32X4_MAX_U,
        VECTOR_I32X4_MIN_S, VECTOR_I32X4_MIN_U, VECTOR_I32X4_MUL,
        VECTOR_I32X4_NE, VECTOR_I32X4_NEG, VECTOR_I32X4_SHL,
        VECTOR_I32X4_SHR_S, VECTOR_I32X4_SHR_U, VECTOR_I32X4_SPLAT,
        VECTOR_I32X4_SUB, VECTOR_I32X4_TRUNC_SAT_F32X4_S,
        VECTOR_I32X4_TRUNC_SAT_F32X4_U, VECTOR_I64X2_ABS, VECTOR_I64X2_ADD,
        VECTOR_I64X2_ALL_TRUE, VECTOR_I64X2_BITMASK, VECTOR_I64X2_EQ,
        VECTOR_I64X2_EXTEND_HIGH_I32X4_S, VECTOR_I64X2_EXTEND_HIGH_I32X4_U,
        VECTOR_I64X2_EXTEND_LOW_I32X4_S, VECTOR_I64X2_EXTEND_LOW_I32X4_U,
        VECTOR_I64X2_LE_S, VECTOR_I64X2_LT_S, VECTOR_I64X2_MUL,
        VECTOR_I64X2_NE, VECTOR_I64X2_NEG, VECTOR_I64X2_SHL,
        VECTOR_I64X2_SHR_S, VECTOR_I64X2_SHR_U, VECTOR_I64X2_SPLAT,
        VECTOR_I64X2_SUB, VECTOR_V128_AND, VECTOR_V128_ANY_TRUE,
        VECTOR_V128_LOAD, VECTOR_V128_NOT, VECTOR_V128_OR, VECTOR_V128_STORE,
        VECTOR_V128_XOR,
    },
    consts::{
        INSERT_VALUE_SLOT, OP_I64_EXTEND_I32_S, VECTOR_F32X4_EXTRACT_LANE,
        VECTOR_F32X4_REPLACE_LANE, VECTOR_F64X2_EXTRACT_LANE,
        VECTOR_F64X2_REPLACE_LANE, VECTOR_I8X16_EXTRACT_LANE_S,
        VECTOR_I8X16_EXTRACT_LANE_U, VECTOR_I8X16_REPLACE_LANE,
        VECTOR_I16X8_EXTRACT_LANE_S, VECTOR_I16X8_EXTRACT_LANE_U,
        VECTOR_I16X8_REPLACE_LANE, VECTOR_I32X4_EXTRACT_LANE,
        VECTOR_I32X4_REPLACE_LANE, VECTOR_I64X2_EXTRACT_LANE,
        VECTOR_I64X2_REPLACE_LANE, VECTOR_V128_BITSELECT, VECTOR_V128_CONST,
        VECTOR_V128_LOAD8X8_S, VECTOR_V128_LOAD8X8_U, VECTOR_V128_LOAD16X4_S,
        VECTOR_V128_LOAD16X4_U, VECTOR_V128_LOAD32X2_S, VECTOR_V128_LOAD32X2_U,
    },
    leb,
    options::WasmMachineOptions,
    select::{self, Selected},
};

/// Which register file a step names.
///
/// PolyASM has two and [`Machine`] carries one, so the opcode is what says
/// which of them a register number belongs to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Bank {
    /// The integer file, which is where every address and every count lives.
    Integer,
    /// The float file, whose registers hold bits until an instruction reads
    /// them as a number.
    Float,
    /// The vector file, whose registers are `v128` globals and not `i64`
    /// ones.
    ///
    /// The one bank whose globals a module may not declare unconditionally: an
    /// engine without the simd proposal refuses a module carrying a `v128`
    /// global whole, so whether these exist is
    /// [`WasmMachineOptions::simd`]'s answer and every reader of a vector
    /// global asks it first.
    Vector,
}

impl Bank {
    /// Answers which file one operand slot of a step names.
    ///
    /// Read off [`Opcode::banks`], where `polyasm-format` declares it, and
    /// never off the opcode's spelling. A machine that read the file from the
    /// name wrote `FConst64` into the integer global and left the float
    /// register it named holding zero, and neither a validator nor an engine
    /// reports that: the module is well formed with the constant in either
    /// global, so the only thing that catches it is asking the registry which
    /// one the step meant.
    ///
    /// A slot the opcode names no register in is a refusal and not a default.
    /// `XmovLr` names one register and reads the return address into it, and
    /// a machine that answered `Integer` for the slot it does not name would
    /// have moved whichever global register zero is.
    fn of(opcode: Opcode, slot: usize) -> Result<Self> {
        let Some(named) = opcode.banks().slots().get(slot).copied().flatten()
        else {
            bail!(
                InvalidInput,
                "{opcode:?} names no register in operand slot {slot}, so \
                 there is no file to read one out of"
            )
        };
        match named {
            Declared::Integer => Ok(Self::Integer),
            Declared::Float => Ok(Self::Float),
            Declared::Vector => Ok(Self::Vector),
        }
    }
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
    /// Alone among these it is never converted on the way in or out. The other
    /// four all live in an `i64` global and are reinterpreted or narrowed at
    /// the boundary; a vector lives in a `v128` global, which holds exactly
    /// what a vector instruction reads.
    V128,
}

/// One step spelled as an operand pair and an instruction.
///
/// Almost every arithmetic, comparison and conversion directive is exactly
/// this: read the operands out of a bank as some type, write one instruction,
/// put the answer back into a bank as some type. Naming the four parts is what
/// keeps a hundred opcodes from becoming a hundred emission routines.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    /// The bank the operands are read from.
    source: Bank,
    /// What the operands are read as.
    input: Kind,
    /// The one instruction byte this step is.
    opcode: u8,
    /// The bank the answer is written to.
    destination: Bank,
    /// What the answer is written as.
    output: Kind,
}

impl Rule {
    /// A step over the integer bank, read and written sixty-four bits wide.
    const fn wide(opcode: u8) -> Self {
        Self {
            source: Bank::Integer,
            input: Kind::I64,
            opcode,
            destination: Bank::Integer,
            output: Kind::I64,
        }
    }

    /// A step over the integer bank, read and written thirty-two bits wide.
    const fn narrow(opcode: u8) -> Self {
        Self {
            source: Bank::Integer,
            input: Kind::I32,
            opcode,
            destination: Bank::Integer,
            output: Kind::I32,
        }
    }

    /// A comparison whose operands are sixty-four-bit integers.
    #[inline]
    const fn compare_wide(opcode: u8) -> Self {
        Self {
            output: Kind::I32,
            ..Self::wide(opcode)
        }
    }

    /// A comparison whose operands are thirty-two-bit integers.
    #[inline]
    const fn compare_narrow(opcode: u8) -> Self {
        Self::narrow(opcode)
    }

    /// A step over the float bank at a given width.
    const fn float(opcode: u8, kind: Kind) -> Self {
        Self {
            source: Bank::Float,
            input: kind,
            opcode,
            destination: Bank::Float,
            output: kind,
        }
    }

    /// A comparison of two floats, whose answer is an integer.
    const fn float_compare(opcode: u8, kind: Kind) -> Self {
        Self {
            source: Bank::Float,
            input: kind,
            opcode,
            destination: Bank::Integer,
            output: Kind::I32,
        }
    }
}

/// One transfer whose landing is not known when it is written.
///
/// Two fields of the instruction stream are patched from this. The segment the
/// transfer names is not known until the record closes, because the step it
/// reaches may not are directed yet; and the depth of the `loop` is not
/// known until the segments are counted, because a branch leaves as many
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
    /// `fixup_count` says how much of it is live, so a slot past the count is
    /// never read and needs no value that means "absent". A reserved ordinal
    /// here would be one, and anything that ever walked the array rather than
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
    /// record never transfers.
    ///
    /// An `Option`, because a record that
    /// lands nowhere is written as a straight run with no dispatch at all,
    /// which is a different fact from a dispatch that came out empty, and a
    /// reader that subtracted one from a count would turn the first into the
    /// second.
    pub segments: Option<u32>,
}

impl Opened {
    /// The record that is never opened.
    pub const EMPTY: Self = Self {
        record: 0,
        first: 0,
        bytes: 0,
        segments: None,
    };
}

/// The machine WebAssembly is.
///
/// `REGISTERS` is the guest file the trait carries, and this machine declares
/// twice that many globals: the integer bank and the float bank. `CODE` bounds
/// every instruction byte of every record together, `RECORDS` how many records
/// can be opened, and `STEPS` how many landings and transfers one record may
/// carry.
#[derive(Clone, Debug)]
pub struct WasmMachine<
    const REGISTERS: usize,
    const CODE: usize,
    const RECORDS: usize,
    const STEPS: usize,
> {
    options: WasmMachineOptions,
    code: [u8; CODE],
    written: usize,
    opened: [Opened; RECORDS],
    opened_count: usize,
    segments: [u32; STEPS],
    segment_count: usize,
    fixups: [Fixup; STEPS],
    fixup_count: usize,
    open: Option<u32>,
    body: usize,
    landed: bool,
    indirect: bool,
    records: u32,
    frame_bytes: u32,
    linear: [u8; 0],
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
        Self::new(WasmMachineOptions::default())
    }
}

impl<
    const REGISTERS: usize,
    const CODE: usize,
    const RECORDS: usize,
    const STEPS: usize,
> WasmMachine<REGISTERS, CODE, RECORDS, STEPS>
{
    /// Reads a machine that writes what `options` asks for.
    #[inline]
    pub const fn new(options: WasmMachineOptions) -> Self {
        Self {
            options,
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
    pub fn opened(&self) -> &[Opened] {
        self.opened.get(..self.opened_count).unwrap_or_default()
    }

    /// Answers one record's body, or `None` where it is never opened.
    #[inline]
    pub fn record(&self, record: u32) -> Option<&[u8]> {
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
    /// One past the highest ordinal anything named, which is not the same as
    /// how many are opened: a call may name a record this machine never saw,
    /// and the module still has to carry a function at that index for the call
    /// to be valid.
    #[inline]
    pub const fn declared(&self) -> u32 {
        self.records
    }

    /// Answers whether any record reached a function through the table.
    #[inline]
    pub const fn indirect(&self) -> bool {
        self.indirect
    }

    /// Answers the policy this machine writes by.
    #[inline]
    pub const fn options(&self) -> &WasmMachineOptions {
        &self.options
    }

    /// Forgets everything written, keeping the policy it is built with.
    pub fn forget(&mut self) {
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
        let Self {
            options,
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
    /// The vector answers are the module's and not the language's. This
    /// machine writes `simd128` when [`WasmMachineOptions::simd`] says to, and
    /// then a hundred-and-twenty-eight-bit step and a lane mask are each one
    /// instruction, which is what
    /// [`Instructions::VECTOR128`] and [`Instructions::VECTOR_BITMASK`] state.
    /// Nothing wider is claimed: the two-hundred-and-fifty-six-bit family
    /// could be run as pairs of these, and a machine that said so would answer
    /// `vector256` and then go at half the rate a caller reading that flag had
    /// planned for. The flag exists so the caller picks the width, so the
    /// width this target has is the width it reports.
    ///
    /// Two answers are refusals and each is a property of the target. There is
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
    /// [`crate::select::banked`] admits every step naming either. A placement
    /// weighing this against another machine read a target with no float bank
    /// and an `Instructions::FLOATING` beside it, which is a machine that does
    /// not exist, and the two answers could not both be acted on.
    ///
    /// `vector_over_floating` stays absent, and that is not the same
    /// oversight. It says a packed register is numbered *above* the floating
    /// ones inside one file a guest addresses as one, so a number in one bank
    /// says something about the other. Here each bank is its own run of
    /// globals at its own fixed base and a guest register is numbered from
    /// that base, which is the host machine's answer for the same reason: one
    /// storage, two offsets a file map fixes, and every bank beginning at its
    /// own zero.
    ///
    /// A file too wide to count in the width this field carries answers the
    /// absence, and nothing reads it: [`crate::module`] refuses such a file
    /// before it declares a global for it, so no module reaches the machine
    /// that answers it.
    ///
    /// Two are affirmative and worth saying. A bulk copy is one instruction,
    /// which almost nothing else in this tree can claim. And the ordering is
    /// [`Ordering::Single`]: without the threads proposal nothing runs beside
    /// this module, so an atomic is a plain step and a fence is a wasted one.
    ///
    /// # What it requires of a plugin chain, and why that is nothing
    ///
    /// `requires` is empty, and this is the one target in the tree where that
    /// is a claim and not an omission. WebAssembly's linear memory is
    /// checked by the engine on every access: an address past the declared
    /// memory traps, and there is no instruction and no encoding that reaches
    /// past it. So the guarantee the `bounds` plugin exists to establish is
    /// one the target gives on its own, and a machine naming the plugin
    /// anyway asks for a second, weaker copy of a check the engine
    /// makes regardless.
    ///
    /// Nothing is required of `loops` either, and for the opposite reason from
    /// eBPF's: no loader here demands that a loop be shown to end, so naming
    /// the plugin would ask for a proof nothing reads.
    /// `cost` and `fuel` are a caller's policy and never this machine's
    /// correctness, so neither is named.
    ///
    /// # What may take a body away, and why that is nothing
    ///
    /// [`Context::None`]. A record is one WebAssembly function and the engine
    /// runs it to its `end`; there is no yield instruction without the stack
    /// proposal and nothing beneath a plain module can suspend it. The state
    /// that would have to survive a switch is not merely inconvenient to name
    /// here, it is not nameable at all: the operand stack a step's temporaries
    /// live on belongs to the engine and no module can read or write it. A
    /// machine that answered wider would be promising something no embedder
    /// could deliver.
    fn capabilities(&self) -> Capabilities {
        let wide = self.options.wide();
        let file = u32::try_from_usize(REGISTERS);
        Capabilities {
            arch: if wide { Arch::Wasm64 } else { Arch::Wasm32 },
            ground: Ground::Virtual,
            pointer_width: if wide { 64 } else { 32 },
            page_bytes: Some(PAGE_BYTES),
            word_bytes: REGISTER_BYTES,
            endian: Endian::Little,
            ordering: Ordering::Single,
            instructions: Instructions::BULK_MEMORY
                .union(Instructions::FOLD_IMMEDIATE)
                .union(Instructions::INTEGER_DIVIDE)
                .union(Instructions::FLOATING)
                .union(if self.options.simd {
                    Instructions::VECTOR128.union(Instructions::VECTOR_BITMASK)
                } else {
                    Instructions::empty()
                }),
            cache: Cache {
                line_bytes: 0,
                first_level_bytes: 0,
                last_level_bytes: 0,
                coherent: true,
            },
            inline_copy_bytes: u32::MAX,
            held_registers: 0,
            banks: Banks {
                floating: file,
                vector: if self.options.simd { file } else { None },
                vector_over_floating: None,
            },
            timing: None,
            context: Context::None,
            requires: &[],
            design: None,
            windows: Windows {
                linear_bytes: self.options.pages() * u64::from(PAGE_BYTES),
                stack_base: self.options.stack_base,
                stack_bytes: self.options.stack_bytes,
                read_only_bytes: 0,
                max_access_bytes: if self.options.simd {
                    VECTOR_BYTES
                } else {
                    REGISTER_BYTES
                },
            },
            heap: true,
        }
    }

    /// Answers no linear memory, because the memory this machine writes about
    /// is the module's and does not exist until something instantiates it.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Refuses to run what it wrote.
    ///
    /// A WebAssembly module runs inside an engine, reached by instantiating
    /// it. That is a runtime's work and not an emission, so it is not this
    /// machine's to answer.
    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "this machine writes WebAssembly and does not instantiate it"
        )
    }

    /// Refuses a host call, for the same reason it refuses to run.
    #[inline]
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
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
    /// One PolyASM step, named rather than encoded.
    ///
    /// A selection carries what a step carries: an operation tag, the guest
    /// registers, the two immediates, the step a transfer names and the guest's
    /// own program counter. Nothing positional is in it, because WebAssembly
    /// has no transfer that names a distance, a transfer names a segment of the
    /// record's dispatch, and which segment that is is settled when the record
    /// closes.
    type Emit = Selected;

    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    /// Selects the instruction one step becomes, weighing only its opcode.
    ///
    /// Two questions are asked and both are answered by the opcode alone.
    /// [`select::banked`] refuses a step naming the vector file, which no
    /// engine without the simd proposal will load at all;
    /// [`select::reached`] refuses the two transfers this target reaches
    /// through something it has not got. Whether the operands fit is
    /// [`Emitter::finish`]'s question, because that is where the bytes are
    /// written.
    ///
    /// A direct call is refused rather than carried, so no emit here holds a
    /// target that names a step of some other record.
    fn select(&self, step: Step, into: &mut [Self::Emit]) -> Result<usize> {
        select::banked(step.opcode, self.options.simd)?;
        select::reached(step.opcode)?;
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for the instructions the step \
                 at {} becomes",
                step.pc
            )
        };
        *slot = Selected {
            operation: u32::from(step.opcode.tag()),
            registers: ::polyasm_format::register::numbers(step.registers),
            immediate: step.immediate,
            auxiliary: step.auxiliary,
            mask: step.mask,
            target: step.target,
            pc: step.pc,
        };
        Ok(1)
    }

    /// Writes the bytes one selection becomes.
    ///
    /// The same [`Assembler`] the directive family writes through, lent the
    /// caller's bytes instead of this machine's arena, so the run of
    /// instructions a step becomes is decided in one place whichever road
    /// reached it. The two lists a dispatch is built from are stack arrays as
    /// wide as this machine's own, which is what lets a `&self` method build
    /// a record that needs them.
    ///
    /// A landing is marked wherever some transfer in the selection names that
    /// index, and the transfer is written naming the same index, so the
    /// segments and the transfers are derived from one statement and cannot
    /// disagree. What comes out is a record's body: the function's own type,
    /// its locals and the module around it are written by
    /// [`WasmMachine::module`].
    fn finish(&self, emits: &[Self::Emit], into: &mut [u8]) -> Result<usize> {
        let mut segments = [0_u32; STEPS];
        let mut fixups = [Fixup::EMPTY; STEPS];
        let mut assembler = Assembler::new(
            &self.options,
            REGISTERS,
            into,
            &mut segments,
            &mut fixups,
        );
        assembler.open()?;
        for (index, emit) in emits.iter().enumerate() {
            let Some(at) = u32::try_from(index).ok() else {
                bail!(
                    InvalidData,
                    "a selection holds more steps than an index counts"
                )
            };
            if select::landed(emits, at) {
                assembler.emit_label(at)?;
            }
            select::lower(&mut assembler, emit)?;
        }
        let (bytes, _) = assembler.close()?;
        usize::try_from(bytes).map_err(|_| {
            error!(OutOfMemory, "a record outgrew what a length can name")
        })
    }

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "wasm_open",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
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
        self.open = Some(record);
        Ok(())
    }

    /// Closes the record, rebuilding its transfers, and answers its bytes.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "wasm_close",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open else {
            bail!(InvalidInput, "a record closed with none open")
        };
        let Some(first) = u32::try_from(self.body).ok() else {
            bail!(OutOfMemory, "a record begins past what an index can name")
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
        };
        self.opened_count += 1;
        self.open = None;
        self.fixup_count = 0;
        usize::try_from(bytes).map_err(|_| {
            error!(OutOfMemory, "a record outgrew what a length can name")
        })
    }

    fn emit_const(
        &mut self,
        _operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_const(_operation, register, value)
        })
    }

    fn emit_move(&mut self, _operation: u32, into: u8, from: u8) -> Result<()> {
        self.assemble(|assembler| assembler.emit_move(_operation, into, from))
    }

    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_binary(operation, into, left, right)
        })
    }

    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_binary_constant(operation, into, left, immediate)
        })
    }

    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_load(operation, into, base, offset)
        })
    }

    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_store(operation, from, base, offset)
        })
    }

    fn emit_jump(&mut self, target: u32) -> Result<()> {
        self.assemble(|assembler| assembler.emit_jump(target))
    }

    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_branch(operation, left, right, immediate, target)
        })
    }

    fn emit_label(&mut self, step: u32) -> Result<()> {
        self.assemble(|assembler| assembler.emit_label(step))
    }

    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        self.assemble(|assembler| assembler.emit_frame_pointer(into))
    }

    fn emit_call(&mut self, record: u32, arguments: &[u8]) -> Result<()> {
        if !arguments.is_empty() {
            bail!(
                Unsupported,
                "this machine places no call argument, and dropping the ones \
                 a call carries enters the callee with whatever its argument \
                 registers last held"
            )
        }
        self.assemble(|assembler| assembler.emit_call(record))
    }

    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        self.assemble(|assembler| assembler.emit_call_indirect(register))
    }

    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        self.assemble(|assembler| assembler.emit_host_call(ordinal))
    }

    fn emit_call_foreign(
        &mut self,
        record: u32,
        machine: ::polytime_core::placement::Placed,
    ) -> Result<()> {
        self.assemble(|assembler| assembler.emit_call_foreign(record, machine))
    }

    fn emit_frame_open(&mut self, bytes: u32, _saved: u32) -> Result<()> {
        self.assemble(|assembler| assembler.emit_frame_open(bytes, _saved))
    }

    fn emit_frame_close(&mut self, bytes: u32, _saved: u32) -> Result<()> {
        self.assemble(|assembler| assembler.emit_frame_close(bytes, _saved))
    }

    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        self.assemble(|assembler| assembler.emit_unary(operation, into, from))
    }

    fn emit_memory(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_memory(helper, destination, source, count)
        })
    }

    fn emit_memory_constant(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        bytes: u64,
    ) -> Result<bool> {
        self.assemble(|assembler| {
            assembler.emit_memory_constant(helper, destination, source, bytes)
        })
    }

    fn emit_select(
        &mut self,
        operation: u32,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler
                .emit_select(operation, into, condition, when_true, when_false)
        })
    }

    fn emit_multiply_add(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_multiply_add(operation, into, left, right, addend)
        })
    }

    fn emit_multiply_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_multiply_wide(operation, low, high, left, right)
        })
    }

    fn emit_add_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left_low: u8,
        left_high: u8,
        right_low: u8,
        right_high: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_add_wide(
                operation, low, high, left_low, left_high, right_low,
                right_high,
            )
        })
    }

    fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_vector(operation, into, left, right)
        })
    }

    fn emit_shuffle(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        mask: u128,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_shuffle(operation, into, left, right, mask)
        })
    }

    fn emit_lane(
        &mut self,
        operation: u32,
        into: u8,
        vector: u8,
        value: u8,
        lane: u32,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_lane(operation, into, vector, value, lane)
        })
    }

    fn emit_atomic(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _offset: i64,
        _operand: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.emit_atomic(_operation, _into, _base, _offset, _operand)
        })
    }

    fn emit_trap(&mut self, kind: u32, pc: u32) -> Result<()> {
        self.assemble(|assembler| assembler.emit_trap(kind, pc))
    }

    fn emit_return(&mut self) -> Result<()> {
        self.assemble(|assembler| assembler.emit_return())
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
    fn upper_bound(&self, program: &P, record: u32) -> usize {
        program.steps(record).to_usize()
    }
}

/// What one branch compares.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Comparison {
    /// The branch is taken where one register is zero.
    Zero,
    /// The branch is taken where one register is not.
    NotZero,
    /// Two registers are compared.
    Registers(Rule),
    /// A register and the immediate the branch carries are compared.
    Immediate(Rule),
}

/// Answers the width and signedness one load or store tag carries.
///
/// What an opcode touches is `polyasm_format`'s answer and is read from it
/// rather than derived here from the tag's position in the registry's run.
/// Deriving it is a second statement of that layout, and it would have gone
/// quietly wrong the first time the run grew, which it since has.
///
/// Which answers this machine acts on stays its own. Only the families whose
/// address is a base register and a four-byte displacement are answered: a
/// guarded access carries its address as one packed immediate, which the
/// directive this machine is handed cannot express, and a wasm memory
/// argument names a thirty-two-bit offset and no wider one.
fn access(opcode: Opcode) -> Option<(bool, u32, bool)> {
    let shape = ::polyasm_format::access::access(opcode).filter(|shape| {
        shape.atomic.is_none()
            && shape.address_bytes == ADDRESSED_BYTES
            && !matches!(shape.family, AddressFamily::Guarded)
            && matches!(shape.value, Value::Integer { .. })
            && !matches!(shape.order, Some(ByteOrder::Big))
    })?;
    Some((
        matches!(shape.direction, Direction::Read),
        u32::from(shape.width),
        matches!(shape.value, Value::Integer { signed: true }),
    ))
}

/// Answers the direction and the width one floating-point access carries.
///
/// Apart from [`access`] because that one filters to [`Value::Integer`], which
/// is what keeps a float from being moved through the integer file. A float
/// register here is an `i64` global holding the bit pattern, and `f32.load`
/// answers an `f32`, so the width is what [`Assembler::pop`] needs to know to
/// put the pattern back where a float step will read it.
///
/// The same three refusals the integer families meet apply, and for the same
/// reasons: a guarded access carries a bound WebAssembly bounds-checks itself,
/// an access of another address width names an offset this module's memory
/// index does not take, and a big-endian one is the little-endian access and a
/// byte swap.
fn float_access(opcode: Opcode) -> Option<(Direction, Kind)> {
    let shape = ::polyasm_format::access::access(opcode).filter(|shape| {
        shape.atomic.is_none()
            && shape.address_bytes == ADDRESSED_BYTES
            && !matches!(shape.family, AddressFamily::Guarded)
            && matches!(shape.value, Value::Float)
            && !matches!(shape.order, Some(ByteOrder::Big))
    })?;
    let kind = match shape.width {
        FLOAT_NARROW_BYTES => Kind::F32,
        FLOAT_WIDE_BYTES => Kind::F64,
        _ => return None,
    };
    Some((shape.direction, kind))
}

/// Answers the rule one two-operand step is written by.
fn binary(opcode: Opcode) -> Option<Rule> {
    Some(match opcode {
        Opcode::Xadd32 | Opcode::Xadd32U8 | Opcode::Xadd32U32 => {
            Rule::narrow(OP_I32_ADD)
        }
        Opcode::Xadd64 | Opcode::Xadd64U8 | Opcode::Xadd64U32 => {
            Rule::wide(OP_I64_ADD)
        }
        Opcode::Xsub32 | Opcode::Xsub32U8 | Opcode::Xsub32U32 => {
            Rule::narrow(OP_I32_SUB)
        }
        Opcode::Xsub64 | Opcode::Xsub64U8 | Opcode::Xsub64U32 => {
            Rule::wide(OP_I64_SUB)
        }
        Opcode::XMul32 | Opcode::Xmul32S8 | Opcode::Xmul32S32 => {
            Rule::narrow(OP_I32_MUL)
        }
        Opcode::XMul64 | Opcode::Xmul64S8 | Opcode::Xmul64S32 => {
            Rule::wide(OP_I64_MUL)
        }
        Opcode::XBand32 | Opcode::Xband32S8 | Opcode::Xband32S32 => {
            Rule::narrow(OP_I32_AND)
        }
        Opcode::XBand64 | Opcode::Xband64S8 | Opcode::Xband64S32 => {
            Rule::wide(OP_I64_AND)
        }
        Opcode::XBor32 | Opcode::Xbor32S8 | Opcode::Xbor32S32 => {
            Rule::narrow(OP_I32_OR)
        }
        Opcode::XBor64 | Opcode::Xbor64S8 | Opcode::Xbor64S32 => {
            Rule::wide(OP_I64_OR)
        }
        Opcode::XBxor32 | Opcode::Xbxor32S8 | Opcode::Xbxor32S32 => {
            Rule::narrow(OP_I32_XOR)
        }
        Opcode::XBxor64 | Opcode::Xbxor64S8 | Opcode::Xbxor64S32 => {
            Rule::wide(OP_I64_XOR)
        }
        Opcode::Xshl32 | Opcode::Xshl32U6 => Rule::narrow(OP_I32_SHL),
        Opcode::Xshl64 | Opcode::Xshl64U6 => Rule::wide(OP_I64_SHL),
        Opcode::Xshr32S | Opcode::Xshr32SU6 => Rule::narrow(OP_I32_SHR_S),
        Opcode::Xshr64S | Opcode::Xshr64SU6 => Rule::wide(OP_I64_SHR_S),
        Opcode::Xshr32U | Opcode::Xshr32UU6 => Rule::narrow(OP_I32_SHR_U),
        Opcode::Xshr64U | Opcode::Xshr64UU6 => Rule::wide(OP_I64_SHR_U),
        Opcode::Xrotl32 => Rule::narrow(OP_I32_ROTL),
        Opcode::Xrotl64 => Rule::wide(OP_I64_ROTL),
        Opcode::Xrotr32 => Rule::narrow(OP_I32_ROTR),
        Opcode::Xrotr64 => Rule::wide(OP_I64_ROTR),
        Opcode::XDiv32S => Rule::narrow(OP_I32_DIV_S),
        Opcode::XDiv64S => Rule::wide(OP_I64_DIV_S),
        Opcode::XDiv32U => Rule::narrow(OP_I32_DIV_U),
        Opcode::XDiv64U => Rule::wide(OP_I64_DIV_U),
        Opcode::XRem32S => Rule::narrow(OP_I32_REM_S),
        Opcode::XRem64S => Rule::wide(OP_I64_REM_S),
        Opcode::XRem32U => Rule::narrow(OP_I32_REM_U),
        Opcode::XRem64U => Rule::wide(OP_I64_REM_U),
        Opcode::Xeq32 => Rule::compare_narrow(OP_I32_EQ),
        Opcode::Xneq32 => Rule::compare_narrow(OP_I32_NE),
        Opcode::Xslt32 => Rule::compare_narrow(OP_I32_LT_S),
        Opcode::Xslteq32 => Rule::compare_narrow(OP_I32_LE_S),
        Opcode::Xult32 => Rule::compare_narrow(OP_I32_LT_U),
        Opcode::Xulteq32 => Rule::compare_narrow(OP_I32_LE_U),
        Opcode::Xeq64 => Rule::compare_wide(OP_I64_EQ),
        Opcode::Xneq64 => Rule::compare_wide(OP_I64_NE),
        Opcode::Xslt64 => Rule::compare_wide(OP_I64_LT_S),
        Opcode::Xslteq64 => Rule::compare_wide(OP_I64_LE_S),
        Opcode::Xult64 => Rule::compare_wide(OP_I64_LT_U),
        Opcode::Xulteq64 => Rule::compare_wide(OP_I64_LE_U),
        Opcode::Fadd32 => Rule::float(OP_F32_ADD, Kind::F32),
        Opcode::Fsub32 => Rule::float(OP_F32_SUB, Kind::F32),
        Opcode::Fmul32 => Rule::float(OP_F32_MUL, Kind::F32),
        Opcode::Fdiv32 => Rule::float(OP_F32_DIV, Kind::F32),
        Opcode::Fminimum32 => Rule::float(OP_F32_MIN, Kind::F32),
        Opcode::Fmaximum32 => Rule::float(OP_F32_MAX, Kind::F32),
        Opcode::FCopySign32 => Rule::float(OP_F32_COPYSIGN, Kind::F32),
        Opcode::Fadd64 => Rule::float(OP_F64_ADD, Kind::F64),
        Opcode::Fsub64 => Rule::float(OP_F64_SUB, Kind::F64),
        Opcode::Fmul64 => Rule::float(OP_F64_MUL, Kind::F64),
        Opcode::Fdiv64 => Rule::float(OP_F64_DIV, Kind::F64),
        Opcode::Fminimum64 => Rule::float(OP_F64_MIN, Kind::F64),
        Opcode::Fmaximum64 => Rule::float(OP_F64_MAX, Kind::F64),
        Opcode::FCopySign64 => Rule::float(OP_F64_COPYSIGN, Kind::F64),
        Opcode::Feq32 => Rule::float_compare(OP_F32_EQ, Kind::F32),
        Opcode::Fneq32 => Rule::float_compare(OP_F32_NE, Kind::F32),
        Opcode::Flt32 => Rule::float_compare(OP_F32_LT, Kind::F32),
        Opcode::Flteq32 => Rule::float_compare(OP_F32_LE, Kind::F32),
        Opcode::Feq64 => Rule::float_compare(OP_F64_EQ, Kind::F64),
        Opcode::Fneq64 => Rule::float_compare(OP_F64_NE, Kind::F64),
        Opcode::Flt64 => Rule::float_compare(OP_F64_LT, Kind::F64),
        Opcode::Flteq64 => Rule::float_compare(OP_F64_LE, Kind::F64),
        _ => return None,
    })
}

/// Answers what one branch tag compares.
fn branch(opcode: Opcode) -> Option<Comparison> {
    Some(match opcode {
        Opcode::BrIf => Comparison::NotZero,
        Opcode::BrIfNot => Comparison::Zero,
        Opcode::BrIfXeq32 => {
            Comparison::Registers(Rule::compare_narrow(OP_I32_EQ))
        }
        Opcode::BrIfXneq32 => {
            Comparison::Registers(Rule::compare_narrow(OP_I32_NE))
        }
        Opcode::BrIfXslt32 => {
            Comparison::Registers(Rule::compare_narrow(OP_I32_LT_S))
        }
        Opcode::BrIfXslteq32 => {
            Comparison::Registers(Rule::compare_narrow(OP_I32_LE_S))
        }
        Opcode::BrIfXult32 => {
            Comparison::Registers(Rule::compare_narrow(OP_I32_LT_U))
        }
        Opcode::BrIfXulteq32 => {
            Comparison::Registers(Rule::compare_narrow(OP_I32_LE_U))
        }
        Opcode::BrIfXeq64 => {
            Comparison::Registers(Rule::compare_wide(OP_I64_EQ))
        }
        Opcode::BrIfXneq64 => {
            Comparison::Registers(Rule::compare_wide(OP_I64_NE))
        }
        Opcode::BrIfXslt64 => {
            Comparison::Registers(Rule::compare_wide(OP_I64_LT_S))
        }
        Opcode::BrIfXslteq64 => {
            Comparison::Registers(Rule::compare_wide(OP_I64_LE_S))
        }
        Opcode::BrIfXult64 => {
            Comparison::Registers(Rule::compare_wide(OP_I64_LT_U))
        }
        Opcode::BrIfXulteq64 => {
            Comparison::Registers(Rule::compare_wide(OP_I64_LE_U))
        }
        Opcode::BrIfXeq32I8 | Opcode::BrIfXeq32I32 => {
            Comparison::Immediate(Rule::compare_narrow(OP_I32_EQ))
        }
        Opcode::BrIfXneq32I8 | Opcode::BrIfXneq32I32 => {
            Comparison::Immediate(Rule::compare_narrow(OP_I32_NE))
        }
        Opcode::BrIfXslt32I8 | Opcode::BrIfXslt32I32 => {
            Comparison::Immediate(Rule::compare_narrow(OP_I32_LT_S))
        }
        Opcode::BrIfXsgt32I8 | Opcode::BrIfXsgt32I32 => {
            Comparison::Immediate(Rule::compare_narrow(OP_I32_GT_S))
        }
        Opcode::BrIfXslteq32I8 | Opcode::BrIfXslteq32I32 => {
            Comparison::Immediate(Rule::compare_narrow(OP_I32_LE_S))
        }
        Opcode::BrIfXsgteq32I8 | Opcode::BrIfXsgteq32I32 => {
            Comparison::Immediate(Rule::compare_narrow(OP_I32_GE_S))
        }
        Opcode::BrIfXult32U8 | Opcode::BrIfXult32U32 => {
            Comparison::Immediate(Rule::compare_narrow(OP_I32_LT_U))
        }
        Opcode::BrIfXugt32U8 | Opcode::BrIfXugt32U32 => {
            Comparison::Immediate(Rule::compare_narrow(OP_I32_GT_U))
        }
        Opcode::BrIfXulteq32U8 | Opcode::BrIfXulteq32U32 => {
            Comparison::Immediate(Rule::compare_narrow(OP_I32_LE_U))
        }
        Opcode::BrIfXugteq32U8 | Opcode::BrIfXugteq32U32 => {
            Comparison::Immediate(Rule::compare_narrow(OP_I32_GE_U))
        }
        Opcode::BrIfXeq64I8 | Opcode::BrIfXeq64I32 => {
            Comparison::Immediate(Rule::compare_wide(OP_I64_EQ))
        }
        Opcode::BrIfXneq64I8 | Opcode::BrIfXneq64I32 => {
            Comparison::Immediate(Rule::compare_wide(OP_I64_NE))
        }
        Opcode::BrIfXslt64I8 | Opcode::BrIfXslt64I32 => {
            Comparison::Immediate(Rule::compare_wide(OP_I64_LT_S))
        }
        Opcode::BrIfXsgt64I8 | Opcode::BrIfXsgt64I32 => {
            Comparison::Immediate(Rule::compare_wide(OP_I64_GT_S))
        }
        Opcode::BrIfXslteq64I8 | Opcode::BrIfXslteq64I32 => {
            Comparison::Immediate(Rule::compare_wide(OP_I64_LE_S))
        }
        Opcode::BrIfXsgteq64I8 | Opcode::BrIfXsgteq64I32 => {
            Comparison::Immediate(Rule::compare_wide(OP_I64_GE_S))
        }
        Opcode::BrIfXult64U8 | Opcode::BrIfXult64U32 => {
            Comparison::Immediate(Rule::compare_wide(OP_I64_LT_U))
        }
        Opcode::BrIfXugt64U8 | Opcode::BrIfXugt64U32 => {
            Comparison::Immediate(Rule::compare_wide(OP_I64_GT_U))
        }
        Opcode::BrIfXulteq64U8 | Opcode::BrIfXulteq64U32 => {
            Comparison::Immediate(Rule::compare_wide(OP_I64_LE_U))
        }
        Opcode::BrIfXugteq64U8 | Opcode::BrIfXugteq64U32 => {
            Comparison::Immediate(Rule::compare_wide(OP_I64_GE_U))
        }
        _ => return None,
    })
}

/// Answers the comparison one integer extremum is chosen by.
fn extremum_of(opcode: Opcode) -> Option<(Kind, u8)> {
    Some(match opcode {
        Opcode::Xmin32U => (Kind::I32, OP_I32_LT_U),
        Opcode::Xmin32S => (Kind::I32, OP_I32_LT_S),
        Opcode::Xmax32U => (Kind::I32, OP_I32_GT_U),
        Opcode::Xmax32S => (Kind::I32, OP_I32_GT_S),
        Opcode::Xmin64U => (Kind::I64, OP_I64_LT_U),
        Opcode::Xmin64S => (Kind::I64, OP_I64_LT_S),
        Opcode::Xmax64U => (Kind::I64, OP_I64_GT_U),
        Opcode::Xmax64S => (Kind::I64, OP_I64_GT_S),
        _ => return None,
    })
}

/// Answers the operation one bitwise complement is written as.
fn inverting(opcode: Opcode) -> Option<(Kind, u8)> {
    Some(match opcode {
        Opcode::XBnot32 => (Kind::I32, OP_I32_XOR),
        Opcode::XBnot64 => (Kind::I64, OP_I64_XOR),
        _ => return None,
    })
}

/// Answers the operation one negation is written as.
fn negating(opcode: Opcode) -> Option<(Kind, u8)> {
    Some(match opcode {
        Opcode::Xneg32 => (Kind::I32, OP_I32_SUB),
        Opcode::Xneg64 => (Kind::I64, OP_I64_SUB),
        _ => return None,
    })
}

/// Answers the helper one bulk memory tag names.
fn named_helper(helper: u32) -> Result<MemoryHelper> {
    MemoryHelper::from_tag(helper).ok_or_else(|| {
        error!(
            InvalidInput,
            "a directive names bulk memory helper {helper}, which PolyASM \
             does not carry"
        )
    })
}

/// Answers the rule one single-operand step is written by.
fn unary(opcode: Opcode) -> Option<Rule> {
    Some(match opcode {
        Opcode::Sext8 => Rule::wide(OP_I64_EXTEND8_S),
        Opcode::Sext16 => Rule::wide(OP_I64_EXTEND16_S),
        Opcode::Sext32 => Rule::wide(OP_I64_EXTEND32_S),
        Opcode::Xclz32 => Rule::narrow(OP_I32_CLZ),
        Opcode::Xclz64 => Rule::wide(OP_I64_CLZ),
        Opcode::Xctz32 => Rule::narrow(OP_I32_CTZ),
        Opcode::Xctz64 => Rule::wide(OP_I64_CTZ),
        Opcode::Xpopcnt32 => Rule::narrow(OP_I32_POPCNT),
        Opcode::Xpopcnt64 => Rule::wide(OP_I64_POPCNT),
        Opcode::Fabs32 => Rule::float(OP_F32_ABS, Kind::F32),
        Opcode::Fneg32 => Rule::float(OP_F32_NEG, Kind::F32),
        Opcode::Fceil32 => Rule::float(OP_F32_CEIL, Kind::F32),
        Opcode::Ffloor32 => Rule::float(OP_F32_FLOOR, Kind::F32),
        Opcode::Ftrunc32 => Rule::float(OP_F32_TRUNC, Kind::F32),
        Opcode::Fnearest32 => Rule::float(OP_F32_NEAREST, Kind::F32),
        Opcode::Fsqrt32 => Rule::float(OP_F32_SQRT, Kind::F32),
        Opcode::Fabs64 => Rule::float(OP_F64_ABS, Kind::F64),
        Opcode::Fneg64 => Rule::float(OP_F64_NEG, Kind::F64),
        Opcode::Fceil64 => Rule::float(OP_F64_CEIL, Kind::F64),
        Opcode::Ffloor64 => Rule::float(OP_F64_FLOOR, Kind::F64),
        Opcode::Ftrunc64 => Rule::float(OP_F64_TRUNC, Kind::F64),
        Opcode::Fnearest64 => Rule::float(OP_F64_NEAREST, Kind::F64),
        Opcode::Fsqrt64 => Rule::float(OP_F64_SQRT, Kind::F64),
        Opcode::F32FromF64 => Rule {
            source: Bank::Float,
            input: Kind::F64,
            opcode: OP_F32_DEMOTE_F64,
            destination: Bank::Float,
            output: Kind::F32,
        },
        Opcode::F64FromF32 => Rule {
            source: Bank::Float,
            input: Kind::F32,
            opcode: OP_F64_PROMOTE_F32,
            destination: Bank::Float,
            output: Kind::F64,
        },
        Opcode::BitcastIntFromFloat32 => Rule {
            source: Bank::Float,
            input: Kind::F32,
            opcode: OP_I32_REINTERPRET_F32,
            destination: Bank::Integer,
            output: Kind::I32,
        },
        Opcode::BitcastIntFromFloat64 => Rule {
            source: Bank::Float,
            input: Kind::F64,
            opcode: OP_I64_REINTERPRET_F64,
            destination: Bank::Integer,
            output: Kind::I64,
        },
        Opcode::BitcastFloatFromInt32 => Rule {
            source: Bank::Integer,
            input: Kind::I32,
            opcode: OP_F32_REINTERPRET_I32,
            destination: Bank::Float,
            output: Kind::F32,
        },
        Opcode::BitcastFloatFromInt64 => Rule {
            source: Bank::Integer,
            input: Kind::I64,
            opcode: OP_F64_REINTERPRET_I64,
            destination: Bank::Float,
            output: Kind::F64,
        },
        Opcode::F32FromX32S => Rule {
            source: Bank::Integer,
            input: Kind::I32,
            opcode: OP_F32_CONVERT_I32_S,
            destination: Bank::Float,
            output: Kind::F32,
        },
        Opcode::F32FromX32U => Rule {
            source: Bank::Integer,
            input: Kind::I32,
            opcode: OP_F32_CONVERT_I32_U,
            destination: Bank::Float,
            output: Kind::F32,
        },
        Opcode::F32FromX64S => Rule {
            source: Bank::Integer,
            input: Kind::I64,
            opcode: OP_F32_CONVERT_I64_S,
            destination: Bank::Float,
            output: Kind::F32,
        },
        Opcode::F32FromX64U => Rule {
            source: Bank::Integer,
            input: Kind::I64,
            opcode: OP_F32_CONVERT_I64_U,
            destination: Bank::Float,
            output: Kind::F32,
        },
        Opcode::F64FromX32S => Rule {
            source: Bank::Integer,
            input: Kind::I32,
            opcode: OP_F64_CONVERT_I32_S,
            destination: Bank::Float,
            output: Kind::F64,
        },
        Opcode::F64FromX32U => Rule {
            source: Bank::Integer,
            input: Kind::I32,
            opcode: OP_F64_CONVERT_I32_U,
            destination: Bank::Float,
            output: Kind::F64,
        },
        Opcode::F64FromX64S => Rule {
            source: Bank::Integer,
            input: Kind::I64,
            opcode: OP_F64_CONVERT_I64_S,
            destination: Bank::Float,
            output: Kind::F64,
        },
        Opcode::F64FromX64U => Rule {
            source: Bank::Integer,
            input: Kind::I64,
            opcode: OP_F64_CONVERT_I64_U,
            destination: Bank::Float,
            output: Kind::F64,
        },
        Opcode::X32FromF32S => Rule {
            source: Bank::Float,
            input: Kind::F32,
            opcode: OP_I32_TRUNC_F32_S,
            destination: Bank::Integer,
            output: Kind::I32,
        },
        Opcode::X32FromF32U => Rule {
            source: Bank::Float,
            input: Kind::F32,
            opcode: OP_I32_TRUNC_F32_U,
            destination: Bank::Integer,
            output: Kind::I32,
        },
        Opcode::X32FromF64S => Rule {
            source: Bank::Float,
            input: Kind::F64,
            opcode: OP_I32_TRUNC_F64_S,
            destination: Bank::Integer,
            output: Kind::I32,
        },
        Opcode::X32FromF64U => Rule {
            source: Bank::Float,
            input: Kind::F64,
            opcode: OP_I32_TRUNC_F64_U,
            destination: Bank::Integer,
            output: Kind::I32,
        },
        Opcode::X64FromF32S => Rule {
            source: Bank::Float,
            input: Kind::F32,
            opcode: OP_I64_TRUNC_F32_S,
            destination: Bank::Integer,
            output: Kind::I64,
        },
        Opcode::X64FromF32U => Rule {
            source: Bank::Float,
            input: Kind::F32,
            opcode: OP_I64_TRUNC_F32_U,
            destination: Bank::Integer,
            output: Kind::I64,
        },
        Opcode::X64FromF64S => Rule {
            source: Bank::Float,
            input: Kind::F64,
            opcode: OP_I64_TRUNC_F64_S,
            destination: Bank::Integer,
            output: Kind::I64,
        },
        Opcode::X64FromF64U => Rule {
            source: Bank::Float,
            input: Kind::F64,
            opcode: OP_I64_TRUNC_F64_U,
            destination: Bank::Integer,
            output: Kind::I64,
        },
        _ => return None,
    })
}

/// Answers the prefixed conversion one clamping cast is written as.
///
/// WebAssembly has two families of float-to-integer cast: one that refuses a
/// value the integer cannot hold, and one that clamps it. PolyASM names both,
/// and the clamping family is a prefix and a selector rather than one byte,
/// which is why it is answered here, where a [`Rule`] could not reach it.
/// One vector step spelled as a selector and what its right operand is.
///
/// Every one of PolyASM's hundred-and-twenty-eight-bit steps is one WebAssembly
/// instruction, which is not a coincidence: both name a sixteen-lane byte
/// vector and both spell the same twelve operations over it. So this is a
/// table of selectors and not a lowering, and the only thing it has to carry
/// besides the selector is which file the right operand comes out of, because
/// three of the twelve shift a vector by a scalar.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct VectorRule {
    /// The selector after the vector prefix.
    selector: u32,
    /// The bank the left operand is read from.
    left: Bank,
    /// What the left operand is read as.
    left_kind: Kind,
    /// The bank the right operand is read from, and nothing where the step
    /// takes one operand.
    right: Option<(Bank, Kind)>,
    /// The bank the answer is written to.
    destination: Bank,
    /// What the answer is written as.
    output: Kind,
}

impl VectorRule {
    /// A step over three vector registers.
    const fn lanes(selector: u32) -> Self {
        Self {
            selector,
            left: Bank::Vector,
            left_kind: Kind::V128,
            right: Some((Bank::Vector, Kind::V128)),
            destination: Bank::Vector,
            output: Kind::V128,
        }
    }

    /// A step over two vector registers.
    const fn whole(selector: u32) -> Self {
        Self {
            right: None,
            ..Self::lanes(selector)
        }
    }

    /// A vector shifted by an amount one integer register carries.
    const fn shifted(selector: u32) -> Self {
        Self {
            right: Some((Bank::Integer, Kind::I32)),
            ..Self::lanes(selector)
        }
    }

    /// The low bytes of an integer register repeated into every lane.
    const fn splat(selector: u32) -> Self {
        Self {
            selector,
            left: Bank::Integer,
            left_kind: Kind::I32,
            right: None,
            destination: Bank::Vector,
            output: Kind::V128,
        }
    }

    /// A whole integer register repeated into every lane.
    ///
    /// `i64x2.splat` takes a sixty-four-bit operand where the three narrower
    /// splats take a thirty-two-bit one, so the width the register is read at
    /// is the instruction's and never the bank's.
    const fn splat_wide(selector: u32) -> Self {
        Self {
            left_kind: Kind::I64,
            ..Self::splat(selector)
        }
    }

    /// A float register repeated into every lane.
    const fn splat_float(selector: u32, kind: Kind) -> Self {
        Self {
            selector,
            left: Bank::Float,
            left_kind: kind,
            right: None,
            destination: Bank::Vector,
            output: Kind::V128,
        }
    }

    /// One vector read down into an integer register.
    ///
    /// The lane masks and the two lane predicates, each of which answers a
    /// thirty-two-bit integer out of a whole vector.
    const fn narrowed(selector: u32) -> Self {
        Self {
            selector,
            left: Bank::Vector,
            left_kind: Kind::V128,
            right: None,
            destination: Bank::Integer,
            output: Kind::I32,
        }
    }
}

/// How many registers one vector step reads.
///
/// Read off the rule and never off a second table, so a row's arity and its
/// selector are one statement. It is what [`select::lower`] routes by, because
/// the rows this answers for carry
/// [`::polyasm_format::executable::OperandLayout::Unsupported`]: the registry
/// declares their banks and refuses to declare a wire schema for them, and an
/// arity read from the schema would therefore answer for none of them.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum VectorReads {
    /// One, so the step is an operation over a whole vector.
    One,

    /// Two.
    Two,
}

/// Answers how many registers one vector step reads, and nothing where this
/// machine writes no vector step for the opcode.
#[inline]
pub(crate) const fn vector_reads(opcode: Opcode) -> Option<VectorReads> {
    match vector(opcode) {
        Some(rule) if rule.right.is_some() => Some(VectorReads::Two),
        Some(_) => Some(VectorReads::One),
        None => None,
    }
}

/// Answers the rule one vector step is written by.
///
/// PolyASM's named packed family and `simd128` are two spellings of one
/// sixteen-byte lane vocabulary, so this is a table of selectors and a table
/// is the whole of the lowering: `i8x16.add` *is* `VAddI8x16`, and the pair
/// of operands, the prefix and the selector are what every row of it writes.
///
/// Only the hundred-and-twenty-eight-bit family answers. The two-hundred-and-
/// fifty-six and five-hundred-and-twelve-bit spellings have no answer here and
/// none is synthesised out of pairs or quadruples of this one: a machine that
/// did would report `vector256` and then run at a quarter of the rate a caller
/// reading that flag expected, and the flag exists so that the caller can pick
/// the width itself.
///
/// A row `simd128` has no instruction for is absent rather than expanded.
/// `VMulI8x16` is the plainest of them: there is no `i8x16.mul`, and the
/// widening multiply, the two narrowing packs and the shuffle that spell one
/// are four instructions and a decision about cost that belongs to whatever
/// chose the step.
#[expect(
    clippy::too_many_lines,
    reason = "the registry's packed rows are a table, and a table split \
              across functions is a table a reader has to reassemble"
)]
const fn vector(opcode: Opcode) -> Option<VectorRule> {
    Some(match opcode {
        Opcode::VAddI8x16 => VectorRule::lanes(VECTOR_I8X16_ADD),
        Opcode::VAddI16x8 => VectorRule::lanes(VECTOR_I16X8_ADD),
        Opcode::VAddI32x4 => VectorRule::lanes(VECTOR_I32X4_ADD),
        Opcode::VAddI64x2 => VectorRule::lanes(VECTOR_I64X2_ADD),
        Opcode::VAddF32x4 => VectorRule::lanes(VECTOR_F32X4_ADD),
        Opcode::VAddF64x2 => VectorRule::lanes(VECTOR_F64X2_ADD),
        Opcode::VAddI8x16Sat => VectorRule::lanes(VECTOR_I8X16_ADD_SAT_S),
        Opcode::VAddU8x16Sat => VectorRule::lanes(VECTOR_I8X16_ADD_SAT_U),
        Opcode::VAddI16x8Sat => VectorRule::lanes(VECTOR_I16X8_ADD_SAT_S),
        Opcode::VAddU16x8Sat => VectorRule::lanes(VECTOR_I16X8_ADD_SAT_U),
        Opcode::VSubI8x16 => VectorRule::lanes(VECTOR_I8X16_SUB),
        Opcode::VSubI16x8 => VectorRule::lanes(VECTOR_I16X8_SUB),
        Opcode::VSubI32x4 => VectorRule::lanes(VECTOR_I32X4_SUB),
        Opcode::VSubI64x2 => VectorRule::lanes(VECTOR_I64X2_SUB),
        Opcode::Vsubf32x4 => VectorRule::lanes(VECTOR_F32X4_SUB),
        Opcode::VSubF64x2 => VectorRule::lanes(VECTOR_F64X2_SUB),
        Opcode::VSubI8x16Sat => VectorRule::lanes(VECTOR_I8X16_SUB_SAT_S),
        Opcode::VSubU8x16Sat => VectorRule::lanes(VECTOR_I8X16_SUB_SAT_U),
        Opcode::VSubI16x8Sat => VectorRule::lanes(VECTOR_I16X8_SUB_SAT_S),
        Opcode::VSubU16x8Sat => VectorRule::lanes(VECTOR_I16X8_SUB_SAT_U),
        Opcode::VMulI16x8 => VectorRule::lanes(VECTOR_I16X8_MUL),
        Opcode::VMulI32x4 => VectorRule::lanes(VECTOR_I32X4_MUL),
        Opcode::VMulI64x2 => VectorRule::lanes(VECTOR_I64X2_MUL),
        Opcode::Vmulf32x4 => VectorRule::lanes(VECTOR_F32X4_MUL),
        Opcode::VMulF64x2 => VectorRule::lanes(VECTOR_F64X2_MUL),
        Opcode::Vdivf32x4 => VectorRule::lanes(VECTOR_F32X4_DIV),
        Opcode::VDivF64x2 => VectorRule::lanes(VECTOR_F64X2_DIV),
        Opcode::VQmulrsI16x8 => VectorRule::lanes(VECTOR_I16X8_Q15MULR_SAT_S),
        Opcode::Vmin8x16S => VectorRule::lanes(VECTOR_I8X16_MIN_S),
        Opcode::Vmin8x16U => VectorRule::lanes(VECTOR_I8X16_MIN_U),
        Opcode::Vmax8x16S => VectorRule::lanes(VECTOR_I8X16_MAX_S),
        Opcode::Vmax8x16U => VectorRule::lanes(VECTOR_I8X16_MAX_U),
        Opcode::Vmin16x8S => VectorRule::lanes(VECTOR_I16X8_MIN_S),
        Opcode::Vmin16x8U => VectorRule::lanes(VECTOR_I16X8_MIN_U),
        Opcode::Vmax16x8S => VectorRule::lanes(VECTOR_I16X8_MAX_S),
        Opcode::Vmax16x8U => VectorRule::lanes(VECTOR_I16X8_MAX_U),
        Opcode::Vmin32x4S => VectorRule::lanes(VECTOR_I32X4_MIN_S),
        Opcode::Vmin32x4U => VectorRule::lanes(VECTOR_I32X4_MIN_U),
        Opcode::Vmax32x4S => VectorRule::lanes(VECTOR_I32X4_MAX_S),
        Opcode::Vmax32x4U => VectorRule::lanes(VECTOR_I32X4_MAX_U),
        Opcode::Vminimumf32x4 => VectorRule::lanes(VECTOR_F32X4_MIN),
        Opcode::Vmaximumf32x4 => VectorRule::lanes(VECTOR_F32X4_MAX),
        Opcode::Vminimumf64x2 => VectorRule::lanes(VECTOR_F64X2_MIN),
        Opcode::Vmaximumf64x2 => VectorRule::lanes(VECTOR_F64X2_MAX),
        Opcode::Vavground8x16 => VectorRule::lanes(VECTOR_I8X16_AVGR_U),
        Opcode::Vavground16x8 => VectorRule::lanes(VECTOR_I16X8_AVGR_U),
        Opcode::VBand128 => VectorRule::lanes(VECTOR_V128_AND),
        Opcode::VBor128 => VectorRule::lanes(VECTOR_V128_OR),
        Opcode::VBxor128 => VectorRule::lanes(VECTOR_V128_XOR),
        Opcode::VectorAndX128 => VectorRule::lanes(VECTOR_V128_AND),
        Opcode::VectorOrX128 => VectorRule::lanes(VECTOR_V128_OR),
        Opcode::Veq8x16 => VectorRule::lanes(VECTOR_I8X16_EQ),
        Opcode::Vneq8x16 => VectorRule::lanes(VECTOR_I8X16_NE),
        Opcode::Vslt8x16 => VectorRule::lanes(VECTOR_I8X16_LT_S),
        Opcode::Vult8x16 => VectorRule::lanes(VECTOR_I8X16_LT_U),
        Opcode::Vslteq8x16 => VectorRule::lanes(VECTOR_I8X16_LE_S),
        Opcode::Vulteq8x16 => VectorRule::lanes(VECTOR_I8X16_LE_U),
        Opcode::Veq16x8 => VectorRule::lanes(VECTOR_I16X8_EQ),
        Opcode::Vneq16x8 => VectorRule::lanes(VECTOR_I16X8_NE),
        Opcode::Vslt16x8 => VectorRule::lanes(VECTOR_I16X8_LT_S),
        Opcode::Vult16x8 => VectorRule::lanes(VECTOR_I16X8_LT_U),
        Opcode::Vslteq16x8 => VectorRule::lanes(VECTOR_I16X8_LE_S),
        Opcode::Vulteq16x8 => VectorRule::lanes(VECTOR_I16X8_LE_U),
        Opcode::Veq32x4 => VectorRule::lanes(VECTOR_I32X4_EQ),
        Opcode::Vneq32x4 => VectorRule::lanes(VECTOR_I32X4_NE),
        Opcode::Vslt32x4 => VectorRule::lanes(VECTOR_I32X4_LT_S),
        Opcode::Vult32x4 => VectorRule::lanes(VECTOR_I32X4_LT_U),
        Opcode::Vslteq32x4 => VectorRule::lanes(VECTOR_I32X4_LE_S),
        Opcode::Vulteq32x4 => VectorRule::lanes(VECTOR_I32X4_LE_U),
        Opcode::Veq64x2 => VectorRule::lanes(VECTOR_I64X2_EQ),
        Opcode::Vneq64x2 => VectorRule::lanes(VECTOR_I64X2_NE),
        Opcode::Vslt64x2 => VectorRule::lanes(VECTOR_I64X2_LT_S),
        Opcode::Vslteq64x2 => VectorRule::lanes(VECTOR_I64X2_LE_S),
        Opcode::VeqF32x4 => VectorRule::lanes(VECTOR_F32X4_EQ),
        Opcode::VneqF32x4 => VectorRule::lanes(VECTOR_F32X4_NE),
        Opcode::VltF32x4 => VectorRule::lanes(VECTOR_F32X4_LT),
        Opcode::VlteqF32x4 => VectorRule::lanes(VECTOR_F32X4_LE),
        Opcode::VeqF64x2 => VectorRule::lanes(VECTOR_F64X2_EQ),
        Opcode::VneqF64x2 => VectorRule::lanes(VECTOR_F64X2_NE),
        Opcode::VltF64x2 => VectorRule::lanes(VECTOR_F64X2_LT),
        Opcode::VlteqF64x2 => VectorRule::lanes(VECTOR_F64X2_LE),
        Opcode::VectorCompareEq8X128 => VectorRule::lanes(VECTOR_I8X16_EQ),
        Opcode::Vswizzlei8x16 => VectorRule::lanes(VECTOR_I8X16_SWIZZLE),
        Opcode::VectorSwizzle8X128 => VectorRule::lanes(VECTOR_I8X16_SWIZZLE),
        Opcode::Vnarrow16x8S => VectorRule::lanes(VECTOR_I8X16_NARROW_I16X8_S),
        Opcode::Vnarrow16x8U => VectorRule::lanes(VECTOR_I8X16_NARROW_I16X8_U),
        Opcode::Vnarrow32x4S => VectorRule::lanes(VECTOR_I16X8_NARROW_I32X4_S),
        Opcode::Vnarrow32x4U => VectorRule::lanes(VECTOR_I16X8_NARROW_I32X4_U),

        Opcode::VBnot128 => VectorRule::whole(VECTOR_V128_NOT),
        Opcode::Vneg8x16 => VectorRule::whole(VECTOR_I8X16_NEG),
        Opcode::Vneg16x8 => VectorRule::whole(VECTOR_I16X8_NEG),
        Opcode::Vneg32x4 => VectorRule::whole(VECTOR_I32X4_NEG),
        Opcode::Vneg64x2 => VectorRule::whole(VECTOR_I64X2_NEG),
        Opcode::Vnegf32x4 => VectorRule::whole(VECTOR_F32X4_NEG),
        Opcode::VnegF64x2 => VectorRule::whole(VECTOR_F64X2_NEG),
        Opcode::Vabs8x16 => VectorRule::whole(VECTOR_I8X16_ABS),
        Opcode::Vabs16x8 => VectorRule::whole(VECTOR_I16X8_ABS),
        Opcode::Vabs32x4 => VectorRule::whole(VECTOR_I32X4_ABS),
        Opcode::Vabs64x2 => VectorRule::whole(VECTOR_I64X2_ABS),
        Opcode::Vabsf32x4 => VectorRule::whole(VECTOR_F32X4_ABS),
        Opcode::Vabsf64x2 => VectorRule::whole(VECTOR_F64X2_ABS),
        Opcode::VPopcnt8x16 => VectorRule::whole(VECTOR_I8X16_POPCNT),
        Opcode::Vsqrt32x4 => VectorRule::whole(VECTOR_F32X4_SQRT),
        Opcode::Vsqrt64x2 => VectorRule::whole(VECTOR_F64X2_SQRT),
        Opcode::Vceil32x4 => VectorRule::whole(VECTOR_F32X4_CEIL),
        Opcode::Vceil64x2 => VectorRule::whole(VECTOR_F64X2_CEIL),
        Opcode::Vfloor32x4 => VectorRule::whole(VECTOR_F32X4_FLOOR),
        Opcode::Vfloor64x2 => VectorRule::whole(VECTOR_F64X2_FLOOR),
        Opcode::Vtrunc32x4 => VectorRule::whole(VECTOR_F32X4_TRUNC),
        Opcode::Vtrunc64x2 => VectorRule::whole(VECTOR_F64X2_TRUNC),
        Opcode::Vnearest32x4 => VectorRule::whole(VECTOR_F32X4_NEAREST),
        Opcode::Vnearest64x2 => VectorRule::whole(VECTOR_F64X2_NEAREST),
        Opcode::VF32x4FromI32x4S => {
            VectorRule::whole(VECTOR_F32X4_CONVERT_I32X4_S)
        }
        Opcode::VF32x4FromI32x4U => {
            VectorRule::whole(VECTOR_F32X4_CONVERT_I32X4_U)
        }
        Opcode::VI32x4FromF32x4S => {
            VectorRule::whole(VECTOR_I32X4_TRUNC_SAT_F32X4_S)
        }
        Opcode::VI32x4FromF32x4U => {
            VectorRule::whole(VECTOR_I32X4_TRUNC_SAT_F32X4_U)
        }
        Opcode::VWidenLow8x16S => {
            VectorRule::whole(VECTOR_I16X8_EXTEND_LOW_I8X16_S)
        }
        Opcode::VWidenLow8x16U => {
            VectorRule::whole(VECTOR_I16X8_EXTEND_LOW_I8X16_U)
        }
        Opcode::VWidenHigh8x16S => {
            VectorRule::whole(VECTOR_I16X8_EXTEND_HIGH_I8X16_S)
        }
        Opcode::VWidenHigh8x16U => {
            VectorRule::whole(VECTOR_I16X8_EXTEND_HIGH_I8X16_U)
        }
        Opcode::VWidenLow16x8S => {
            VectorRule::whole(VECTOR_I32X4_EXTEND_LOW_I16X8_S)
        }
        Opcode::VWidenLow16x8U => {
            VectorRule::whole(VECTOR_I32X4_EXTEND_LOW_I16X8_U)
        }
        Opcode::VWidenHigh16x8S => {
            VectorRule::whole(VECTOR_I32X4_EXTEND_HIGH_I16X8_S)
        }
        Opcode::VWidenHigh16x8U => {
            VectorRule::whole(VECTOR_I32X4_EXTEND_HIGH_I16X8_U)
        }
        Opcode::VWidenLow32x4S => {
            VectorRule::whole(VECTOR_I64X2_EXTEND_LOW_I32X4_S)
        }
        Opcode::VWidenLow32x4U => {
            VectorRule::whole(VECTOR_I64X2_EXTEND_LOW_I32X4_U)
        }
        Opcode::VWidenHigh32x4S => {
            VectorRule::whole(VECTOR_I64X2_EXTEND_HIGH_I32X4_S)
        }
        Opcode::VWidenHigh32x4U => {
            VectorRule::whole(VECTOR_I64X2_EXTEND_HIGH_I32X4_U)
        }
        Opcode::VFpromoteLow => {
            VectorRule::whole(VECTOR_F64X2_PROMOTE_LOW_F32X4)
        }
        Opcode::VFdemote => VectorRule::whole(VECTOR_F32X4_DEMOTE_F64X2_ZERO),
        Opcode::VAddpairwiseI16x8S => {
            VectorRule::whole(VECTOR_I16X8_EXTADD_PAIRWISE_I8X16_S)
        }
        Opcode::VAddpairwiseI32x4S => {
            VectorRule::whole(VECTOR_I32X4_EXTADD_PAIRWISE_I16X8_S)
        }

        Opcode::VShlI8x16 => VectorRule::shifted(VECTOR_I8X16_SHL),
        Opcode::VShlI16x8 => VectorRule::shifted(VECTOR_I16X8_SHL),
        Opcode::VShlI32x4 => VectorRule::shifted(VECTOR_I32X4_SHL),
        Opcode::VShlI64x2 => VectorRule::shifted(VECTOR_I64X2_SHL),
        Opcode::VShrI8x16S => VectorRule::shifted(VECTOR_I8X16_SHR_S),
        Opcode::VShrI16x8S => VectorRule::shifted(VECTOR_I16X8_SHR_S),
        Opcode::VShrI32x4S => VectorRule::shifted(VECTOR_I32X4_SHR_S),
        Opcode::VShrI64x2S => VectorRule::shifted(VECTOR_I64X2_SHR_S),
        Opcode::VShrI8x16U => VectorRule::shifted(VECTOR_I8X16_SHR_U),
        Opcode::VShrI16x8U => VectorRule::shifted(VECTOR_I16X8_SHR_U),
        Opcode::VShrI32x4U => VectorRule::shifted(VECTOR_I32X4_SHR_U),
        Opcode::VShrI64x2U => VectorRule::shifted(VECTOR_I64X2_SHR_U),
        Opcode::VectorShiftLeft8X128 => VectorRule::shifted(VECTOR_I8X16_SHL),
        Opcode::VectorShiftRightSigned8X128 => {
            VectorRule::shifted(VECTOR_I8X16_SHR_S)
        }
        Opcode::VectorShiftRightUnsigned8X128 => {
            VectorRule::shifted(VECTOR_I8X16_SHR_U)
        }

        Opcode::VSplatX8 => VectorRule::splat(VECTOR_I8X16_SPLAT),
        Opcode::VSplatX16 => VectorRule::splat(VECTOR_I16X8_SPLAT),
        Opcode::VSplatX32 => VectorRule::splat(VECTOR_I32X4_SPLAT),
        Opcode::VectorSplat8X128 => VectorRule::splat(VECTOR_I8X16_SPLAT),

        Opcode::VSplatX64 => VectorRule::splat_wide(VECTOR_I64X2_SPLAT),

        Opcode::VSplatF32 => {
            VectorRule::splat_float(VECTOR_F32X4_SPLAT, Kind::F32)
        }
        Opcode::VSplatF64 => {
            VectorRule::splat_float(VECTOR_F64X2_SPLAT, Kind::F64)
        }

        Opcode::Vbitmask8x16 => VectorRule::narrowed(VECTOR_I8X16_BITMASK),
        Opcode::Vbitmask16x8 => VectorRule::narrowed(VECTOR_I16X8_BITMASK),
        Opcode::Vbitmask32x4 => VectorRule::narrowed(VECTOR_I32X4_BITMASK),
        Opcode::Vbitmask64x2 => VectorRule::narrowed(VECTOR_I64X2_BITMASK),
        Opcode::VectorBitmask8X128 => {
            VectorRule::narrowed(VECTOR_I8X16_BITMASK)
        }
        Opcode::Valltrue8x16 => VectorRule::narrowed(VECTOR_I8X16_ALL_TRUE),
        Opcode::Valltrue16x8 => VectorRule::narrowed(VECTOR_I16X8_ALL_TRUE),
        Opcode::Valltrue32x4 => VectorRule::narrowed(VECTOR_I32X4_ALL_TRUE),
        Opcode::Valltrue64x2 => VectorRule::narrowed(VECTOR_I64X2_ALL_TRUE),
        Opcode::Vanytrue8x16 => VectorRule::narrowed(VECTOR_V128_ANY_TRUE),
        Opcode::Vanytrue16x8 => VectorRule::narrowed(VECTOR_V128_ANY_TRUE),
        Opcode::Vanytrue32x4 => VectorRule::narrowed(VECTOR_V128_ANY_TRUE),
        Opcode::Vanytrue64x2 => VectorRule::narrowed(VECTOR_V128_ANY_TRUE),
        _ => return None,
    })
}

/// Answers the access one vector step performs, where this module has an
/// instruction for it.
///
/// Apart from [`access`] because that one filters to
/// [`Value::Integer`], which is what keeps a sixteen-byte access from being
/// written as an `i64.load`.
///
/// **The register the access defines is what is held to one vector, and not
/// the bytes it reads.** `VLoad8x8SZ` reads eight bytes and defines sixteen,
/// and `simd128` has an instruction for exactly that; `VectorLoadX256` reads
/// thirty-two and defines thirty-two, and it has none. A filter that asked
/// only whether the value is a vector admits both and writes a `v128.load`
/// for each: the guest names two lanes' worth and gets one, out of a module a
/// validator accepts and an engine runs, with the bytes past the first
/// sixteen simply never moved. So the number read here is
/// `lane_register_bytes * lanes`, which is the register the row declares it
/// fills, and an access that fills any other is refused. That is what
/// [`Capabilities::instructions`] says by carrying
/// [`::polytime_core::capability::Instructions::VECTOR128`] and neither of
/// the wider flags.
fn vector_access(opcode: Opcode) -> Option<Access> {
    ::polyasm_format::access::access(opcode).filter(|shape| {
        let Value::Vector {
            lane_register_bytes,
            lanes,
            ..
        } = shape.value
        else {
            return false;
        };
        shape.atomic.is_none()
            && shape.address_bytes == ADDRESSED_BYTES
            && !matches!(shape.family, AddressFamily::Guarded)
            && u32::from(lane_register_bytes) * u32::from(lanes) == VECTOR_BYTES
    })
}

/// Answers the selector one widening vector load is written as.
///
/// Read off the lanes the registry declares and never off the opcode's name,
/// which is the whole of why the declaration exists: the signed spelling and
/// the unsigned one are two instructions at each of three widths, and each
/// pair differs by one number nothing in the schema carries.
///
/// A move whose lanes are as wide in the register as in memory widens nothing
/// and answers `None`; that is the whole-vector `v128.load`, and it is the one
/// access here that also has a store.
const fn widened_load(shape: &Access) -> Option<u32> {
    let Value::Vector {
        lane_bytes,
        lane_register_bytes,
        signed,
        ..
    } = shape.value
    else {
        return None;
    };
    if lane_bytes == lane_register_bytes {
        return None;
    }
    Some(match (lane_bytes, signed) {
        (1, true) => VECTOR_V128_LOAD8X8_S,
        (1, false) => VECTOR_V128_LOAD8X8_U,
        (2, true) => VECTOR_V128_LOAD16X4_S,
        (2, false) => VECTOR_V128_LOAD16X4_U,
        (_, true) => VECTOR_V128_LOAD32X2_S,
        (_, false) => VECTOR_V128_LOAD32X2_U,
    })
}

/// Answers the selector one lane access is written as.
///
/// Fourteen instructions from three declarations: the lane's width, what the
/// scalar side is read or written as, and whether the step fills a lane or
/// empties one. The sign is only ever asked of the two narrow extracts,
/// because those are the only widths where `simd128` has a signed instruction
/// and an unsigned one; every wider lane fills the value it crosses into and
/// has one spelling.
const fn lane_selector(lane: Lane, kind: Kind, writes_vector: bool) -> u32 {
    match (kind, lane.bytes, writes_vector) {
        (Kind::F32, _, false) => VECTOR_F32X4_EXTRACT_LANE,
        (Kind::F32, _, true) => VECTOR_F32X4_REPLACE_LANE,
        (Kind::F64, _, false) => VECTOR_F64X2_EXTRACT_LANE,
        (Kind::F64, _, true) => VECTOR_F64X2_REPLACE_LANE,
        (_, 1, true) => VECTOR_I8X16_REPLACE_LANE,
        (_, 2, true) => VECTOR_I16X8_REPLACE_LANE,
        (_, 4, true) => VECTOR_I32X4_REPLACE_LANE,
        (_, _, true) => VECTOR_I64X2_REPLACE_LANE,
        (_, 1, false) => match lane.signed {
            Some(true) => VECTOR_I8X16_EXTRACT_LANE_S,
            _ => VECTOR_I8X16_EXTRACT_LANE_U,
        },
        (_, 2, false) => match lane.signed {
            Some(true) => VECTOR_I16X8_EXTRACT_LANE_S,
            _ => VECTOR_I16X8_EXTRACT_LANE_U,
        },
        (_, 4, false) => VECTOR_I32X4_EXTRACT_LANE,
        (_, _, false) => VECTOR_I64X2_EXTRACT_LANE,
    }
}

/// Answers the lane one step names, where this module writes a lane access
/// for it.
///
/// A delegation to the registry's own declaration, so this crate never owns a
/// list of which rows index a lane. A row that declares one is a lane access
/// and a row that declares none is not, whatever its name says.
#[inline]
pub(crate) fn lane_of(opcode: Opcode) -> Option<Lane> {
    packed(opcode).and_then(|shape| shape.lane)
}

/// Answers which slot of one step is a mask, where a row declares one.
#[inline]
pub(crate) fn mask_slot_of(opcode: Opcode) -> Option<usize> {
    packed(opcode).and_then(|shape| shape.mask)
}

/// Answers whether one vector step permutes by a constant naming every lane.
///
/// Two rows, and the width is why they are named rather than read off the
/// schema: `VectorShuffle8X256` and `VectorShuffle8X512` carry the same
/// `ThreeRegistersU128` operands and permute a register twice and four times
/// as wide as the one `simd128` has, so a machine that read the schema alone
/// would write `i8x16.shuffle` for a step naming thirty-two lanes.
///
/// What such a module answers is a wrong value and never a trap. An index in
/// the constant is a byte of the two sources laid end to end, so its meaning
/// moves with their width: index twenty is the first source's byte twenty
/// across two thirty-two-byte registers and the second source's byte four
/// across two sixteen-byte ones. The module validates, an engine runs it, and
/// the lanes it stores come from the register the guest did not name.
pub(crate) const fn shuffling(opcode: Opcode) -> bool {
    matches!(opcode, Opcode::VectorShuffle8X128 | Opcode::VShuffle)
}

/// Answers what a conditional move's operands are read and written as.
///
/// Read off the opcode and not off the bank, because the bank says which file
/// and this says how wide. `FSelect32` and `FSelect64` both name the float
/// file and are not the same instruction: one selects between the low halves
/// of two float registers and the other between the whole of them, and
/// `select` is typed, so a module that spelled the wrong one is a module a
/// validator refuses.
const fn selecting(opcode: Opcode) -> Option<Kind> {
    Some(match opcode {
        Opcode::XSelect32 => Kind::I32,
        Opcode::XSelect64 => Kind::I64,
        Opcode::FSelect32 => Kind::F32,
        Opcode::FSelect64 => Kind::F64,
        Opcode::Vselect => Kind::V128,
        _ => return None,
    })
}

/// Answers the width and the two instructions one accumulating multiply is.
const fn accumulating(opcode: Opcode) -> Option<(Kind, u8, u8)> {
    Some(match opcode {
        Opcode::Xmadd32 => (Kind::I32, OP_I32_MUL, OP_I32_ADD),
        Opcode::Xmadd64 => (Kind::I64, OP_I64_MUL, OP_I64_ADD),
        _ => return None,
    })
}

/// Answers whether one doubled-width step subtracts where its twin adds.
///
/// An `Option` of a `bool` and not a `bool`: the absence says this is no
/// doubled-width step at all, which is a different answer from a step that
/// adds, and one flag could not carry both.
const fn doubling(opcode: Opcode) -> Option<bool> {
    Some(match opcode {
        Opcode::Xadd128 => false,
        Opcode::Xsub128 => true,
        _ => return None,
    })
}

/// Answers whether one widening multiply reads its operands as signed.
const fn widening_product(opcode: Opcode) -> Option<bool> {
    Some(match opcode {
        Opcode::Xwidemul64U => false,
        Opcode::Xwidemul64S => true,
        _ => return None,
    })
}

fn saturating(opcode: Opcode) -> Option<(Bank, Kind, u32, Bank, Kind)> {
    Some(match opcode {
        Opcode::X32FromF32SSat => (
            Bank::Float,
            Kind::F32,
            crate::consts::MISC_I32_TRUNC_SAT_F32_S,
            Bank::Integer,
            Kind::I32,
        ),
        Opcode::X32FromF32USat => (
            Bank::Float,
            Kind::F32,
            crate::consts::MISC_I32_TRUNC_SAT_F32_U,
            Bank::Integer,
            Kind::I32,
        ),
        Opcode::X32FromF64SSat => (
            Bank::Float,
            Kind::F64,
            crate::consts::MISC_I32_TRUNC_SAT_F64_S,
            Bank::Integer,
            Kind::I32,
        ),
        Opcode::X32FromF64USat => (
            Bank::Float,
            Kind::F64,
            crate::consts::MISC_I32_TRUNC_SAT_F64_U,
            Bank::Integer,
            Kind::I32,
        ),
        Opcode::X64FromF32SSat => (
            Bank::Float,
            Kind::F32,
            crate::consts::MISC_I64_TRUNC_SAT_F32_S,
            Bank::Integer,
            Kind::I64,
        ),
        Opcode::X64FromF32USat => (
            Bank::Float,
            Kind::F32,
            crate::consts::MISC_I64_TRUNC_SAT_F32_U,
            Bank::Integer,
            Kind::I64,
        ),
        Opcode::X64FromF64SSat => (
            Bank::Float,
            Kind::F64,
            crate::consts::MISC_I64_TRUNC_SAT_F64_S,
            Bank::Integer,
            Kind::I64,
        ),
        Opcode::X64FromF64USat => (
            Bank::Float,
            Kind::F64,
            crate::consts::MISC_I64_TRUNC_SAT_F64_U,
            Bank::Integer,
            Kind::I64,
        ),
        _ => return None,
    })
}

/// Answers the mask one zero extension keeps.
fn widening(opcode: Opcode) -> Option<u64> {
    Some(match opcode {
        Opcode::Zext8 => 0xff,
        Opcode::Zext16 => 0xffff,
        Opcode::Zext32 => 0xffff_ffff,
        _ => return None,
    })
}

/// Answers one bulk-memory length as the constant a directive places.
///
/// Refuses rather than reinterpreting: a length above what a signed constant
/// names would arrive at the engine as a negative count, and a `memory.copy`
/// with a negative count traps at run time, long past compile time.
#[inline]
fn byte_count(bytes: u64) -> Result<i64> {
    i64::try_from(bytes).map_err(|_| {
        error!(
            InvalidInput,
            "a bulk memory step names more bytes than a \
               constant can carry"
        )
    })
}

/// Answers the innermost segment's index, which is the depth a branch to the
/// dispatch loop uses.
///
/// One less than the count, and it refuses where nothing is marked:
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
        error!(OutOfMemory, "more segments than a branch table can name")
    })
}

/// Answers a register-file width as an index into the globals.
///
/// A width is a `usize` (a `const` parameter on one road and a field on the
/// other), and a global index is a `u32`. It refuses rather than truncating
/// because a truncated width would index the float bank into the integer one.
#[inline]
fn register_width(registers: usize) -> Result<u32> {
    u32::try_from(registers).map_err(|_| {
        error!(
            OutOfMemory,
            "a register file wider than a module can index globals for"
        )
    })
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
/// It allocates nothing. A machine can be hardware and hardware has no heap,
/// so the code, the segment list and the transfer list are all slices
/// somebody else owns and the rest is a cursor and two counts.
pub struct Assembler<'a> {
    /// The policy this lowering spells by.
    options: &'a WasmMachineOptions,

    /// How wide the guest register file is.
    ///
    /// A value and not a const parameter, because one assembler serves a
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

    /// How many frame bytes the record being written has reserved and not
    /// released.
    ///
    /// Held because [`::polyasm_format::frame::released`] is a question about
    /// the body and not about the row: the same release is a body's own after
    /// a matching reservation and is a stack pointer moved above where the
    /// frame began when it stands alone. A machine keeping no count has
    /// nowhere to ask it and writes the adjustment either way.
    frame_bytes: u32,
}

impl<'a> Assembler<'a> {
    /// Reads an assembler that writes into `code` from its first byte.
    ///
    /// `segments` and `fixups` are the two lists a dispatch needs while it is
    /// being built; a caller with no arena of its own lends stack arrays, and
    /// their length is the ceiling on what one record may carry.
    pub fn new(
        options: &'a WasmMachineOptions,
        registers: usize,
        code: &'a mut [u8],
        segments: &'a mut [u32],
        fixups: &'a mut [Fixup],
    ) -> Self {
        Self {
            options,
            registers,
            code,
            segments,
            fixups,
            written: 0,
            body: 0,
            segment_count: 0,
            fixup_count: 0,
            open: false,
            landed: false,
            indirect: false,
            records: 0,
            frame_bytes: 0,
        }
    }

    /// Answers how many bytes are written.
    #[inline]
    pub const fn written(&self) -> usize {
        self.written
    }

    /// Whether this record reaches another record through the table.
    #[inline]
    pub const fn indirect(&self) -> bool {
        self.indirect
    }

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
    /// dispatch holds, which is absent where the record never landed and so
    /// is written as a straight run.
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
                bail!(InvalidData, "a fixup is noted that is not there")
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
            leb::patch(&mut self.code, segment_at, segment)?;
            leb::patch(&mut self.code, depth_at, depth)?;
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

    /// Whether the module being written declares a vector file.
    ///
    /// Read through the assembler because a selection reaches the lowering
    /// with no policy of its own, and what the module declares is the policy's
    /// answer, not the step's.
    #[inline]
    pub(crate) const fn simd(&self) -> bool {
        self.options.simd
    }

    /// Answers the global one register of one bank sits in.
    pub(crate) fn global(&self, bank: Bank, register: u8) -> Result<u32> {
        let registers = self.registers;
        if usize::from(register) >= registers {
            bail!(
                InvalidInput,
                "a directive names guest register {register}, past a file of \
                 {registers}"
            )
        }
        let width = register_width(self.registers)?;
        Ok(match bank {
            Bank::Integer => u32::from(register),
            Bank::Float => width.saturating_add(u32::from(register)),
            Bank::Vector => {
                if !self.options.simd {
                    bail!(
                        Unsupported,
                        "this module declares no vector file, so guest \
                         register {register} of it names no global; an engine \
                         without the simd proposal refuses a module carrying \
                         a v128 global whole"
                    )
                }
                width
                    .checked_mul(REGISTER_BANKS_NARROW)
                    .map(|above| above.saturating_add(u32::from(register)))
                    .ok_or_else(|| {
                        error!(
                            OutOfMemory,
                            "a register file wider than a module can index \
                             globals for"
                        )
                    })?
            }
        })
    }

    /// Answers the global the guest stack pointer sits in.
    #[inline]
    pub(crate) fn stack_pointer(&self) -> Result<u32> {
        register_width(self.registers)?
            .checked_mul(self.options.banks_narrow())
            .ok_or_else(|| {
                error!(
                    OutOfMemory,
                    "a register file wider than a module can index globals for"
                )
            })
    }

    /// Answers the opcode one directive's tag names.
    pub(crate) fn named(&self, operation: u32) -> Result<Opcode> {
        let Ok(tag) = u16::try_from(operation) else {
            bail!(InvalidInput, "a directive names no PolyASM opcode")
        };
        let Some(opcode) = Opcode::from_tag(tag) else {
            bail!(
                InvalidInput,
                "a directive names opcode {tag}, which PolyASM does not carry"
            )
        };
        Ok(opcode)
    }

    /// Writes one byte of instruction.
    #[inline]
    pub(crate) fn put(&mut self, value: u8) -> Result<()> {
        if !self.open {
            bail!(InvalidInput, "a directive arrived with no record open")
        }
        self.written = leb::byte(&mut self.code, self.written, value)?;
        Ok(())
    }

    /// Writes one unsigned number in as few bytes as it takes.
    #[inline]
    pub(crate) fn put_unsigned(&mut self, value: u64) -> Result<()> {
        self.written = leb::unsigned(&mut self.code, self.written, value)?;
        Ok(())
    }

    /// Writes one signed number in as few bytes as it takes.
    #[inline]
    pub(crate) fn put_signed(&mut self, value: i64) -> Result<()> {
        self.written = leb::signed(&mut self.code, self.written, value)?;
        Ok(())
    }

    /// Writes one number at a width a later patch may write over, and answers
    /// where it went.
    #[inline]
    pub(crate) fn put_padded(&mut self, value: u32) -> Result<u32> {
        let at = self.written;
        self.written = leb::padded(&mut self.code, at, value)?;
        u32::try_from(at).map_err(|_| {
            error!(OutOfMemory, "a record outgrew what a patch can name")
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
        register: u8,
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
        register: u8,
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
                let Ok(narrowed) = i32::try_from(value) else {
                    bail!(
                        InvalidInput,
                        "a thirty-two-bit step carries a wider constant"
                    )
                };
                self.put_signed(i64::from(narrowed))
            }
            Kind::F32 | Kind::F64 | Kind::V128 => bail!(
                Unsupported,
                "{kind:?} carries no immediate a directive can hand it: a \
                 float and a vector each name their constant with an \
                 instruction of their own"
            ),
        }
    }

    /// Places one address on the stack, at the width this module addresses by.
    pub(crate) fn address(&mut self, base: u8, offset: i64) -> Result<u64> {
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

    /// Writes one step that is an operand pair and an instruction.
    pub(crate) fn combine(
        &mut self,
        rule: Rule,
        into: u8,
        left: u8,
        right: Option<u8>,
        immediate: i64,
    ) -> Result<()> {
        self.push(rule.source, left, rule.input)?;
        match right {
            Some(register) => self.push(rule.source, register, rule.input)?,
            None => self.constant(immediate, rule.input)?,
        }
        self.put(rule.opcode)?;
        self.pop(rule.destination, into, rule.output)
    }

    /// Writes the lesser or greater of two operands.
    ///
    /// WebAssembly spells this for floats and not for integers, so an integer
    /// one is the comparison and a `select`, which is three reads of two
    /// registers where one instruction would do, and is the honest cost of the
    /// target, with no choice made here.
    pub(crate) fn extremum(
        &mut self,
        kind: Kind,
        comparison: u8,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.push(Bank::Integer, left, kind)?;
        self.push(Bank::Integer, right, kind)?;
        self.push(Bank::Integer, left, kind)?;
        self.push(Bank::Integer, right, kind)?;
        self.put(comparison)?;
        self.put(OP_SELECT)?;
        self.pop(Bank::Integer, into, kind)
    }

    /// Writes the magnitude of a signed integer.
    pub(crate) fn magnitude(
        &mut self,
        kind: Kind,
        into: u8,
        from: u8,
    ) -> Result<()> {
        let (zero, subtract, less) = match kind {
            Kind::I32 => (OP_I32_CONST, OP_I32_SUB, OP_I32_LT_S),
            _ => (OP_I64_CONST, OP_I64_SUB, OP_I64_LT_S),
        };
        self.put(zero)?;
        self.put_signed(0)?;
        self.push(Bank::Integer, from, kind)?;
        self.put(subtract)?;
        self.push(Bank::Integer, from, kind)?;
        self.push(Bank::Integer, from, kind)?;
        self.put(zero)?;
        self.put_signed(0)?;
        self.put(less)?;
        self.put(OP_SELECT)?;
        self.pop(Bank::Integer, into, kind)
    }

    /// Writes a byte-order reversal as the shifts and masks it is.
    ///
    /// WebAssembly has no byte swap, and PolyASM needs one because it fixes no
    /// byte order and so spells every big-endian access explicitly. Each byte
    /// is moved on its own and the results are folded together, which is eight
    /// terms at sixty-four bits and four at thirty-two.
    pub(crate) fn reverse(
        &mut self,
        wide: bool,
        into: u8,
        from: u8,
    ) -> Result<()> {
        self.push(Bank::Integer, from, Kind::I64)?;
        self.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LEFT)?;
        let terms: &[(i64, u64)] = if wide {
            &[
                (-56, 0x0000_0000_0000_00ff),
                (-40, 0x0000_0000_0000_ff00),
                (-24, 0x0000_0000_00ff_0000),
                (-8, 0x0000_0000_ff00_0000),
                (8, 0x0000_00ff_0000_0000),
                (24, 0x0000_ff00_0000_0000),
                (40, 0x00ff_0000_0000_0000),
                (56, 0xff00_0000_0000_0000),
            ]
        } else {
            &[
                (-24, 0x0000_0000_0000_00ff),
                (-8, 0x0000_0000_0000_ff00),
                (8, 0x0000_0000_00ff_0000),
                (24, 0x0000_0000_ff00_0000),
            ]
        };
        for (index, (shift, mask)) in terms.iter().enumerate() {
            self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
            self.put(OP_I64_CONST)?;
            self.put_signed(shift.abs())?;
            self.put(if *shift < 0 { OP_I64_SHR_U } else { OP_I64_SHL })?;
            self.put(OP_I64_CONST)?;
            self.put_signed(mask.cast_signed())?;
            self.put(OP_I64_AND)?;
            if index != 0 {
                self.put(OP_I64_OR)?;
            }
        }
        self.pop(Bank::Integer, into, Kind::I64)
    }

    /// Writes a transfer that always re-enters the dispatch.
    pub(crate) fn transfer(
        &mut self,
        step: u32,
        conditional: bool,
    ) -> Result<()> {
        if self.fixup_count == self.fixups.len() {
            bail!(OutOfMemory, "this record holds no further transfer")
        }
        self.landed = true;
        self.put(OP_I32_CONST)?;
        let segment_at = self.put_padded(0)?;
        self.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
        Ok(())
            .and_then(|()| self.put(if conditional { OP_BR_IF } else { OP_BR }))
            .and_then(|()| {
                let depth_at = self.put_padded(0)?;
                let within = last_segment(self.segment_count)?;
                let Some(slot) = self.fixups.get_mut(self.fixup_count) else {
                    bail!(OutOfMemory, "this record holds no further transfer")
                };
                *slot = Fixup {
                    segment_at,
                    depth_at,
                    step,
                    within,
                };
                self.fixup_count += 1;
                Ok(())
            })
    }

    /// Answers the segment one directed step begins.
    pub(crate) fn segment_of(&self, step: u32) -> Result<u32> {
        let opened =
            self.segments.get(..self.segment_count).unwrap_or_default();
        for (index, first) in opened.iter().enumerate() {
            if *first == step {
                return u32::try_from(index).map_err(|_| {
                    error!(OutOfMemory, "more segments than a depth can name")
                });
            }
        }
        bail!(
            InvalidData,
            "a transfer reaches step {step}, which is never marked"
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
        at = leb::byte(&mut self.code, at, OP_LOOP)?;
        at = leb::byte(&mut self.code, at, BLOCK_TYPE_EMPTY)?;
        for _ in 0..count {
            at = leb::byte(&mut self.code, at, OP_BLOCK)?;
            at = leb::byte(&mut self.code, at, BLOCK_TYPE_EMPTY)?;
        }
        at = leb::byte(&mut self.code, at, OP_LOCAL_GET)?;
        at = leb::unsigned(&mut self.code, at, u64::from(LOCAL_DISPATCH))?;
        at = leb::byte(&mut self.code, at, OP_BR_TABLE)?;
        at = leb::unsigned(&mut self.code, at, arms)?;
        for index in 0..count {
            at = leb::unsigned(&mut self.code, at, segment_count(index)?)?;
        }
        at = leb::unsigned(&mut self.code, at, arms.saturating_sub(1))?;
        leb::byte(&mut self.code, at, OP_END)?;
        Ok(bytes)
    }

    /// Directs a constant into a register, refusing one wider than a global.
    ///
    /// The directive carries a hundred and twenty-eight bits because the
    /// registry has a constant that wide; a register here is an `i64` module
    /// global, so a value past what one holds is refused rather than written
    /// with its top silently gone.
    ///
    /// Which file the constant lands in is [`Bank::of`]'s answer and not this
    /// method's. `Xconst64` and `FConst64` are both constants a walk directs
    /// here, they name different files, and the value arrives as bits either
    /// way: a float register holds an `i64` global whose contents an
    /// instruction reads as a number, so the same `i64.const` writes both and
    /// only the global index tells them apart. That index is the whole
    /// correctness of this method.
    ///
    /// # Which rows this directive is for
    ///
    /// [`place::placement`] answers it, and this method asked nothing for as
    /// long as anybody looked: it read [`Bank::of`] for the destination file
    /// and wrote a constant for every row that has a destination, so a
    /// big-endian atomic add handed here came out as an `i64.const` and the
    /// module validated. The census could not see it, because the census
    /// walks the selection road and the selection road never reaches this
    /// method with such a row.
    ///
    /// The relocated constant is refused rather than written. `Xpcadd` places
    /// what a relocation resolved, which is an address of the linked PolyASM
    /// image, and no register here names one: a record is entered through
    /// `call_indirect` on a table index, and the guest's memory is this
    /// module's own linear memory. There is an `i64.const` to write and no
    /// number to write in it.
    pub(crate) fn emit_const(
        &mut self,
        operation: u32,
        register: u8,
        value: u128,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        match place::placement(opcode) {
            None => bail!(
                InvalidInput,
                "{opcode:?} places no constant, and this directive writes the \
                 rows the registry names as constants"
            ),
            Some(Placement::Relocation) => bail!(
                Unsupported,
                "{opcode:?} places the address a relocation resolved in the \
                 linked image, and no register of this module names one: a \
                 record is reached by table index and memory is this \
                 module's own"
            ),
            Some(Placement::Opcode(named)) if named != value => bail!(
                InvalidInput,
                "{opcode:?} names the value {named} in the opcode itself and \
                 this directive carries {value}"
            ),
            Some(Placement::Opcode(_) | Placement::Immediate) => {}
        }
        let bank = Bank::of(opcode, DESTINATION_SLOT)?;
        if matches!(bank, Bank::Vector) {
            self.put(OP_PREFIX_VECTOR)?;
            self.put_unsigned(u64::from(VECTOR_V128_CONST))?;
            for byte in value.to_le_bytes() {
                self.put(byte)?;
            }
            return self.pop(bank, register, Kind::V128);
        }
        let Ok(held) = u64::try_from(value) else {
            bail!(
                Unsupported,
                "a register here is an i64 global and {value} does not fit one"
            )
        };
        self.put(OP_I64_CONST)?;
        self.put_signed(held.cast_signed())?;
        self.pop(bank, register, Kind::I64)
    }

    /// Directs one register's bits into another of the same file.
    ///
    /// Which rows those are is [`place::moves`]'s answer. Reading the two
    /// slots and requiring them to name one file is *not* that question:
    /// every unary row in the registry names two slots and most of them name
    /// one file in both, so a negate, a byte swap and a float conversion all
    /// passed that reading and came out of here as a plain carry with the
    /// operation dropped.
    ///
    /// Both slots are still read, because the file the carry is spelled in is
    /// not the same question as which row it is: `Xmov` names the integer
    /// file in both and `Vmov` names the vector file in both, and a move that
    /// consulted neither wrote the integer global for a vector step and lost
    /// the value it is handed to carry.
    pub(crate) fn emit_move(
        &mut self,
        operation: u32,
        into: u8,
        from: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        if !place::moves(opcode) {
            bail!(
                InvalidInput,
                "{opcode:?} is not one of the three rows the registry names \
                 as a carry between two registers of one file"
            )
        }
        let destination = Bank::of(opcode, DESTINATION_SLOT)?;
        let source = Bank::of(opcode, SOURCE_SLOT)?;
        if destination != source {
            bail!(
                InvalidInput,
                "{opcode:?} moves from the {source:?} file into the \
                 {destination:?} one, which is a reinterpretation and not a \
                 move"
            )
        }
        let kind = match destination {
            Bank::Vector => Kind::V128,
            Bank::Float | Bank::Integer => Kind::I64,
        };
        self.push(source, from, kind)?;
        self.pop(destination, into, kind)
    }

    pub(crate) fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        if vector(opcode).is_some() || shuffling(opcode) {
            return self.emit_vector(operation, into, left, right);
        }
        if let Some((kind, comparison)) = extremum_of(opcode) {
            return self.extremum(kind, comparison, into, left, right);
        }
        let Some(rule) = binary(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} is not a step WebAssembly spells in one \
                 instruction"
            )
        };
        self.combine(rule, into, left, Some(right), 0)
    }

    pub(crate) fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        let Some(rule) = binary(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} is not a step WebAssembly folds an immediate into"
            )
        };
        if rule.source == Bank::Float {
            bail!(
                Unsupported,
                "{opcode:?} reads the float bank, which carries no immediate"
            )
        }
        self.combine(rule, into, left, None, immediate)
    }

    pub(crate) fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        if let Some(shape) = vector_access(opcode) {
            if !matches!(shape.direction, Direction::Read) {
                bail!(InvalidInput, "{opcode:?} is a store directed as a load")
            }
            return self.vector_memory(opcode, &shape, into, base, offset);
        }
        if let Some((direction, kind)) = float_access(opcode) {
            return self
                .float_memory(opcode, direction, kind, into, base, offset);
        }
        let Some((load, width, signed)) = access(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} is not an access WebAssembly spells"
            )
        };
        if !load {
            bail!(InvalidInput, "{opcode:?} is a store directed as a load")
        }
        let placed = self.address(base, offset)?;
        self.put(match (width, signed) {
            (1, true) => OP_I64_LOAD8_S,
            (1, false) => OP_I64_LOAD8_U,
            (2, true) => OP_I64_LOAD16_S,
            (2, false) => OP_I64_LOAD16_U,
            (4, true) => OP_I64_LOAD32_S,
            (4, false) => OP_I64_LOAD32_U,
            _ => OP_I64_LOAD,
        })?;
        self.memory_argument(width, placed)?;
        self.pop(Bank::Integer, into, Kind::I64)
    }

    pub(crate) fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        if let Some(shape) = vector_access(opcode) {
            if !matches!(shape.direction, Direction::Write) {
                bail!(InvalidInput, "{opcode:?} is a load directed as a store")
            }
            return self.vector_memory(opcode, &shape, from, base, offset);
        }
        if let Some((direction, kind)) = float_access(opcode) {
            return self
                .float_memory(opcode, direction, kind, from, base, offset);
        }
        let Some((load, width, _)) = access(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} is not an access WebAssembly spells"
            )
        };
        if load {
            bail!(InvalidInput, "{opcode:?} is a load directed as a store")
        }
        let placed = self.address(base, offset)?;
        self.push(Bank::Integer, from, Kind::I64)?;
        self.put(match width {
            1 => OP_I64_STORE8,
            2 => OP_I64_STORE16,
            4 => OP_I64_STORE32,
            _ => OP_I64_STORE,
        })?;
        self.memory_argument(width, placed)
    }

    #[inline]
    pub(crate) fn emit_jump(&mut self, target: u32) -> Result<()> {
        self.transfer(target, false)
    }

    /// Writes a comparison and the branch that reads it.
    ///
    /// The segment is written into the dispatch local before the comparison
    /// and never after it. That is safe and it is what removes an `if` from
    /// every branch: the local is read only where a branch has just written
    /// it, so a value left behind by a branch not taken is never seen.
    pub(crate) fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        if self.fixup_count == self.fixups.len() {
            bail!(OutOfMemory, "this record holds no further transfer")
        }
        self.landed = true;
        self.put(OP_I32_CONST)?;
        let segment_at = self.put_padded(0)?;
        self.put_indexed(OP_LOCAL_SET, LOCAL_DISPATCH)?;
        match branch(opcode) {
            Some(Comparison::Zero) => {
                self.push(Bank::Integer, left, Kind::I64)?;
                self.put(OP_I64_EQZ)?;
            }
            Some(Comparison::NotZero) => {
                self.push(Bank::Integer, left, Kind::I64)?;
                self.put(OP_I64_EQZ)?;
                self.put(OP_I32_EQZ)?;
            }
            Some(Comparison::Registers(rule)) => {
                self.push(rule.source, left, rule.input)?;
                self.push(rule.source, right, rule.input)?;
                self.put(rule.opcode)?;
            }
            Some(Comparison::Immediate(rule)) => {
                self.push(rule.source, left, rule.input)?;
                self.constant(immediate, rule.input)?;
                self.put(rule.opcode)?;
            }
            None => bail!(
                Unsupported,
                "{opcode:?} is not a transfer WebAssembly spells"
            ),
        }
        self.put(OP_BR_IF)?;
        let depth_at = self.put_padded(0)?;
        let within = last_segment(self.segment_count)?;
        let Some(slot) = self.fixups.get_mut(self.fixup_count) else {
            bail!(OutOfMemory, "this record holds no further transfer")
        };
        *slot = Fixup {
            segment_at,
            depth_at,
            step: target,
            within,
        };
        self.fixup_count += 1;
        Ok(())
    }

    /// Marks a landing, which opens a segment of the dispatch.
    pub(crate) fn emit_label(&mut self, step: u32) -> Result<()> {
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

    #[inline]
    pub(crate) fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        let pointer = self.stack_pointer()?;
        self.put_indexed(OP_GLOBAL_GET, pointer)?;
        self.pop(Bank::Integer, into, Kind::I64)
    }

    #[inline]
    pub(crate) fn emit_call(&mut self, record: u32) -> Result<()> {
        self.declares(record);
        self.put_indexed(OP_CALL, IMPORTED_FUNCTIONS + record)
    }

    /// Enters whatever record a register names, through the module's table.
    ///
    /// The table is indexed by record ordinal, so the register is the index
    /// and nothing has to be looked up: the element section fills slot `n`
    /// with record `n`'s function.
    pub(crate) fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        self.indirect = true;
        self.push(Bank::Integer, register, Kind::I32)?;
        self.put(OP_CALL_INDIRECT)?;
        self.put_unsigned(u64::from(crate::consts::SIGNATURE_RECORD))?;
        self.put_unsigned(0)
    }

    #[inline]
    pub(crate) fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        self.put(OP_I32_CONST)?;
        self.put_signed(i64::from(ordinal))?;
        self.put_indexed(OP_CALL, FUNCTION_HOST)
    }

    /// Enters a record the placement put on another machine.
    ///
    /// WebAssembly cannot enter an eBPF program or a synthesised design, so
    /// the seam is an import: the record and the machine go to the runtime,
    /// which owns every machine and can reach the one that holds the callee.
    /// The registers stand where a PolyASM call leaves them, because
    /// they are module globals the runtime can read.
    #[inline]
    pub(crate) fn emit_call_foreign(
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

    /// Writes the adjustment one reservation is, and holds what it reserved.
    ///
    /// The count is [`::polyasm_format::frame::reserved`]'s, so a reservation
    /// this machine cannot spell is refused at the same point every machine
    /// refuses it rather than wrapping into a small frame the release below
    /// would then accept.
    pub(crate) fn emit_frame_open(
        &mut self,
        bytes: u32,
        _saved: u32,
    ) -> Result<()> {
        let Some(held) = ::polyasm_format::frame::reserved(
            self.frame_bytes,
            bytes,
        ) else {
            bail!(InvalidInput, "a frame reservation outran its own counter")
        };
        let pointer = self.stack_pointer()?;
        self.put_indexed(OP_GLOBAL_GET, pointer)?;
        self.put(OP_I64_CONST)?;
        self.put_signed(i64::from(bytes))?;
        self.put(OP_I64_SUB)?;
        self.put_indexed(OP_GLOBAL_SET, pointer)?;
        self.frame_bytes = held;
        Ok(())
    }

    /// Writes the adjustment one release is, and refuses a release the body
    /// cannot make.
    ///
    /// A release naming more bytes than the record reserved leaves the stack
    /// pointer above where the frame began, and the adjustment written for it
    /// is well formed WebAssembly whatever number it carries, so nothing
    /// downstream would catch it. [`::polyasm_format::frame::released`] is
    /// the point it is caught at, and it is the format's answer rather than
    /// this machine's because the rows are the format's rows.
    pub(crate) fn emit_frame_close(
        &mut self,
        bytes: u32,
        _saved: u32,
    ) -> Result<()> {
        let Some(held) =
            ::polyasm_format::frame::released(self.frame_bytes, bytes)
        else {
            bail!(
                InvalidInput,
                "a frame closed by {bytes} bytes, more than it had open"
            )
        };
        let pointer = self.stack_pointer()?;
        self.put_indexed(OP_GLOBAL_GET, pointer)?;
        self.put(OP_I64_CONST)?;
        self.put_signed(i64::from(bytes))?;
        self.put(OP_I64_ADD)?;
        self.put_indexed(OP_GLOBAL_SET, pointer)?;
        self.frame_bytes = held;
        Ok(())
    }

    pub(crate) fn emit_unary(
        &mut self,
        operation: u32,
        into: u8,
        from: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        if vector(opcode).is_some() {
            return self.emit_vector(operation, into, from, from);
        }
        match opcode {
            Opcode::Xmov | Opcode::Fmov | Opcode::Vmov => {
                return self.emit_move(operation, into, from);
            }
            Opcode::XAbs32 => return self.magnitude(Kind::I32, into, from),
            Opcode::XAbs64 => return self.magnitude(Kind::I64, into, from),
            Opcode::Bswap32 => return self.reverse(false, into, from),
            Opcode::Bswap64 => return self.reverse(true, into, from),
            _ => {}
        }
        if let Some(mask) = widening(opcode) {
            self.push(Bank::Integer, from, Kind::I64)?;
            self.put(OP_I64_CONST)?;
            self.put_signed(mask.cast_signed())?;
            self.put(OP_I64_AND)?;
            return self.pop(Bank::Integer, into, Kind::I64);
        }
        if let Some((kind, opcode)) = inverting(opcode) {
            self.push(Bank::Integer, from, kind)?;
            self.constant(-1, kind)?;
            self.put(opcode)?;
            return self.pop(Bank::Integer, into, kind);
        }
        if let Some((kind, opcode)) = negating(opcode) {
            self.constant(0, kind)?;
            self.push(Bank::Integer, from, kind)?;
            self.put(opcode)?;
            return self.pop(Bank::Integer, into, kind);
        }
        if let Some((source, input, selector, destination, output)) =
            saturating(opcode)
        {
            self.push(source, from, input)?;
            self.put(OP_PREFIX_MISC)?;
            self.put_unsigned(u64::from(selector))?;
            return self.pop(destination, into, output);
        }
        let Some(rule) = unary(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} is not a one-operand step WebAssembly spells"
            )
        };
        self.push(rule.source, from, rule.input)?;
        self.put(rule.opcode)?;
        self.pop(rule.destination, into, rule.output)
    }

    /// Places a nonzero test of one integer register on the stack.
    ///
    /// Two instructions and not a narrowing. A condition is a whole guest
    /// register, and `i32.wrap_i64` would read four thousand million and one
    /// as false where its low half happens to be zero, which is a wrong
    /// answer no engine reports. Zero-testing twice answers one exactly where
    /// the register is not zero.
    pub(crate) fn truth(&mut self, register: u8) -> Result<()> {
        self.push(Bank::Integer, register, Kind::I64)?;
        self.put(OP_I64_EQZ)?;
        self.put(OP_I32_EQZ)
    }

    /// Writes a conditional move as the one instruction WebAssembly has.
    ///
    /// `select` is the whole of it: three operands on the stack, the third an
    /// `i32` condition, and the answer is the first where the condition is
    /// nonzero. It is why this machine can spell the directive at all, and it
    /// is spelled without a branch, so a record made entirely of selects still
    /// needs no dispatch.
    ///
    /// Each of the four registers is read out of the file its own slot names.
    /// `FSelect64` is the reason: its condition is an integer and its other
    /// three operands are floats, so a lowering that took one bank for the
    /// whole step would read the condition out of the float file and the
    /// values out of the integer one.
    ///
    /// `VBitselect128` arrives here too, because it is the same directive:
    /// four registers, one of which decides and three of which are the
    /// registers a caller holds. What separates it is that its deciding slot
    /// is a *vector* and not an integer, so nothing about the parameter names
    /// says which of the three sources it is and the registry is asked
    /// instead.
    pub(crate) fn emit_select(
        &mut self,
        operation: u32,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        if let Some(slot) = mask_slot_of(opcode) {
            return self.emit_bitselect(
                opcode,
                slot,
                into,
                [condition, when_true, when_false],
            );
        }
        let Some(kind) = selecting(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} is not a conditional move WebAssembly spells"
            )
        };
        let destination = Bank::of(opcode, DESTINATION_SLOT)?;
        let tested = Bank::of(opcode, SELECT_CONDITION_SLOT)?;
        if tested != Bank::Integer {
            bail!(
                InvalidInput,
                "{opcode:?} reads its condition out of the {tested:?} file, \
                 and `select` takes an integer"
            )
        }
        self.push(Bank::of(opcode, SELECT_TRUE_SLOT)?, when_true, kind)?;
        self.push(Bank::of(opcode, SELECT_FALSE_SLOT)?, when_false, kind)?;
        self.truth(condition)?;
        self.put(OP_SELECT)?;
        self.pop(destination, into, kind)
    }

    /// Writes a multiply and the add that accumulates it.
    ///
    /// Two instructions, because WebAssembly has no fused form, and one
    /// directive because the register written is free to be the one
    /// accumulated
    /// into: `Xmadd64 r1, r2, r3, r1` is a step a pair of directives cannot
    /// express, since the multiply would land on the addend before the add
    /// read it. Here nothing lands anywhere until the whole expression is
    /// built, so the aliasing that forced the directive to exist costs this
    /// machine nothing.
    ///
    /// The product is the machine's own value on the operand stack and not a
    /// register it reserved, which is what a stack machine holds where a
    /// register machine reserves one.
    pub(crate) fn emit_multiply_add(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        let Some((kind, multiply, add)) = accumulating(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} is not a multiply and an add WebAssembly spells"
            )
        };
        let bank = Bank::of(opcode, DESTINATION_SLOT)?;
        self.push(bank, left, kind)?;
        self.push(bank, right, kind)?;
        self.put(multiply)?;
        self.push(bank, addend, kind)?;
        self.put(add)?;
        self.pop(bank, into, kind)
    }

    /// Writes a sum or a difference twice as wide as a register.
    ///
    /// The carry is the whole difficulty. WebAssembly has no carry flag and no
    /// add-with-carry, so it is derived: a sum wrapped exactly where the sum
    /// comes out below the operand added to it, which `i64.lt_u` answers
    /// and `i64.extend_i32_u` turns into the one or zero the high half needs.
    /// A difference borrows exactly where the left operand stands below the
    /// right, which is the same comparison made before the subtraction rather
    /// than after it.
    ///
    /// Every one of the four operands is read before either of the two answers
    /// is written, and the halves are staged in locals to make that so. The
    /// step may name a register that is both an operand and an answer (a
    /// running 128-bit accumulator is exactly that shape), and a lowering that
    /// writes the low half first computes the high half from a register it
    /// overwrote.
    pub(crate) fn emit_add_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left_low: u8,
        left_high: u8,
        right_low: u8,
        right_high: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        let Some(subtracts) = doubling(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} is not a doubled-width sum WebAssembly spells"
            )
        };
        if low == high {
            bail!(
                InvalidInput,
                "{opcode:?} answers in two registers and is directed at \
                 register {low} twice, which keeps half of the answer"
            )
        }
        let combine = if subtracts { OP_I64_SUB } else { OP_I64_ADD };
        self.push(Bank::Integer, left_low, Kind::I64)?;
        self.push(Bank::Integer, right_low, Kind::I64)?;
        self.put(combine)?;
        self.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LOW)?;
        if subtracts {
            self.push(Bank::Integer, left_low, Kind::I64)?;
        } else {
            self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LOW)?;
        }
        self.push(Bank::Integer, right_low, Kind::I64)?;
        self.put(OP_I64_LT_U)?;
        self.put(OP_I64_EXTEND_I32_U)?;
        self.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_HIGH)?;
        self.push(Bank::Integer, left_high, Kind::I64)?;
        self.push(Bank::Integer, right_high, Kind::I64)?;
        self.put(combine)?;
        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_HIGH)?;
        self.put(combine)?;
        self.pop(Bank::Integer, high, Kind::I64)?;
        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LOW)?;
        self.pop(Bank::Integer, low, Kind::I64)
    }

    /// Places one half of a register held in a local.
    ///
    /// The upper half is a logical shift and the lower half a mask, and both
    /// answer a value below two to the thirty-second, which is what makes the
    /// partial products of a widening multiply exact in sixty-four bits.
    fn half(&mut self, local: u32, upper: bool) -> Result<()> {
        self.put_indexed(OP_LOCAL_GET, local)?;
        if upper {
            self.constant(HALF_WORD_BITS, Kind::I64)?;
            self.put(OP_I64_SHR_U)
        } else {
            self.constant(HALF_WORD_MASK, Kind::I64)?;
            self.put(OP_I64_AND)
        }
    }

    /// Writes a product twice as wide as either operand.
    ///
    /// WebAssembly has no high multiply, so the upper half is built out of the
    /// four partial products of the operands' halves, each of which is exact
    /// in a register because each factor is below two to the thirty-second.
    /// The carries between them are the reason this is not four multiplies and
    /// three adds: the middle column can carry into the top one, so the middle
    /// sum is held and read twice, once for what it carries and once for what
    /// it leaves.
    ///
    /// The signed product is the unsigned one corrected. Where an operand is
    /// negative its unsigned reading is two to the sixty-fourth too large, and
    /// the product is therefore too large by that much times the other
    /// operand, which is exactly what the two masked subtractions at the end
    /// remove. Doing it this way rather than by cases is what keeps the signed
    /// and unsigned spellings from being two lowerings that could disagree.
    ///
    /// Both operands are read into locals before anything is written, for the
    /// reason [`Self::emit_add_wide`] states: the step writes two registers
    /// and may name either of them as an operand.
    pub(crate) fn emit_multiply_wide(
        &mut self,
        operation: u32,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        let Some(signed) = widening_product(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} is not a widening multiply WebAssembly spells"
            )
        };
        if low == high {
            bail!(
                InvalidInput,
                "{opcode:?} answers in two registers and is directed at \
                 register {low} twice, which keeps half of the answer"
            )
        }
        self.push(Bank::Integer, left, Kind::I64)?;
        self.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LEFT)?;
        self.push(Bank::Integer, right, Kind::I64)?;
        self.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_RIGHT)?;
        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LEFT)?;
        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_RIGHT)?;
        self.put(OP_I64_MUL)?;
        self.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_LOW)?;

        self.half(LOCAL_SCRATCH_LEFT, true)?;
        self.half(LOCAL_SCRATCH_RIGHT, false)?;
        self.put(OP_I64_MUL)?;
        self.half(LOCAL_SCRATCH_LEFT, false)?;
        self.half(LOCAL_SCRATCH_RIGHT, false)?;
        self.put(OP_I64_MUL)?;
        self.constant(HALF_WORD_BITS, Kind::I64)?;
        self.put(OP_I64_SHR_U)?;
        self.put(OP_I64_ADD)?;
        self.put_indexed(OP_LOCAL_SET, LOCAL_SCRATCH_HIGH)?;

        self.half(LOCAL_SCRATCH_LEFT, true)?;
        self.half(LOCAL_SCRATCH_RIGHT, true)?;
        self.put(OP_I64_MUL)?;
        self.half(LOCAL_SCRATCH_HIGH, true)?;
        self.put(OP_I64_ADD)?;
        self.half(LOCAL_SCRATCH_LEFT, false)?;
        self.half(LOCAL_SCRATCH_RIGHT, true)?;
        self.put(OP_I64_MUL)?;
        self.half(LOCAL_SCRATCH_HIGH, false)?;
        self.put(OP_I64_ADD)?;
        self.constant(HALF_WORD_BITS, Kind::I64)?;
        self.put(OP_I64_SHR_U)?;
        self.put(OP_I64_ADD)?;
        if signed {
            for (sign, other) in [
                (LOCAL_SCRATCH_LEFT, LOCAL_SCRATCH_RIGHT),
                (LOCAL_SCRATCH_RIGHT, LOCAL_SCRATCH_LEFT),
            ] {
                self.put_indexed(OP_LOCAL_GET, sign)?;
                self.constant(SIGN_SHIFT, Kind::I64)?;
                self.put(OP_I64_SHR_S)?;
                self.put_indexed(OP_LOCAL_GET, other)?;
                self.put(OP_I64_AND)?;
                self.put(OP_I64_SUB)?;
            }
        }
        self.pop(Bank::Integer, high, Kind::I64)?;
        self.put_indexed(OP_LOCAL_GET, LOCAL_SCRATCH_LOW)?;
        self.pop(Bank::Integer, low, Kind::I64)
    }

    /// Writes a bulk memory step, whose length one register carries.
    pub(crate) fn emit_memory(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()> {
        let kind = if self.options.wide() {
            Kind::I64
        } else {
            Kind::I32
        };
        let helper = named_helper(helper)?;
        match helper {
            MemoryHelper::Copy | MemoryHelper::Move => {
                self.push(Bank::Integer, destination, kind)?;
                self.push(Bank::Integer, source, kind)?;
                self.push(Bank::Integer, count, kind)?;
                self.put(OP_PREFIX_MISC)?;
                self.put_unsigned(u64::from(MISC_MEMORY_COPY))?;
                self.put_unsigned(0)?;
                self.put_unsigned(0)
            }
            MemoryHelper::Set => {
                self.push(Bank::Integer, destination, kind)?;
                self.push(Bank::Integer, source, Kind::I32)?;
                self.push(Bank::Integer, count, kind)?;
                self.put(OP_PREFIX_MISC)?;
                self.put_unsigned(u64::from(MISC_MEMORY_FILL))?;
                self.put_unsigned(0)
            }
            MemoryHelper::Compare => bail!(
                Unsupported,
                "WebAssembly copies and fills memory in one instruction and \
                 compares it in none"
            ),
        }
    }

    /// Writes a bulk memory step whose length the backend knows.
    ///
    /// Always taken. A copy here is one instruction whatever its length, so
    /// there is no size at which handing it back to a helper would be
    /// cheaper, and the constant is placed rather than read out of a register
    /// the caller would have had to fill.
    pub(crate) fn emit_memory_constant(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        bytes: u64,
    ) -> Result<bool> {
        let kind = if self.options.wide() {
            Kind::I64
        } else {
            Kind::I32
        };
        let helper = named_helper(helper)?;
        match helper {
            MemoryHelper::Copy | MemoryHelper::Move => {
                self.push(Bank::Integer, destination, kind)?;
                self.push(Bank::Integer, source, kind)?;
                self.constant(byte_count(bytes)?, kind)?;
                self.put(OP_PREFIX_MISC)?;
                self.put_unsigned(u64::from(MISC_MEMORY_COPY))?;
                self.put_unsigned(0)?;
                self.put_unsigned(0)?;
                Ok(true)
            }
            MemoryHelper::Set => {
                self.push(Bank::Integer, destination, kind)?;
                self.push(Bank::Integer, source, Kind::I32)?;
                self.constant(byte_count(bytes)?, kind)?;
                self.put(OP_PREFIX_MISC)?;
                self.put_unsigned(u64::from(MISC_MEMORY_FILL))?;
                self.put_unsigned(0)?;
                Ok(true)
            }
            MemoryHelper::Compare => Ok(false),
        }
    }

    /// Writes one vector step as the one instruction WebAssembly has for it.
    ///
    /// `simd128` is a proposal rather than the language, and a module naming a
    /// `v128` instruction is refused whole by an engine that is not built with
    /// it, so a module that declares no vector bank spells none of this:
    /// [`select::banked`] stands at the head of this entry point and refuses
    /// every step naming the file before a selector is chosen.
    ///
    /// PolyASM's hundred-and-twenty-eight-bit family and WebAssembly's
    /// `simd128` name the same sixteen-lane byte vector and the same twelve
    /// operations over it, so every one of them is a prefix, a selector, and
    /// the operands standing on the stack. There is no expansion here and
    /// nothing synthesised: a step this machine cannot spell in one
    /// instruction is refused by [`vector`] answering nothing, which is what
    /// the two-hundred-and-fifty-six-bit spellings get.
    ///
    /// Each operand is read out of the file its own slot names. Three of the
    /// twelve shift a vector by an amount an *integer* register carries, so a
    /// lowering that took the step's destination bank for the whole of it
    /// would read the shift amount out of the vector file.
    pub(crate) fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        if shuffling(opcode) {
            bail!(
                Unsupported,
                "{opcode:?} permutes by a constant naming every lane, which \
                 is not an operand this directive carries; it is directed \
                 through `emit_shuffle`, which is handed the constant"
            )
        }
        let Some(rule) = vector(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} is not a vector step WebAssembly spells in one \
                 instruction"
            )
        };
        self.push(rule.left, left, rule.left_kind)?;
        if let Some((bank, kind)) = rule.right {
            self.push(bank, right, kind)?;
        }
        self.put(OP_PREFIX_VECTOR)?;
        self.put_unsigned(u64::from(rule.selector))?;
        self.pop(rule.destination, into, rule.output)
    }

    /// Writes a byte shuffle as the instruction and the sixteen lanes it
    /// carries.
    ///
    /// The constant is the whole of what the instruction does, which is why
    /// this is a directive of its own and not [`Self::emit_vector`] with a
    /// third register: a machine handed the two operands without it would
    /// permute by whatever the register it read happened to hold, and the
    /// module would be valid.
    ///
    /// Sixteen bytes are written and no length before them, because the
    /// instruction's immediate is fixed width. Each names where one lane of
    /// the answer reads from, in the two operands laid end to end, and a lane
    /// naming anything past the second operand is refused: the format gives it
    /// no meaning and an engine refuses the module whole rather than the
    /// instruction.
    pub(crate) fn emit_shuffle(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
        mask: u128,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        if !shuffling(opcode) {
            bail!(
                Unsupported,
                "{opcode:?} is not a byte shuffle WebAssembly spells"
            )
        }
        let destination = Bank::of(opcode, DESTINATION_SLOT)?;
        self.push(Bank::of(opcode, SOURCE_SLOT)?, left, Kind::V128)?;
        self.push(Bank::of(opcode, SHUFFLE_RIGHT_SLOT)?, right, Kind::V128)?;
        self.put(OP_PREFIX_VECTOR)?;
        self.put_unsigned(u64::from(VECTOR_I8X16_SHUFFLE))?;
        for lane in 0..SHUFFLE_LANES {
            let shifted = mask >> (lane * SHUFFLE_LANE_BITS);
            let [index, ..] = shifted.to_le_bytes();
            if index >= SHUFFLE_REACH {
                bail!(
                    InvalidInput,
                    "lane {lane} of this shuffle reads byte {index}, and the \
                     two operands laid end to end hold {SHUFFLE_REACH}"
                )
            }
            self.put(index)?;
        }
        self.pop(destination, into, Kind::V128)
    }

    /// Writes one float out of or into memory.
    ///
    /// One instruction either way, with the same memory argument every other
    /// access here carries. The register the value crosses through is read out
    /// of the file the opcode's own first slot names, so a float load writes
    /// the float bank and never the integer one that shares its numbering.
    ///
    /// The direction is the registry's and never the directive's. A store
    /// directed as a load is a caller's mistake and answers as one, which is
    /// the same separation the integer families make.
    pub(crate) fn float_memory(
        &mut self,
        opcode: Opcode,
        direction: Direction,
        kind: Kind,
        register: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let bank = Bank::of(opcode, DESTINATION_SLOT)?;
        let (width, load, store) = match kind {
            Kind::F32 => {
                (u32::from(FLOAT_NARROW_BYTES), OP_F32_LOAD, OP_F32_STORE)
            }
            Kind::F64 => {
                (u32::from(FLOAT_WIDE_BYTES), OP_F64_LOAD, OP_F64_STORE)
            }
            _ => bail!(
                InvalidData,
                "{opcode:?} moves a {kind:?}, which is no floating-point width"
            ),
        };
        match direction {
            Direction::Read => {
                let placed = self.address(base, offset)?;
                self.put(load)?;
                self.memory_argument(width, placed)?;
                self.pop(bank, register, kind)
            }
            Direction::Write => {
                let placed = self.address(base, offset)?;
                self.push(bank, register, kind)?;
                self.put(store)?;
                self.memory_argument(width, placed)
            }
            Direction::ReadModifyWrite => bail!(
                Unsupported,
                "{opcode:?} reads and writes the same bytes indivisibly, and \
                 this machine writes no threads-proposal instruction"
            ),
        }
    }

    /// Writes one vector out of or into memory.
    ///
    /// One instruction either way, with the same memory argument every other
    /// access here carries. **The alignment is the bytes the address covers
    /// and never the register that is filled**: a widening load reads eight
    /// bytes and defines sixteen, and an alignment claiming sixteen would
    /// promise the engine an address the guest never had to align. That is the
    /// number [`Access::width`] answers, and taking the whole shape is what
    /// lets this read it: a caller handing a direction and a width would be
    /// assembling the second of them itself.
    ///
    /// Which of the seven instructions is written is read off the same shape.
    /// A store is only ever the whole register (`simd128` has no narrowing
    /// store), and a load is `v128.load` where the lanes are as wide in memory
    /// as in the register and one of six widening forms where they are not.
    pub(crate) fn vector_memory(
        &mut self,
        opcode: Opcode,
        shape: &Access,
        register: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let bank = Bank::of(opcode, DESTINATION_SLOT)?;
        let width = u32::from(shape.width);
        if matches!(shape.direction, Direction::Write) {
            if widened_load(shape).is_some() {
                bail!(
                    Unsupported,
                    "{opcode:?} narrows every lane on its way to memory, and \
                     `simd128` has no store that does"
                )
            }
            let placed = self.address(base, offset)?;
            self.push(bank, register, Kind::V128)?;
            self.put(OP_PREFIX_VECTOR)?;
            self.put_unsigned(u64::from(VECTOR_V128_STORE))?;
            return self.memory_argument(width, placed);
        }
        let placed = self.address(base, offset)?;
        self.put(OP_PREFIX_VECTOR)?;
        let selector = widened_load(shape).unwrap_or(VECTOR_V128_LOAD);
        self.put_unsigned(u64::from(selector))?;
        self.memory_argument(width, placed)?;
        self.pop(bank, register, Kind::V128)
    }

    /// Writes one lane of a vector out into a scalar register, or one scalar
    /// register into one lane.
    ///
    /// Which instruction of the fourteen is written is the registry's answer
    /// twice over. The lane width and count are
    /// [`::polyasm_format::packed::Lane`]'s, so a step naming a lane past the
    /// end is refused here rather than written into a module an engine
    /// refuses whole; and the sign a narrow lane crosses with is the same
    /// declaration's, because `i8x16.extract_lane_s` and
    /// `i8x16.extract_lane_u` are two instructions where PolyASM has one row
    /// and nothing else separates them.
    ///
    /// The bank of the scalar side is read out of the slot that holds it and
    /// never out of the step's destination: `FExtractV64x2` writes the float
    /// file and reads the vector one, and `VInsertF64` does the reverse.
    pub(crate) fn emit_lane(
        &mut self,
        operation: u32,
        into: u8,
        vector: u8,
        value: u8,
        index: u32,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        select::banked(opcode, self.simd())?;
        let Some(lane) = lane_of(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} indexes no lane, so there is no lane access to \
                 write for it"
            )
        };
        if index >= u32::from(lane.lanes) {
            bail!(
                InvalidInput,
                "{opcode:?} names lane {index} of a register holding {}",
                lane.lanes
            )
        }
        let destination = Bank::of(opcode, DESTINATION_SLOT)?;
        let writes_vector = matches!(destination, Bank::Vector);
        let scalar = if writes_vector {
            Bank::of(opcode, INSERT_VALUE_SLOT)?
        } else {
            destination
        };
        let kind = match (lane.bytes, scalar) {
            (_, Bank::Float) if lane.bytes == FLOAT_NARROW_BYTES => Kind::F32,
            (_, Bank::Float) => Kind::F64,
            (8, _) => Kind::I64,
            _ => Kind::I32,
        };
        let selector = lane_selector(lane, kind, writes_vector);
        self.push(Bank::of(opcode, SOURCE_SLOT)?, vector, Kind::V128)?;
        if writes_vector {
            self.push(scalar, value, kind)?;
        }
        self.put(OP_PREFIX_VECTOR)?;
        self.put_unsigned(u64::from(selector))?;
        let Ok(named) = u8::try_from(index) else {
            bail!(InvalidInput, "{opcode:?} names lane {index}")
        };
        self.put(named)?;
        if writes_vector {
            return self.pop(destination, into, Kind::V128);
        }
        if matches!(lane.signed, Some(true)) {
            self.put(OP_I64_EXTEND_I32_S)?;
            return self.pop(scalar, into, Kind::I64);
        }
        self.pop(scalar, into, kind)
    }

    /// Writes a bit-for-bit choice between two vectors.
    ///
    /// `v128.bitselect` takes the vector each set bit of the mask reads, the
    /// vector each clear bit reads, and the mask, in that order. All three
    /// name the vector file, so [`::polyasm_format::bank::Banks`] cannot say
    /// which is which the way it says which of `Vselect`'s four slots is the
    /// condition, and the slot is
    /// [`::polyasm_format::packed::Packed::mask`]'s answer instead. `sources`
    /// holds the registers of slots one through three in schema order, so the
    /// declaration indexes it directly and this method never has to know
    /// which slot the row chose.
    fn emit_bitselect(
        &mut self,
        opcode: Opcode,
        slot: usize,
        into: u8,
        sources: [u8; 3],
    ) -> Result<()> {
        let Some(at) = slot.checked_sub(1).filter(|at| *at < sources.len())
        else {
            bail!(
                InvalidData,
                "{opcode:?} declares its mask in slot {slot}, which names no \
                 source"
            )
        };
        let Some(mask) = sources.get(at).copied() else {
            bail!(InvalidData, "{opcode:?} names no register in slot {slot}")
        };
        let mut values = sources
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != at)
            .map(|(index, register)| (index + 1, *register));
        let (Some((first, when_set)), Some((second, when_clear))) =
            (values.next(), values.next())
        else {
            bail!(
                InvalidData,
                "{opcode:?} names fewer than two values beside its mask"
            )
        };
        self.push(Bank::of(opcode, first)?, when_set, Kind::V128)?;
        self.push(Bank::of(opcode, second)?, when_clear, Kind::V128)?;
        self.push(Bank::of(opcode, slot)?, mask, Kind::V128)?;
        self.put(OP_PREFIX_VECTOR)?;
        self.put_unsigned(u64::from(VECTOR_V128_BITSELECT))?;
        self.pop(Bank::of(opcode, DESTINATION_SLOT)?, into, Kind::V128)
    }

    /// Refuses an atomic step.
    ///
    /// Nothing runs beside this module, which is what
    /// [`Ordering::Single`] states, so an atomic is a plain step and a
    /// backend that read the capability never directs one.
    #[inline]
    pub(crate) fn emit_atomic(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _offset: i64,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this machine writes no threads-proposal instruction, and orders \
             everything singly"
        )
    }

    /// Writes a refusal as the host call that names it and the trap after it.
    ///
    /// `unreachable` alone would refuse without saying what is refused or
    /// where, and a guest shown a site is the whole point of carrying the
    /// program counter this far.
    pub(crate) fn emit_trap(&mut self, kind: u32, pc: u32) -> Result<()> {
        self.put(OP_I32_CONST)?;
        self.put_signed(i64::from(kind))?;
        self.put(OP_I32_CONST)?;
        self.put_signed(i64::from(pc))?;
        self.put_indexed(OP_CALL, FUNCTION_TRAP)?;
        self.put(OP_UNREACHABLE)
    }

    #[inline]
    pub(crate) fn emit_return(&mut self) -> Result<()> {
        self.put(OP_RETURN)
    }
}
