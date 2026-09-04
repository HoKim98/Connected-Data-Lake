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
    immediate::Immediate,
    packed::{Lane, packed},
    place::{self, Placement},
    width::{
        Extension, Width as Tested, condition as condition_width, extension,
        precision, width as carried_width,
    },
};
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
        PAGE_BYTES, REFUSED_KIND, REGISTER_BANKS_NARROW, REGISTER_BYTES,
        RESERVES_NOTHING, SAVES_NOTHING, SELECT_CONDITION_SLOT,
        SELECT_FALSE_SLOT, SELECT_TRUE_SLOT, SHUFFLE_LANE_BITS, SHUFFLE_LANES,
        SHUFFLE_REACH, SHUFFLE_RIGHT_SLOT, SIGN_SHIFT, SOURCE_SLOT,
        VECTOR_BYTES, VECTOR_I8X16_BITMASK, VECTOR_I8X16_EQ,
        VECTOR_I8X16_LE_S, VECTOR_I8X16_LE_U, VECTOR_I8X16_LT_S,
        VECTOR_I8X16_LT_U, VECTOR_I8X16_SHL, VECTOR_I8X16_SHR_S,
        VECTOR_I8X16_SHR_U, VECTOR_I8X16_SHUFFLE, VECTOR_I8X16_SPLAT,
        VECTOR_I8X16_SWIZZLE, VECTOR_V128_AND, VECTOR_V128_LOAD,
        VECTOR_V128_OR, VECTOR_V128_STORE, VECTOR_V128_XOR,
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

    /// Directs one row that places the constant its own field carries.
    #[inline]
    fn directs_constant(
        &mut self,
        opcode: Opcode,
        register: u8,
        value: u128,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_constant(opcode, register, value)
        })
    }

    /// Directs one row that places the constant its opcode names.
    #[inline]
    fn directs_named_constant(
        &mut self,
        opcode: Opcode,
        register: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_named_constant(opcode, register)
        })
    }

    /// Directs one row that carries a register's bits into another.
    #[inline]
    fn directs_move(
        &mut self,
        opcode: Opcode,
        into: u8,
        from: u8,
    ) -> Result<()> {
        self.assemble(|assembler| assembler.write_move(opcode, into, from))
    }

    /// Directs one row that reads one register and writes one.
    #[inline]
    fn directs_unary(
        &mut self,
        opcode: Opcode,
        into: u8,
        from: u8,
    ) -> Result<()> {
        self.assemble(|assembler| assembler.write_unary(opcode, into, from))
    }

    /// Directs one row that reads two registers and writes one.
    #[inline]
    fn directs_binary(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_binary(opcode, into, left, right)
        })
    }

    /// Directs one row that folds the byte-wide constant its field carries.
    #[inline]
    fn directs_binary_byte(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        immediate: u8,
    ) -> Result<()> {
        let folded = carried_byte(opcode, immediate)?;
        self.assemble(|assembler| {
            assembler.write_binary_constant(opcode, into, left, folded)
        })
    }

    /// Directs one row whose folded constant its schema already signs.
    ///
    /// Apart from [`Self::directs_binary_byte`] because the schema does the
    /// narrowing here: a row carrying an `i8` states the sign in its own
    /// parameter and there is nothing left for the registry to decide.
    #[inline]
    fn directs_binary_signed_byte(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        immediate: i8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_binary_constant(
                opcode,
                into,
                left,
                i64::from(immediate),
            )
        })
    }

    /// Directs one row that folds the word-wide constant its field carries.
    #[inline]
    fn directs_binary_word(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        immediate: u32,
    ) -> Result<()> {
        let folded = carried_word(opcode, immediate)?;
        self.assemble(|assembler| {
            assembler.write_binary_constant(opcode, into, left, folded)
        })
    }

    /// Directs one row that shifts by the count packed in its third slot.
    ///
    /// The count is a count and never a register:
    /// [`::polyasm_format::bank::Banks`] declares that slot to name no
    /// register at all, and a machine reading it as one shifts by whatever
    /// register three happens to hold.
    #[inline]
    fn directs_shift(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        by: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_binary_constant(opcode, into, left, i64::from(by))
        })
    }

    /// Directs one row that reads memory at a base and a displacement.
    #[inline]
    fn directs_load(
        &mut self,
        opcode: Opcode,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_load(opcode, value, base, i64::from(displacement))
        })
    }

    /// Directs one row that writes memory at a base and a displacement.
    #[inline]
    fn directs_store(
        &mut self,
        opcode: Opcode,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_store(opcode, value, base, i64::from(displacement))
        })
    }

    /// Directs one row that transfers on whether one register is zero.
    #[inline]
    fn directs_branch_zero(
        &mut self,
        opcode: Opcode,
        first: u8,
        target: u32,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_branch(opcode, first, None, None, target)
        })
    }

    /// Directs one row that transfers on a comparison of two registers.
    #[inline]
    fn directs_branch_pair(
        &mut self,
        opcode: Opcode,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_branch(opcode, first, Some(second), None, target)
        })
    }

    /// Directs one row that compares against the byte its field carries.
    #[inline]
    fn directs_branch_byte(
        &mut self,
        opcode: Opcode,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        let compared = carried_byte(opcode, immediate)?;
        self.assemble(|assembler| {
            assembler.write_branch(opcode, first, None, Some(compared), target)
        })
    }

    /// Directs one row that compares against the word its field carries.
    #[inline]
    fn directs_branch_word(
        &mut self,
        opcode: Opcode,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        let compared = carried_word(opcode, immediate)?;
        self.assemble(|assembler| {
            assembler.write_branch(opcode, first, None, Some(compared), target)
        })
    }

    /// Directs one row that chooses between two registers.
    #[inline]
    fn directs_select(
        &mut self,
        opcode: Opcode,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler
                .write_select(opcode, into, condition, when_true, when_false)
        })
    }

    /// Directs one row that multiplies and accumulates.
    #[inline]
    fn directs_multiply_add(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_multiply_add(opcode, into, left, right, addend)
        })
    }

    /// Directs one row whose product is twice as wide as either operand.
    #[inline]
    fn directs_multiply_wide(
        &mut self,
        opcode: Opcode,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_multiply_wide(opcode, low, high, left, right)
        })
    }

    /// Directs one row whose sum is twice as wide as a register.
    #[inline]
    #[expect(
        clippy::too_many_arguments,
        reason = "the row names six registers and the parameters are the \
                  row's own operand schema, which is the one place the order \
                  is stated"
    )]
    fn directs_add_wide(
        &mut self,
        opcode: Opcode,
        low: u8,
        high: u8,
        left_low: u8,
        left_high: u8,
        right_low: u8,
        right_high: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_add_wide(
                opcode, low, high, left_low, left_high, right_low, right_high,
            )
        })
    }

    /// Directs one row that permutes by a constant naming every lane.
    #[inline]
    fn directs_shuffle(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        right: u8,
        mask: u128,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_shuffle(opcode, into, left, right, mask)
        })
    }

    /// Directs one row that reads one lane down into a scalar register.
    #[inline]
    fn directs_extract_lane(
        &mut self,
        opcode: Opcode,
        into: u8,
        vector: u8,
        lane: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_lane(opcode, into, vector, None, u32::from(lane))
        })
    }

    /// Directs one row that fills one lane out of a scalar register.
    #[inline]
    fn directs_insert_lane(
        &mut self,
        opcode: Opcode,
        into: u8,
        vector: u8,
        value: u8,
        lane: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_lane(
                opcode,
                into,
                vector,
                Some(value),
                u32::from(lane),
            )
        })
    }

    /// Directs one row that reserves the frame extent its schema names.
    ///
    /// The extent arrives already apart from the callee-saved bank, because
    /// the registry's own signature names the two as two parameters. Nothing
    /// here halves a word: a row that packs both states so in `polyasm-format`
    /// and reaches this method with the packing already undone.
    #[inline]
    fn directs_frame_open(
        &mut self,
        bytes: u32,
        preserved: u32,
    ) -> Result<()> {
        self.assemble(|assembler| assembler.write_frame_open(bytes, preserved))
    }

    /// Directs one row that releases the frame extent its schema names.
    #[inline]
    fn directs_frame_close(
        &mut self,
        bytes: u32,
        preserved: u32,
    ) -> Result<()> {
        self.assemble(|assembler| assembler.write_frame_close(bytes, preserved))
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
    /// Two are worth saying. A counted run of bytes is one instruction here,
    /// which almost nothing else in this tree can claim, and it is said
    /// through `inline_copy_bytes` rather than through a flag: the flag set
    /// names what one *step* is and a counted run names no width at all, so
    /// the number of bytes a machine will move without a loop is what a
    /// caller weighing one against another reads. And the ordering is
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
            instructions: Instructions::FOLD_IMMEDIATE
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

/// One method per row of the registry, and the four directives beside them.
///
/// Every method below names one row and writes what WebAssembly has for it,
/// or refuses it in a sentence of its own. There is no method here that takes
/// an opcode tag and no arm that answers for a row it was never shown: the
/// row *is* the method, so the compiler names this machine the moment a row
/// joins the registry, and a family this target spells three of and not the
/// fourth says exactly that.
///
/// The method names are the registry's own spelling with `emit_` in front,
/// which is not snake case and is not meant to be: `macro_rules` joins the
/// two identifiers and re-cases neither, so `emit_Xadd32` reads back as the
/// row `Xadd32` and nothing here has to keep a second spelling of it. The
/// lint is silent because the names come from the trait, which states the
/// same exemption where it declares them.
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
                assembler.write_label(at)?;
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

    /// Marks a landing, which opens a segment of this record's dispatch.
    #[inline]
    fn emit_label(&mut self, step: u32) -> Result<()> {
        self.assemble(|assembler| assembler.write_label(step))
    }

    /// Enters a record the placement put on another machine.
    #[inline]
    fn emit_call_foreign(
        &mut self,
        record: u32,
        machine: ::polytime_core::placement::Placed,
    ) -> Result<()> {
        self.assemble(|assembler| assembler.write_call_foreign(record, machine))
    }

    /// Writes the refusal one guard decided on, at the site it decided it.
    #[inline]
    fn emit_trap(&mut self, kind: u32, pc: u32) -> Result<()> {
        self.assemble(|assembler| assembler.write_trap(kind, pc))
    }

    /// Written as nothing at all, which is what the row asks for.
    #[inline]
    fn emit_Nop(&mut self) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn emit_Ret(&mut self) -> Result<()> {
        self.assemble(|assembler| assembler.write_return())
    }

    /// Enters the record the row's one operand names.
    ///
    /// The operand is read as a record ordinal and not as a step of this
    /// body, because a call is the one transfer that leaves the record: the
    /// module's function at that index is the callee, and the table the
    /// module lays out fills slot `n` with record `n`.
    #[inline]
    fn emit_Call(&mut self, target: u32) -> Result<()> {
        self.assemble(|assembler| assembler.write_call(target))
    }

    /// Refused, because a call here places no argument.
    ///
    /// A PolyASM call passes its arguments in the register file, and the file
    /// is module globals that no call disturbs, so a callee reads its
    /// arguments where the caller left them and a `Call` carries no operand
    /// at all. This row names an argument register beside the record, which
    /// says the caller wants that register *moved* into the callee's first
    /// argument, and dropping the move enters the callee with whatever its
    /// argument register last held.
    #[inline]
    fn emit_Call1(&mut self, _first: u8, _target: u32) -> Result<()> {
        bail!(
            Unsupported,
            "Call1 places one argument register, and this machine passes \
             arguments in the globals a call leaves standing; a record \
             entered without the move reads whatever its first argument \
             register last held"
        )
    }

    /// Refused, for the reason [`Emitter::emit_Call1`] states.
    #[inline]
    fn emit_Call2(
        &mut self,
        _first: u8,
        _second: u8,
        _target: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Call2 places two argument registers, and this machine passes \
             arguments in the globals a call leaves standing"
        )
    }

    /// Refused, for the reason [`Emitter::emit_Call1`] states.
    #[inline]
    fn emit_Call3(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
        _target: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Call3 places three argument registers, and this machine passes \
             arguments in the globals a call leaves standing"
        )
    }

    /// Refused, for the reason [`Emitter::emit_Call1`] states.
    #[inline]
    fn emit_Call4(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
        _fourth: u8,
        _target: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Call4 places four argument registers, and this machine passes \
             arguments in the globals a call leaves standing"
        )
    }

    #[inline]
    fn emit_CallIndirect(&mut self, first: u8) -> Result<()> {
        self.assemble(|assembler| assembler.write_call_indirect(first))
    }

    #[inline]
    fn emit_Jump(&mut self, target: u32) -> Result<()> {
        self.assemble(|assembler| assembler.write_jump(target))
    }

    /// Refused, because WebAssembly's branches only leave the block they
    /// stand in.
    ///
    /// Every transfer here is a segment number written into a local and a
    /// branch out of the dispatch, and the segment is a constant this machine
    /// patches once the record is whole. A register holds a value the guest
    /// computed, and there is no arrangement of blocks that turns an
    /// arbitrary value into a landing.
    #[inline]
    fn emit_XJump(&mut self, _first: u8) -> Result<()> {
        bail!(
            Unsupported,
            "XJump transfers to whatever a register holds, and WebAssembly's \
             branches only leave the block they stand in"
        )
    }

    #[inline]
    fn emit_BrIf(&mut self, first: u8, target: u32) -> Result<()> {
        self.directs_branch_zero(Opcode::BrIf, first, target)
    }

    #[inline]
    fn emit_BrIfNot(&mut self, first: u8, target: u32) -> Result<()> {
        self.directs_branch_zero(Opcode::BrIfNot, first, target)
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_pair(Opcode::BrIfXeq32, first, second, target)
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_pair(Opcode::BrIfXneq32, first, second, target)
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_pair(Opcode::BrIfXslt32, first, second, target)
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_pair(Opcode::BrIfXslteq32, first, second, target)
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_pair(Opcode::BrIfXult32, first, second, target)
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_pair(Opcode::BrIfXulteq32, first, second, target)
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_pair(Opcode::BrIfXeq64, first, second, target)
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_pair(Opcode::BrIfXneq64, first, second, target)
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_pair(Opcode::BrIfXslt64, first, second, target)
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_pair(Opcode::BrIfXslteq64, first, second, target)
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_pair(Opcode::BrIfXult64, first, second, target)
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        first: u8,
        second: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_pair(Opcode::BrIfXulteq64, first, second, target)
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(Opcode::BrIfXeq32I8, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(Opcode::BrIfXeq32I32, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(Opcode::BrIfXneq32I8, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXneq32I32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(Opcode::BrIfXslt32I8, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXslt32I32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(Opcode::BrIfXsgt32I8, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXsgt32I32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(
            Opcode::BrIfXslteq32I8,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXslteq32I32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(
            Opcode::BrIfXsgteq32I8,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXsgteq32I32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(Opcode::BrIfXult32U8, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXult32U32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(
            Opcode::BrIfXulteq32U8,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXulteq32U32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(Opcode::BrIfXugt32U8, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXugt32U32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(
            Opcode::BrIfXugteq32U8,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXugteq32U32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(Opcode::BrIfXeq64I8, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(Opcode::BrIfXeq64I32, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(Opcode::BrIfXneq64I8, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXneq64I32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(Opcode::BrIfXslt64I8, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXslt64I32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(Opcode::BrIfXsgt64I8, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXsgt64I32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(
            Opcode::BrIfXslteq64I8,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXslteq64I32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(
            Opcode::BrIfXsgteq64I8,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXsgteq64I32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(Opcode::BrIfXult64U8, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXult64U32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(
            Opcode::BrIfXulteq64U8,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXulteq64U32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(Opcode::BrIfXugt64U8, first, immediate, target)
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXugt64U32,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        first: u8,
        immediate: u8,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_byte(
            Opcode::BrIfXugteq64U8,
            first,
            immediate,
            target,
        )
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        first: u8,
        immediate: u32,
        target: u32,
    ) -> Result<()> {
        self.directs_branch_word(
            Opcode::BrIfXugteq64U32,
            first,
            immediate,
            target,
        )
    }

    /// Refused, because every transfer here is a constant this machine
    /// patches.
    ///
    /// A transfer is written as a segment number placed into the dispatch
    /// local and a branch out of the enclosing blocks, and the number is
    /// known only once the record is whole. That is one landing per transfer.
    /// This row reaches one of a table of landings by a value the guest
    /// computed, which is the same thing `XJump` asks for with the table
    /// written out: `br_table` selects a *depth* to leave, and the depths a
    /// record's segments sit at are not the ordinals the arms name.
    #[inline]
    fn emit_BrTable32(&mut self, _first: u8, _arms: &[u32]) -> Result<()> {
        bail!(
            Unsupported,
            "BrTable32 reaches one of many landings by a value, and every \
             transfer this machine writes is a segment number it patches \
             once the record is whole"
        )
    }

    /// Reaches the host operation the row's own byte names.
    #[inline]
    fn emit_CallIndirectHost(&mut self, ordinal: u8) -> Result<()> {
        self.assemble(|assembler| assembler.write_host_call(u32::from(ordinal)))
    }

    /// Writes the refusal the guest itself spelled, at the site it spelled
    /// it.
    ///
    /// The site is the row's own operand. `unreachable` alone refuses without
    /// saying where, and what this machine shows the guest is the step the
    /// guest's own image refused at, which the row carries and this machine
    /// therefore never has to remember.
    #[inline]
    fn emit_Trap(&mut self, site: u32) -> Result<()> {
        self.assemble(|assembler| assembler.write_trap(REFUSED_KIND, site))
    }

    #[inline]
    fn emit_XmovFp(&mut self, first: u8) -> Result<()> {
        self.assemble(|assembler| assembler.write_frame_pointer(first))
    }

    /// Refused, because no register of this module holds a return address.
    ///
    /// A record is a WebAssembly function and the engine owns the frame it
    /// returns through; there is no instruction that reads where a call will
    /// come back to and no global that holds one. A machine answering this
    /// with any register at all would be handing the guest a number it then
    /// computes with.
    #[inline]
    fn emit_XmovLr(&mut self, _first: u8) -> Result<()> {
        bail!(
            Unsupported,
            "XmovLr reads the address a call returns to, and the engine owns \
             the frame a record returns through: no global of this module \
             names one"
        )
    }

    /// Refused, because no register of this module names an image address.
    ///
    /// The row places what a relocation resolved, which is an address of the
    /// linked PolyASM image. A record here is reached by table index and the
    /// guest's memory is this module's own linear memory, so there is an
    /// `i64.const` to write and no number to write in it.
    #[inline]
    fn emit_Xpcadd(&mut self, _first: u8, _target: u32) -> Result<()> {
        bail!(
            Unsupported,
            "Xpcadd places the address a relocation resolved in the linked \
             image, and no register of this module names one: a record is \
             reached by table index and memory is this module's own"
        )
    }

    /// Reserves the frame extent the row names, which is nothing.
    #[inline]
    fn emit_PushFrame(&mut self) -> Result<()> {
        self.directs_frame_open(RESERVES_NOTHING, SAVES_NOTHING)
    }

    /// Releases the frame extent the row names, which is nothing.
    #[inline]
    fn emit_PopFrame(&mut self) -> Result<()> {
        self.directs_frame_close(RESERVES_NOTHING, SAVES_NOTHING)
    }

    /// Reserves the extent, and preserves nothing whatever the word promised.
    ///
    /// A guest register here is a module global, and a call disturbs none of
    /// them: the bank a body promised to hold is held by the target and not
    /// by any store this machine writes.
    #[inline]
    fn emit_PushFrameSave(&mut self, extent: u32, preserved: u32) -> Result<()> {
        self.directs_frame_open(extent, preserved)
    }

    /// Releases the extent, and restores nothing, for the reason above.
    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        extent: u32,
        preserved: u32,
    ) -> Result<()> {
        self.directs_frame_close(extent, preserved)
    }

    #[inline]
    fn emit_StackAlloc32(&mut self, word: u32) -> Result<()> {
        self.directs_frame_open(word, SAVES_NOTHING)
    }

    #[inline]
    fn emit_StackFree32(&mut self, word: u32) -> Result<()> {
        self.directs_frame_close(word, SAVES_NOTHING)
    }

    /// Places the value the opcode itself names, which is nothing.
    #[inline]
    fn emit_Xzero(&mut self, first: u8) -> Result<()> {
        self.directs_named_constant(Opcode::Xzero, first)
    }

    /// Places the value the opcode itself names, which is one.
    #[inline]
    fn emit_Xone(&mut self, first: u8) -> Result<()> {
        self.directs_named_constant(Opcode::Xone, first)
    }

    #[inline]
    fn emit_Xconst8(&mut self, first: u8, immediate: i8) -> Result<()> {
        self.directs_constant(
            Opcode::Xconst8,
            first,
            placed_bits(i64::from(immediate)),
        )
    }

    #[inline]
    fn emit_Xconst16(&mut self, first: u8, immediate: i16) -> Result<()> {
        self.directs_constant(
            Opcode::Xconst16,
            first,
            placed_bits(i64::from(immediate)),
        )
    }

    #[inline]
    fn emit_Xconst32(&mut self, first: u8, immediate: i32) -> Result<()> {
        self.directs_constant(
            Opcode::Xconst32,
            first,
            placed_bits(i64::from(immediate)),
        )
    }

    #[inline]
    fn emit_Xconst64(&mut self, first: u8, immediate: i64) -> Result<()> {
        self.directs_constant(Opcode::Xconst64, first, placed_bits(immediate))
    }

    /// Places a single-precision pattern in the float file.
    ///
    /// The row's schema is a bare word, so the thirty-two bits arrive
    /// unsigned and are written into an `i64` global as they stand; which
    /// file they land in is the registry's answer and not this method's, and
    /// an instruction reads them as a number when one asks.
    #[inline]
    fn emit_FConst32(&mut self, into: u8, value: u32) -> Result<()> {
        self.directs_constant(Opcode::FConst32, into, u128::from(value))
    }

    #[inline]
    fn emit_FConst64(&mut self, first: u8, immediate: i64) -> Result<()> {
        self.directs_constant(Opcode::FConst64, first, placed_bits(immediate))
    }

    #[inline]
    fn emit_Vconst128(&mut self, first: u8, value: u128) -> Result<()> {
        self.directs_constant(Opcode::Vconst128, first, value)
    }

    #[inline]
    fn emit_Xmov(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_move(Opcode::Xmov, first, second)
    }

    #[inline]
    fn emit_Fmov(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_move(Opcode::Fmov, first, second)
    }

    #[inline]
    fn emit_Vmov(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_move(Opcode::Vmov, first, second)
    }

    #[inline]
    fn emit_Xctz32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Xctz32, first, second)
    }

    #[inline]
    fn emit_Xctz64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Xctz64, first, second)
    }

    #[inline]
    fn emit_Xclz32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Xclz32, first, second)
    }

    #[inline]
    fn emit_Xclz64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Xclz64, first, second)
    }

    #[inline]
    fn emit_Xpopcnt32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Xpopcnt32, first, second)
    }

    #[inline]
    fn emit_Xpopcnt64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Xpopcnt64, first, second)
    }

    /// Written as a subtraction from nothing, which is what WebAssembly has.
    #[inline]
    fn emit_Xneg32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Xneg32, first, second)
    }

    /// Written as a subtraction from nothing, which is what WebAssembly has.
    #[inline]
    fn emit_Xneg64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Xneg64, first, second)
    }

    #[inline]
    fn emit_Zext8(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Zext8, first, second)
    }

    #[inline]
    fn emit_Zext16(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Zext16, first, second)
    }

    #[inline]
    fn emit_Zext32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Zext32, first, second)
    }

    #[inline]
    fn emit_Sext8(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Sext8, first, second)
    }

    #[inline]
    fn emit_Sext16(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Sext16, first, second)
    }

    #[inline]
    fn emit_Sext32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Sext32, first, second)
    }

    /// Written as the comparison and the `select` WebAssembly has, because it
    /// has no integer magnitude.
    #[inline]
    fn emit_XAbs32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::XAbs32, first, second)
    }

    /// Written as the comparison and the `select` WebAssembly has, because it
    /// has no integer magnitude.
    #[inline]
    fn emit_XAbs64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::XAbs64, first, second)
    }

    /// Written as an exclusive or against every bit set.
    #[inline]
    fn emit_XBnot32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::XBnot32, first, second)
    }

    /// Written as an exclusive or against every bit set.
    #[inline]
    fn emit_XBnot64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::XBnot64, first, second)
    }

    /// Written as the shifts and masks it is, because WebAssembly has no byte
    /// swap.
    #[inline]
    fn emit_Bswap32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Bswap32, first, second)
    }

    /// Written as the shifts and masks it is, because WebAssembly has no byte
    /// swap.
    #[inline]
    fn emit_Bswap64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Bswap64, first, second)
    }

    /// Refused, because WebAssembly broadcasts no truth value.
    #[inline]
    fn emit_Xbmask32(&mut self, _first: u8, _second: u8) -> Result<()> {
        bail!(
            Unsupported,
            "Xbmask32 answers every bit set where its operand is nonzero, \
             and WebAssembly has no instruction that spreads a truth across \
             a register"
        )
    }

    /// Refused, for the reason [`Emitter::emit_Xbmask32`] states.
    #[inline]
    fn emit_Xbmask64(&mut self, _first: u8, _second: u8) -> Result<()> {
        bail!(
            Unsupported,
            "Xbmask64 answers every bit set where its operand is nonzero, \
             and WebAssembly has no instruction that spreads a truth across \
             a register"
        )
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        first: u8,
        second: u8,
    ) -> Result<()> {
        self.directs_unary(Opcode::BitcastIntFromFloat32, first, second)
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        first: u8,
        second: u8,
    ) -> Result<()> {
        self.directs_unary(Opcode::BitcastIntFromFloat64, first, second)
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        first: u8,
        second: u8,
    ) -> Result<()> {
        self.directs_unary(Opcode::BitcastFloatFromInt32, first, second)
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        first: u8,
        second: u8,
    ) -> Result<()> {
        self.directs_unary(Opcode::BitcastFloatFromInt64, first, second)
    }

    #[inline]
    fn emit_F32FromF64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::F32FromF64, first, second)
    }

    #[inline]
    fn emit_F64FromF32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::F64FromF32, first, second)
    }

    #[inline]
    fn emit_F32FromX32S(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::F32FromX32S, first, second)
    }

    #[inline]
    fn emit_F32FromX32U(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::F32FromX32U, first, second)
    }

    #[inline]
    fn emit_F32FromX64S(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::F32FromX64S, first, second)
    }

    #[inline]
    fn emit_F32FromX64U(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::F32FromX64U, first, second)
    }

    #[inline]
    fn emit_F64FromX32S(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::F64FromX32S, first, second)
    }

    #[inline]
    fn emit_F64FromX32U(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::F64FromX32U, first, second)
    }

    #[inline]
    fn emit_F64FromX64S(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::F64FromX64S, first, second)
    }

    #[inline]
    fn emit_F64FromX64U(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::F64FromX64U, first, second)
    }

    /// Written as the trapping conversion, which is what the row asks for.
    #[inline]
    fn emit_X32FromF32S(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X32FromF32S, first, second)
    }

    #[inline]
    fn emit_X32FromF32U(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X32FromF32U, first, second)
    }

    #[inline]
    fn emit_X32FromF64S(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X32FromF64S, first, second)
    }

    #[inline]
    fn emit_X32FromF64U(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X32FromF64U, first, second)
    }

    #[inline]
    fn emit_X64FromF32S(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X64FromF32S, first, second)
    }

    #[inline]
    fn emit_X64FromF32U(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X64FromF32U, first, second)
    }

    #[inline]
    fn emit_X64FromF64S(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X64FromF64S, first, second)
    }

    #[inline]
    fn emit_X64FromF64U(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X64FromF64U, first, second)
    }

    /// Written as the clamping conversion, which is a prefix and a selector
    /// rather than one byte.
    #[inline]
    fn emit_X32FromF32SSat(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X32FromF32SSat, first, second)
    }

    #[inline]
    fn emit_X32FromF32USat(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X32FromF32USat, first, second)
    }

    #[inline]
    fn emit_X32FromF64SSat(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X32FromF64SSat, first, second)
    }

    #[inline]
    fn emit_X32FromF64USat(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X32FromF64USat, first, second)
    }

    #[inline]
    fn emit_X64FromF32SSat(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X64FromF32SSat, first, second)
    }

    #[inline]
    fn emit_X64FromF32USat(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X64FromF32USat, first, second)
    }

    #[inline]
    fn emit_X64FromF64SSat(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X64FromF64SSat, first, second)
    }

    #[inline]
    fn emit_X64FromF64USat(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::X64FromF64USat, first, second)
    }

    #[inline]
    fn emit_Ftrunc32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Ftrunc32, first, second)
    }

    #[inline]
    fn emit_Ffloor32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Ffloor32, first, second)
    }

    #[inline]
    fn emit_Fceil32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Fceil32, first, second)
    }

    #[inline]
    fn emit_Fnearest32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Fnearest32, first, second)
    }

    #[inline]
    fn emit_Fsqrt32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Fsqrt32, first, second)
    }

    #[inline]
    fn emit_Fneg32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Fneg32, first, second)
    }

    #[inline]
    fn emit_Fabs32(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Fabs32, first, second)
    }

    #[inline]
    fn emit_Ftrunc64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Ftrunc64, first, second)
    }

    #[inline]
    fn emit_Ffloor64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Ffloor64, first, second)
    }

    #[inline]
    fn emit_Fceil64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Fceil64, first, second)
    }

    #[inline]
    fn emit_Fnearest64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Fnearest64, first, second)
    }

    #[inline]
    fn emit_Fsqrt64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Fsqrt64, first, second)
    }

    #[inline]
    fn emit_Fneg64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Fneg64, first, second)
    }

    #[inline]
    fn emit_Fabs64(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::Fabs64, first, second)
    }

    /// Written as `i8x16.splat`, which is the whole of it.
    #[inline]
    fn emit_VectorSplat8X128(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::VectorSplat8X128, first, second)
    }

    /// Written as `i8x16.bitmask`, which answers an integer out of a vector.
    #[inline]
    fn emit_VectorBitmask8X128(&mut self, first: u8, second: u8) -> Result<()> {
        self.directs_unary(Opcode::VectorBitmask8X128, first, second)
    }

    /// Refused, because `simd128` is one width and this target has no second.
    ///
    /// The pair of `simd128` instructions that would spell it is not written:
    /// a machine expanding the wider families would report `vector256` and
    /// then run at half the rate a caller reading that flag had planned for,
    /// and the flag exists so the caller picks the width.
    #[inline]
    fn emit_VectorSplat8X256(&mut self, _first: u8, _second: u8) -> Result<()> {
        bail!(
            Unsupported,
            "VectorSplat8X256 fills a register twice as wide as the one \
             `simd128` has, and this machine expands no wider family into \
             pairs"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorSplat8X256`] states.
    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        _first: u8,
        _second: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorBitmask8X256 reads a mask out of a register twice as wide \
             as the one `simd128` has, and the two masks a pair would answer \
             are not the one the row names"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorSplat8X256`] states.
    #[inline]
    fn emit_VectorSplat8X512(&mut self, _first: u8, _second: u8) -> Result<()> {
        bail!(
            Unsupported,
            "VectorSplat8X512 fills a register four times as wide as the one \
             `simd128` has, and this machine expands no wider family into \
             quadruples"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorSplat8X256`] states.
    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        _first: u8,
        _second: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorBitmask8X512 reads a mask out of a register four times as \
             wide as the one `simd128` has, and the four masks a quadruple \
             would answer are not the one the row names"
        )
    }

    #[inline]
    fn emit_Xadd32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xadd32, first, second, third)
    }

    #[inline]
    fn emit_Xadd64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xadd64, first, second, third)
    }

    #[inline]
    fn emit_Xsub32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xsub32, first, second, third)
    }

    #[inline]
    fn emit_Xsub64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xsub64, first, second, third)
    }

    #[inline]
    fn emit_XMul32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XMul32, first, second, third)
    }

    #[inline]
    fn emit_XMul64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XMul64, first, second, third)
    }

    #[inline]
    fn emit_Xrotl32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xrotl32, first, second, third)
    }

    #[inline]
    fn emit_Xrotl64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xrotl64, first, second, third)
    }

    #[inline]
    fn emit_Xrotr32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xrotr32, first, second, third)
    }

    #[inline]
    fn emit_Xrotr64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xrotr64, first, second, third)
    }

    #[inline]
    fn emit_Xshl32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xshl32, first, second, third)
    }

    #[inline]
    fn emit_Xshr32S(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xshr32S, first, second, third)
    }

    #[inline]
    fn emit_Xshr32U(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xshr32U, first, second, third)
    }

    #[inline]
    fn emit_Xshl64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xshl64, first, second, third)
    }

    #[inline]
    fn emit_Xshr64S(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xshr64S, first, second, third)
    }

    #[inline]
    fn emit_Xshr64U(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xshr64U, first, second, third)
    }

    #[inline]
    fn emit_Xeq32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xeq32, first, second, third)
    }

    #[inline]
    fn emit_Xneq32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xneq32, first, second, third)
    }

    #[inline]
    fn emit_Xslt32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xslt32, first, second, third)
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::Xslteq32, first, second, third)
    }

    #[inline]
    fn emit_Xult32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xult32, first, second, third)
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::Xulteq32, first, second, third)
    }

    #[inline]
    fn emit_Xeq64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xeq64, first, second, third)
    }

    #[inline]
    fn emit_Xneq64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xneq64, first, second, third)
    }

    #[inline]
    fn emit_Xslt64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xslt64, first, second, third)
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::Xslteq64, first, second, third)
    }

    #[inline]
    fn emit_Xult64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xult64, first, second, third)
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::Xulteq64, first, second, third)
    }

    #[inline]
    fn emit_XDiv32S(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XDiv32S, first, second, third)
    }

    #[inline]
    fn emit_XDiv64S(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XDiv64S, first, second, third)
    }

    #[inline]
    fn emit_XDiv32U(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XDiv32U, first, second, third)
    }

    #[inline]
    fn emit_XDiv64U(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XDiv64U, first, second, third)
    }

    #[inline]
    fn emit_XRem32S(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XRem32S, first, second, third)
    }

    #[inline]
    fn emit_XRem64S(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XRem64S, first, second, third)
    }

    #[inline]
    fn emit_XRem32U(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XRem32U, first, second, third)
    }

    #[inline]
    fn emit_XRem64U(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XRem64U, first, second, third)
    }

    #[inline]
    fn emit_XBand32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XBand32, first, second, third)
    }

    #[inline]
    fn emit_XBand64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XBand64, first, second, third)
    }

    #[inline]
    fn emit_XBor32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XBor32, first, second, third)
    }

    #[inline]
    fn emit_XBor64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XBor64, first, second, third)
    }

    #[inline]
    fn emit_XBxor32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XBxor32, first, second, third)
    }

    #[inline]
    fn emit_XBxor64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::XBxor64, first, second, third)
    }

    /// Written as the comparison and the `select` WebAssembly has, because it
    /// spells an extremum for floats and not for whole numbers.
    #[inline]
    fn emit_Xmin32U(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xmin32U, first, second, third)
    }

    #[inline]
    fn emit_Xmin32S(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xmin32S, first, second, third)
    }

    #[inline]
    fn emit_Xmax32U(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xmax32U, first, second, third)
    }

    #[inline]
    fn emit_Xmax32S(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xmax32S, first, second, third)
    }

    #[inline]
    fn emit_Xmin64U(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xmin64U, first, second, third)
    }

    #[inline]
    fn emit_Xmin64S(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xmin64S, first, second, third)
    }

    #[inline]
    fn emit_Xmax64U(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xmax64U, first, second, third)
    }

    #[inline]
    fn emit_Xmax64S(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Xmax64S, first, second, third)
    }

    /// Refused, because WebAssembly's add carries nothing out.
    ///
    /// The row adds and refuses where the sum wrapped, and a wrap is not
    /// something an `i32.add` reports: it would be the comparison this
    /// machine writes for a doubled-width sum, and then a branch to a trap
    /// site the row names nowhere.
    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Xadd32UoverflowTrap refuses where its sum wrapped, and \
             WebAssembly's add reports no carry for a branch to read"
        )
    }

    /// Refused, for the reason [`Emitter::emit_Xadd32UoverflowTrap`] states.
    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Xadd64UoverflowTrap refuses where its sum wrapped, and \
             WebAssembly's add reports no carry for a branch to read"
        )
    }

    /// Refused, because the upper half of a product is two registers here.
    ///
    /// WebAssembly has no high multiply. The four partial products that
    /// spell one are written for `Xwidemul64S`, which names both halves and
    /// so has somewhere to put them; this row names one register and asks for
    /// the upper half alone, and answering it would be writing the whole
    /// widening multiply and throwing the low half away.
    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XMulHi64S answers the upper half of a product, and WebAssembly \
             has no high multiply: `Xwidemul64S` is the row this machine \
             spells the partial products for"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XMulHi64S`] states.
    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XMulHi64U answers the upper half of a product, and WebAssembly \
             has no high multiply: `Xwidemul64U` is the row this machine \
             spells the partial products for"
        )
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::FCopySign32, first, second, third)
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::FCopySign64, first, second, third)
    }

    #[inline]
    fn emit_Fadd32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Fadd32, first, second, third)
    }

    #[inline]
    fn emit_Fsub32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Fsub32, first, second, third)
    }

    #[inline]
    fn emit_Fmul32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Fmul32, first, second, third)
    }

    #[inline]
    fn emit_Fdiv32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Fdiv32, first, second, third)
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::Fmaximum32, first, second, third)
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::Fminimum32, first, second, third)
    }

    #[inline]
    fn emit_Fadd64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Fadd64, first, second, third)
    }

    #[inline]
    fn emit_Fsub64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Fsub64, first, second, third)
    }

    #[inline]
    fn emit_Fmul64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Fmul64, first, second, third)
    }

    #[inline]
    fn emit_Fdiv64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Fdiv64, first, second, third)
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::Fmaximum64, first, second, third)
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::Fminimum64, first, second, third)
    }

    #[inline]
    fn emit_Feq32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Feq32, first, second, third)
    }

    #[inline]
    fn emit_Fneq32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Fneq32, first, second, third)
    }

    #[inline]
    fn emit_Flt32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Flt32, first, second, third)
    }

    #[inline]
    fn emit_Flteq32(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Flteq32, first, second, third)
    }

    #[inline]
    fn emit_Feq64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Feq64, first, second, third)
    }

    #[inline]
    fn emit_Fneq64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Fneq64, first, second, third)
    }

    #[inline]
    fn emit_Flt64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Flt64, first, second, third)
    }

    #[inline]
    fn emit_Flteq64(&mut self, first: u8, second: u8, third: u8) -> Result<()> {
        self.directs_binary(Opcode::Flteq64, first, second, third)
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::VectorCompareEq8X128, first, second, third)
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::VectorCompareSlt8X128, first, second, third)
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(
            Opcode::VectorCompareSlteq8X128,
            first,
            second,
            third,
        )
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::VectorCompareUlt8X128, first, second, third)
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(
            Opcode::VectorCompareUlteq8X128,
            first,
            second,
            third,
        )
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::VectorAndX128, first, second, third)
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::VectorOrX128, first, second, third)
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::VectorXorX128, first, second, third)
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::VectorSwizzle8X128, first, second, third)
    }

    /// Written as `i8x16.shl`, whose count comes out of the integer file.
    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(Opcode::VectorShiftLeft8X128, first, second, third)
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(
            Opcode::VectorShiftRightUnsigned8X128,
            first,
            second,
            third,
        )
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.directs_binary(
            Opcode::VectorShiftRightSigned8X128,
            first,
            second,
            third,
        )
    }

    /// Refused, because `simd128` is one width and this target has no second.
    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorCompareEq8X256 compares registers twice as wide as the \
             one `simd128` has, and this machine expands no wider family \
             into pairs"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorCompareEq8X256`] states.
    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorAndX256 names registers twice as wide as the one \
             `simd128` has, and this machine expands no wider family into \
             pairs"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorCompareEq8X256`] states.
    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorOrX256 names registers twice as wide as the one `simd128` \
             has, and this machine expands no wider family into pairs"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorCompareEq8X256`] states.
    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorSwizzle8X256 permutes across a register twice as wide as \
             the one `simd128` has, and a pair of swizzles reaches neither \
             half from the other"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorCompareEq8X256`] states.
    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorShiftLeft8X256 shifts a register twice as wide as the one \
             `simd128` has, and this machine expands no wider family into \
             pairs"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorCompareEq8X256`] states.
    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorShiftRightUnsigned8X256 shifts a register twice as wide \
             as the one `simd128` has, and this machine expands no wider \
             family into pairs"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorCompareEq8X256`] states.
    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorShiftRightSigned8X256 shifts a register twice as wide as \
             the one `simd128` has, and this machine expands no wider family \
             into pairs"
        )
    }

    /// Refused, because `simd128` is one width and this target has no fourth.
    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorCompareEq8X512 compares registers four times as wide as \
             the one `simd128` has, and this machine expands no wider family \
             into quadruples"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorCompareEq8X512`] states.
    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorAndX512 names registers four times as wide as the one \
             `simd128` has, and this machine expands no wider family into \
             quadruples"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorCompareEq8X512`] states.
    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorOrX512 names registers four times as wide as the one \
             `simd128` has, and this machine expands no wider family into \
             quadruples"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorCompareEq8X512`] states.
    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorSwizzle8X512 permutes across a register four times as \
             wide as the one `simd128` has, and a quadruple of swizzles \
             reaches no quarter from another"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorCompareEq8X512`] states.
    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorShiftLeft8X512 shifts a register four times as wide as \
             the one `simd128` has, and this machine expands no wider family \
             into quadruples"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorCompareEq8X512`] states.
    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorShiftRightUnsigned8X512 shifts a register four times as \
             wide as the one `simd128` has, and this machine expands no \
             wider family into quadruples"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorCompareEq8X512`] states.
    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorShiftRightSigned8X512 shifts a register four times as \
             wide as the one `simd128` has, and this machine expands no \
             wider family into quadruples"
        )
    }

    /// Written as `memory.copy`, which is one instruction.
    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_memory_copy(first, second, third)
        })
    }

    /// Written as `memory.copy`, which promises more than a copy asks for.
    ///
    /// The instruction is defined to act as though the source were read whole
    /// before the destination is written, which is exactly what a move
    /// promises, so the two rows reach the same instruction and the promise
    /// the registry separates them by costs this target nothing. A machine
    /// whose copy walked forwards would have to tell them apart.
    #[inline]
    fn emit_MemoryMove(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_memory_copy(first, second, third)
        })
    }

    /// Written as `memory.fill`, which is one instruction.
    ///
    /// The byte crosses as an `i32` where the two addresses are the module's
    /// own width, because that is what the instruction takes. Which of the
    /// three operands is the byte is the row's schema, and reading the slot
    /// number instead would push a pointer where the byte belongs.
    #[inline]
    fn emit_MemorySet(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
    ) -> Result<()> {
        self.assemble(|assembler| {
            assembler.write_memory_set(first, second, third)
        })
    }

    /// Refused, because WebAssembly compares no run of memory.
    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
        _fourth: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "WebAssembly copies and fills memory in one instruction and \
             compares it in none"
        )
    }

    /// Written as a multiply and the add that accumulates it.
    #[inline]
    fn emit_Xmadd32(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        fourth: u8,
    ) -> Result<()> {
        self.directs_multiply_add(Opcode::Xmadd32, first, second, third, fourth)
    }

    /// Written as a multiply and the add that accumulates it.
    #[inline]
    fn emit_Xmadd64(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        fourth: u8,
    ) -> Result<()> {
        self.directs_multiply_add(Opcode::Xmadd64, first, second, third, fourth)
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        fourth: u8,
    ) -> Result<()> {
        self.directs_select(Opcode::XSelect32, first, second, third, fourth)
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        fourth: u8,
    ) -> Result<()> {
        self.directs_select(Opcode::XSelect64, first, second, third, fourth)
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        fourth: u8,
    ) -> Result<()> {
        self.directs_select(Opcode::FSelect32, first, second, third, fourth)
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        fourth: u8,
    ) -> Result<()> {
        self.directs_select(Opcode::FSelect64, first, second, third, fourth)
    }

    /// Written as the four partial products of the operands' halves.
    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        fourth: u8,
    ) -> Result<()> {
        self.directs_multiply_wide(
            Opcode::Xwidemul64S,
            first,
            second,
            third,
            fourth,
        )
    }

    /// Written as the four partial products of the operands' halves.
    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        fourth: u8,
    ) -> Result<()> {
        self.directs_multiply_wide(
            Opcode::Xwidemul64U,
            first,
            second,
            third,
            fourth,
        )
    }

    /// Written as the sum and the carry derived from it.
    #[inline]
    fn emit_Xadd128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        fourth: u8,
        fifth: u8,
        sixth: u8,
    ) -> Result<()> {
        self.directs_add_wide(
            Opcode::Xadd128,
            first,
            second,
            third,
            fourth,
            fifth,
            sixth,
        )
    }

    /// Written as the difference and the borrow derived from it.
    #[inline]
    fn emit_Xsub128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        fourth: u8,
        fifth: u8,
        sixth: u8,
    ) -> Result<()> {
        self.directs_add_wide(
            Opcode::Xsub128,
            first,
            second,
            third,
            fourth,
            fifth,
            sixth,
        )
    }

    /// Written as `i8x16.shuffle` and the sixteen lanes it carries.
    #[inline]
    fn emit_VShuffle(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        mask: u128,
    ) -> Result<()> {
        self.directs_shuffle(Opcode::VShuffle, first, second, third, mask)
    }

    /// Written as `i8x16.shuffle` and the sixteen lanes it carries.
    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        mask: u128,
    ) -> Result<()> {
        self.directs_shuffle(
            Opcode::VectorShuffle8X128,
            first,
            second,
            third,
            mask,
        )
    }

    /// Refused, because the lanes its constant names are not the lanes it
    /// would permute.
    ///
    /// An index in the constant is a byte of the two sources laid end to end,
    /// so its meaning moves with their width: index twenty is the first
    /// source's byte twenty across two thirty-two-byte registers and the
    /// second source's byte four across two sixteen-byte ones. A machine
    /// that read the schema alone would write `i8x16.shuffle` here, and the
    /// module would validate and store the lanes the guest never named.
    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
        _mask: u128,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorShuffle8X256 permutes registers twice as wide as the one \
             `simd128` has, and the sixteen lanes its constant names are not \
             the lanes it would permute"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorShuffle8X256`] states.
    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        _first: u8,
        _second: u8,
        _third: u8,
        _mask: u128,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorShuffle8X512 permutes registers four times as wide as the \
             one `simd128` has, and the sixteen lanes its constant names are \
             not the lanes it would permute"
        )
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        first: u8,
        second: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_binary_byte(Opcode::Xadd32U8, first, second, immediate)
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        first: u8,
        second: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_binary_byte(Opcode::Xadd64U8, first, second, immediate)
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        first: u8,
        second: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_binary_byte(Opcode::Xsub32U8, first, second, immediate)
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        first: u8,
        second: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_binary_byte(Opcode::Xsub64U8, first, second, immediate)
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        first: u8,
        second: u8,
        immediate: i8,
    ) -> Result<()> {
        self.directs_binary_signed_byte(
            Opcode::Xmul32S8,
            first,
            second,
            immediate,
        )
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        first: u8,
        second: u8,
        immediate: i8,
    ) -> Result<()> {
        self.directs_binary_signed_byte(
            Opcode::Xmul64S8,
            first,
            second,
            immediate,
        )
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        first: u8,
        second: u8,
        immediate: i8,
    ) -> Result<()> {
        self.directs_binary_signed_byte(
            Opcode::Xband32S8,
            first,
            second,
            immediate,
        )
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        first: u8,
        second: u8,
        immediate: i8,
    ) -> Result<()> {
        self.directs_binary_signed_byte(
            Opcode::Xband64S8,
            first,
            second,
            immediate,
        )
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        first: u8,
        second: u8,
        immediate: i8,
    ) -> Result<()> {
        self.directs_binary_signed_byte(
            Opcode::Xbor32S8,
            first,
            second,
            immediate,
        )
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        first: u8,
        second: u8,
        immediate: i8,
    ) -> Result<()> {
        self.directs_binary_signed_byte(
            Opcode::Xbor64S8,
            first,
            second,
            immediate,
        )
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        first: u8,
        second: u8,
        immediate: i8,
    ) -> Result<()> {
        self.directs_binary_signed_byte(
            Opcode::Xbxor32S8,
            first,
            second,
            immediate,
        )
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        first: u8,
        second: u8,
        immediate: i8,
    ) -> Result<()> {
        self.directs_binary_signed_byte(
            Opcode::Xbxor64S8,
            first,
            second,
            immediate,
        )
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        first: u8,
        second: u8,
        immediate: u32,
    ) -> Result<()> {
        self.directs_binary_word(Opcode::Xadd32U32, first, second, immediate)
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        first: u8,
        second: u8,
        immediate: u32,
    ) -> Result<()> {
        self.directs_binary_word(Opcode::Xadd64U32, first, second, immediate)
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        first: u8,
        second: u8,
        immediate: u32,
    ) -> Result<()> {
        self.directs_binary_word(Opcode::Xsub32U32, first, second, immediate)
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        first: u8,
        second: u8,
        immediate: u32,
    ) -> Result<()> {
        self.directs_binary_word(Opcode::Xsub64U32, first, second, immediate)
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        first: u8,
        second: u8,
        immediate: u32,
    ) -> Result<()> {
        self.directs_binary_word(Opcode::Xmul32S32, first, second, immediate)
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        first: u8,
        second: u8,
        immediate: u32,
    ) -> Result<()> {
        self.directs_binary_word(Opcode::Xmul64S32, first, second, immediate)
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        first: u8,
        second: u8,
        immediate: u32,
    ) -> Result<()> {
        self.directs_binary_word(Opcode::Xband32S32, first, second, immediate)
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        first: u8,
        second: u8,
        immediate: u32,
    ) -> Result<()> {
        self.directs_binary_word(Opcode::Xband64S32, first, second, immediate)
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        first: u8,
        second: u8,
        immediate: u32,
    ) -> Result<()> {
        self.directs_binary_word(Opcode::Xbor32S32, first, second, immediate)
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        first: u8,
        second: u8,
        immediate: u32,
    ) -> Result<()> {
        self.directs_binary_word(Opcode::Xbor64S32, first, second, immediate)
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        first: u8,
        second: u8,
        immediate: u32,
    ) -> Result<()> {
        self.directs_binary_word(Opcode::Xbxor32S32, first, second, immediate)
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        first: u8,
        second: u8,
        immediate: u32,
    ) -> Result<()> {
        self.directs_binary_word(Opcode::Xbxor64S32, first, second, immediate)
    }

    #[inline]
    fn emit_Xshl32U6(&mut self, first: u8, second: u8, by: u8) -> Result<()> {
        self.directs_shift(Opcode::Xshl32U6, first, second, by)
    }

    #[inline]
    fn emit_Xshr32SU6(&mut self, first: u8, second: u8, by: u8) -> Result<()> {
        self.directs_shift(Opcode::Xshr32SU6, first, second, by)
    }

    #[inline]
    fn emit_Xshr32UU6(&mut self, first: u8, second: u8, by: u8) -> Result<()> {
        self.directs_shift(Opcode::Xshr32UU6, first, second, by)
    }

    #[inline]
    fn emit_Xshl64U6(&mut self, first: u8, second: u8, by: u8) -> Result<()> {
        self.directs_shift(Opcode::Xshl64U6, first, second, by)
    }

    #[inline]
    fn emit_Xshr64SU6(&mut self, first: u8, second: u8, by: u8) -> Result<()> {
        self.directs_shift(Opcode::Xshr64SU6, first, second, by)
    }

    #[inline]
    fn emit_Xshr64UU6(&mut self, first: u8, second: u8, by: u8) -> Result<()> {
        self.directs_shift(Opcode::Xshr64UU6, first, second, by)
    }

    /// Written as `i8x16.extract_lane_s` or its unsigned twin, whichever the
    /// registry declares the lane crosses with.
    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        first: u8,
        second: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_extract_lane(
            Opcode::XExtractV8x16,
            first,
            second,
            immediate,
        )
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        first: u8,
        second: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_extract_lane(
            Opcode::XExtractV16x8,
            first,
            second,
            immediate,
        )
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        first: u8,
        second: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_extract_lane(
            Opcode::XExtractV32x4,
            first,
            second,
            immediate,
        )
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        first: u8,
        second: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_extract_lane(
            Opcode::XExtractV64x2,
            first,
            second,
            immediate,
        )
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        first: u8,
        second: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_extract_lane(
            Opcode::FExtractV32x4,
            first,
            second,
            immediate,
        )
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        first: u8,
        second: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_extract_lane(
            Opcode::FExtractV64x2,
            first,
            second,
            immediate,
        )
    }

    /// Written as `i8x16.replace_lane`, whose scalar comes out of the file
    /// the row's third slot names.
    #[inline]
    fn emit_VInsertX8(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_insert_lane(
            Opcode::VInsertX8,
            first,
            second,
            third,
            immediate,
        )
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_insert_lane(
            Opcode::VInsertX16,
            first,
            second,
            third,
            immediate,
        )
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_insert_lane(
            Opcode::VInsertX32,
            first,
            second,
            third,
            immediate,
        )
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_insert_lane(
            Opcode::VInsertX64,
            first,
            second,
            third,
            immediate,
        )
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_insert_lane(
            Opcode::VInsertF32,
            first,
            second,
            third,
            immediate,
        )
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        first: u8,
        second: u8,
        third: u8,
        immediate: u8,
    ) -> Result<()> {
        self.directs_insert_lane(
            Opcode::VInsertF64,
            first,
            second,
            third,
            immediate,
        )
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad8U32O32, value, base, displacement)
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad8S32O32, value, base, displacement)
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad16LeU32O32, value, base, displacement)
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad16LeS32O32, value, base, displacement)
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad32LeO32, value, base, displacement)
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad64LeO32, value, base, displacement)
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad32LeS64O32, value, base, displacement)
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::XStore8O32, value, base, displacement)
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::XStore16LeO32, value, base, displacement)
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::XStore32LeO32, value, base, displacement)
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::XStore64LeO32, value, base, displacement)
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad8U32Z, value, base, displacement)
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad8S32Z, value, base, displacement)
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad16LeU32Z, value, base, displacement)
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad16LeS32Z, value, base, displacement)
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad32LeZ, value, base, displacement)
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad64LeZ, value, base, displacement)
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::XLoad32LeS64Z, value, base, displacement)
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::XStore8Z, value, base, displacement)
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::XStore16LeZ, value, base, displacement)
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::XStore32LeZ, value, base, displacement)
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::XStore64LeZ, value, base, displacement)
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::Fload32LeO32, value, base, displacement)
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::Fload64LeO32, value, base, displacement)
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::Fstore32LeO32, value, base, displacement)
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::Fstore64LeO32, value, base, displacement)
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::Fload32LeZ, value, base, displacement)
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::Fload64LeZ, value, base, displacement)
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::Fstore32LeZ, value, base, displacement)
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::Fstore64LeZ, value, base, displacement)
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::VLoad128O32, value, base, displacement)
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::Vstore128LeO32, value, base, displacement)
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::VLoad128Z, value, base, displacement)
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::Vstore128LeZ, value, base, displacement)
    }

    /// Written as `v128.load8x8_s`, which reads eight bytes and defines
    /// sixteen.
    ///
    /// The alignment carried is the bytes the address covers and never the
    /// register that is filled: a widening load reads eight bytes, and an
    /// alignment claiming sixteen would promise the engine an address the
    /// guest never had to align.
    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::VLoad8x8SZ, value, base, displacement)
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::VLoad8x8UZ, value, base, displacement)
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::VLoad16x4LeSZ, value, base, displacement)
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::VLoad16x4LeUZ, value, base, displacement)
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::VLoad32x2LeSZ, value, base, displacement)
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::VLoad32x2LeUZ, value, base, displacement)
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_load(Opcode::VectorLoadX128, value, base, displacement)
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        value: u8,
        base: u8,
        displacement: i32,
    ) -> Result<()> {
        self.directs_store(Opcode::VectorStoreX128, value, base, displacement)
    }

    /// Refused, because a register twice as wide is not a pair of these.
    ///
    /// A `v128.load` moves sixteen bytes into the one register width this
    /// target has. The row names thirty-two, and a machine that wrote one
    /// `v128.load` for it would answer a module a validator accepts and an
    /// engine runs, with the bytes past the first sixteen simply never moved.
    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorLoadX256 fills a register twice as wide as the one \
             `simd128` has, and `v128.load` moves sixteen bytes"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorLoadX256`] states.
    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorStoreX256 empties a register twice as wide as the one \
             `simd128` has, and `v128.store` moves sixteen bytes"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorLoadX256`] states.
    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorLoadX512 fills a register four times as wide as the one \
             `simd128` has, and `v128.load` moves sixteen bytes"
        )
    }

    /// Refused, for the reason [`Emitter::emit_VectorLoadX256`] states.
    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VectorStoreX512 empties a register four times as wide as the \
             one `simd128` has, and `v128.store` moves sixteen bytes"
        )
    }

    /// Refused, because every WebAssembly access reads the other byte order.
    ///
    /// PolyASM fixes no byte order and spells every big-endian access
    /// explicitly; WebAssembly's loads and stores are little-endian and it has
    /// no instruction that reverses bytes. The row is therefore the
    /// little-endian access of the same width and a `Bswap`, which are two
    /// rows of the registry this machine writes, and fusing them here would
    /// be this machine deciding on the caller's behalf that a load and a
    /// reversal belong in one step.
    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad16BeU32O32 reads two bytes in the order WebAssembly does \
             not: it is the little-endian load and a byte reversal, and this \
             machine writes each of those rows and not their fusion"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad16BeU32O32`] states.
    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad16BeS32O32 reads two bytes in the order WebAssembly does \
             not: it is the little-endian load and a byte reversal"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad16BeU32O32`] states.
    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad32BeO32 reads four bytes in the order WebAssembly does \
             not: it is the little-endian load and a byte reversal"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad16BeU32O32`] states.
    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad32BeS64O32 reads four bytes in the order WebAssembly does \
             not: it is the little-endian load and a byte reversal"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad16BeU32O32`] states.
    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad64BeO32 reads eight bytes in the order WebAssembly does \
             not: it is the little-endian load and a byte reversal"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad16BeU32O32`] states.
    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore16BeO32 writes two bytes in the order WebAssembly does \
             not: it is a byte reversal and the little-endian store"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad16BeU32O32`] states.
    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore32BeO32 writes four bytes in the order WebAssembly does \
             not: it is a byte reversal and the little-endian store"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad16BeU32O32`] states.
    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore64BeO32 writes eight bytes in the order WebAssembly does \
             not: it is a byte reversal and the little-endian store"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad16BeU32O32`] states.
    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Fload32BeO32 reads four bytes in the order WebAssembly does \
             not: it is the little-endian load and a byte reversal"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad16BeU32O32`] states.
    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Fload64BeO32 reads eight bytes in the order WebAssembly does \
             not: it is the little-endian load and a byte reversal"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad16BeU32O32`] states.
    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Fstore32BeO32 writes four bytes in the order WebAssembly does \
             not: it is a byte reversal and the little-endian store"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad16BeU32O32`] states.
    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Fstore64BeO32 writes eight bytes in the order WebAssembly does \
             not: it is a byte reversal and the little-endian store"
        )
    }

    /// Refused, because every access this machine writes is the narrow
    /// address family.
    ///
    /// The row forms its address out of an eight-byte base. Every access
    /// written here is read at [`crate::ADDRESS_BITS`]'s own family, which is
    /// the four-byte one, so a machine that wrote this row would be pushing
    /// an address of one width where the module's memory index takes another
    /// and letting the validator find it.
    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad8U32O64 addresses memory eight bytes wide, and every \
             access this machine writes is the four-byte address family"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32O64`] states.
    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad8S32O64 addresses memory eight bytes wide, and every \
             access this machine writes is the four-byte address family"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32O64`] states.
    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad16LeU32O64 addresses memory eight bytes wide, and every \
             access this machine writes is the four-byte address family"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32O64`] states.
    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad16LeS32O64 addresses memory eight bytes wide, and every \
             access this machine writes is the four-byte address family"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32O64`] states.
    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad32LeO64 addresses memory eight bytes wide, and every \
             access this machine writes is the four-byte address family"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32O64`] states.
    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad32LeS64O64 addresses memory eight bytes wide, and every \
             access this machine writes is the four-byte address family"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32O64`] states.
    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad64LeO64 addresses memory eight bytes wide, and every \
             access this machine writes is the four-byte address family"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32O64`] states.
    #[inline]
    fn emit_XStore8O64(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore8O64 addresses memory eight bytes wide, and every access \
             this machine writes is the four-byte address family"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32O64`] states.
    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore16LeO64 addresses memory eight bytes wide, and every \
             access this machine writes is the four-byte address family"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32O64`] states.
    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore32LeO64 addresses memory eight bytes wide, and every \
             access this machine writes is the four-byte address family"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32O64`] states.
    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        _value: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore64LeO64 addresses memory eight bytes wide, and every \
             access this machine writes is the four-byte address family"
        )
    }

    /// Refused, because the bound the row carries is not the bound this
    /// module has.
    ///
    /// A guarded access names a memory base, an object bound and an index,
    /// and it is defined to check the index against that bound before it
    /// touches anything. WebAssembly bounds-checks every access itself, which
    /// is why [`Environment::capabilities`] here requires no `bounds` plugin,
    /// but the engine's bound is the whole of linear memory and the guest's
    /// is the object it named. A machine that dropped the guest's would write
    /// a module that validates, an engine that runs it, and an access that
    /// reads past the object and stays inside the memory: a wrong answer
    /// nothing reports. Spelling the check instead is a comparison and a
    /// branch to a refusal site, and the row names no site.
    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad8U32G32 checks its index against a bound the guest carries, \
             and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad8S32G32 checks its index against a bound the guest carries, \
             and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad16LeU32G32 checks its index against a bound the guest \
             carries, and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad16LeS32G32 checks its index against a bound the guest \
             carries, and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad32LeG32 checks its index against a bound the guest carries, \
             and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad64LeG32 checks its index against a bound the guest carries, \
             and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad32LeS64G32 checks its index against a bound the guest \
             carries, and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_XStore8G32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore8G32 checks its index against a bound the guest carries, \
             and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore16LeG32 checks its index against a bound the guest \
             carries, and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore32LeG32 checks its index against a bound the guest \
             carries, and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore64LeG32 checks its index against a bound the guest \
             carries, and the only bound this module has is the engine's own"
        )
    }

    /// Refused, because the refusal it takes on a failed check is a site the
    /// row names nowhere.
    ///
    /// The `Bne` family branches where the bound is not met rather than
    /// refusing, which is the guarded check with a landing attached. This
    /// machine has neither the check ([`Emitter::emit_XLoad8U32G32`] states
    /// why) nor a landing the row carries.
    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad8U32G32Bne checks its index against a bound the guest \
             carries and transfers where the check fails, and this module \
             has neither that bound nor a landing the row names"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32Bne`] states.
    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad8S32G32Bne checks its index against a bound the guest \
             carries and transfers where the check fails"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32Bne`] states.
    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad16LeU32G32Bne checks its index against a bound the guest \
             carries and transfers where the check fails"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32Bne`] states.
    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad16LeS32G32Bne checks its index against a bound the guest \
             carries and transfers where the check fails"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32Bne`] states.
    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad32LeG32Bne checks its index against a bound the guest \
             carries and transfers where the check fails"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32Bne`] states.
    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad32LeS64G32Bne checks its index against a bound the guest \
             carries and transfers where the check fails"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32Bne`] states.
    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad64LeG32Bne checks its index against a bound the guest \
             carries and transfers where the check fails"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32Bne`] states.
    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore8G32Bne checks its index against a bound the guest \
             carries and transfers where the check fails"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32Bne`] states.
    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore16LeG32Bne checks its index against a bound the guest \
             carries and transfers where the check fails"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32Bne`] states.
    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore32LeG32Bne checks its index against a bound the guest \
             carries and transfers where the check fails"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32Bne`] states.
    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore64LeG32Bne checks its index against a bound the guest \
             carries and transfers where the check fails"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "VLoad128G32 checks its index against a bound the guest carries, \
             and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Vstore128LeG32 checks its index against a bound the guest \
             carries, and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Fload32LeG32 checks its index against a bound the guest carries, \
             and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Fload64LeG32 checks its index against a bound the guest carries, \
             and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Fstore32LeG32 checks its index against a bound the guest \
             carries, and the only bound this module has is the engine's own"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G32`] states.
    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "Fstore64LeG32 checks its index against a bound the guest \
             carries, and the only bound this module has is the engine's own"
        )
    }

    /// Refused twice over: the bound is not this module's, and the address is
    /// eight bytes wide where every access here is four.
    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad8U32G64 checks its index against a bound the guest carries \
             and addresses memory eight bytes wide, and this module has \
             neither"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G64`] states.
    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad8S32G64 checks its index against a bound the guest carries \
             and addresses memory eight bytes wide"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G64`] states.
    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad16LeU32G64 checks its index against a bound the guest \
             carries and addresses memory eight bytes wide"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G64`] states.
    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad16LeS32G64 checks its index against a bound the guest \
             carries and addresses memory eight bytes wide"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G64`] states.
    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad32LeG64 checks its index against a bound the guest carries \
             and addresses memory eight bytes wide"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G64`] states.
    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad32LeS64G64 checks its index against a bound the guest \
             carries and addresses memory eight bytes wide"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G64`] states.
    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XLoad64LeG64 checks its index against a bound the guest carries \
             and addresses memory eight bytes wide"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G64`] states.
    #[inline]
    fn emit_XStore8G64(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore8G64 checks its index against a bound the guest carries \
             and addresses memory eight bytes wide"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G64`] states.
    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore16LeG64 checks its index against a bound the guest carries \
             and addresses memory eight bytes wide"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G64`] states.
    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore32LeG64 checks its index against a bound the guest carries \
             and addresses memory eight bytes wide"
        )
    }

    /// Refused, for the reason [`Emitter::emit_XLoad8U32G64`] states.
    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        _value: u8,
        _memory: u8,
        _bound: u8,
        _address: u8,
        _displacement: u32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "XStore64LeG64 checks its index against a bound the guest carries \
             and addresses memory eight bytes wide"
        )
    }

    /// Refused, because nothing runs beside this module.
    ///
    /// [`Environment::capabilities`] answers [`Ordering::Single`], and that
    /// is a fact about the target and not a policy: without the threads
    /// proposal a module has no shared memory and no second agent, so there
    /// is no reader for an indivisible read to be indivisible against.
    /// WebAssembly's atomic instructions belong to that proposal, so this
    /// machine has none of them, and writing the plain access in place of one
    /// would answer a module that validates and runs and quietly drops the
    /// only thing the row asked for.
    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicLoadI8 reads one byte indivisibly, and this module orders \
             everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicLoadI16Little reads two bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicLoadI16Big reads two bytes indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicLoadI32Little reads four bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicLoadI32Big reads four bytes indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicLoadI64Little reads eight bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicLoadI64Big reads eight bytes indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicStoreI8 writes one byte indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicStoreI16Little writes two bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicStoreI16Big writes two bytes indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicStoreI32Little writes four bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicStoreI32Big writes four bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicStoreI64Little writes eight bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicStoreI64Big writes eight bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, because a fence orders this module against nothing.
    ///
    /// A fence exists so that a reader elsewhere sees the accesses on one
    /// side of it before the ones on the other. Nothing runs beside a module
    /// without the threads proposal, so there is no such reader, and the
    /// instruction that would say it belongs to a proposal this machine does
    /// not write.
    #[inline]
    fn emit_AtomicFence(&mut self) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicFence orders the accesses on either side of it against a \
             reader this module has none of, and the instruction that says \
             so belongs to the threads proposal"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicCompareAndSwapI8 compares and replaces one byte \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicCompareAndSwapI16Little compares and replaces two bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicCompareAndSwapI16Big compares and replaces two bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicCompareAndSwapI32Little compares and replaces four bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicCompareAndSwapI32Big compares and replaces four bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicCompareAndSwapI64Little compares and replaces eight bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicCompareAndSwapI64Big compares and replaces eight bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAddI8 adds to one byte indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAddI16Little adds to two bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAddI16Big adds to two bytes indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAddI32Little adds to four bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAddI32Big adds to four bytes indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAddI64Little adds to eight bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAddI64Big adds to eight bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSubI8 subtracts from one byte indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSubI16Little subtracts from two bytes indivisibly, and \
             this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSubI16Big subtracts from two bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSubI32Little subtracts from four bytes indivisibly, and \
             this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSubI32Big subtracts from four bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSubI64Little subtracts from eight bytes indivisibly, and \
             this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSubI64Big subtracts from eight bytes indivisibly, and \
             this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAndI8 ands into one byte indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAndI16Little ands into two bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAndI16Big ands into two bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAndI32Little ands into four bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAndI32Big ands into four bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAndI64Little ands into eight bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicAndI64Big ands into eight bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicNandI8 nands into one byte indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicNandI16Little nands into two bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicNandI16Big nands into two bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicNandI32Little nands into four bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicNandI32Big nands into four bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicNandI64Little nands into eight bytes indivisibly, and \
             this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicNandI64Big nands into eight bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicOrI8 ors into one byte indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicOrI16Little ors into two bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicOrI16Big ors into two bytes indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicOrI32Little ors into four bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicOrI32Big ors into four bytes indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicOrI64Little ors into eight bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicOrI64Big ors into eight bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicXorI8 exclusive-ors into one byte indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicXorI16Little exclusive-ors into two bytes indivisibly, \
             and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicXorI16Big exclusive-ors into two bytes indivisibly, and \
             this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicXorI32Little exclusive-ors into four bytes indivisibly, \
             and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicXorI32Big exclusive-ors into four bytes indivisibly, and \
             this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicXorI64Little exclusive-ors into eight bytes indivisibly, \
             and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicXorI64Big exclusive-ors into eight bytes indivisibly, and \
             this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicExchangeI8 replaces one byte indivisibly, and this module \
             orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicExchangeI16Little replaces two bytes indivisibly, and \
             this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicExchangeI16Big replaces two bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicExchangeI32Little replaces four bytes indivisibly, and \
             this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicExchangeI32Big replaces four bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicExchangeI64Little replaces eight bytes indivisibly, and \
             this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicExchangeI64Big replaces eight bytes indivisibly, and this \
             module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMinI8 keeps the lesser signed of one byte \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMinI16Little keeps the lesser signed of two bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMinI16Big keeps the lesser signed of two bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMinI32Little keeps the lesser signed of four bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMinI32Big keeps the lesser signed of four bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMinI64Little keeps the lesser signed of eight bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMinI64Big keeps the lesser signed of eight bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMaxI8 keeps the greater signed of one byte \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMaxI16Little keeps the greater signed of two bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMaxI16Big keeps the greater signed of two bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMaxI32Little keeps the greater signed of four bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMaxI32Big keeps the greater signed of four bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMaxI64Little keeps the greater signed of eight \
             bytes indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicSignedMaxI64Big keeps the greater signed of eight bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMinI8 keeps the lesser unsigned of one byte \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMinI16Little keeps the lesser unsigned of two \
             bytes indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMinI16Big keeps the lesser unsigned of two bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMinI32Little keeps the lesser unsigned of four \
             bytes indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMinI32Big keeps the lesser unsigned of four bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMinI64Little keeps the lesser unsigned of eight \
             bytes indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMinI64Big keeps the lesser unsigned of eight \
             bytes indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMaxI8 keeps the greater unsigned of one byte \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMaxI16Little keeps the greater unsigned of two \
             bytes indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMaxI16Big keeps the greater unsigned of two bytes \
             indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMaxI32Little keeps the greater unsigned of four \
             bytes indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMaxI32Big keeps the greater unsigned of four \
             bytes indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMaxI64Little keeps the greater unsigned of eight \
             bytes indivisibly, and this module orders everything singly"
        )
    }

    /// Refused, for the reason [`Emitter::emit_AtomicLoadI8`] states.
    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        _into: u8,
        _base: u8,
        _displacement: i32,
        _operand: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "AtomicUnsignedMaxI64Big keeps the greater unsigned of eight \
             bytes indivisibly, and this module orders everything singly"
        )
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

/// Answers the rule one single-operand step is written by.
fn unary(opcode: Opcode) -> Option<Rule> {
    Some(match opcode {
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
/// selector are one statement. It is what [`select::lower`] routes by: a row
/// whose instruction reads one operand is written as a unary whatever its
/// schema names, and a schema is not an arity.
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
/// is the whole of the lowering: the pair of operands, the prefix and the
/// selector are what every row of it writes.
///
/// Only the hundred-and-twenty-eight-bit family answers. The two-hundred-and-
/// fifty-six and five-hundred-and-twelve-bit spellings have no answer here and
/// none is synthesised out of pairs or quadruples of this one: a machine that
/// did would report `vector256` and then run at a quarter of the rate a caller
/// reading that flag expected, and the flag exists so that the caller can pick
/// the width itself.
///
/// A row `simd128` has no instruction for is absent rather than expanded, and
/// the expansion that would spell one is a decision about how many
/// instructions a step costs that belongs to whatever chose the step.
const fn vector(opcode: Opcode) -> Option<VectorRule> {
    Some(match opcode {
        Opcode::VectorAndX128 => VectorRule::lanes(VECTOR_V128_AND),
        Opcode::VectorOrX128 => VectorRule::lanes(VECTOR_V128_OR),
        Opcode::VectorXorX128 => VectorRule::lanes(VECTOR_V128_XOR),
        Opcode::VectorCompareEq8X128 => VectorRule::lanes(VECTOR_I8X16_EQ),
        Opcode::VectorCompareSlt8X128 => VectorRule::lanes(VECTOR_I8X16_LT_S),
        Opcode::VectorCompareSlteq8X128 => VectorRule::lanes(VECTOR_I8X16_LE_S),
        Opcode::VectorCompareUlt8X128 => VectorRule::lanes(VECTOR_I8X16_LT_U),
        Opcode::VectorCompareUlteq8X128 => VectorRule::lanes(VECTOR_I8X16_LE_U),
        Opcode::VectorSwizzle8X128 => VectorRule::lanes(VECTOR_I8X16_SWIZZLE),

        Opcode::VectorShiftLeft8X128 => VectorRule::shifted(VECTOR_I8X16_SHL),
        Opcode::VectorShiftRightSigned8X128 => {
            VectorRule::shifted(VECTOR_I8X16_SHR_S)
        }
        Opcode::VectorShiftRightUnsigned8X128 => {
            VectorRule::shifted(VECTOR_I8X16_SHR_U)
        }

        Opcode::VectorSplat8X128 => VectorRule::splat(VECTOR_I8X16_SPLAT),

        Opcode::VectorBitmask8X128 => {
            VectorRule::narrowed(VECTOR_I8X16_BITMASK)
        }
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
///
/// The rows are named here and their widths are not. The two integer
/// spellings read [`::polyasm_format::width::width`] and the two floating
/// ones read [`precision`], because the width of a row is the format's answer
/// and was written out here a second time: the same question answered
/// privately in five machines left five different values in the half above a
/// `FSelect32`'s answer.
///
/// The names stay because this is also the refusal: a row that is not one of
/// these four is not a conditional move this machine spells, and reading a
/// width alone would have called every arithmetic row of the registry one.
fn selecting(opcode: Opcode) -> Option<Kind> {
    match opcode {
        Opcode::XSelect32 | Opcode::XSelect64 => {
            Some(match carried_width(opcode)? {
                Tested::Low => Kind::I32,
                Tested::Whole => Kind::I64,
            })
        }
        Opcode::FSelect32 | Opcode::FSelect64 => {
            Some(match precision(opcode)? {
                Tested::Low => Kind::F32,
                Tested::Whole => Kind::F64,
            })
        }
        _ => None,
    }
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

/// Answers one signed immediate as the bits a constant places.
///
/// A register here is an `i64` global holding a bit pattern, so a row placing
/// a negative number places the sixty-four bits that number is, and
/// [`Assembler::write_constant`] writes those bits back out as the signed
/// value they were. Nothing is lost either way round and nothing is widened
/// by a sign this crate chose: the row's own parameter is signed at the width
/// the schema states, and Rust widens it once.
#[inline]
fn placed_bits(immediate: i64) -> u128 {
    u128::from(immediate.cast_unsigned())
}

/// Answers one byte-wide immediate at the width the row states it is read at.
///
/// The schema says the field is one byte and stops there, so whether the byte
/// is a count or a negative number is [`Opcode::immediate`]'s answer and
/// never the parameter's type. A row folding a signed byte read as unsigned
/// compares against two hundred and fifty five where it meant minus one.
#[inline]
fn carried_byte(opcode: Opcode, immediate: u8) -> Result<i64> {
    match opcode.immediate() {
        Some(Immediate::Signed) => Ok(i64::from(immediate.cast_signed())),
        Some(Immediate::Unsigned) => Ok(i64::from(immediate)),
        None => bail!(
            InvalidData,
            "{opcode:?} carries a constant its row declares none of"
        ),
    }
}

/// Answers one word-wide immediate at the width the row states it is read at.
///
/// The other half of [`carried_byte`], and it is the half the registry's own
/// doc names: `Xadd64U32` and `Xband64S32` are one schema, one field width and
/// two readings of the same four bytes, and only the declaration separates
/// them.
#[inline]
fn carried_word(opcode: Opcode, immediate: u32) -> Result<i64> {
    match opcode.immediate() {
        Some(Immediate::Signed) => Ok(i64::from(immediate.cast_signed())),
        Some(Immediate::Unsigned) => Ok(i64::from(immediate)),
        None => bail!(
            InvalidData,
            "{opcode:?} carries a constant its row declares none of"
        ),
    }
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
    pub(crate) fn write_constant(
        &mut self,
        opcode: Opcode,
        register: u8,
        value: u128,
    ) -> Result<()> {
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

    /// Writes the constant one row names in the opcode itself.
    ///
    /// `Xzero` and `Xone` carry no immediate field at all, so the value is
    /// [`place::placement`]'s answer and there is nothing for a caller to
    /// hand over. A machine that read the absent field for them wrote zero
    /// into both and turned every `Xone` into an `Xzero`, which is a wrong
    /// answer no validator and no engine reports.
    pub(crate) fn write_named_constant(
        &mut self,
        opcode: Opcode,
        register: u8,
    ) -> Result<()> {
        let Some(Placement::Opcode(named)) = place::placement(opcode) else {
            bail!(
                InvalidData,
                "{opcode:?} names no constant in the opcode itself, and this \
                 directive carries no field to read one out of"
            )
        };
        self.write_constant(opcode, register, named)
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
    pub(crate) fn write_move(
        &mut self,
        opcode: Opcode,
        into: u8,
        from: u8,
    ) -> Result<()> {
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

    pub(crate) fn write_binary(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        select::banked(opcode, self.simd())?;
        if vector(opcode).is_some() || shuffling(opcode) {
            return self.write_vector(opcode, into, left, right);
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

    pub(crate) fn write_binary_constant(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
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

    pub(crate) fn write_load(
        &mut self,
        opcode: Opcode,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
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
            (8, _) => OP_I64_LOAD,
            _ => bail!(
                Unsupported,
                "{opcode:?} reads {width} bytes, and WebAssembly loads one, \
                 two, four or eight"
            ),
        })?;
        self.memory_argument(width, placed)?;
        self.pop(Bank::Integer, into, Kind::I64)
    }

    pub(crate) fn write_store(
        &mut self,
        opcode: Opcode,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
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
            8 => OP_I64_STORE,
            _ => bail!(
                Unsupported,
                "{opcode:?} writes {width} bytes, and WebAssembly stores one, \
                 two, four or eight"
            ),
        })?;
        self.memory_argument(width, placed)
    }

    #[inline]
    pub(crate) fn write_jump(&mut self, target: u32) -> Result<()> {
        self.transfer(target, false)
    }

    /// Writes a comparison and the branch that reads it.
    ///
    /// The segment is written into the dispatch local before the comparison
    /// and never after it. That is safe and it is what removes an `if` from
    /// every branch: the local is read only where a branch has just written
    /// it, so a value left behind by a branch not taken is never seen.
    ///
    /// The right operand and the constant are each an `Option`, because the
    /// registry's branch rows come in three shapes and each carries exactly
    /// one of the two: a nonzero test names one register, a register
    /// comparison names two, and an immediate comparison names one and a
    /// number. A caller handing a register a row does not name would be
    /// handing over a value nothing stands behind, and the refusal below says
    /// which of the three the row is.
    pub(crate) fn write_branch(
        &mut self,
        opcode: Opcode,
        left: u8,
        right: Option<u8>,
        immediate: Option<i64>,
        target: u32,
    ) -> Result<()> {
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
                let Some(register) = right else {
                    bail!(
                        InvalidInput,
                        "{opcode:?} compares two registers and this \
                         directive names one"
                    )
                };
                self.push(rule.source, left, rule.input)?;
                self.push(rule.source, register, rule.input)?;
                self.put(rule.opcode)?;
            }
            Some(Comparison::Immediate(rule)) => {
                let Some(value) = immediate else {
                    bail!(
                        InvalidInput,
                        "{opcode:?} compares a register against a constant \
                         and this directive carries none"
                    )
                };
                self.push(rule.source, left, rule.input)?;
                self.constant(value, rule.input)?;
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

    #[inline]
    pub(crate) fn write_frame_pointer(&mut self, into: u8) -> Result<()> {
        let pointer = self.stack_pointer()?;
        self.put_indexed(OP_GLOBAL_GET, pointer)?;
        self.pop(Bank::Integer, into, Kind::I64)
    }

    #[inline]
    pub(crate) fn write_call(&mut self, record: u32) -> Result<()> {
        self.declares(record);
        self.put_indexed(OP_CALL, IMPORTED_FUNCTIONS + record)
    }

    /// Enters whatever record a register names, through the module's table.
    ///
    /// The table is indexed by record ordinal, so the register is the index
    /// and nothing has to be looked up: the element section fills slot `n`
    /// with record `n`'s function.
    pub(crate) fn write_call_indirect(&mut self, register: u8) -> Result<()> {
        self.indirect = true;
        self.push(Bank::Integer, register, Kind::I32)?;
        self.put(OP_CALL_INDIRECT)?;
        self.put_unsigned(u64::from(crate::consts::SIGNATURE_RECORD))?;
        self.put_unsigned(0)
    }

    #[inline]
    pub(crate) fn write_host_call(&mut self, ordinal: u32) -> Result<()> {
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

    /// Writes the adjustment one reservation is, and holds what it reserved.
    ///
    /// The count is [`::polyasm_format::frame::reserved`]'s, so a reservation
    /// this machine cannot spell is refused at the same point every machine
    /// refuses it rather than wrapping into a small frame the release below
    /// would then accept.
    pub(crate) fn write_frame_open(
        &mut self,
        bytes: u32,
        _saved: u32,
    ) -> Result<()> {
        let Some(held) =
            ::polyasm_format::frame::reserved(self.frame_bytes, bytes)
        else {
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
    pub(crate) fn write_frame_close(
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

    /// Writes one extension as WebAssembly spells it.
    ///
    /// **How many low bits are read, and whether their highest fills the
    /// register above them, are the registry's answers.** This file wrote
    /// `OP_I64_EXTEND8_S` in one table and `0xff` in another, both read off
    /// the opcode's spelling, the way five other machines in this tree did,
    /// and neither table could disagree with anything.
    ///
    /// WebAssembly spells a signed extension outright, one instruction per
    /// bit count, and spells no unsigned one at all: the mask is a constant
    /// and an `and`, and the constant is [`Extension::mask`]'s. Both are
    /// written over the whole register, because an extension answers a whole
    /// register whatever it read.
    fn extended(&mut self, reads: Extension, into: u8, from: u8) -> Result<()> {
        self.push(Bank::Integer, from, Kind::I64)?;
        if reads.is_signed() {
            let spelled = match reads.bits() {
                u8::BITS => OP_I64_EXTEND8_S,
                u16::BITS => OP_I64_EXTEND16_S,
                u32::BITS => OP_I64_EXTEND32_S,
                bits => bail!(
                    Unsupported,
                    "WebAssembly sign extends no {bits} bit operand"
                ),
            };
            self.put(spelled)?;
        } else {
            self.put(OP_I64_CONST)?;
            self.put_signed(reads.mask().cast_signed())?;
            self.put(OP_I64_AND)?;
        }
        self.pop(Bank::Integer, into, Kind::I64)
    }

    pub(crate) fn write_unary(
        &mut self,
        opcode: Opcode,
        into: u8,
        from: u8,
    ) -> Result<()> {
        select::banked(opcode, self.simd())?;
        if vector(opcode).is_some() {
            return self.write_vector(opcode, into, from, from);
        }
        match opcode {
            Opcode::Xmov | Opcode::Fmov | Opcode::Vmov => {
                return self.write_move(opcode, into, from);
            }
            Opcode::XAbs32 => return self.magnitude(Kind::I32, into, from),
            Opcode::XAbs64 => return self.magnitude(Kind::I64, into, from),
            Opcode::Bswap32 => return self.reverse(false, into, from),
            Opcode::Bswap64 => return self.reverse(true, into, from),
            _ => {}
        }
        if let Some(reads) = extension(opcode) {
            return self.extended(reads, into, from);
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

    /// Places a nonzero test of one integer register on the stack, read at
    /// the width the row asked for.
    ///
    /// A whole condition is two instructions and not a narrowing:
    /// `i32.wrap_i64` alone would read four thousand million and one as false
    /// where its low half happens to be zero, which is a wrong answer no
    /// engine reports. Zero-testing twice answers one exactly where the
    /// register is not zero.
    ///
    /// A condition the row reads at thirty-two bits *is* that narrowing, and
    /// nothing more: the low word placed as an `i32` is already nonzero
    /// exactly where the row says the condition holds, and `select` reads the
    /// nonzero itself. This machine wrote the whole-register test for every
    /// row and called it "a condition is a whole guest register", which
    /// [`::polyasm_format::width::condition`] says of four rows and denies of
    /// `XSelect32`. It was the one place a machine still parted from the
    /// format after [`::polyasm_format::width::Width::truth`] was written, and
    /// a record whose condition sat above bit thirty-one took the wrong arm
    /// here while every other machine took the right one.
    pub(crate) fn truth(&mut self, at: Tested, register: u8) -> Result<()> {
        if at.is_narrowed() {
            return self.push(Bank::Integer, register, Kind::I32);
        }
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
    pub(crate) fn write_select(
        &mut self,
        opcode: Opcode,
        into: u8,
        condition: u8,
        when_true: u8,
        when_false: u8,
    ) -> Result<()> {
        select::banked(opcode, self.simd())?;
        if let Some(slot) = mask_slot_of(opcode) {
            return self.write_bitselect(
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
        let bank = Bank::of(opcode, SELECT_CONDITION_SLOT)?;
        if bank != Bank::Integer {
            bail!(
                InvalidInput,
                "{opcode:?} reads its condition out of the {bank:?} file, \
                 and `select` takes an integer"
            )
        }
        let Some(tested) = condition_width(opcode) else {
            bail!(
                Unsupported,
                "{opcode:?} is a conditional move and the format states no \
                 width for the condition it tests"
            )
        };
        self.push(Bank::of(opcode, SELECT_TRUE_SLOT)?, when_true, kind)?;
        self.push(Bank::of(opcode, SELECT_FALSE_SLOT)?, when_false, kind)?;
        self.truth(tested, condition)?;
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
    pub(crate) fn write_multiply_add(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        right: u8,
        addend: u8,
    ) -> Result<()> {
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
    #[expect(
        clippy::too_many_arguments,
        reason = "the row names six registers and the parameters are the \
                  row's own operand schema, which is the one place the order \
                  is stated"
    )]
    pub(crate) fn write_add_wide(
        &mut self,
        opcode: Opcode,
        low: u8,
        high: u8,
        left_low: u8,
        left_high: u8,
        right_low: u8,
        right_high: u8,
    ) -> Result<()> {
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
    /// reason [`Self::write_add_wide`] states: the step writes two registers
    /// and may name either of them as an operand.
    pub(crate) fn write_multiply_wide(
        &mut self,
        opcode: Opcode,
        low: u8,
        high: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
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

    /// Writes `MemoryCopy` as `memory.copy`.
    ///
    /// A prefix, a selector, and three operands standing on the stack.
    /// `memory.copy` is defined to act as though the source were read whole
    /// before the destination is written, which is more than a copy asks for
    /// and exactly what a move promises, so `MemoryMove` reaches the same
    /// instruction. A machine whose copy walked forwards would have to tell
    /// the two apart.
    pub(crate) fn write_memory_copy(
        &mut self,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()> {
        let kind = self.address_kind();
        self.push(Bank::Integer, destination, kind)?;
        self.push(Bank::Integer, source, kind)?;
        self.push(Bank::Integer, count, kind)?;
        self.put(OP_PREFIX_MISC)?;
        self.put_unsigned(u64::from(MISC_MEMORY_COPY))?;
        self.put_unsigned(0)?;
        self.put_unsigned(0)
    }

    /// Writes `MemorySet` as `memory.fill`.
    ///
    /// The fill's byte is pushed as an `i32` where the address is the module's
    /// own width, because that is what the instruction takes.
    pub(crate) fn write_memory_set(
        &mut self,
        destination: u8,
        fill: u8,
        count: u8,
    ) -> Result<()> {
        let kind = self.address_kind();
        self.push(Bank::Integer, destination, kind)?;
        self.push(Bank::Integer, fill, Kind::I32)?;
        self.push(Bank::Integer, count, kind)?;
        self.put(OP_PREFIX_MISC)?;
        self.put_unsigned(u64::from(MISC_MEMORY_FILL))?;
        self.put_unsigned(0)
    }

    /// How wide an address is in the module this machine writes.
    #[inline]
    fn address_kind(&self) -> Kind {
        if self.options.wide() {
            Kind::I64
        } else {
            Kind::I32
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
    pub(crate) fn write_vector(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        select::banked(opcode, self.simd())?;
        if shuffling(opcode) {
            bail!(
                Unsupported,
                "{opcode:?} permutes by a constant naming every lane, which \
                 is not an operand this directive carries; the row's own \
                 method is handed the constant"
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
    /// this is a lowering of its own and not [`Self::write_vector`] with a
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
    pub(crate) fn write_shuffle(
        &mut self,
        opcode: Opcode,
        into: u8,
        left: u8,
        right: u8,
        mask: u128,
    ) -> Result<()> {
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
    ///
    /// The scalar the step reads is an `Option`, because a row that empties a
    /// lane names no such register at all: `XExtractV8x16` carries two
    /// registers and a lane, and a machine handed a third would have been
    /// handed a number nothing in the row stands behind. Which of the two
    /// shapes a row is is the registry's answer and not the caller's, so a
    /// row that fills a lane and arrives with nothing to fill it with is
    /// refused here by name.
    pub(crate) fn write_lane(
        &mut self,
        opcode: Opcode,
        into: u8,
        vector: u8,
        value: Option<u8>,
        index: u32,
    ) -> Result<()> {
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
            let Some(filled) = value else {
                bail!(
                    InvalidInput,
                    "{opcode:?} fills one lane out of a scalar register, and \
                     this directive names none"
                )
            };
            self.push(scalar, filled, kind)?;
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
    /// which is which the way it says which slot of a conditional move is the
    /// condition, and the slot is
    /// [`::polyasm_format::packed::Packed::mask`]'s answer instead. `sources`
    /// holds the registers of slots one through three in schema order, so the
    /// declaration indexes it directly and this method never has to know
    /// which slot the row chose.
    fn write_bitselect(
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

    /// Writes a refusal as the host call that names it and the trap after it.
    ///
    /// `unreachable` alone would refuse without saying what is refused or
    /// where, and a guest shown a site is the whole point of carrying the
    /// program counter this far.
    pub(crate) fn write_trap(&mut self, kind: u32, pc: u32) -> Result<()> {
        self.put(OP_I32_CONST)?;
        self.put_signed(i64::from(kind))?;
        self.put(OP_I32_CONST)?;
        self.put_signed(i64::from(pc))?;
        self.put_indexed(OP_CALL, FUNCTION_TRAP)?;
        self.put(OP_UNREACHABLE)
    }

    #[inline]
    pub(crate) fn write_return(&mut self) -> Result<()> {
        self.put(OP_RETURN)
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use ::polyasm_format::convert::{Conversion, converted};
    use ::polyasm_format::width::operand_precision;

    use super::{
        Bank, DESTINATION_SLOT, Kind, Opcode, Rule, SOURCE_SLOT, Tested,
        binary, precision, unary,
    };

    /// Every opcode the registry names, in tag order.
    fn every_opcode() -> Vec<Opcode> {
        (0..=u16::MAX).filter_map(Opcode::from_tag).collect()
    }

    /// Answers which precision one operand type is, where it is a float at
    /// all.
    ///
    /// The one direction this crate is allowed to state: a `Kind` is what a
    /// value is on the operand stack, and two of the five are floats. The
    /// mapping is a total function over [`Kind`] so a sixth arriving stops
    /// the build here rather than being read as no precision at all.
    fn precision_of(kind: Kind) -> Option<Tested> {
        match kind {
            Kind::F32 => Some(Tested::Low),
            Kind::F64 => Some(Tested::Whole),
            Kind::I32 | Kind::I64 | Kind::V128 => None,
        }
    }

    /// Answers which width one whole-number operand type is read at, where it
    /// is a whole number at all.
    ///
    /// The mirror of [`precision_of`] over the other file, and it exists for
    /// the same reason. A conversion states how wide the whole number on its
    /// integer side is, and crossing that statement needs the rule's own
    /// [`Kind`] said as a width. Total over [`Kind`] as well, so a sixth
    /// arriving stops the build here.
    fn width_of(kind: Kind) -> Option<Tested> {
        match kind {
            Kind::I32 => Some(Tested::Low),
            Kind::I64 => Some(Tested::Whole),
            Kind::F32 | Kind::F64 | Kind::V128 => None,
        }
    }

    /// Answers the rules this module writes one step by, in one list.
    ///
    /// Two tables and not one, because a step with one operand and a step
    /// with two are read out of different schemas. Both produce a [`Rule`],
    /// and a rule is where the precision lands, so both are walked here.
    fn ruled(opcode: Opcode) -> Vec<Rule> {
        [binary(opcode), unary(opcode)]
            .into_iter()
            .flatten()
            .collect()
    }

    /// Every rule over the float file is written at the precision the
    /// registry declares for its row.
    ///
    /// The defect this exists for cannot be seen from inside `polyasm-format`
    /// at all. `Fadd32` and `Fadd64` carry one operand schema, one bank list,
    /// one immediate reading and one access, so a mutation that swaps the two
    /// rows leaves every judge in that crate green: the format has no
    /// sentence that separates them, and the only place their precisions are
    /// said apart is [`precision`], which the swapped rows would then read
    /// out of each other. The table below is the independent statement —
    /// every float rule names its own [`Kind`], written for the wasm
    /// instruction it emits — and holding the two together is what makes the
    /// swap fail.
    ///
    /// Only the rules that *answer* a float are asked. A rule over the
    /// integer or vector file is not, because those widths are
    /// [`::polyasm_format::width::width`]'s answer and are held there, and a
    /// rule that reads floats to answer an integer is the test below's.
    ///
    /// # Which file each side names is asked of the registry
    ///
    /// Forty rules answer a float and only twenty-eight of them read the
    /// float file: eight read a whole number the registry calls a conversion,
    /// two reinterpret one bit for bit, and two read the float file at the
    /// other precision because changing precision is what they are for. So
    /// the banks are read off [`Bank::of`], which is the registry's own
    /// sentence about the slots, rather than asserted to be the float file —
    /// an assertion this test carried before it had ever run, and which
    /// `BitcastFloatFromInt32` alone made false.
    ///
    /// The operand side is then crossed wherever the registry states it.
    /// [`converted`] says how wide the whole number a conversion reads is,
    /// and a reinterpretation reads as many bits as the float it answers.
    ///
    /// The two rows that change precision are named at the end, and the
    /// sentence that used to stand here — that the registry says nothing at
    /// all about the side they read — is no longer true:
    /// [`operand_precision`] states it, and the walk below crosses every rule
    /// that reads a float against it. What is left here is which rows change
    /// precision at all, which is a claim about the set and not about a
    /// width, so the two are named rather than counted.
    #[test]
    fn every_float_rule_is_written_at_the_precision_the_registry_states() {
        let mut asked = 0;
        let mut converting = 0;
        let mut changing: Vec<Opcode> = Vec::new();
        for opcode in every_opcode() {
            for rule in ruled(opcode) {
                let Some(stated) = precision_of(rule.output) else {
                    continue;
                };
                asked += 1;

                assert_eq!(
                    (
                        Bank::of(opcode, DESTINATION_SLOT).ok(),
                        Bank::of(opcode, SOURCE_SLOT).ok()
                    ),
                    (Some(rule.destination), Some(rule.source)),
                    "{opcode:?} reads or writes a file the registry does not \
                     name in that slot"
                );
                assert_eq!(
                    precision(opcode),
                    Some(stated),
                    "{opcode:?} is written at a precision the registry does \
                     not state for it"
                );
                assert!(
                    !matches!(
                        converted(opcode),
                        Some(Conversion::ToInteger { .. })
                    ),
                    "{opcode:?} answers a float and the registry calls it a \
                     conversion into the integer file"
                );

                if let Some(Conversion::ToFloat {
                    source,
                    destination,
                    ..
                }) = converted(opcode)
                {
                    converting += 1;
                    assert_eq!(
                        (destination, width_of(rule.input)),
                        (stated, Some(source)),
                        "{opcode:?} reads a whole number of a width the \
                         registry does not state for it, or answers a float \
                         of one"
                    );
                } else if rule.source == Bank::Integer {
                    assert_eq!(
                        width_of(rule.input),
                        Some(stated),
                        "{opcode:?} reinterprets a whole number of a width \
                         other than the float it answers"
                    );
                } else if precision_of(rule.input) != Some(stated) {
                    changing.push(opcode);
                }
            }
        }

        assert_eq!(
            changing,
            [Opcode::F32FromF64, Opcode::F64FromF32],
            "a rule reads the float file at a precision other than the one \
             it answers and is not one of the two rows that exist to change \
             precision"
        );
        assert_eq!(
            converting, 8,
            "the conversions into the float file this machine writes are not \
             the number this crossing covers"
        );
        assert_eq!(
            asked, 40,
            "the float rules this machine writes are not the number this \
             crossing covers"
        );
    }

    /// Every rule that reads a float reads it at the width the registry
    /// states for that row.
    ///
    /// This was a hole and is now a crossing. What stood here counted the
    /// rules that read a float to answer a whole number, found that nothing
    /// in the registry stated how wide that float was for ten of them, and
    /// listed the ten so the silence could not close unremarked: the eight
    /// comparisons — which made `Feq32` and `Feq64` one mutation apart with
    /// every judge in the format and every judge here still green — and
    /// `BitcastIntFromFloat32` and `BitcastIntFromFloat64`, the half of the
    /// hole that test found by walking rather than by being written.
    ///
    /// [`operand_precision`] is the registry's answer, so the ten are zero and
    /// the walk crosses every rule that reads a float rather than only the
    /// rules that answer a whole number. That is the wider claim: a rule over
    /// the float file, a comparison, a bitcast either way and a conversion
    /// either way all state the width of what they read in one place now, and
    /// this machine states it again in the [`Kind`] of every rule it writes.
    /// Swapping any two rows of that table moves the [`Kind`] of one rule and
    /// not the registry's answer for it, which is what fails here.
    ///
    /// The two rows that exist to change precision are crossed by the same
    /// sentence and need no exception: they read the file at the width the
    /// registry says they read it at, which is not the one they answer.
    ///
    /// Forty-eight rules read a float, where the hole this replaces asked
    /// eighteen. Thirty answer a float out of the float file — the
    /// twenty-eight the walk above crosses on their answer side and the two
    /// that change precision — eight are the comparisons, two are the
    /// bitcasts out of the file and eight are the conversions out of it,
    /// whose two widths are crossed against [`converted`] as well.
    #[test]
    fn every_rule_that_reads_a_float_reads_it_at_the_width_the_registry_states()
    {
        let mut asked = 0;
        let mut converting = 0;
        for opcode in every_opcode() {
            for rule in ruled(opcode) {
                let Some(read) = precision_of(rule.input) else {
                    continue;
                };
                asked += 1;
                assert_eq!(
                    operand_precision(opcode),
                    Some(read),
                    "{opcode:?} reads a float of a width other than the one \
                     the registry states it reads"
                );

                if let Some(Conversion::ToInteger {
                    source,
                    destination,
                    ..
                }) = converted(opcode)
                {
                    converting += 1;
                    assert_eq!(
                        (source, width_of(rule.output)),
                        (read, Some(destination)),
                        "{opcode:?} reads a float of a width the registry \
                         does not state for it, or answers a whole number of \
                         one"
                    );
                }
            }
        }

        assert_eq!(
            converting, 8,
            "the conversions out of the float file this machine writes are \
             not the number this crossing covers"
        );
        assert_eq!(
            asked, 48,
            "the rules reading a float this machine writes are not the \
             number this crossing covers"
        );
    }
}
