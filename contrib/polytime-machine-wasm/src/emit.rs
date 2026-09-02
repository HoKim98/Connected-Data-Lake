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
//! WebAssembly shares between functions, so the guest register file is
//! globals and a call carries no operand at all -- which is exactly the
//! PolyASM calling convention, spelled rather than translated.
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
//! were settled by another machine's arithmetic. So a record that transfers at
//! all is written as one `loop` around one `br_table`: the steps between two
//! landings are a segment, a transfer writes the landing's segment into a
//! local and re-enters the loop, and the table sends the run to that segment.
//!
//! This is total -- it spells any control flow a record can have, reducible or
//! not -- and it is not free: every transfer costs a store, a branch and a
//! table lookup where a native machine spends one jump. A record with no
//! landing at all pays none of it and is written as a straight run.
//!
//! # It allocates nothing
//!
//! A machine may be hardware, and hardware has no heap. Every buffer is a
//! const-generic array the caller sized, and the module bytes are written into
//! a slice the caller lends. There is no `extern crate alloc` here.
//!
//! Errors are `wasm_direct_core`'s, raised through its `error!` and `bail!`.
//! Anything said is said through `tracing`, behind the `tracing` and
//! `tracing-debug` features. Nothing here prints.

use ::polyasm_format::executable::Opcode;
use ::polytime_core::{
    Result,
    capability::{
        Arch, Cache, Capabilities, Endian, Ground, Instructions, Ordering,
        Windows,
    },
    environment::Environment,
    machine::Machine,
};
use ::polytime_portable::portable::decode::MemoryHelper;
use ::wasm_direct_core::error::bail;

use crate::{
    consts::{
        BLOCK_TYPE_EMPTY, FUNCTION_FOREIGN, FUNCTION_HOST, FUNCTION_TRAP,
        IMPORTED_FUNCTIONS, LOCAL_DISPATCH, LOCAL_SCRATCH_LEFT,
        MISC_MEMORY_COPY, MISC_MEMORY_FILL, OP_BLOCK, OP_BR, OP_BR_IF,
        OP_BR_TABLE, OP_CALL, OP_CALL_INDIRECT, OP_END, OP_F32_ABS, OP_F32_ADD,
        OP_F32_CEIL, OP_F32_CONVERT_I32_S, OP_F32_CONVERT_I32_U,
        OP_F32_CONVERT_I64_S, OP_F32_CONVERT_I64_U, OP_F32_COPYSIGN,
        OP_F32_DEMOTE_F64, OP_F32_DIV, OP_F32_EQ, OP_F32_FLOOR, OP_F32_LE,
        OP_F32_LT, OP_F32_MAX, OP_F32_MIN, OP_F32_MUL, OP_F32_NE,
        OP_F32_NEAREST, OP_F32_NEG, OP_F32_REINTERPRET_I32, OP_F32_SQRT,
        OP_F32_SUB, OP_F32_TRUNC, OP_F64_ABS, OP_F64_ADD, OP_F64_CEIL,
        OP_F64_CONVERT_I32_S, OP_F64_CONVERT_I32_U, OP_F64_CONVERT_I64_S,
        OP_F64_CONVERT_I64_U, OP_F64_COPYSIGN, OP_F64_DIV, OP_F64_EQ,
        OP_F64_FLOOR, OP_F64_LE, OP_F64_LT, OP_F64_MAX, OP_F64_MIN, OP_F64_MUL,
        OP_F64_NE, OP_F64_NEAREST, OP_F64_NEG, OP_F64_PROMOTE_F32,
        OP_F64_REINTERPRET_I64, OP_F64_SQRT, OP_F64_SUB, OP_F64_TRUNC,
        OP_GLOBAL_GET, OP_GLOBAL_SET, OP_I32_ADD, OP_I32_AND, OP_I32_CLZ,
        OP_I32_CONST, OP_I32_CTZ, OP_I32_DIV_S, OP_I32_DIV_U, OP_I32_EQ,
        OP_I32_EQZ, OP_I32_GE_S, OP_I32_GE_U, OP_I32_GT_S, OP_I32_GT_U,
        OP_I32_LE_S, OP_I32_LE_U, OP_I32_LT_S, OP_I32_LT_U, OP_I32_MUL,
        OP_I32_NE, OP_I32_OR, OP_I32_POPCNT, OP_I32_REINTERPRET_F32,
        OP_I32_REM_S, OP_I32_REM_U, OP_I32_ROTL, OP_I32_ROTR, OP_I32_SHL,
        OP_I32_SHR_S, OP_I32_SHR_U, OP_I32_SUB, OP_I32_TRUNC_F32_S,
        OP_I32_TRUNC_F32_U, OP_I32_TRUNC_F64_S, OP_I32_TRUNC_F64_U,
        OP_I32_WRAP_I64, OP_I32_XOR, OP_I64_ADD, OP_I64_AND, OP_I64_CLZ,
        OP_I64_CONST, OP_I64_CTZ, OP_I64_DIV_S, OP_I64_DIV_U, OP_I64_EQ,
        OP_I64_EQZ, OP_I64_EXTEND_I32_U, OP_I64_EXTEND8_S, OP_I64_EXTEND16_S,
        OP_I64_EXTEND32_S, OP_I64_GE_S, OP_I64_GE_U, OP_I64_GT_S, OP_I64_GT_U,
        OP_I64_LE_S, OP_I64_LE_U, OP_I64_LOAD, OP_I64_LOAD8_S, OP_I64_LOAD8_U,
        OP_I64_LOAD16_S, OP_I64_LOAD16_U, OP_I64_LOAD32_S, OP_I64_LOAD32_U,
        OP_I64_LT_S, OP_I64_LT_U, OP_I64_MUL, OP_I64_NE, OP_I64_OR,
        OP_I64_POPCNT, OP_I64_REINTERPRET_F64, OP_I64_REM_S, OP_I64_REM_U,
        OP_I64_ROTL, OP_I64_ROTR, OP_I64_SHL, OP_I64_SHR_S, OP_I64_SHR_U,
        OP_I64_STORE, OP_I64_STORE8, OP_I64_STORE16, OP_I64_STORE32,
        OP_I64_SUB, OP_I64_TRUNC_F32_S, OP_I64_TRUNC_F32_U, OP_I64_TRUNC_F64_S,
        OP_I64_TRUNC_F64_U, OP_I64_XOR, OP_LOCAL_GET, OP_LOCAL_SET, OP_LOOP,
        OP_PREFIX_MISC, OP_RETURN, OP_SELECT, OP_UNREACHABLE, PAGE_BYTES,
    },
    leb,
    options::WasmMachineOptions,
};

/// Which register file a step names.
///
/// PolyASM has two and [`Machine`] carries one, so the opcode is what says
/// which of them a register number belongs to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Bank {
    /// The integer file, which is where every address and every count lives.
    Integer,
    /// The float file, whose registers hold bits until an instruction reads
    /// them as a number.
    Float,
}

/// What a value is while it sits on the operand stack.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Kind {
    /// A thirty-two-bit integer, which a register widens into and narrows
    /// from.
    I32,
    /// A sixty-four-bit integer, which is a register as it stands.
    I64,
    /// A thirty-two-bit float, held in the low half of a float register.
    F32,
    /// A sixty-four-bit float, which is a float register as it stands.
    F64,
}

/// One step spelled as an operand pair and an instruction.
///
/// Almost every arithmetic, comparison and conversion directive is exactly
/// this: read the operands out of a bank as some type, write one instruction,
/// put the answer back into a bank as some type. Naming the four parts is what
/// keeps a hundred opcodes from becoming a hundred emission routines.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Rule {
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

/// One transfer whose landing was not known when it was written.
///
/// Two fields of the instruction stream are patched from this. The segment the
/// transfer names is not known until the record closes, because the step it
/// reaches may not have been directed yet; and the depth of the `loop` is not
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
    /// The segment this transfer was written in.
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
    /// The record that was opened.
    pub record: u32,
    /// Where its instructions begin.
    pub first: u32,
    /// How many bytes of instruction it took, including the `end` that closes
    /// its expression.
    pub bytes: u32,
    /// How many segments its transfers were rebuilt over, absent where the
    /// record never transfers.
    ///
    /// An `Option` rather than a count with zero reserved: a record that
    /// lands nowhere is written as a straight run with no dispatch at all,
    /// which is a different fact from a dispatch that came out empty, and a
    /// reader that subtracted one from a count would turn the first into the
    /// second.
    pub segments: Option<u32>,
}

impl Opened {
    /// The record that was never opened.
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
/// may be opened, and `STEPS` how many landings and transfers one record may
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
            linear: [],
            registers: [0; REGISTERS],
        }
    }

    /// Answers every instruction byte written, in the order it was written.
    #[inline]
    pub fn instructions(&self) -> &[u8] {
        &self.code[..self.written]
    }

    /// Answers every record that was opened, in the order it was opened.
    #[inline]
    pub fn opened(&self) -> &[Opened] {
        &self.opened[..self.opened_count]
    }

    /// Answers one record's body, or `None` where it was never opened.
    #[inline]
    pub fn record(&self, record: u32) -> Option<&[u8]> {
        let opened = self
            .opened()
            .iter()
            .find(|opened| opened.record == record)?;
        let first = opened.first as usize;
        self.instructions()
            .get(first..first + opened.bytes as usize)
    }

    /// Answers how many records this module has to declare.
    ///
    /// One past the highest ordinal anything named, which is not the same as
    /// how many were opened: a call may name a record this machine never saw,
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

    /// Forgets everything written, keeping the policy it was built with.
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
    }

    /// Notes that a record at this ordinal has to exist in the module.
    #[inline]
    fn declares(&mut self, record: u32) {
        if record >= self.records {
            self.records = record + 1;
        }
    }

    /// Answers the global one register of one bank sits in.
    fn global(&self, bank: Bank, register: u8) -> Result<u32> {
        if usize::from(register) >= REGISTERS {
            bail!(
                InvalidInput,
                "a directive names guest register {register}, past a file of \
                 {REGISTERS}"
            )
        }
        Ok(match bank {
            Bank::Integer => u32::from(register),
            Bank::Float => REGISTERS as u32 + u32::from(register),
        })
    }

    /// Answers the global the guest stack pointer sits in.
    #[inline]
    const fn stack_pointer(&self) -> u32 {
        2 * REGISTERS as u32
    }

    /// Answers the opcode one directive's tag names.
    fn named(&self, operation: u32) -> Result<Opcode> {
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
    fn put(&mut self, value: u8) -> Result<()> {
        if self.open.is_none() {
            bail!(InvalidInput, "a directive arrived with no record open")
        }
        self.written = leb::byte(&mut self.code, self.written, value)?;
        Ok(())
    }

    /// Writes one unsigned number in as few bytes as it takes.
    #[inline]
    fn put_unsigned(&mut self, value: u64) -> Result<()> {
        self.written = leb::unsigned(&mut self.code, self.written, value)?;
        Ok(())
    }

    /// Writes one signed number in as few bytes as it takes.
    #[inline]
    fn put_signed(&mut self, value: i64) -> Result<()> {
        self.written = leb::signed(&mut self.code, self.written, value)?;
        Ok(())
    }

    /// Writes one number at a width a later patch may write over, and answers
    /// where it went.
    #[inline]
    fn put_padded(&mut self, value: u32) -> Result<u32> {
        let at = self.written;
        self.written = leb::padded(&mut self.code, at, value)?;
        Ok(at as u32)
    }

    /// Writes one instruction that carries a single index.
    #[inline]
    fn put_indexed(&mut self, opcode: u8, index: u32) -> Result<()> {
        self.put(opcode)?;
        self.put_unsigned(u64::from(index))
    }

    /// Reads one register of one bank onto the stack as `kind`.
    fn push(&mut self, bank: Bank, register: u8, kind: Kind) -> Result<()> {
        let global = self.global(bank, register)?;
        self.put_indexed(OP_GLOBAL_GET, global)?;
        match kind {
            Kind::I64 => Ok(()),
            Kind::I32 => self.put(OP_I32_WRAP_I64),
            Kind::F64 => self.put(OP_F64_REINTERPRET_I64),
            Kind::F32 => {
                self.put(OP_I32_WRAP_I64)?;
                self.put(OP_F32_REINTERPRET_I32)
            }
        }
    }

    /// Writes the stack, read as `kind`, into one register of one bank.
    fn pop(&mut self, bank: Bank, register: u8, kind: Kind) -> Result<()> {
        match kind {
            Kind::I64 => {}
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
    fn constant(&mut self, value: i64, kind: Kind) -> Result<()> {
        match kind {
            Kind::I64 => {
                self.put(OP_I64_CONST)?;
                self.put_signed(value)
            }
            Kind::I32 => {
                self.put(OP_I32_CONST)?;
                self.put_signed(i64::from(value as i32))
            }
            Kind::F32 | Kind::F64 => bail!(
                Unsupported,
                "a float step carries no immediate a directive can hand it"
            ),
        }
    }

    /// Places one address on the stack, at the width this module addresses by.
    fn address(&mut self, base: u8, offset: i64) -> Result<u64> {
        let kind = if self.options.wide() {
            Kind::I64
        } else {
            Kind::I32
        };
        self.push(Bank::Integer, base, kind)?;
        if offset >= 0 {
            return Ok(offset as u64);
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
    fn memory_argument(&mut self, width: u32, offset: u64) -> Result<()> {
        let align = width.trailing_zeros();
        self.put_unsigned(u64::from(align))?;
        self.put_unsigned(offset)
    }

    /// Writes one step that is an operand pair and an instruction.
    fn combine(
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
    /// one is the comparison and a `select` -- which is three reads of two
    /// registers rather than one instruction, and is the honest cost of the
    /// target rather than a choice made here.
    fn extremum(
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
    fn magnitude(&mut self, kind: Kind, into: u8, from: u8) -> Result<()> {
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
    fn reverse(&mut self, wide: bool, into: u8, from: u8) -> Result<()> {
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
            self.put_signed(*mask as i64)?;
            self.put(OP_I64_AND)?;
            if index != 0 {
                self.put(OP_I64_OR)?;
            }
        }
        self.pop(Bank::Integer, into, Kind::I64)
    }

    /// Writes a transfer that always re-enters the dispatch.
    fn transfer(&mut self, step: u32, conditional: bool) -> Result<()> {
        if self.fixup_count == STEPS {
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
                self.fixups[self.fixup_count] = Fixup {
                    segment_at,
                    depth_at,
                    step,
                    within: self.segment_count.saturating_sub(1) as u32,
                };
                self.fixup_count += 1;
                Ok(())
            })
    }

    /// Answers the segment one directed step begins.
    fn segment_of(&self, step: u32) -> Result<u32> {
        for (index, first) in
            self.segments[..self.segment_count].iter().enumerate()
        {
            if *first == step {
                return Ok(index as u32);
            }
        }
        bail!(
            InvalidData,
            "a transfer reaches step {step}, which was never marked"
        )
    }

    /// Writes the loop and table a record's transfers are dispatched through.
    ///
    /// The body was written first and the dispatch is only spellable once the
    /// segments are counted, so the body moves up by exactly the bytes this
    /// takes and the dispatch is written into the gap.
    fn dispatch(&mut self) -> Result<usize> {
        let count = self.segment_count;
        let mut bytes =
            2 + 2 * count + 1 + leb::width(u64::from(LOCAL_DISPATCH));
        bytes += 1 + leb::width(count as u64);
        for index in 0..count {
            bytes += leb::width(index as u64);
        }
        bytes += leb::width((count - 1) as u64) + 1;
        if self.written + bytes > CODE {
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
        at = leb::unsigned(&mut self.code, at, count as u64)?;
        for index in 0..count {
            at = leb::unsigned(&mut self.code, at, index as u64)?;
        }
        at = leb::unsigned(&mut self.code, at, (count - 1) as u64)?;
        leb::byte(&mut self.code, at, OP_END)?;
        Ok(bytes)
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
    /// Four answers here are refusals and each is a property of the target as
    /// this machine writes it. There is no vector step and no lane mask,
    /// because `simd128` is a proposal an engine may not carry and a module
    /// that names one it does not carry fails to load rather than running
    /// slowly. There is no fused branch: a comparison and a `br_if` are two
    /// instructions and always were. And no register is held, because there
    /// are no registers -- `held_registers` is zero because the file is
    /// globals and an engine decides for itself which of them reach silicon.
    ///
    /// Two answers are affirmative and worth saying. A bulk copy is one
    /// instruction, which almost nothing else in this tree can claim. And the
    /// ordering is [`Ordering::Single`]: without the threads proposal nothing
    /// runs beside this module, so an atomic is a plain step and a fence is a
    /// wasted one.
    fn capabilities(&self) -> Capabilities {
        let wide = self.options.wide();
        Capabilities {
            arch: if wide { Arch::Wasm64 } else { Arch::Wasm32 },
            ground: Ground::Virtual,
            pointer_width: if wide { 64 } else { 32 },
            page_bytes: Some(PAGE_BYTES),
            word_bytes: ::core::mem::size_of::<u64>() as u32,
            endian: Endian::Little,
            ordering: Ordering::Single,
            instructions: Instructions {
                vector128: false,
                vector256: false,
                vector512: false,
                vector_bitmask: false,
                bulk_memory: true,
                fused_branch: false,
                fold_immediate: true,
                integer_divide: true,
                floating: true,
            },
            cache: Cache {
                line_bytes: 0,
                first_level_bytes: 0,
                last_level_bytes: 0,
                coherent: true,
            },
            inline_copy_bytes: u32::MAX,
            held_registers: 0,
            timing: None,
            instruction_limit: None,
            bounded_loops: false,
            design: None,
            windows: Windows {
                linear_bytes: self.options.pages() * u64::from(PAGE_BYTES),
                stack_base: self.options.stack_base,
                stack_bytes: self.options.stack_bytes,
                read_only_bytes: 0,
                max_access_bytes: ::core::mem::size_of::<u64>() as u32,
                call_depth_limit: 0,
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
> Machine for WasmMachine<REGISTERS, CODE, RECORDS, STEPS>
{
    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "wasm_open",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one was already open")
        }
        if self.opened_count == RECORDS {
            bail!(OutOfMemory, "this machine holds no further record")
        }
        if STEPS == 0 {
            bail!(InvalidInput, "a record needs room for at least one segment")
        }
        self.open = Some(record);
        self.declares(record);
        self.body = self.written;
        self.segments[0] = 0;
        self.segment_count = 1;
        self.fixup_count = 0;
        self.landed = false;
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
        let shift = if self.landed { self.dispatch()? } else { 0 };
        if self.landed {
            self.put(OP_END)?;
        }
        self.put(OP_END)?;
        let count = self.segment_count as u32;
        for index in 0..self.fixup_count {
            let fixup = self.fixups[index];
            let segment = self.segment_of(fixup.step)?;
            let depth = count - 1 - fixup.within;
            leb::patch(
                &mut self.code,
                fixup.segment_at as usize + shift,
                segment,
            )?;
            leb::patch(&mut self.code, fixup.depth_at as usize + shift, depth)?;
        }
        let bytes = (self.written - self.body) as u32;
        self.opened[self.opened_count] = Opened {
            record,
            first: self.body as u32,
            bytes,
            segments: self.landed.then_some(count),
        };
        self.opened_count += 1;
        self.open = None;
        self.fixup_count = 0;
        Ok(bytes as usize)
    }

    #[inline]
    fn emit_const(&mut self, register: u8, value: u64) -> Result<()> {
        self.put(OP_I64_CONST)?;
        self.put_signed(value as i64)?;
        self.pop(Bank::Integer, register, Kind::I64)
    }

    #[inline]
    fn emit_move(&mut self, into: u8, from: u8) -> Result<()> {
        self.push(Bank::Integer, from, Kind::I64)?;
        self.pop(Bank::Integer, into, Kind::I64)
    }

    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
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

    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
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

    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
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

    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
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
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        self.transfer(target, false)
    }

    /// Writes a comparison and the branch that reads it.
    ///
    /// The segment is written into the dispatch local before the comparison
    /// rather than after it. That is safe and it is what removes an `if` from
    /// every branch: the local is read only where a branch has just written
    /// it, so a value left behind by a branch not taken is never seen.
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        let opcode = self.named(operation)?;
        if self.fixup_count == STEPS {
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
        self.fixups[self.fixup_count] = Fixup {
            segment_at,
            depth_at,
            step: target,
            within: self.segment_count.saturating_sub(1) as u32,
        };
        self.fixup_count += 1;
        Ok(())
    }

    /// Marks a landing, which opens a segment of the dispatch.
    fn emit_label(&mut self, step: u32) -> Result<()> {
        if self.open.is_none() {
            bail!(InvalidInput, "a landing arrived with no record open")
        }
        self.landed = true;
        if step == 0 && self.written == self.body {
            return Ok(());
        }
        if self.segment_count == STEPS {
            bail!(OutOfMemory, "this record holds no further landing")
        }
        self.put(OP_END)?;
        self.segments[self.segment_count] = step;
        self.segment_count += 1;
        Ok(())
    }

    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        let pointer = self.stack_pointer();
        self.put_indexed(OP_GLOBAL_GET, pointer)?;
        self.pop(Bank::Integer, into, Kind::I64)
    }

    #[inline]
    fn emit_call(&mut self, record: u32) -> Result<()> {
        self.declares(record);
        self.put_indexed(OP_CALL, IMPORTED_FUNCTIONS + record)
    }

    /// Enters whatever record a register names, through the module's table.
    ///
    /// The table is indexed by record ordinal, so the register is the index
    /// and nothing has to be looked up: the element section fills slot `n`
    /// with record `n`'s function.
    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        self.indirect = true;
        self.push(Bank::Integer, register, Kind::I32)?;
        self.put(OP_CALL_INDIRECT)?;
        self.put_unsigned(u64::from(crate::consts::SIGNATURE_RECORD))?;
        self.put_unsigned(0)
    }

    #[inline]
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        self.put(OP_I32_CONST)?;
        self.put_signed(i64::from(ordinal))?;
        self.put_indexed(OP_CALL, FUNCTION_HOST)
    }

    /// Enters a record the placement put on another machine.
    ///
    /// WebAssembly cannot enter an eBPF program or a synthesised design, so
    /// the seam is an import: the record and the machine go to the runtime,
    /// which owns every machine and can reach the one that holds the callee.
    /// The registers are already where a PolyASM call leaves them, because
    /// they are module globals the runtime can read.
    #[inline]
    fn emit_call_foreign(
        &mut self,
        record: u32,
        machine: ::polytime_core::placement::Placed,
    ) -> Result<()> {
        let machine = match machine.machine() {
            None => u64::from(crate::consts::FOREIGN_INTERPRETED),
            Some(index) => index as u64,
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

    fn emit_frame_open(&mut self, bytes: u32) -> Result<()> {
        let pointer = self.stack_pointer();
        self.put_indexed(OP_GLOBAL_GET, pointer)?;
        self.put(OP_I64_CONST)?;
        self.put_signed(i64::from(bytes))?;
        self.put(OP_I64_SUB)?;
        self.put_indexed(OP_GLOBAL_SET, pointer)
    }

    fn emit_frame_close(&mut self, bytes: u32) -> Result<()> {
        let pointer = self.stack_pointer();
        self.put_indexed(OP_GLOBAL_GET, pointer)?;
        self.put(OP_I64_CONST)?;
        self.put_signed(i64::from(bytes))?;
        self.put(OP_I64_ADD)?;
        self.put_indexed(OP_GLOBAL_SET, pointer)
    }

    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        let opcode = self.named(operation)?;
        match opcode {
            Opcode::Xmov | Opcode::Fmov => {
                let bank = if matches!(opcode, Opcode::Fmov) {
                    Bank::Float
                } else {
                    Bank::Integer
                };
                self.push(bank, from, Kind::I64)?;
                return self.pop(bank, into, Kind::I64);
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
            self.put_signed(mask as i64)?;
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

    /// Writes a bulk memory step, whose length one register carries.
    fn emit_memory(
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
    fn emit_memory_constant(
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
                self.constant(bytes as i64, kind)?;
                self.put(OP_PREFIX_MISC)?;
                self.put_unsigned(u64::from(MISC_MEMORY_COPY))?;
                self.put_unsigned(0)?;
                self.put_unsigned(0)?;
                Ok(true)
            }
            MemoryHelper::Set => {
                self.push(Bank::Integer, destination, kind)?;
                self.push(Bank::Integer, source, Kind::I32)?;
                self.constant(bytes as i64, kind)?;
                self.put(OP_PREFIX_MISC)?;
                self.put_unsigned(u64::from(MISC_MEMORY_FILL))?;
                self.put_unsigned(0)?;
                Ok(true)
            }
            MemoryHelper::Compare => Ok(false),
        }
    }

    /// Refuses a vector step.
    ///
    /// `simd128` is a proposal rather than the language, and a module naming a
    /// `v128` instruction is refused whole by an engine that was not built
    /// with it. [`Machine::capabilities`] says `vector128: false` for that
    /// reason, so a backend reading it never reaches here.
    #[inline]
    fn emit_vector(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        bail!(
            Unsupported,
            "this machine writes no `simd128` instruction, and says so before \
             it is asked"
        )
    }

    /// Refuses an atomic step.
    ///
    /// Nothing runs beside this module, which is what
    /// [`Ordering::Single`] states, so an atomic is a plain step and a
    /// backend that read the capability never directs one.
    #[inline]
    fn emit_atomic(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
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
    /// `unreachable` alone would refuse without saying what was refused or
    /// where, and a guest shown a site is the whole point of carrying the
    /// program counter this far.
    fn emit_trap(&mut self, kind: u32, pc: u32) -> Result<()> {
        self.put(OP_I32_CONST)?;
        self.put_signed(i64::from(kind))?;
        self.put(OP_I32_CONST)?;
        self.put_signed(i64::from(pc))?;
        self.put_indexed(OP_CALL, FUNCTION_TRAP)?;
        self.put(OP_UNREACHABLE)
    }

    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        self.put(OP_RETURN)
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
/// The two register-plus-offset families are answered and the guarded ones are
/// not: those carry their address as one packed immediate, which is a shape
/// the directive this machine is handed cannot express. Every bound is read
/// off the tags [`Opcode`] names, so no number of the wire format is restated.
fn access(opcode: Opcode) -> Option<(bool, u32, bool)> {
    let tag = opcode.tag();
    let first = Opcode::XLoad8U32O32.tag();
    let last = Opcode::XLoad8U32G32.tag();
    if tag < first || tag >= last {
        return None;
    }
    let local = (tag - first) % 10;
    let width = match local {
        0 | 1 | 6 => 1,
        2 | 3 | 7 => 2,
        4 | 8 => 4,
        _ => 8,
    };
    Some((local < 6, width, local == 1 || local == 3))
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
        Opcode::Xshl32 => Rule::narrow(OP_I32_SHL),
        Opcode::Xshl64 => Rule::wide(OP_I64_SHL),
        Opcode::Xshr32S => Rule::narrow(OP_I32_SHR_S),
        Opcode::Xshr64S => Rule::wide(OP_I64_SHR_S),
        Opcode::Xshr32U => Rule::narrow(OP_I32_SHR_U),
        Opcode::Xshr64U => Rule::wide(OP_I64_SHR_U),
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
    Ok(match helper {
        _ if helper == MemoryHelper::Copy as u32 => MemoryHelper::Copy,
        _ if helper == MemoryHelper::Move as u32 => MemoryHelper::Move,
        _ if helper == MemoryHelper::Set as u32 => MemoryHelper::Set,
        _ if helper == MemoryHelper::Compare as u32 => MemoryHelper::Compare,
        _ => bail!(
            InvalidInput,
            "a directive names bulk memory helper {helper}, which PolyASM \
             does not carry"
        ),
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
/// which is why it is answered here rather than as a [`Rule`].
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
