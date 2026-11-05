use alloc::vec::Vec;

use polyasm_format::{
    access::{GuardedRegisters, guarded_immediate},
    bank::SCHEMA_SLOTS,
    census::Census,
    decode::{Fields, decoded},
    error::{Error as FormatError, ErrorKind as FormatErrorKind},
    executable::{
        self, AbiParam, Opcode, OperandLayout, PACKED_REGISTER_BITS,
        PACKED_REGISTER_MASK, PACKED_SHIFT_AMOUNT_MASK,
    },
    ir::{
        Architecture, Attributes, Program as IrProgram, Record as IrRecord,
        Request, Site as IrSite,
    },
    operands::OpCode,
    register::Register,
    result::Result as FormatResult,
    saved,
    syscall::{self, Id},
};

use ::wasm_direct_core::primitive::{Primitive, ShortPrimitive};

use crate::{
    consts::{BUCKET_SHIFT, BUCKETS_PAST_THE_LAST},
    portable::{
        error::{At, AtSite, Error, ErrorKind, Result},
        link::{LinkedImage, RawFunction},
        site::Site,
    },
};

#[derive(Clone, Debug)]
pub struct Instruction {
    /// The image address a relocation resolved for this row, zero for every
    /// row whose schema names none.
    ///
    /// The displacement row spends the four bytes a transfer spends on a
    /// landing on an address of the linked image instead, and the two are
    /// different numbers: read as a landing, an address rebases into an
    /// existing step ordinal of the row's own body and passes every landing
    /// check downstream. Both this and `immediate` carry it because the number
    /// is read once, in one expression, and the wide reading is what the
    /// transfer check and the interpreted lane already ask for.
    pub address: u32,
    /// The indexed relocation target named by an address-producing row.
    pub address_target_index: u32,
    /// The byte offset within an address-producing row's relocation target.
    pub address_target_offset: u32,
    /// Whether the linker resolved this address-producing row, in which case
    /// `address_target_index` holds the placed address.
    ///
    /// Set by [`decode_linked`] from [`LinkedImage::address_rows`];
    /// [`decode`] alone reads bodies with no relocation table beside them and
    /// leaves every row unlinked.
    pub address_linked: bool,
    pub aux: u32,
    pub immediate: i64,
    /// The step a `SteppedTarget` row adds before it compares, zero for every
    /// row whose schema names none.
    ///
    /// A field of its own beside `immediate`, because that field already
    /// carries this row's landing the way it carries every branch row's, and
    /// this row is the first of this registry to carry a landing *and* two
    /// constants. Folded into either of the other two, the step would read as
    /// the bound the sum is compared against, and the loop would end on the
    /// wrong turn with nothing stopping it.
    pub step: i32,
    /// Wide immediate of the byte shuffles and the vector constant, zero for
    /// every other opcode.
    ///
    /// For a shuffle, byte `i` of the mask names where output lane `i` reads
    /// from: zero through fifteen index the first source, sixteen through
    /// thirty-one the second, and a vector wider than 128 bits applies the
    /// same mask to every 128-bit lane on its own. For `Vconst128` the sixteen
    /// bytes are the value itself, which is the same shape read a lane at a
    /// time and the reason one field carries both.
    pub mask: u128,
    /// Record number of the function this instruction is decoded from.
    ///
    /// Every diagnostic the machine raises names it, and carrying it on the
    /// instruction is what lets one fetch be a single indexed load.
    pub function: u32,
    pub next: u32,
    /// Program-wide index of the instruction at `next`, absent where the
    /// following program counter names no decoded instruction.
    ///
    /// An `Option`, because the last instruction of an image has no
    /// successor, and a fetch reads `None` as the end of the walk and stops
    /// there.
    pub next_index: Option<u32>,
    pub opcode: Opcode,
    pub pc: u32,
    /// Untrusted target wish attached to this exact direct call site.
    /// Placement checks the callee on its own before honoring it.
    pub requested: Request,
    /// The register slots this row's schema named, in schema order.
    ///
    /// A closed name per slot: a named slot holds one of the thirty-two
    /// registers the format names, and a slot the schema leaves unnamed holds
    /// `None`, distinct from a slot naming register zero. `None` is
    /// [`::polyasm_format::decode::Fields::registers`]'s own statement of the
    /// same fact, so the value this decoder fills travels into that reader
    /// unchanged.
    pub regs: [Option<Register>; SCHEMA_SLOTS],
    /// Program-wide index of the instruction at `immediate`, absent where
    /// this opcode names no target.
    ///
    /// A control transfer that reads `immediate` as a target alone consults
    /// this; every other opcode leaves it `None`. `None` is that absence
    /// itself, so an opcode without a target stays apart from one whose
    /// target resolved to any index at all.
    pub target_index: Option<u32>,
    /// The landings a jump table holds, resolved in place and record-local.
    ///
    /// Record-local because this is what [`polyasm_format::decode::Fields`]
    /// borrows when one row is answered, and the trait that answers it names
    /// a step by its index within one record. A program-wide index handed
    /// there reads as a step of the record that asked, which for every record
    /// but the first is a different instruction that exists.
    ///
    /// `Option` because absence is a slot a jump table really has: an arm
    /// that no case picked and no default covers lands nowhere, and `None`
    /// keeps that apart from every ordinal a reader indexes by. Before the
    /// resolve pass this carries the wire's own landing, which is present for
    /// every arm the table wrote.
    pub arms: Vec<Option<u32>>,
}

#[derive(Clone, Debug)]
pub struct Function {
    /// Numerical request from the executable; native admission checks it.
    pub approximate_dot: Option<executable::ApproximateDot>,
    /// The target this record's offload request names, carried from the
    /// image unchanged and absent where the record names none.
    ///
    /// Kept beside the claims for the reason they are kept at all: a
    /// placement asks a record where it wanted to run as well as what it
    /// claims, and reading the bytes again would mean decoding the container
    /// a second time to answer a question the first decode already read.
    pub architecture: Option<Architecture>,
    /// What the record claims of itself, carried from the image unchanged.
    ///
    /// An offload request, which placement checks before it honors it. It is
    /// kept on the decoded body because this is what a placement asks about a
    /// record, and asking the bytes again would mean decoding the container a
    /// second time to answer a question the first decode already read.
    pub attributes: Attributes,
    /// Program-wide index of this function's first decoded instruction.
    pub first: u32,
    /// Decoded instruction count, so `first..first + count` is this body.
    pub count: u32,
    /// The name the compiler gave this body, kept for emitted symbols.
    pub name: ::alloc::string::String,
    pub params: Vec<AbiParam>,
    pub record: u32,
    pub returns: Vec<AbiParam>,
    pub start: u32,
}

impl Function {
    /// Answers this record's whole offload request, as the image wrote it.
    ///
    /// The two fields read as the one value they encode as, so a caller that
    /// is about to weigh machines asks once and gets both halves.
    #[inline]
    pub const fn requested(&self) -> Request {
        match self.architecture {
            None => Request::claiming(self.attributes),
            Some(architecture) => Request::onto(self.attributes, architecture),
        }
    }
}

/// One decoded program: every instruction in one program counter order, and
/// the functions as ranges over it.
///
/// The flat instruction vector is what makes a fetch an indexed load. The
/// decoded program counters ascend strictly across the whole vector (as
/// [`decode`] establishes once), so one binary search over it answers what a
/// per-function search answers, and every transfer whose target is known at
/// decode time skips the search altogether.
#[derive(Clone, Debug, Default)]
pub struct Program {
    /// For each `pc >> BUCKET_SHIFT`, the first instruction index whose
    /// program counter reaches that bucket.
    buckets: Vec<u32>,
    /// For each record number, the index into `functions`, absent where no
    /// decoded function carries that record number.
    by_record: Vec<Option<u32>>,
    functions: Vec<Function>,
    instructions: Vec<Instruction>,
}

impl Program {
    /// Returns the instruction one resolved index names.
    #[inline]
    pub fn at(&self, index: u32) -> Option<&Instruction> {
        self.instructions.get(usize::try_from(index).ok()?)
    }

    #[inline]
    pub fn function_by_record(&self, record: u32) -> Option<&Function> {
        let record = usize::try_from(record).ok()?;
        let index = (*self.by_record.get(record)?)?;
        self.functions.get(usize::try_from(index).ok()?)
    }

    /// Answers every host call this program makes, by the identifier each
    /// names.
    ///
    /// Read off the schema rather than off a name. `SyscallId` is the row that
    /// carries a syscall identifier, so a row added to the registry under it
    /// is walked here by the fact of its schema.
    ///
    /// Every schema is named, each by its own name rather than by a boolean:
    /// a `matches!` against one variant is as silent as a `_` arm, and a
    /// schema that splits leaves such a check answering `false` for the half
    /// that moved. Named one by one, a split stops the compilation here.
    pub fn host_calls(&self) -> impl Iterator<Item = Id> + '_ {
        self.instructions.iter().filter_map(|instruction| {
            match instruction.opcode.operand_layout() {
                OperandLayout::SyscallId => {
                    u8::try_from(instruction.aux).ok().and_then(Id::from_byte)
                }
                OperandLayout::None
                | OperandLayout::Site
                | OperandLayout::Target
                | OperandLayout::Record
                | OperandLayout::OneRegisterRecord
                | OperandLayout::TwoRegistersRecord
                | OperandLayout::ThreeRegistersRecord
                | OperandLayout::FourRegistersRecord
                | OperandLayout::Register
                | OperandLayout::RegisterIndirect
                | OperandLayout::RegisterTarget
                | OperandLayout::RegisterDisplacement
                | OperandLayout::RegisterRelocation
                | OperandLayout::TwoRegistersTarget
                | OperandLayout::RegisterImmediate8Target
                | OperandLayout::RegisterImmediate32Target
                | OperandLayout::SteppedTarget
                | OperandLayout::JumpTable
                | OperandLayout::TwoRegisters
                | OperandLayout::RegisterI8
                | OperandLayout::RegisterI16
                | OperandLayout::RegisterI32
                | OperandLayout::RegisterI64
                | OperandLayout::RegisterF64
                | OperandLayout::PackedRegisters
                | OperandLayout::PackedU6
                | OperandLayout::TwoRegistersU8
                | OperandLayout::TwoRegistersI8
                | OperandLayout::TwoRegistersU32
                | OperandLayout::AccumulateRegisters
                | OperandLayout::SelectRegisters
                | OperandLayout::WideMultiply
                | OperandLayout::CountedCopy
                | OperandLayout::CountedFill
                | OperandLayout::CountedCompare
                | OperandLayout::AddressOffsetLoad
                | OperandLayout::AddressOffsetStore
                | OperandLayout::AddressGuardedLoad
                | OperandLayout::AddressGuardedStore
                | OperandLayout::AddressIndexedLoad
                | OperandLayout::AddressIndexedStore
                | OperandLayout::U32
                | OperandLayout::TwoU16
                | OperandLayout::EpipeRunHost
                | OperandLayout::RuntimeWorkRead
                | OperandLayout::RuntimeWorkAbort
                | OperandLayout::RuntimeWorkWake
                | OperandLayout::PacketAbsolute
                | OperandLayout::PacketIndirect
                | OperandLayout::IntegerSpill
                | OperandLayout::IntegerRestore
                | OperandLayout::PacketRange
                | OperandLayout::PacketBoundary
                | OperandLayout::RuntimeWorkWakeCurrent
                | OperandLayout::AccumulateU32
                | OperandLayout::RegisterU32
                | OperandLayout::RegisterU128
                | OperandLayout::ThreeRegisters
                | OperandLayout::ThreeRegistersU8
                | OperandLayout::ThreeRegistersU128
                | OperandLayout::SixRegisters
                | OperandLayout::AtomicLoad
                | OperandLayout::AtomicStore
                | OperandLayout::Atomic => None,
            }
        })
    }

    /// Returns the program-wide index of the instruction starting at `pc`.
    ///
    /// The machine performs this one lookup for a transfer whose destination
    /// the guest computed: a return through the link register, an indirect
    /// call, or an indirect jump. The bucket index answers it in one probe
    /// plus a short forward walk through adjacent instructions, where a binary
    /// search over the flat vector spends a dozen probes on as many cache
    /// lines.
    #[inline]
    pub fn index_of(&self, pc: u32) -> Option<u32> {
        let bucket = usize::try_from(pc >> BUCKET_SHIFT).ok()?;
        let mut index = *self.buckets.get(bucket)?;
        while let Some(instruction) =
            self.instructions.get(usize::try_from(index).ok()?)
        {
            if instruction.pc == pc {
                return Some(index);
            }
            if instruction.pc > pc {
                return None;
            }
            index = index.checked_add(1)?;
        }
        None
    }

    /// Returns every record this program defines, in table order.
    pub fn records(&self) -> impl Iterator<Item = u32> + '_ {
        self.functions.iter().map(|function| function.record)
    }

    /// Returns the record whose body begins at one linked program counter.
    pub fn record_at(&self, start: u32) -> Option<u32> {
        self.functions
            .iter()
            .find(|function| function.start == start)
            .map(|function| function.record)
    }

    /// Returns how many records this program defines.
    ///
    /// The Cranelift lane gives every record one entry-table slot before it
    /// lowers anything, because a call whose callee is compiled later still
    /// needs a stable address to reach it through: mutual recursion has no
    /// order in which both callees stand compiled.
    pub fn record_count(&self) -> usize {
        self.functions.len()
    }

    /// Returns the entry-table slot one record owns.
    ///
    /// The image numbers records sparsely, so the slot is the record's
    /// position in this table rather than the record number itself.
    pub fn record_slot(&self, record: u32) -> Option<usize> {
        self.functions
            .iter()
            .position(|function| function.record == record)
    }

    /// Returns one record's decoded body and the program index it starts at.
    ///
    /// Every control transfer a decoded instruction names is a program-wide
    /// index, so a lowering that addresses one body by position needs the
    /// origin to subtract as much as it needs the slice.
    pub fn body_of(&self, record: u32) -> Option<(u32, &[Instruction])> {
        let function = self.function_by_record(record)?;
        let first = usize::try_from(function.first).ok()?;
        let count = usize::try_from(function.count).ok()?;
        let body = self.instructions.get(first..first.checked_add(count)?)?;
        Some((function.first, body))
    }
}

/// Decodes every linked function body into one program the machine fetches
/// from.
///
/// The machine fetches from the decoded body, and the linked extent still
/// names a 32-bit code range, so the decode adds the range up and stops when it
/// overflows `u32`.
#[::wasm_direct_core::tracing::instrument(
    name = "decode_program",
    level = Level::INFO,
    err(Display),
)]
pub fn decode(functions: &[RawFunction]) -> Result<Program> {
    let mut decoded = Vec::new();
    decoded
        .try_reserve_exact(functions.len())
        .map_err(|_| invalid_module())?;
    let mut instructions = Vec::new();
    for function in functions {
        let entry = Site {
            function: function.record,
            pc: function.start,
        };
        let first =
            u32::try_from(instructions.len()).map_err(|_| invalid(entry))?;
        decode_function(DecodingBody {
            function,
            instructions: &mut instructions,
        })?;
        let count = u32::try_from(instructions.len())
            .map_err(|_| invalid(entry))?
            .checked_sub(first)
            .ok_or_else(|| invalid(entry))?;
        function
            .start
            .checked_add(function.code_size)
            .ok_or_else(|| invalid(entry))?;
        decoded.push(Function {
            approximate_dot: function.approximate_dot,
            architecture: function.architecture,
            attributes: function.attributes,
            first,
            count,
            name: function.name.clone(),
            params: function.params.clone(),
            record: function.record,
            returns: function.returns.clone(),
            start: function.start,
        });
    }
    let disordered = instructions
        .iter()
        .zip(instructions.iter().skip(1))
        .find(|(first, second)| first.pc >= second.pc)
        .map(|(_, second)| second.pc);
    if let Some(pc) = disordered {
        return Err(invalid_at(pc));
    }
    let by_record = record_index(&decoded)?;
    let mut program = Program {
        buckets: buckets(&instructions)?,
        by_record,
        functions: decoded,
        instructions,
    };
    resolve_targets(&mut program)?;
    Ok(program)
}

/// Decodes every body of one linked image and marks the address rows the
/// linker resolved.
///
/// The linker overwrites a `DataAddress` or `FunctionAddress` operand with
/// the address its relocation resolved to and names the row in
/// [`LinkedImage::address_rows`]. A row named there answers that address
/// through [`IrProgram::linked_address`], so a consumer entering through the
/// IR door (the interpreter's `Bodies::from_ir`) reads the same placement the
/// byte-level opening reads from the original relocation table.
pub fn decode_linked(linked: &LinkedImage) -> Result<Program> {
    let mut program = decode(&linked.functions)?;
    for instruction in &mut program.instructions {
        if matches!(
            instruction.opcode,
            Opcode::DataAddress | Opcode::FunctionAddress
        ) && linked.address_rows.binary_search(&instruction.pc).is_ok()
        {
            instruction.address_linked = true;
        }
    }
    Ok(program)
}

/// Builds the record-numbered index `function_by_record` answers through.
///
/// Entry `r` names the position in `functions` of the first function decoded
/// under record `r`, so a lookup is one indexed load, with no scan over
/// every decoded function. A record no function carries stays `None`.
fn record_index(functions: &[Function]) -> Result<Vec<Option<u32>>> {
    let len = functions
        .iter()
        .filter_map(|function| usize::try_from(function.record).ok())
        .map(|record| record.saturating_add(1))
        .max()
        .unwrap_or_default();
    let mut table = Vec::new();
    table.try_reserve_exact(len).map_err(|_| invalid_module())?;
    table.resize(len, None);
    for (index, function) in functions.iter().enumerate() {
        let entry = Site {
            function: function.record,
            pc: function.start,
        };
        let index = u32::try_from(index).map_err(|_| invalid(entry))?;
        let slot = usize::try_from(function.record)
            .ok()
            .and_then(|record| table.get_mut(record))
            .ok_or_else(|| invalid(entry))?;
        if slot.is_none() {
            *slot = Some(index);
        }
    }
    Ok(table)
}

/// Builds the bucket index every guest-computed transfer starts its lookup at.
///
/// Entry `b` names the first instruction whose program counter reaches
/// `b << BUCKET_SHIFT`, so a lookup for any counter inside that bucket starts
/// at or before the instruction it wants and walks forward.
fn buckets(instructions: &[Instruction]) -> Result<Vec<u32>> {
    let last = match instructions.last() {
        Some(instruction) => instruction.pc,
        None => return Ok(Vec::new()),
    };
    let count = usize::try_from(last >> BUCKET_SHIFT)
        .ok()
        .and_then(|highest| highest.checked_add(BUCKETS_PAST_THE_LAST))
        .ok_or_else(|| Error::in_module(ErrorKind::NumericOverflow))?;
    let mut buckets = Vec::new();
    buckets
        .try_reserve_exact(count)
        .map_err(|_| invalid_at(last))?;
    let mut index = 0_u32;
    for bucket in 0..count {
        let base = u32::try_from(bucket)
            .ok()
            .and_then(|bucket| bucket.checked_shl(BUCKET_SHIFT))
            .ok_or_else(|| Error::in_module(ErrorKind::NumericOverflow))?;
        while instructions
            .get(index.to_usize())
            .is_some_and(|instruction| instruction.pc < base)
        {
            index = index.checked_add(1).ok_or_else(|| invalid_at(last))?;
        }
        buckets.push(index);
    }
    Ok(buckets)
}

/// One raw body, and the program's own step list it decodes onto the end of.
struct DecodingBody<'a, 'steps> {
    /// The body being decoded.
    function: &'a RawFunction,
    /// Every step decoded so far, appended to.
    instructions: &'steps mut Vec<Instruction>,
}

fn decode_function(decoding: DecodingBody<'_, '_>) -> Result<()> {
    let DecodingBody {
        function,
        instructions,
    } = decoding;
    let at = |pc| {
        invalid(Site {
            function: function.record,
            pc,
        })
    };
    let frames = executable::instructions(&function.code, function.code_size)
        .map_err(|_| at(function.start))?;
    let mut pc = function.start;
    for frame in frames {
        let next = pc
            .checked_add(u32::from(frame.advance()))
            .ok_or_else(|| at(pc))?;
        let operands = pc
            .checked_add(u32::from(frame.operand_offset()))
            .ok_or_else(|| at(pc))?;
        let mut cursor = Cursor {
            base: operands,
            bytes: frame.operands(),
            function: function.record,
            position: 0,
        };
        let decoded = decode_instruction(Decoding {
            cursor: &mut cursor,
            next,
            opcode: frame.opcode(),
            pc,
            requested: frame.requested(),
        })?;
        instructions.try_reserve(1).map_err(|_| at(pc))?;
        instructions.push(decoded);
        if !cursor.is_empty() {
            return Err(at(pc));
        }
        pc = next;
    }
    Ok(())
}

/// One frame the walk has reached, and the two counters that bracket it.
///
/// `pc` and `next` are both `u32`, so named fields keep them apart: every
/// relative target in the frame is measured from the counter in `pc`, and a
/// swapped pair resolves every branch in the body one frame further on while
/// the program still links, decodes and runs somewhere else.
struct Decoding<'a, 'bytes> {
    /// The reader positioned at this frame's operands.
    cursor: &'a mut Cursor<'bytes>,
    /// The counter the frame after this one begins at.
    next: u32,
    /// Which row this frame spells.
    opcode: Opcode,
    /// The counter this frame begins at.
    pc: u32,
    requested: Request,
}

fn decode_instruction(decoding: Decoding<'_, '_>) -> Result<Instruction> {
    let Decoding {
        cursor,
        next,
        opcode,
        pc,
        requested,
    } = decoding;
    let site = Site {
        function: cursor.function,
        pc,
    };
    let mut instruction = Instruction {
        address: 0,
        address_target_index: 0,
        address_target_offset: 0,
        address_linked: false,
        aux: 0,
        immediate: 0,
        step: 0,
        mask: 0,
        function: cursor.function,
        next,
        next_index: None,
        opcode,
        pc,
        requested,
        regs: [None; SCHEMA_SLOTS],
        target_index: None,
        arms: Vec::new(),
    };
    match opcode.operand_layout() {
        OperandLayout::None
        | OperandLayout::Site
        | OperandLayout::RuntimeWorkWakeCurrent => {}
        OperandLayout::Target | OperandLayout::Record => {
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::OneRegisterRecord | OperandLayout::RegisterTarget => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::TwoRegistersRecord
        | OperandLayout::TwoRegistersTarget => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::ThreeRegistersRecord => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.regs[2] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::FourRegistersRecord => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.regs[2] = Some(cursor.reg()?);
            instruction.regs[3] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::Register
        | OperandLayout::RegisterIndirect
        | OperandLayout::RuntimeWorkRead
        | OperandLayout::RuntimeWorkAbort
        | OperandLayout::RuntimeWorkWake => {
            instruction.regs[0] = Some(cursor.reg()?);
        }
        OperandLayout::RegisterDisplacement => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.address = cursor.target(pc)?;
            instruction.immediate = i64::from(instruction.address);
        }
        OperandLayout::RegisterRelocation => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.address_target_index = cursor.u32()?;
            instruction.address_target_offset = cursor.u32()?;
        }
        OperandLayout::RegisterImmediate8Target => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.aux = u32::from(cursor.byte()?);
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::RegisterImmediate32Target => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.aux = cursor.u32()?;
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::SteppedTarget => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.step = cursor.i32()?;
            instruction.aux = cursor.u32()?;
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::JumpTable => {
            instruction.regs[0] = Some(cursor.reg()?);
            let count = usize::try_from(cursor.u32()?)
                .ok()
                .filter(|count| *count != 0)
                .ok_or_else(|| invalid(site))?;
            instruction
                .arms
                .try_reserve_exact(count)
                .map_err(|_| invalid(site))?;
            for _ in 0..count {
                let origin = cursor.pc();
                instruction.arms.push(Some(cursor.target(origin)?));
            }
        }
        OperandLayout::PacketBoundary | OperandLayout::TwoRegisters => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
        }
        OperandLayout::RegisterI8 => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.byte()?.cast_signed());
        }
        OperandLayout::RegisterI16 => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.i16()?);
        }
        OperandLayout::RegisterI32 => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.i32()?);
        }
        OperandLayout::RegisterI64 | OperandLayout::RegisterF64 => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.immediate = cursor.i64()?;
        }
        OperandLayout::PackedRegisters => {
            instruction.regs = packed_registers(cursor.u16()?);
        }
        OperandLayout::PackedU6 => {
            let bits = cursor.u16()?;
            instruction.regs[0] = packed_field(PackedField {
                bits,
                mask: PACKED_REGISTER_MASK,
                shift: 0,
            });
            instruction.regs[1] = packed_field(PackedField {
                bits,
                mask: PACKED_REGISTER_MASK,
                shift: PACKED_REGISTER_BITS,
            });
            instruction.aux = u32::from(
                (bits >> (PACKED_REGISTER_BITS * 2)) & PACKED_SHIFT_AMOUNT_MASK,
            );
        }
        OperandLayout::TwoRegistersU8 => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.byte()?);
        }
        OperandLayout::TwoRegistersI8 => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.byte()?.cast_signed());
        }
        OperandLayout::TwoRegistersU32 => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.aux = cursor.u32()?;
        }
        OperandLayout::AccumulateRegisters
        | OperandLayout::SelectRegisters
        | OperandLayout::WideMultiply
        | OperandLayout::CountedCompare
        | OperandLayout::EpipeRunHost => {
            let [first, second, third, fourth, ..] = &mut instruction.regs;
            for register in [first, second, third, fourth] {
                *register = Some(cursor.reg()?);
            }
        }
        OperandLayout::PacketIndirect
        | OperandLayout::CountedCopy
        | OperandLayout::CountedFill
        | OperandLayout::ThreeRegisters => {
            let [first, second, third, ..] = &mut instruction.regs;
            for register in [first, second, third] {
                *register = Some(cursor.reg()?);
            }
        }
        OperandLayout::IntegerSpill | OperandLayout::IntegerRestore => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.aux = u32::from(cursor.u16()?);
        }
        OperandLayout::PacketRange => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.regs[2] = Some(cursor.reg()?);
            instruction.aux = cursor.u32()?;
        }
        OperandLayout::PacketAbsolute
        | OperandLayout::AddressOffsetLoad
        | OperandLayout::AtomicLoad => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.i32()?);
        }
        OperandLayout::AddressOffsetStore => {
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.i32()?);
            instruction.regs[0] = Some(cursor.reg()?);
        }
        OperandLayout::AddressGuardedLoad => {
            instruction.regs[0] = Some(cursor.reg()?);
            let word = cursor.u32()?;
            let named = GuardedRegisters::from_word(word)
                .ok_or_else(|| invalid(site))?;
            instruction.regs[1] = Some(named.base);
            instruction.regs[2] = Some(named.bound);
            instruction.regs[3] = Some(named.address);
            instruction.aux = u32::from(guarded_immediate(word));
        }
        OperandLayout::AddressGuardedStore => {
            let word = cursor.u32()?;
            instruction.regs[0] = Some(cursor.reg()?);
            let named = GuardedRegisters::from_word(word)
                .ok_or_else(|| invalid(site))?;
            instruction.regs[1] = Some(named.base);
            instruction.regs[2] = Some(named.bound);
            instruction.regs[3] = Some(named.address);
            instruction.aux = u32::from(guarded_immediate(word));
        }
        OperandLayout::AddressIndexedLoad => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.regs[2] = Some(cursor.reg()?);
            instruction.aux = u32::from(cursor.byte()?);
            instruction.immediate = i64::from(cursor.i32()?);
        }
        OperandLayout::AddressIndexedStore => {
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.regs[2] = Some(cursor.reg()?);
            instruction.aux = u32::from(cursor.byte()?);
            instruction.immediate = i64::from(cursor.i32()?);
            instruction.regs[0] = Some(cursor.reg()?);
        }
        OperandLayout::U32 => {
            instruction.aux = cursor.u32()?;
        }
        OperandLayout::TwoU16 => {
            let word = cursor.u32()?;
            instruction.immediate = i64::from(saved::extent(word));
            instruction.aux = saved::preserved(word);
        }
        OperandLayout::SyscallId => {
            let id = cursor.byte()?;
            if syscall::by_id(id).is_none() {
                return Err(unsupported(site));
            }
            instruction.aux = u32::from(id);
        }
        OperandLayout::AccumulateU32 | OperandLayout::RegisterU32 => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.aux = cursor.u32()?;
        }
        OperandLayout::ThreeRegistersU8 => {
            let [first, second, third, ..] = &mut instruction.regs;
            for register in [first, second, third] {
                *register = Some(cursor.reg()?);
            }
            instruction.aux = u32::from(cursor.byte()?);
        }
        OperandLayout::RegisterU128 => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.mask = cursor.u128()?;
        }
        OperandLayout::ThreeRegistersU128 => {
            let [first, second, third, ..] = &mut instruction.regs;
            for register in [first, second, third] {
                *register = Some(cursor.reg()?);
            }
            instruction.mask = cursor.u128()?;
        }
        OperandLayout::SixRegisters => {
            for register in &mut instruction.regs {
                *register = Some(cursor.reg()?);
            }
        }
        OperandLayout::AtomicStore => {
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.i32()?);
            instruction.regs[2] = Some(cursor.reg()?);
        }
        OperandLayout::Atomic => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.i32()?);
            instruction.regs[2] = Some(cursor.reg()?);
        }
    }
    Ok(instruction)
}

/// Checks every control transfer and records where each one lands.
///
/// This states the admission rule once for the whole program: a call names a
/// function entry, a jump or branch names an instruction inside the function
/// it leaves, and a jump table names one per arm. Resolving each accepted
/// target to its program-wide index here is what lets the machine transfer
/// control without searching for it.
///
/// `xpcadd` is the one exception the rule leaves open: it materializes either
/// a code or a linear-memory data address, and its consumer, rather than the
/// decoder, determines which address space contains the value.
fn resolve_targets(program: &mut Program) -> Result<()> {
    let pcs: Vec<u32> = program
        .instructions
        .iter()
        .map(|instruction| instruction.pc)
        .collect();
    let index_of = |pc: u32| -> Option<u32> {
        pcs.binary_search(&pc)
            .ok()
            .and_then(|index| u32::try_from(index).ok())
    };
    let entries: Vec<u32> = program
        .functions
        .iter()
        .map(|function| function.start)
        .collect();
    for function in &program.functions {
        let entry = Site {
            function: function.record,
            pc: function.start,
        };
        let (Ok(first), Ok(count)) = (
            usize::try_from(function.first),
            usize::try_from(function.count),
        ) else {
            return Err(invalid(entry));
        };
        let last = first.checked_add(count).ok_or_else(|| invalid(entry))?;
        for slot in first..last {
            let instruction = program
                .instructions
                .get(slot)
                .ok_or_else(|| invalid(entry))?;
            let site = Site {
                function: function.record,
                pc: instruction.pc,
            };
            let target = u32::try_from(instruction.immediate).ok();
            let resolved = match instruction.opcode.operand_layout() {
                OperandLayout::Record
                | OperandLayout::OneRegisterRecord
                | OperandLayout::TwoRegistersRecord
                | OperandLayout::ThreeRegistersRecord
                | OperandLayout::FourRegistersRecord => match target {
                    Some(target) if entries.binary_search(&target).is_ok() => {
                        index_of(target)
                    }
                    _ => return Err(invalid(site)),
                },
                OperandLayout::Target
                | OperandLayout::RegisterTarget
                | OperandLayout::TwoRegistersTarget
                | OperandLayout::RegisterImmediate8Target
                | OperandLayout::RegisterImmediate32Target
                | OperandLayout::SteppedTarget => {
                    match target.and_then(index_of) {
                        Some(index)
                            if usize::try_from(index).is_ok_and(|index| {
                                (first..last).contains(&index)
                            }) =>
                        {
                            Some(index)
                        }
                        _ => return Err(invalid(site)),
                    }
                }
                OperandLayout::RegisterDisplacement => {
                    if target.is_none() {
                        return Err(invalid(site));
                    }
                    None
                }
                OperandLayout::None
                | OperandLayout::Site
                | OperandLayout::Register
                | OperandLayout::RegisterIndirect
                | OperandLayout::RegisterRelocation
                | OperandLayout::JumpTable
                | OperandLayout::TwoRegisters
                | OperandLayout::RegisterI8
                | OperandLayout::RegisterI16
                | OperandLayout::RegisterI32
                | OperandLayout::RegisterI64
                | OperandLayout::RegisterF64
                | OperandLayout::PackedRegisters
                | OperandLayout::PackedU6
                | OperandLayout::TwoRegistersU8
                | OperandLayout::TwoRegistersI8
                | OperandLayout::TwoRegistersU32
                | OperandLayout::AccumulateRegisters
                | OperandLayout::SelectRegisters
                | OperandLayout::WideMultiply
                | OperandLayout::CountedCopy
                | OperandLayout::CountedFill
                | OperandLayout::CountedCompare
                | OperandLayout::AddressOffsetLoad
                | OperandLayout::AddressOffsetStore
                | OperandLayout::AddressGuardedLoad
                | OperandLayout::AddressGuardedStore
                | OperandLayout::AddressIndexedLoad
                | OperandLayout::AddressIndexedStore
                | OperandLayout::U32
                | OperandLayout::TwoU16
                | OperandLayout::SyscallId
                | OperandLayout::EpipeRunHost
                | OperandLayout::RuntimeWorkRead
                | OperandLayout::RuntimeWorkAbort
                | OperandLayout::RuntimeWorkWake
                | OperandLayout::PacketAbsolute
                | OperandLayout::PacketIndirect
                | OperandLayout::IntegerSpill
                | OperandLayout::IntegerRestore
                | OperandLayout::PacketRange
                | OperandLayout::PacketBoundary
                | OperandLayout::RuntimeWorkWakeCurrent
                | OperandLayout::AccumulateU32
                | OperandLayout::RegisterU32
                | OperandLayout::RegisterU128
                | OperandLayout::ThreeRegisters
                | OperandLayout::ThreeRegistersU8
                | OperandLayout::ThreeRegistersU128
                | OperandLayout::SixRegisters
                | OperandLayout::AtomicLoad
                | OperandLayout::AtomicStore
                | OperandLayout::Atomic => None,
            };
            let mut arms = Vec::new();
            arms.try_reserve_exact(instruction.arms.len())
                .map_err(|_| invalid(site))?;
            for arm in &instruction.arms {
                match arm.and_then(index_of).and_then(|index| {
                    usize::try_from(index)
                        .ok()
                        .filter(|index| (first..last).contains(index))?;
                    index.checked_sub(function.first)
                }) {
                    Some(local) => arms.push(Some(local)),
                    None => return Err(invalid(site)),
                }
            }
            let next = index_of(instruction.next);
            let instruction = program
                .instructions
                .get_mut(slot)
                .ok_or_else(|| invalid(site))?;
            instruction.next_index = next;
            instruction.target_index = resolved;
            instruction.arms = arms;
        }
    }
    Ok(())
}

/// Cuts the three registers one packed half-word names.
///
/// The three slots the schema leaves unnamed hold `None`, distinct from a slot
/// the wire spells as register zero.
fn packed_registers(bits: u16) -> [Option<Register>; SCHEMA_SLOTS] {
    [
        packed_field(PackedField {
            bits,
            mask: PACKED_REGISTER_MASK,
            shift: 0,
        }),
        packed_field(PackedField {
            bits,
            mask: PACKED_REGISTER_MASK,
            shift: PACKED_REGISTER_BITS,
        }),
        packed_field(PackedField {
            bits,
            mask: PACKED_REGISTER_MASK,
            shift: PACKED_REGISTER_BITS * 2,
        }),
        None,
        None,
        None,
    ]
}

/// One field of a packed operand, named rather than counted.
///
/// The three parts are all `u16`, so named fields keep them in place: a mask
/// handed where the shift belongs answers some register other than the one
/// the wire wrote, and that answer is a number in range that passes every
/// later check.
struct PackedField {
    /// The packed half-word the field is cut out of.
    bits: u16,
    /// The mask that keeps the field, applied after the shift.
    mask: u16,
    /// How far right the field sits in the half-word.
    shift: u16,
}

/// Answers whichever register one field of a packed operand names.
///
/// The mask keeps the narrowing to a byte lossless. A field wider than a byte,
/// or one whose five bits fall outside the bank the format declares, names no
/// register, and both answer the one absence `None`, distinct from register
/// zero.
#[inline]
fn packed_field(field: PackedField) -> Option<Register> {
    u8::try_from((field.bits >> field.shift) & field.mask)
        .ok()
        .and_then(Register::named)
}

/// One decode failure at the instruction the walk had reached.
#[inline]
fn invalid(site: Site) -> Error {
    Error::at_site(AtSite {
        kind: ErrorKind::InvalidModule,
        site,
    })
}

/// One decode failure that belongs to the module and to no body.
///
/// A header that disagrees with itself and an allocation that failed concern
/// the image as a whole rather than one record, so both halves stay absent.
#[inline]
fn invalid_module() -> Error {
    Error::in_module(ErrorKind::InvalidModule)
}

/// One decode failure at an instruction the module carries but no body owns.
///
/// The instruction stream is walked whole before it is split into records, so
/// a failure found there names a program counter and has no record to name
/// beside it.
#[inline]
fn invalid_at(pc: u32) -> Error {
    Error::at(At {
        function: None,
        kind: ErrorKind::InvalidModule,
        pc: Some(pc),
    })
}

/// One decode stop of an opcode this decoder declines to walk.
#[inline]
fn unsupported(site: Site) -> Error {
    Error::at_site(AtSite {
        kind: ErrorKind::UnsupportedInstruction,
        site,
    })
}

struct Cursor<'a> {
    base: u32,
    bytes: &'a [u8],
    function: u32,
    position: usize,
}

impl<'a> Cursor<'a> {
    #[inline]
    fn byte(&mut self) -> Result<u8> {
        let [byte] = self.chunk()?;
        Ok(byte)
    }

    /// Consumes exactly `N` bytes and answers them as a fixed array.
    ///
    /// The width is a type parameter rather than a length argument, so the
    /// signature fixes the step from the taken slice to the array the
    /// little-endian constructors want, and a short read answers the
    /// truncated image at the instruction it reached.
    #[inline]
    fn chunk<const N: usize>(&mut self) -> Result<[u8; N]> {
        let pc = self.pc();
        self.take(N)?.first_chunk::<N>().copied().ok_or_else(|| {
            invalid(Site {
                function: self.function,
                pc,
            })
        })
    }

    #[inline]
    fn i16(&mut self) -> Result<i16> {
        Ok(i16::from_le_bytes(self.chunk()?))
    }

    #[inline]
    fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.chunk()?))
    }

    #[inline]
    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.chunk()?))
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }

    fn pc(&self) -> u32 {
        self.base
            .saturating_add(u32::from_usize_or_max(self.position))
    }

    /// Names the register one wire byte spells, or stops the instruction.
    ///
    /// [`Register::named`] is the format's own width check, so the wire byte
    /// becomes a name at the boundary it is read at, which is also the one
    /// place the stop names the instruction it came from.
    fn reg(&mut self) -> Result<Register> {
        let pc = self.pc();
        let register = self.byte()?;
        Register::named(register).ok_or_else(|| {
            invalid(Site {
                function: self.function,
                pc,
            })
        })
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let pc = self.pc();
        let end = self.position.checked_add(len).ok_or_else(|| {
            invalid(Site {
                function: self.function,
                pc,
            })
        })?;
        let bytes = self.bytes.get(self.position..end).ok_or_else(|| {
            invalid(Site {
                function: self.function,
                pc,
            })
        })?;
        self.position = end;
        Ok(bytes)
    }

    fn target(&mut self, origin: u32) -> Result<u32> {
        let offset = i64::from(self.i32()?);
        i64::from(origin)
            .checked_add(offset)
            .and_then(|target| u32::try_from(target).ok())
            .ok_or_else(|| {
                invalid(Site {
                    function: self.function,
                    pc: origin,
                })
            })
    }

    #[inline]
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.chunk()?))
    }

    #[inline]
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.chunk()?))
    }

    #[inline]
    fn u128(&mut self) -> Result<u128> {
        Ok(u128::from_le_bytes(self.chunk()?))
    }
}

/// The decoded program answered through the one interface every stage after
/// a frontend reads.
///
/// This is the whole of what makes the shipping pipeline a composition rather
/// than a chain of concrete types: the artifact decodes a `.poly`
/// container into this struct and every lane walks it, so answering
/// [`IrProgram`] here costs one indexed accessor per method and hands a
/// backend the same instructions the machine executes. Nothing is copied and
/// nothing is re-decoded, which is why the trait is implemented on the
/// decoded form rather than on a second representation beside it.
///
/// The ordinal every method is indexed by is the **record number** the image
/// gave a body, rather than this program's dense position for it, because that
/// is the number a transfer, a relocation and a placement all name.
impl IrProgram for Program {
    /// Answers the record a run begins at.
    ///
    /// A decoded program carries no single entry (a work artifact is entered at
    /// whichever record its lifecycle table names), so this answers `None`. A
    /// backend that walks every record skips it, and one that wants a single
    /// entry learns there is none rather than receiving the first body by
    /// accident.
    #[inline]
    fn entry(&self) -> Option<u32> {
        None
    }

    /// Answers one past the highest record number this program defines.
    ///
    /// The record table is sparse (the image numbers records and this program
    /// keeps a slot for every number up to the highest), so the count is the
    /// span a walk of `0..records()` has to cover, and an ordinal naming no
    /// body answers `None` from [`IrProgram::record`].
    #[inline]
    fn records(&self) -> u32 {
        u32::from_usize_or_max(self.by_record.len())
    }

    /// Answers what one record is, apart from the steps in it.
    ///
    /// `pc` is the linked program counter the record's first instruction is
    /// given and `code_size` is how far one fetch of the whole body advances
    /// it, read off the last instruction's own `next` rather than summed, so
    /// a body whose steps leave gaps still answers its true span.
    fn record(&self, ordinal: u32) -> Option<IrRecord> {
        let function = self.function_by_record(ordinal)?;
        let last = function.first.checked_add(function.count)?.checked_sub(1);
        let end = last
            .and_then(|index| {
                self.instructions.get(usize::try_from(index).ok()?)
            })
            .map_or(function.start, |instruction| instruction.next);
        Some(IrRecord {
            ordinal: function.record,
            steps: function.count,
            pc: function.start,
            code_size: end.saturating_sub(function.start),
            answers: ::polyasm_format::answer::answered(&function.returns),
        })
    }

    /// Answers the name the image gave one record.
    ///
    /// Borrowed from the name the decode keeps for emitted symbols, so
    /// naming a record costs nothing. An ordinal naming no body answers the
    /// empty string, which is a name no image gives.
    #[inline]
    fn record_name(&self, ordinal: u32) -> &str {
        self.function_by_record(ordinal)
            .map_or("", |function| function.name.as_str())
    }

    #[inline]
    fn parameters(&self, record: u32) -> Option<&[AbiParam]> {
        Some(&self.function_by_record(record)?.params)
    }

    #[inline]
    fn returns(&self, record: u32) -> Option<&[AbiParam]> {
        Some(&self.function_by_record(record)?.returns)
    }

    /// Answers what one record claims of itself, as the image wrote it.
    ///
    /// The claims half of a guest's offload request: the compiler checked the
    /// claim while the guest was built, the producer wrote it onto the record
    /// at offset 5, this reads it back, and it travels from here as
    /// `Demands::requested`. The target half stands at offset 6 and is read
    /// through [`Program::request`] beside this.
    ///
    /// An ordinal naming no body claims nothing, which is the same answer a
    /// record that asked for nothing gives. That collapse is deliberate: a
    /// reader of this only narrows what it is willing to try, so reading
    /// "nothing" for an absent record costs it at most a machine it would have
    /// weighed and keeps every stop it would have made.
    #[inline]
    fn attributes(&self, record: u32) -> Attributes {
        self.function_by_record(record)
            .map_or(Attributes::NONE, |function| function.attributes)
    }

    /// Answers the whole offload request one record carries, as the image
    /// wrote it.
    ///
    /// Overridden rather than left to the default, because the default
    /// answers the claims and no target, and this program read a container
    /// whose records state both. A reader choosing which machines to ask gets
    /// the target the guest named from here and from nowhere else in this
    /// crate.
    ///
    /// An ordinal naming no body asks for nothing, which is the same answer a
    /// record that asked for nothing gives, and it collapses for the reason
    /// [`Program::attributes`] collapses: a reader of this only narrows what
    /// it is willing to try.
    #[inline]
    fn request(&self, record: u32) -> Request {
        self.function_by_record(record)
            .map_or(Request::NONE, Function::requested)
    }

    /// Answers how many steps one record carries.
    #[inline]
    fn length(&self, record: u32) -> u32 {
        self.function_by_record(record)
            .map_or(0, |function| function.count)
    }

    /// Answers one row of one record, as the row the format spells it.
    ///
    /// The decoded instruction already holds every field the format's own
    /// reader takes, so this fills them in and hands the reading back to
    /// `polyasm-format`, which stays the one reader of the registry.
    ///
    /// `landing` carries whichever of the two numbers the row's own source
    /// names, which [`Program::landing`] answers. `site` is the counter the
    /// step sits at, which is what the format's `(pc)` source is documented to
    /// be and what the `Trap` row emits its stop at; the step's index within
    /// its record is a different number, and answering it here would put every
    /// record's stop at a counter belonging to the first record.
    fn at(&self, site: IrSite) -> Option<OpCode<'_>> {
        decoded(&self.fields(self.instruction_at(site)?)?).ok()
    }

    /// Answers the record one call step enters.
    ///
    /// Answered through [`Program::entered`], the one walk of the function
    /// table, so a machine and a plugin asking what a call enters are told the
    /// same thing.
    fn callee(&self, site: IrSite) -> Option<u32> {
        self.entered(self.instruction_at(site)?)
    }

    /// Answers the counter the image gave one step.
    ///
    /// The decoded step kept the counter it was read at, so this hands that
    /// number back as read. A sum from the record's own start would miss it,
    /// because how far one step advances is a field of the encoded frame that
    /// a walk over the rows leaves behind.
    #[inline]
    fn counter(&self, site: IrSite) -> Option<u32> {
        Some(self.instruction_at(site)?.pc)
    }

    /// Answers the address the linker placed into one address row.
    ///
    /// A row [`decode_linked`] marked holds the resolved address in its
    /// `target_index` field, where the linker wrote it; every other row
    /// answers `None`.
    #[inline]
    fn linked_address(&self, site: IrSite) -> Option<u32> {
        let instruction = self.instruction_at(site)?;
        instruction
            .address_linked
            .then_some(instruction.address_target_index)
    }

    /// Stops a write of one step back over another.
    ///
    /// A decoded instruction carries resolved program-wide transfer indices
    /// and a bucket table addressed by program counter, both derived by
    /// [`decode`] from the whole program at once. A step written back through
    /// this door would carry a record-local target that nothing re-resolves,
    /// so the stop is at the site that asked rather than in a body that
    /// transfers to the wrong instruction.
    #[inline]
    fn replace(
        &mut self,
        _site: IrSite,
        _opcode: &OpCode<'_>,
    ) -> FormatResult<()> {
        Err(FormatError::module(FormatErrorKind::InvalidSection))
    }

    /// Stops a staged insertion.
    ///
    /// Every index this program holds (the flat instruction vector, the
    /// per-record ranges and the program-counter buckets) is a position in one
    /// array, so an inserted step moves all of them at once. Repairing that is
    /// the decode's work rather than a plugin's, so the answer here is a stop
    /// rather than a silent partial rewrite.
    #[inline]
    fn stage(
        &mut self,
        _site: IrSite,
        _opcode: &OpCode<'_>,
    ) -> FormatResult<()> {
        Err(FormatError::module(FormatErrorKind::InvalidSection))
    }

    /// Answers success, because [`IrProgram::stage`] stops every staged step
    /// and leaves nothing to commit.
    #[inline]
    fn commit(&mut self) -> FormatResult<()> {
        Ok(())
    }

    /// Answers an empty slice of linked read-only data.
    ///
    /// The constants a guest addresses belong to the artifact that holds the
    /// image, and this struct holds the decoded instructions alone. The empty
    /// slice says so rather than handing back bytes of some other section.
    #[inline]
    fn constants(&self) -> &[u8] {
        &[]
    }
}

impl Program {
    /// Answers this whole image counted on every axis the format names.
    ///
    /// The one call a reader comparing two `.poly` files makes. Every axis is
    /// the format's own — the registry's rows, the register files, the
    /// immediate fills and their magnitudes, and the adjacency of two rows
    /// inside one record — so a reading taken here names only what the format
    /// has a word for, and covers every row anybody adds.
    ///
    /// A record is opened per body and its steps counted through that borrow,
    /// so every adjacency stays inside one body. A body of no steps is still a
    /// record this answers, because a lost body is a difference and counting
    /// records from their first step would hide it.
    ///
    /// The steps are handed over as [`Fields`], which is the format's own
    /// name for what a decoder read for one row, through [`Program::fields`],
    /// so the wire is read once and the registry keeps one reading.
    #[must_use]
    pub fn census(&self) -> Census {
        let mut census = Census::EMPTY;
        for function in &self.functions {
            let mut record = census.record();
            let Some((_, body)) = self.body_of(function.record) else {
                continue;
            };
            for instruction in body {
                let Some(fields) = self.fields(instruction) else {
                    continue;
                };
                record.step(&fields);
            }
        }
        census
    }

    /// Answers what the decoder read for one step, in the format's own words.
    ///
    /// The whole of what a consumer needs to ask the format anything about a
    /// step, and the one place this program spells it, so the trait's own
    /// `at` and every tool that walks an image fill the twelve fields from the
    /// same places.
    ///
    /// `None` where the step names a record this program defines no body for,
    /// which is the one possible absence: a landing is read against the
    /// numbering of the body the step sits in, and without that body there is
    /// no honest landing to answer.
    #[must_use]
    pub fn fields<'a>(
        &'a self,
        instruction: &'a Instruction,
    ) -> Option<Fields<'a>> {
        let function = self.function_by_record(instruction.function)?;
        Some(Fields {
            opcode: instruction.opcode,
            registers: instruction.regs,
            immediate: instruction.immediate,
            auxiliary: instruction.aux,
            step: instruction.step,
            mask: instruction.mask,
            landing: self.landing(Landing {
                function,
                instruction,
            }),
            address: instruction.address,
            target_index: instruction.address_target_index,
            target_offset: instruction.address_target_offset,
            arms: &instruction.arms,
            site: instruction.pc,
        })
    }

    /// Answers the decoded step one site names.
    ///
    /// One bounds check and one index for every accessor that takes a site, so
    /// every accessor reads within the record the site names.
    #[inline]
    fn instruction_at(&self, site: IrSite) -> Option<&Instruction> {
        let function = self.function_by_record(site.record)?;
        (site.index < function.count).then_some(())?;
        let at =
            usize::try_from(function.first.checked_add(site.index)?).ok()?;
        self.instructions.get(at)
    }

    /// Answers the record one instruction enters, by ordinal.
    ///
    /// This program resolves every transfer to a program-wide instruction
    /// index, so what a call enters stands here and only has to be named:
    /// the index is turned into an ordinal by finding the body that holds it.
    ///
    /// The body is found by containment rather than by an equality against its
    /// first index, because a record the image left empty carries the same
    /// entry counter as the record decoded after it, and the resolved index is
    /// then the neighbour's first step rather than that record's. A body
    /// holding no step contains nothing, so a non-empty range is what says a
    /// record has a first living step, with no separate count comparison.
    fn entered(&self, instruction: &Instruction) -> Option<u32> {
        if !::polyasm_format::transfer::calls_direct(instruction.opcode) {
            return None;
        }
        let target = instruction.target_index?;
        let entered = self.functions.iter().find(|held| {
            held.first
                .checked_add(held.count)
                .is_some_and(|end| (held.first..end).contains(&target))
        })?;
        Some(entered.record)
    }

    /// Answers the one number a row's landing field carries, in the reading
    /// that row's own source names.
    ///
    /// `(target)` and `(record)` are one field of
    /// [`polyasm_format::decode::Fields`] and two numbers: a transfer inside a
    /// body reaches a step of that body and a direct call reaches a record.
    /// [`Program::entered`] answers for exactly the rows the registry gives
    /// `(record)` to, so the call's reading is taken where it is the one
    /// written and the record-local step everywhere else, and this spells one
    /// list of which rows are calls, the registry's own.
    ///
    /// A row whose schema names no landing reads neither source and is handed
    /// the absence itself, and the reader stops a row that names one and is
    /// handed the absence rather than sending it to step zero.
    #[inline]
    fn landing(&self, landing: Landing<'_>) -> Option<u32> {
        let Landing {
            function,
            instruction,
        } = landing;
        self.entered(instruction).or_else(|| {
            local_target(LocalTarget {
                function,
                resolved: instruction.target_index,
            })
        })
    }
}

/// One step, and the body whose numbering its landing is read against.
struct Landing<'a> {
    /// The body the step sits in.
    function: &'a Function,
    /// The step whose landing field is read.
    instruction: &'a Instruction,
}

/// One program-wide transfer index, and the body it is read as an index into.
struct LocalTarget<'a> {
    /// The body whose first step and step count fix the numbering.
    function: &'a Function,
    /// The transfer's program-wide index, and nothing where the decode left
    /// the transfer unresolved.
    resolved: Option<u32>,
}

/// Answers one program-wide transfer index as an index within its record.
///
/// `None` where the transfer stays unresolved or leaves the record, because
/// the trait's target is an index into one record and a number outside it
/// would read as one.
fn local_target(target: LocalTarget<'_>) -> Option<u32> {
    let LocalTarget { function, resolved } = target;
    let local = resolved?.checked_sub(function.first)?;
    (local < function.count).then_some(local)
}
