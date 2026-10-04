extern crate alloc;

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

use crate::portable::site::Site;

use crate::{
    consts::{BUCKET_SHIFT, BUCKETS_PAST_THE_LAST},
    portable::{
        error::{At, AtSite, Error, ErrorKind, Result},
        link::{LinkedImage, RawFunction},
    },
};

#[derive(Clone, Debug)]
pub struct Instruction {
    /// The image address a relocation resolved for this row, zero for every
    /// row whose schema names none.
    ///
    /// The displacement row spends the four bytes a transfer spends on a
    /// landing on an address of the linked image instead, and the two are not
    /// the same number: read as a landing, an address rebases into a step
    /// ordinal of the row's own body that exists, so nothing downstream
    /// refuses it. Both this and `immediate` carry it because the number is
    /// read once, in one expression, and the wide reading is what the
    /// transfer validation and the interpreted lane already ask for.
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
    /// A field of its own and not `immediate`, because that field already
    /// carries this row's landing the way it carries every branch row's, and
    /// a row is the first of this registry to carry a landing *and* two
    /// constants. Folded into either of the other two the step would be read
    /// as the bound the sum is compared against, and the loop would end on the
    /// wrong turn with nothing refusing it.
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
    /// An `Option`, because the last instruction
    /// of an image genuinely has no successor, and a fetch that read a
    /// reserved index as a position would walk off the vector instead of
    /// stopping.
    pub next_index: Option<u32>,
    pub opcode: Opcode,
    pub pc: u32,
    /// Untrusted target wish attached to this exact direct call site.
    /// Placement proves the callee independently before honoring it.
    pub requested: Request,
    /// The register slots this row's schema named, in schema order.
    ///
    /// A closed name per slot and never a wire byte. Six bytes stood here and
    /// they held two hundred and fifty-six values each where the format names
    /// thirty-two, so a slot the schema does not name and a slot naming
    /// register zero were the same number and nothing downstream could tell
    /// them apart. Absence is the `Option`, which is
    /// [`::polyasm_format::decode::Fields::registers`]'s own statement of the
    /// same fact, so the value this decoder fills travels into that reader
    /// unchanged.
    pub regs: [Option<Register>; SCHEMA_SLOTS],
    /// Program-wide index of the instruction at `immediate`, absent where
    /// this opcode names no target.
    ///
    /// Only a control transfer that reads `immediate` as a target consults
    /// this; every other opcode leaves it absent. `None` is that absence
    /// itself, and no reserved index, so an opcode that never had a target
    /// cannot be mistaken for one whose target resolved to the reserved
    /// value.
    pub target_index: Option<u32>,
    /// The landings a jump table holds, resolved in place and record-local.
    ///
    /// Record-local because this is what [`polyasm_format::decode::Fields`]
    /// borrows when one row is answered, and the trait that answers it names
    /// a step by its index within one record. A program-wide index handed
    /// there would be read as a step of the record that asked, which for
    /// every record but the first is a different instruction that exists.
    ///
    /// `Option` because absence is a slot a jump table really has: an arm
    /// that no case picked and no default covers lands nowhere, and a
    /// reserved number written there would be an ordinal a reader can index
    /// by. Before the resolve pass this carries the wire's own landing, which
    /// is present for every arm the table wrote.
    pub arms: Vec<Option<u32>>,
}

#[derive(Clone, Debug)]
pub struct Function {
    /// Numerical request from the executable; native admission proves it.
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
    /// An offload request and never a proof. It is kept on the decoded body
    /// because this is what a placement asks about a record, and asking the
    /// bytes again would mean decoding the container a second time to answer
    /// a question the first decode already read.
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
/// decoded program counters ascend strictly across the whole vector (proven
/// once, in [`decode`]), so one binary search over it answers exactly what the
/// per-function search nested inside a per-function search answered, and every
/// transfer whose target is known at decode time never performs it.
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
    /// Read off the schema and not off a name. `SyscallId` is the row that
    /// carries a syscall identifier, so a row added to the registry under it
    /// is walked here by the fact of its schema; a name asked instead answered
    /// for exactly the one row whoever wrote it had in mind.
    ///
    /// Every schema is named, and none of them by a boolean. A `matches!`
    /// against one variant is as silent as a `_` arm: a schema that splits
    /// leaves the test answering `false` for the half that moved, and nothing
    /// says so. Named one by one, a split stops the compilation here.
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
    /// This is the one lookup the machine still performs, and only for a
    /// transfer whose destination the guest computed: a return through the
    /// link register, an indirect call, or an indirect jump. A binary search
    /// over the whole flat vector answered it in a dozen probes that each
    /// landed on a different cache line; the bucket index answers it in one
    /// probe plus a short forward walk through adjacent instructions.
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
    /// Records are numbered by the image, not densely, so the slot is the
    /// record's position in this table rather than the record number itself.
    pub fn record_slot(&self, record: u32) -> Option<usize> {
        self.functions
            .iter()
            .position(|function| function.record == record)
    }

    /// Returns the record one transfer enters at its first instruction.
    ///
    /// A call is a transfer to a whole body, so the compiled lane reaches it
    /// through that body's single entry point. A transfer landing anywhere
    /// else inside a record is not that, and answering it with the record's
    /// entry would run instructions the guest never asked for, so it is left
    /// unresolved and refused by the caller.
    pub fn record_entered_at(&self, index: u32) -> Option<u32> {
        self.functions
            .iter()
            .find(|function| function.first == index && function.count != 0)
            .map(|function| function.record)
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

    /// Returns this function's decoded body.
    #[cfg(test)]
    pub fn body(&self, record: u32) -> &[Instruction] {
        let function = self
            .function_by_record(record)
            .unwrap_or_else(|| unreachable!("no such record"));
        let (Ok(first), Ok(count)) = (
            usize::try_from(function.first),
            usize::try_from(function.count),
        ) else {
            return &[];
        };
        first
            .checked_add(count)
            .and_then(|end| self.instructions.get(first..end))
            .unwrap_or_default()
    }
}

/// Decodes every linked function body into one program the machine fetches
/// from.
///
/// The linked extent has to name a 32-bit code range even though the decoded
/// body, not the range, is what the machine now fetches from, so the range is
/// still added up and refused when it does not fit.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "decode_program",
    level = tracing::Level::INFO,
    skip(functions),
    err(Display),
))]
pub fn decode(functions: &[RawFunction]) -> Result<Program> {
    let mut decoded = Vec::new();
    decoded
        .try_reserve_exact(functions.len())
        .map_err(|_| invalid_module())?;
    let mut instructions = Vec::new();
    for function in functions {
        let first = u32::try_from(instructions.len()).map_err(|_| {
            invalid(Site {
                function: function.record,
                pc: function.start,
            })
        })?;
        decode_function(DecodingBody {
            function,
            instructions: &mut instructions,
        })?;
        let count = u32::try_from(instructions.len())
            .map_err(|_| {
                invalid(Site {
                    function: function.record,
                    pc: function.start,
                })
            })?
            .checked_sub(first)
            .ok_or_else(|| {
                invalid(Site {
                    function: function.record,
                    pc: function.start,
                })
            })?;
        function
            .start
            .checked_add(function.code_size)
            .ok_or_else(|| {
                invalid(Site {
                    function: function.record,
                    pc: function.start,
                })
            })?;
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
        if matches!(instruction.opcode, Opcode::DataAddress | Opcode::FunctionAddress)
            && linked.address_rows.binary_search(&instruction.pc).is_ok()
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
        let index = u32::try_from(index).map_err(|_| {
            invalid(Site {
                function: function.record,
                pc: function.start,
            })
        })?;
        let slot = usize::try_from(function.record)
            .ok()
            .and_then(|record| table.get_mut(record))
            .ok_or_else(|| {
                invalid(Site {
                    function: function.record,
                    pc: function.start,
                })
            })?;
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
    let frames = executable::instructions(&function.code, function.code_size)
        .map_err(|_| {
        invalid(Site {
            function: function.record,
            pc: function.start,
        })
    })?;
    let mut pc = function.start;
    for frame in frames {
        let next =
            pc.checked_add(u32::from(frame.advance())).ok_or_else(|| {
                invalid(Site {
                    function: function.record,
                    pc,
                })
            })?;
        let operands = pc
            .checked_add(u32::from(frame.operand_offset()))
            .ok_or_else(|| {
                invalid(Site {
                    function: function.record,
                    pc,
                })
            })?;
        let mut cursor = Cursor {
            base: operands,
            bytes: frame.operands(),
            function: function.record,
            position: 0,
        };
        let mut decoded = decode_instruction(Decoding {
            cursor: &mut cursor,
            next,
            opcode: frame.opcode(),
            pc,
            requested: frame.requested(),
        })?;
        decoded.function = function.record;
        instructions.try_reserve(1).map_err(|_| {
            invalid(Site {
                function: function.record,
                pc,
            })
        })?;
        instructions.push(decoded);
        if !cursor.is_empty() {
            return Err(invalid(Site {
                function: function.record,
                pc,
            }));
        }
        pc = next;
    }
    Ok(())
}

/// One frame the walk has reached, and the two counters that bracket it.
///
/// `pc` and `next` were adjacent `u32` parameters, and exchanged they still
/// decode: every relative target in the frame is measured from the counter
/// handed as `pc`, so a swapped call resolves every branch in the body one
/// frame further on and the program still links, still decodes, and runs
/// somewhere else.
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
    let mut instruction = Instruction {
        address: 0,
        address_target_index: 0,
        address_target_offset: 0,
        address_linked: false,
        aux: 0,
        immediate: 0,
        step: 0,
        mask: 0,
        function: 0,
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
        OperandLayout::None => {}
        OperandLayout::Site => {}
        OperandLayout::Target => {
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::Record => {
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::OneRegisterRecord => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::TwoRegistersRecord => {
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
        OperandLayout::Register => {
            instruction.regs[0] = Some(cursor.reg()?);
        }
        OperandLayout::RegisterIndirect => {
            instruction.regs[0] = Some(cursor.reg()?);
        }
        OperandLayout::RegisterTarget => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.target(pc)?);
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
        OperandLayout::TwoRegistersTarget => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.target(pc)?);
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
                .ok_or_else(|| {
                    invalid(Site {
                        function: cursor.function,
                        pc,
                    })
                })?;
            instruction.arms.try_reserve_exact(count).map_err(|_| {
                invalid(Site {
                    function: cursor.function,
                    pc,
                })
            })?;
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
        OperandLayout::RegisterI64 => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.immediate = cursor.i64()?;
        }
        OperandLayout::RegisterF64 => {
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
        | OperandLayout::CountedCompare => {
            let [first, second, third, fourth, ..] = &mut instruction.regs;
            for register in [first, second, third, fourth] {
                *register = Some(cursor.reg()?);
            }
        }
        OperandLayout::PacketIndirect
        | OperandLayout::CountedCopy
        | OperandLayout::CountedFill => {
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
        OperandLayout::PacketAbsolute | OperandLayout::AddressOffsetLoad => {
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
            let named = GuardedRegisters::from_word(word).ok_or_else(|| {
                invalid(Site {
                    function: cursor.function,
                    pc,
                })
            })?;
            instruction.regs[1] = Some(named.base);
            instruction.regs[2] = Some(named.bound);
            instruction.regs[3] = Some(named.address);
            instruction.aux = u32::from(guarded_immediate(word));
        }
        OperandLayout::AddressGuardedStore => {
            let word = cursor.u32()?;
            instruction.regs[0] = Some(cursor.reg()?);
            let named = GuardedRegisters::from_word(word).ok_or_else(|| {
                invalid(Site {
                    function: cursor.function,
                    pc,
                })
            })?;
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
                return Err(unsupported(Site {
                    function: cursor.function,
                    pc,
                }));
            }
            instruction.aux = u32::from(id);
        }
        OperandLayout::EpipeRunHost => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.regs[2] = Some(cursor.reg()?);
            instruction.regs[3] = Some(cursor.reg()?);
        }
        OperandLayout::RuntimeWorkRead => {
            instruction.regs[0] = Some(cursor.reg()?);
        }
        OperandLayout::RuntimeWorkAbort => {
            instruction.regs[0] = Some(cursor.reg()?);
        }
        OperandLayout::RuntimeWorkWake => {
            instruction.regs[0] = Some(cursor.reg()?);
        }
        OperandLayout::RuntimeWorkWakeCurrent => {}
        OperandLayout::AccumulateU32 | OperandLayout::RegisterU32 => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.aux = cursor.u32()?;
        }
        OperandLayout::ThreeRegisters => {
            let [first, second, third, ..] = &mut instruction.regs;
            for register in [first, second, third] {
                *register = Some(cursor.reg()?);
            }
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
        OperandLayout::AtomicLoad => {
            instruction.regs[0] = Some(cursor.reg()?);
            instruction.regs[1] = Some(cursor.reg()?);
            instruction.immediate = i64::from(cursor.i32()?);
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

/// Validates every control transfer and records where each one lands.
///
/// This states the same admission rule the per-instruction search restated
/// on every fetch: a call names a function entry, a jump or branch
/// names an instruction inside the function it leaves, and a jump table names
/// one per arm. Resolving each accepted target to its program-wide index here
/// is what lets the machine transfer control without searching for it.
///
/// `xpcadd` is the one exception the rule leaves open: it materializes either
/// a code or a linear-memory data address, and its consumer, not the decoder,
/// determines which address space must contain the value.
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
        let (Ok(first), Ok(count)) = (
            usize::try_from(function.first),
            usize::try_from(function.count),
        ) else {
            return Err(invalid(Site {
                function: function.record,
                pc: function.start,
            }));
        };
        let last = first.checked_add(count).ok_or_else(|| {
            invalid(Site {
                function: function.record,
                pc: function.start,
            })
        })?;
        for slot in first..last {
            let instruction =
                program.instructions.get(slot).ok_or_else(|| {
                    invalid(Site {
                        function: function.record,
                        pc: function.start,
                    })
                })?;
            let record = function.record;
            let pc = instruction.pc;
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
                    _ => {
                        return Err(invalid(Site {
                            function: record,
                            pc,
                        }));
                    }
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
                        _ => {
                            return Err(invalid(Site {
                                function: record,
                                pc,
                            }));
                        }
                    }
                }
                OperandLayout::RegisterDisplacement => {
                    if target.is_none() {
                        return Err(invalid(Site {
                            function: record,
                            pc,
                        }));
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
                .map_err(|_| {
                    invalid(Site {
                        function: record,
                        pc,
                    })
                })?;
            for arm in &instruction.arms {
                match arm.and_then(index_of).and_then(|index| {
                    usize::try_from(index)
                        .ok()
                        .filter(|index| (first..last).contains(index))?;
                    index.checked_sub(function.first)
                }) {
                    Some(local) => arms.push(Some(local)),
                    None => {
                        return Err(invalid(Site {
                            function: record,
                            pc,
                        }));
                    }
                }
            }
            let next = index_of(instruction.next);
            let instruction =
                program.instructions.get_mut(slot).ok_or_else(|| {
                    invalid(Site {
                        function: record,
                        pc,
                    })
                })?;
            instruction.next_index = next;
            instruction.target_index = resolved;
            instruction.arms = arms;
        }
    }
    Ok(())
}

/// Cuts the three registers one packed half-word names.
///
/// The three slots the schema does not name hold nothing. They held register
/// zero, which the schema never wrote and which a reader could not tell from
/// a slot the wire really did spell as register zero.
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
/// Three `u16` stood in a row as parameters, and every pair of them exchanges
/// without a word from the compiler: a call handing the mask where the shift
/// belongs answers a register the wire never wrote, and the answer is a
/// number in range, so nothing below it refuses.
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
/// The mask is what makes the narrowing lossless, so a field wider than a
/// byte cannot arrive here. A field that somehow did names no register, and
/// so does a field whose five bits fall outside the bank the format declares.
/// Both are the same absence and both are answered as one: a fallback of
/// register zero stood here, and it was a register name no wire byte spelled
/// that every reader below took for one the guest had written.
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
/// A header that disagrees with itself and an allocation that failed are
/// about the image and not about any one record, so neither half is named.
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

/// One decode refusal of an opcode this decoder declines to walk.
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
    /// The width is a type parameter, and no length argument, so the
    /// step from the taken slice to the array the little-endian constructors
    /// want is proved by the signature. Each of the six widths once asserted
    /// that step after the fact, at the one place a short read would have
    /// been reported as a broken invariant, hiding the truncated image.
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

    /// Names the register one wire byte spells, or refuses the instruction.
    ///
    /// The width test that stood here compared the byte against
    /// [`REGISTER_SET_WIDTH`] and answered the byte. That is
    /// [`Register::named`]'s own test written a second time, right only while
    /// the two agree, and it answered a number that still had to be trusted
    /// by everything downstream. Asking the format narrows the wire byte to a
    /// name at the boundary it is read at, which is the only place the
    /// refusal can name the instruction it came from.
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

    fn target(&mut self, instruction: u32) -> Result<u32> {
        let origin = instruction;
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
/// gave a body, not this program's dense position for it, because that is the
/// number a transfer, a relocation and a placement all name.
impl IrProgram for Program {
    /// Answers the record a run begins at.
    ///
    /// A decoded program carries no single entry (a work artifact is entered at
    /// whichever record its lifecycle table names), so this answers `None`. A
    /// backend that walks every record never reads it, and one that wants a
    /// single entry is told there is none rather than being given the first
    /// body by accident.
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
    /// a body whose steps are not contiguous still answers its true span.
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

    /// Answers what one record claims of itself, as the image wrote it.
    ///
    /// The claims half of a guest's offload request: the compiler proved the
    /// claim while the guest was built, the producer wrote it onto the record
    /// at offset 5, this reads it back, and it travels from here as
    /// `Demands::requested`. The target half stands at offset 6 and is read
    /// through [`Program::request`] beside this.
    ///
    /// An ordinal naming no body claims nothing, which is the same answer a
    /// record that asked for nothing gives. That collapse is deliberate: a
    /// reader of this may only narrow what it is willing to try, so reading
    /// "nothing" for a record that is not there costs it a machine it would
    /// have weighed and never a machine it would have refused.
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
    /// [`Program::attributes`] collapses: a reader of this may only narrow
    /// what it is willing to try.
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
    /// `polyasm-format`. Writing the arms of the row here instead would be a
    /// second reader of the same registry, and the two would drift the first
    /// time a row was added.
    ///
    /// `landing` carries whichever of the two numbers the row's own source
    /// names, which [`Program::landing`] answers. `site` is the counter the
    /// step sits at, which is what the format's `(pc)` source is documented to
    /// be and what the `Trap` row emits its refusal at; the step's index
    /// within its record is not that number and answering it here would put
    /// every record's refusal at a counter belonging to the first record.
    fn at(&self, site: IrSite) -> Option<OpCode<'_>> {
        decoded(&self.fields(self.instruction_at(site)?)?).ok()
    }

    /// Answers the record one call step enters.
    ///
    /// One walk of the function table and not a second, so a machine and a
    /// plugin asking what a call enters are told the same thing.
    fn callee(&self, site: IrSite) -> Option<u32> {
        self.entered(self.instruction_at(site)?)
    }

    /// Answers the counter the image gave one step.
    ///
    /// The decoded step kept the counter it was read at, so this is that
    /// number handed back and nothing derived. It is not summed from the
    /// record's own start, because how far one step advances is a field of
    /// the encoded frame and a walk over the rows cannot recover it.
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

    /// Refuses to write one step back over another.
    ///
    /// A decoded instruction carries resolved program-wide transfer indices
    /// and a bucket table addressed by program counter, both derived by
    /// [`decode`] from the whole program at once. A step written back through
    /// this door would carry a record-local target that nothing re-resolves,
    /// so the refusal is at the site that asked rather than in a body that
    /// transfers to the wrong instruction.
    #[inline]
    fn replace(
        &mut self,
        _site: IrSite,
        _opcode: &OpCode<'_>,
    ) -> FormatResult<()> {
        Err(FormatError::module(FormatErrorKind::InvalidSection))
    }

    /// Refuses to stage an insertion.
    ///
    /// Every index this program holds (the flat instruction vector, the
    /// per-record ranges and the program-counter buckets) is a position in one
    /// array, so an inserted step moves all of them at once. Repairing that is
    /// the decode's work and not a plugin's, which is why the answer here is a
    /// refusal and not a silent partial rewrite.
    #[inline]
    fn stage(
        &mut self,
        _site: IrSite,
        _opcode: &OpCode<'_>,
    ) -> FormatResult<()> {
        Err(FormatError::module(FormatErrorKind::InvalidSection))
    }

    /// Answers success, because nothing can be staged.
    #[inline]
    fn commit(&mut self) -> FormatResult<()> {
        Ok(())
    }

    /// Answers no linked read-only data.
    ///
    /// The constants a guest addresses belong to the artifact that holds the
    /// image, not to the decoded instructions, and this struct is only the
    /// latter. Answering an empty slice says so rather than handing back
    /// bytes that would be some other section's.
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
    /// inside one record — so a reading taken here cannot name a thing the
    /// format has no word for, and cannot go short by a row somebody added.
    ///
    /// A record is opened per body and its steps counted through that borrow,
    /// so no adjacency is ever formed between the last step of one body and
    /// the first of the next. A body of no steps is still a record this
    /// answers, because a lost body is a difference and counting records from
    /// their first step would hide it.
    ///
    /// The steps are handed over as [`Fields`], which is the format's own
    /// name for what a decoder read for one row, through [`Program::fields`].
    /// Nothing here re-reads the wire and nothing here spells a second
    /// reading of the registry.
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
    /// step, and the one place this program spells it. Two readers wrote the
    /// twelve fields themselves before this existed — the trait's own `at`
    /// and every tool that walked an image — and a field filled from the
    /// wrong place in one of them is a step the format answers about
    /// truthfully and a step the image does not hold.
    ///
    /// `None` where the step names a record this program defines no body for,
    /// which is the one thing that can be missing: a landing is read against
    /// the numbering of the body the step sits in, and there is no honest
    /// landing to answer without one.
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
    /// One bounds check and one index for every accessor that takes a site.
    /// Three copies of the same two lines stood here, and a relaxation of one
    /// of them would have let one accessor read a neighbouring record's step
    /// while the other two still refused.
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
    /// The body is found by containment and not by an equality against its
    /// first index, because a record the image left empty carries the same
    /// entry counter as the record decoded after it and the resolved index is
    /// then the neighbour's first step rather than that record's. A body
    /// holding no step contains nothing, so the range being non-empty is what
    /// says a record has a first living step and no separate count comparison
    /// restates it.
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
    /// written and the record-local step everywhere else, and no second list
    /// of which rows are calls is spelled here.
    ///
    /// A row whose schema names no landing reads neither source and is handed
    /// the absence itself, and a row that names one and is handed the absence
    /// is refused by the reader rather than sent to step zero.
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
    /// The transfer's program-wide index, and nothing where the transfer was
    /// never resolved.
    resolved: Option<u32>,
}

/// Answers one program-wide transfer index as an index within its record.
///
/// `None` where the transfer is never resolved or where it leaves the
/// record, because the trait's target is an index into one record and a
/// number that is not one would be read as if it are.
fn local_target(target: LocalTarget<'_>) -> Option<u32> {
    let LocalTarget { function, resolved } = target;
    let local = resolved?.checked_sub(function.first)?;
    (local < function.count).then_some(local)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use polyasm_format::executable::{
        ATOMIC_SPELLINGS, AtomicOperation, AtomicSpelling, InstructionRecord,
        InstructionStream, ScalarType as AbiType,
    };

    use super::*;

    /// The guest address register the guarded fixture word names.
    ///
    /// The four numbers below are distinct so that a promotion writing the
    /// right count of slots in the wrong order still fails: every slot holds
    /// a value no other slot holds.
    const G32_ADDRESS: Register = Register::R4;

    /// The linear-memory base register the guarded fixture word names.
    const G32_BASE: Register = Register::R1;

    /// The bound register the guarded fixture word names.
    const G32_BOUND: Register = Register::R2;

    /// The immediate half the guarded fixture word carries.
    const G32_IMMEDIATE: u16 = 8;

    #[test]
    fn private_slot_rows_decode_full_indices_without_guest_addresses() {
        for opcode in [Opcode::XSpill64, Opcode::XRestore64] {
            for slot in [0_u16, 255, 256, 0x1234, 0xffff] {
                let mut operands = vec![Register::R31.number()];
                operands.extend_from_slice(&slot.to_le_bytes());
                let stream =
                    InstructionStream::try_encoded(&[InstructionRecord {
                        advance: 5,
                        opcode,
                        operand_offset: 2,
                        operands,
                    }])
                    .unwrap();
                let raw = RawFunction {
                    approximate_dot: None,
                    architecture: None,
                    attributes: Attributes::NONE,
                    code: stream.bytes().to_vec(),
                    code_size: stream.code_size(),
                    name: ::alloc::string::String::new(),
                    params: Vec::new(),
                    record: 7,
                    returns: Vec::new(),
                    start: 16,
                };
                let program = decode(&[raw]).unwrap();
                let instruction = &program.body(7)[0];
                assert_eq!(instruction.opcode, opcode);
                assert_eq!(
                    instruction.regs,
                    [Some(Register::R31), None, None, None, None, None]
                );
                assert_eq!(instruction.aux, u32::from(slot));
                assert_eq!(instruction.immediate, 0);
                assert_eq!(instruction.address, 0);
                let fields = program.fields(instruction).unwrap();
                let decoded = polyasm_format::decode::decoded(&fields).unwrap();
                let carried_slot = match decoded {
                    polyasm_format::operands::OpCode::XSpill64(operands) => {
                        operands.slot
                    }
                    polyasm_format::operands::OpCode::XRestore64(operands) => {
                        operands.slot
                    }
                    _ => unreachable!(),
                };
                assert_eq!(
                    carried_slot,
                    polyasm_format::spill::Slot { index: slot }
                );
            }
        }
    }

    fn function(code: &[u8]) -> RawFunction {
        let stream = executable_records(code)
            .and_then(|records| InstructionStream::try_encoded(&records).ok());
        RawFunction {
            approximate_dot: None,
            architecture: None,
            attributes: Attributes::NONE,
            code: stream.as_ref().map_or_else(
                || code.to_vec(),
                |stream| stream.bytes().to_vec(),
            ),
            code_size: stream.as_ref().map_or_else(
                || {
                    u32::try_from(code.len())
                        .expect("a fixture body fits a size")
                },
                InstructionStream::code_size,
            ),
            name: ::alloc::string::String::new(),
            params: Vec::new(),
            record: 7,
            returns: Vec::new(),
            start: 16,
        }
    }

    /// One record's offload request reaches a walk, and no other record's.
    ///
    /// The last link of the chain the guest's marker starts: the compiler
    /// proves the property, a producer writes the claim onto the record, the
    /// container carries it, and this is where a walk asks for it and gets it
    /// back. Beyond here the figure is copied once, into
    /// `Demands::requested`, and a placement reads it to decide which
    /// machines are worth weighing.
    ///
    /// Two records and not one, because a program-wide answer would satisfy a
    /// test of a single record: the body that asked is asserted beside the
    /// body that did not, so a reader that lost the record ordinal fails here
    /// rather than passing on the one it happened to be handed.
    #[test]
    fn a_records_offload_request_reaches_a_walk_of_that_record() {
        let mut requested = function(&[]);
        requested.attributes = Attributes::ACCELERATOR;
        requested.record = 7;
        let mut silent = function(&[]);
        silent.record = 9;
        silent.start = 4096;
        let program =
            decode(&[requested, silent]).expect("two empty bodies decode");
        assert_eq!(
            IrProgram::attributes(&program, 7),
            Attributes::ACCELERATOR,
            "the record that asked did not get its request back",
        );
        assert_eq!(
            IrProgram::attributes(&program, 9),
            Attributes::NONE,
            "a record that asked for nothing was given another's request",
        );
        assert_eq!(
            IrProgram::attributes(&program, 11),
            Attributes::NONE,
            "an ordinal naming no body claimed something",
        );
    }

    /// One record's whole request reaches a walk of that record, target and
    /// all.
    ///
    /// The sibling of the test above, and the half of the request a walk had
    /// no way to ask for until the record carried it. Three records: one
    /// naming a property and a target, one naming a property and no target,
    /// and one naming nothing, so a decoder that answered the first record's
    /// target for every record, or that dropped the target while keeping the
    /// claims, fails on the record it got wrong.
    ///
    /// The expectations are the pairs a guest writes — `Accelerator` onto
    /// `arch::Npu`, and a bare claim — and not what the decoder produced.
    #[test]
    fn a_records_whole_request_reaches_a_walk_of_that_record() {
        let mut onto_npu = function(&[]);
        onto_npu.attributes = Attributes::ACCELERATOR;
        onto_npu.architecture = Some(Architecture::Npu);
        onto_npu.record = 7;
        let mut claiming = function(&[]);
        claiming.attributes = Attributes::STATIC_MEMORY;
        claiming.record = 9;
        claiming.start = 4096;
        let mut silent = function(&[]);
        silent.record = 11;
        silent.start = 8192;
        let program = decode(&[onto_npu, claiming, silent])
            .expect("three empty bodies decode");

        assert_eq!(
            IrProgram::request(&program, 7),
            Request::onto(Attributes::ACCELERATOR, Architecture::Npu),
            "the record that named a target did not get it back",
        );
        assert_eq!(
            IrProgram::request(&program, 9),
            Request::claiming(Attributes::STATIC_MEMORY),
            "a record naming no target was given one",
        );
        assert_eq!(
            IrProgram::request(&program, 11),
            Request::NONE,
            "a record that asked for nothing was given another's request",
        );
        assert_eq!(
            IrProgram::request(&program, 13),
            Request::NONE,
            "an ordinal naming no body asked for something",
        );
        assert_eq!(
            IrProgram::attributes(&program, 7),
            IrProgram::request(&program, 7).property(),
            "the two readings of one record's claims disagree",
        );
    }

    fn executable_records(code: &[u8]) -> Option<Vec<InstructionRecord>> {
        let mut cursor = 0;
        let mut records = Vec::new();
        while cursor < code.len() {
            let byte = code[cursor];
            let (opcode, prefix) = if byte == 220 {
                let encoded = u16::from_le_bytes(
                    code.get(cursor + 1..cursor + 3)?.try_into().unwrap(),
                );
                let tag = if encoded < 310 {
                    Opcode::Trap.tag().checked_add(encoded)?
                } else {
                    Opcode::AtomicLoadI8
                        .tag()
                        .checked_add(encoded.checked_sub(323)?)?
                };
                (Opcode::from_tag(tag)?, 3)
            } else {
                (
                    Opcode::from_tag(
                        Opcode::Nop.tag().checked_add(u16::from(byte))?,
                    )?,
                    1,
                )
            };
            let tail = code.get(cursor + prefix..)?;
            let (record, operands) = (0..=tail.len()).find_map(|len| {
                let record = InstructionRecord {
                    advance: u16::try_from(prefix + len).ok()?,
                    opcode,
                    operand_offset: u16::try_from(prefix).ok()?,
                    operands: tail[..len].to_vec(),
                };
                InstructionStream::try_encoded(::core::slice::from_ref(&record))
                    .ok()
                    .map(|_| (record, len))
            })?;
            records.push(record);
            cursor += prefix + operands;
        }
        Some(records)
    }

    /// One atomic access the fixture encodes and the decoder reads back.
    ///
    /// `destination` and `source` are absent for the rows whose schema does
    /// not name them, which is the same absence the decoded slots carry.
    /// They stood as bare bytes with zero standing for "this row omits it",
    /// and zero is also register zero: the two readings agreed only because
    /// an unnamed slot decoded to zero as well, and neither side was saying
    /// which it meant.
    #[derive(Copy, Clone)]
    struct AtomicAccess {
        operation: AtomicOperation,
        spelling: AtomicSpelling,
        destination: Option<Register>,
        base: Register,
        offset: i32,
        source: Option<Register>,
    }

    impl AtomicAccess {
        const fn operation(self) -> AtomicOperation {
            self.operation
        }

        const fn spelling(self) -> AtomicSpelling {
            self.spelling
        }

        const fn destination(self) -> Option<Register> {
            self.destination
        }

        const fn base(self) -> Register {
            self.base
        }

        const fn offset(self) -> i32 {
            self.offset
        }

        const fn source(self) -> Option<Register> {
            self.source
        }
    }

    #[derive(Copy, Clone)]
    enum AtomicInstruction {
        Access(AtomicAccess),
        Fence,
    }

    impl AtomicInstruction {
        fn opcode(self) -> Opcode {
            match self {
                Self::Fence => Opcode::AtomicFence,
                Self::Access(access) => Opcode::from_tag(
                    Opcode::AtomicLoadI8.tag()
                        + u16::from(access.operation().to_byte())
                            * ATOMIC_SPELLINGS
                        + u16::from(access.spelling().to_byte()),
                )
                .unwrap(),
            }
        }
    }

    /// Answers whether one atomic row's encoding opens with a destination.
    ///
    /// Which register slots one row's encoding opens and closes with.
    struct Named {
        destination: bool,
        source: bool,
    }

    /// Answers which register slots one row's encoding names.
    ///
    /// Every schema is named. Two `matches!` stood here, one per slot, and a
    /// `matches!` against a schema is a silent reading: a schema that splits
    /// leaves both answering `false` for the half that moved, and the fixture
    /// then writes a byte string the decoder never agreed to. Named one by
    /// one, a split stops the compilation in this fixture the same way it
    /// stops it in the decoder.
    fn named(opcode: Opcode) -> Named {
        match opcode.operand_layout() {
            OperandLayout::AtomicLoad => Named {
                destination: true,
                source: false,
            },
            OperandLayout::AtomicStore => Named {
                destination: false,
                source: true,
            },
            OperandLayout::Atomic => Named {
                destination: true,
                source: true,
            },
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
            | OperandLayout::SixRegisters => Named {
                destination: false,
                source: false,
            },
        }
    }

    fn encode_atomic(instruction: AtomicInstruction) -> Option<Vec<u8>> {
        let opcode = instruction.opcode();
        let raw = if opcode == Opcode::AtomicFence {
            421
        } else {
            323 + opcode.tag() - Opcode::AtomicLoadI8.tag()
        };
        let mut bytes = vec![220];
        bytes.extend_from_slice(&raw.to_le_bytes());
        if let AtomicInstruction::Access(access) = instruction {
            bytes.extend(access.destination().map(Register::number));
            bytes.push(access.base().number());
            bytes.extend_from_slice(&access.offset().to_le_bytes());
            bytes.extend(access.source().map(Register::number));
        }
        Some(bytes)
    }

    #[test]
    fn decodes_integer_control_flow_before_execution() {
        let program =
            decode(&[function(&[66, 0, 10, 0, 7, 0, 0, 0, 1, 1])]).unwrap();
        let _found = program.function_by_record(7).unwrap();

        assert_eq!(program.body(7).len(), 4);
        assert_eq!(program.body(7)[1].immediate, 25);
    }

    #[test]
    fn rejects_truncation_unknown_opcode_and_invalid_target() {
        assert_eq!(
            decode(&[function(&[71, 0])]).unwrap_err().kind(),
            ErrorKind::InvalidModule
        );
        assert_eq!(
            decode(&[function(&[221])]).unwrap_err().kind(),
            ErrorKind::InvalidModule
        );
        assert_eq!(
            decode(&[function(&[8, 1, 0, 0, 0])]).unwrap_err().kind(),
            ErrorKind::InvalidModule
        );
    }

    /// Holds the two numbers a row is handed apart from the two numbers a
    /// walk uses to reach it.
    ///
    /// Both were wrong and both were invisible: the call's landing was run
    /// through the record-local reading, which subtracts the *caller's* first
    /// index and so answers `None` for every direct call and leaves record
    /// zero standing; and the counter the `Trap` row spells its refusal at was
    /// the step's index within its record. The fixture makes the two readings
    /// disagree on purpose — the callee is record nine and its trap sits at
    /// counter twenty-two, and neither number is a step index or zero — so a
    /// reading that confuses them cannot pass by coincidence.
    #[test]
    fn a_call_names_the_record_it_enters_and_a_trap_names_its_counter() {
        let mut caller = function(&[2, 6, 0, 0, 0, 1]);
        caller.record = 3;
        caller.start = 16;
        let mut callee = function(&[220, 0, 0, 1]);
        callee.record = 9;
        callee.start = 22;
        let program = decode(&[caller, callee]).unwrap();
        let call = IrSite {
            record: 3,
            index: 0,
        };
        let trap = IrSite {
            record: 9,
            index: 0,
        };

        assert_eq!(program.body(3)[0].opcode, Opcode::Call);
        assert_eq!(program.body(9)[0].opcode, Opcode::Trap);
        assert_eq!(program.body(9)[0].pc, 22);
        assert_eq!(
            IrProgram::at(&program, call),
            Some(OpCode::Call(::polyasm_format::operands::carried::Call {
                record: 9,
            })),
        );
        assert_eq!(IrProgram::callee(&program, call), Some(9));
        assert_eq!(IrProgram::counter(&program, call), Some(16));
        assert_eq!(IrProgram::counter(&program, trap), Some(22));
        assert_eq!(
            IrProgram::counter(
                &program,
                IrSite {
                    record: 9,
                    index: 2
                }
            ),
            None,
        );
        assert_eq!(
            IrProgram::at(&program, trap),
            Some(OpCode::Trap(::polyasm_format::operands::carried::Trap {
                site: 22,
            })),
        );
    }

    #[test]
    fn distinguishes_packed_registers_from_u6_immediates() {
        let program =
            decode(&[function(&[72, 0, 0x84, 108, 0, 0xfc, 1])]).unwrap();
        let instructions = program.body(7);

        assert_eq!(
            instructions[0].regs,
            [
                Some(Register::R0),
                Some(Register::R0),
                Some(Register::R1),
                None,
                None,
                None,
            ],
        );
        assert_eq!(
            instructions[1].regs,
            [
                Some(Register::R0),
                Some(Register::R0),
                None,
                None,
                None,
                None,
            ],
        );
        assert_eq!(instructions[1].aux, 63);
    }

    #[test]
    fn decodes_every_wide_integer_extension_and_rejects_each_truncation() {
        let cases = [
            (
                vec![220, 50, 1, 0, 1, 2, 3, 4, 5],
                306,
                [Some(0), Some(1), Some(2), Some(3), Some(4), Some(5)],
            ),
            (
                vec![220, 51, 1, 5, 4, 3, 2, 1, 0],
                307,
                [Some(5), Some(4), Some(3), Some(2), Some(1), Some(0)],
            ),
            (
                vec![220, 52, 1, 6, 7, 8, 9],
                308,
                [Some(6), Some(7), Some(8), Some(9), None, None],
            ),
            (
                vec![220, 53, 1, 10, 11, 12, 13],
                309,
                [Some(10), Some(11), Some(12), Some(13), None, None],
            ),
        ];

        for (code, opcode, registers) in cases {
            let program = decode(&[function(&code)]).unwrap();
            let instruction = &program.body(7)[0];

            assert_eq!(
                instruction.opcode,
                Opcode::from_tag(
                    Opcode::Trap.tag()
                        + u16::try_from(opcode)
                            .expect("a fixture opcode fits a tag"),
                )
                .unwrap(),
            );
            assert_eq!(
                instruction.regs,
                registers.map(|slot| slot.and_then(Register::named)),
            );
            for end in 1..code.len() {
                let error = decode(&[function(&code[..end])]).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::InvalidModule);
                assert_eq!(error.function(), Some(7));
            }
        }
    }

    #[test]
    fn decodes_float_constants_without_confusing_register_banks() {
        let f32_bits = 3.75_f32.to_bits();
        let f64_bits = (-9.5_f64).to_bits();
        let mut code = vec![220, 48, 0, 7];
        code.extend_from_slice(&f32_bits.to_le_bytes());
        code.extend_from_slice(&[220, 49, 0, 11]);
        code.extend_from_slice(&f64_bits.to_le_bytes());
        code.push(1);

        let program = decode(&[function(&code)]).unwrap();
        let instructions = program.body(7);

        assert_eq!(instructions[0].opcode, Opcode::FConst32);
        assert_eq!(instructions[0].regs[0], Some(Register::R7));
        assert_eq!(instructions[0].aux, f32_bits);
        assert_eq!(instructions[1].opcode, Opcode::FConst64);
        assert_eq!(instructions[1].regs[0], Some(Register::R11));
        assert_eq!(instructions[1].immediate.cast_unsigned(), f64_bits);
    }

    /// The `o32` float suite is four operations over two byte orders and two
    /// widths. A load names its value register before the base, a store after
    /// it, and nothing else separates the eight; a bitcast names two registers
    /// and no memory at all, in either direction and at either width.
    ///
    /// Every prefix of a complete encoding is truncated, never a shorter
    /// instruction that happens to parse, and both register slots the encoding
    /// names are range-checked.
    ///
    /// Which of the twelve loads, stores or moves no memory is read off each
    /// row's own schema. The suite names the rows it covers by ordinal and
    /// nothing else: a fixture that also decided the shape by ordinal agreed
    /// with the decoder only for as long as both counted the same way, and a
    /// row that changed families would have moved under both at once.
    #[test]
    fn decodes_and_validates_float_o32_accesses_and_bitcast() {
        /// What one row of this suite spells.
        #[derive(Copy, Clone, PartialEq, Eq)]
        enum Shaped {
            Bitcast,
            Load,
            Store,
        }

        /// Answers what one row spells, naming every schema.
        ///
        /// A `matches!` per shape reads a schema silently: one that splits
        /// leaves the fixture answering `false` and writing a byte string the
        /// decoder never agreed to. This refuses instead, and a schema this
        /// suite does not cover cannot reach it because the rows are named.
        fn shaped(opcode: Opcode) -> Shaped {
            match opcode.operand_layout() {
                OperandLayout::TwoRegisters => Shaped::Bitcast,
                OperandLayout::AddressOffsetLoad => Shaped::Load,
                OperandLayout::AddressOffsetStore => Shaped::Store,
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
                | OperandLayout::Atomic => {
                    panic!("{opcode:?} is not a row this suite covers")
                }
            }
        }

        for ordinal in [20u16, 21, 22, 23, 24, 25, 26, 27, 44, 45, 46, 47] {
            let opcode = Opcode::from_tag(Opcode::Trap.tag() + ordinal)
                .expect("a fixture ordinal names a row");
            let shape = shaped(opcode);
            let bitcast = matches!(shape, Shaped::Bitcast);
            let load = matches!(shape, Shaped::Load);
            let mut code = vec![220, 0, 0];
            code[1..3].copy_from_slice(&ordinal.to_le_bytes());
            if bitcast {
                code.extend_from_slice(&[5, 6]);
            } else {
                if load {
                    code.push(3);
                }
                code.push(4);
                code.extend_from_slice(&(-8i32).to_le_bytes());
                if !load {
                    code.push(3);
                }
            }
            let registers = if bitcast {
                [
                    Some(Register::R5),
                    Some(Register::R6),
                    None,
                    None,
                    None,
                    None,
                ]
            } else {
                [
                    Some(Register::R3),
                    Some(Register::R4),
                    None,
                    None,
                    None,
                    None,
                ]
            };
            let immediate = if bitcast { 0 } else { -8 };

            let program = decode(&[function(&code)]).unwrap();
            let instruction = &program.body(7)[0];

            assert_eq!(instruction.opcode, opcode);
            assert_eq!(instruction.regs, registers, "registers for {opcode:?}");
            assert_eq!(instruction.immediate, immediate, "offset {opcode:?}");

            for end in 1..code.len() {
                let error = decode(&[function(&code[..end])]).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::InvalidModule);
                assert_eq!(error.function(), Some(7));
            }

            let second = if load || bitcast { 4 } else { code.len() - 1 };
            for slot in [3, second] {
                let mut named = code.clone();
                named[slot] = 32;
                assert_eq!(
                    decode(&[function(&named)]).unwrap_err().kind(),
                    ErrorKind::InvalidModule,
                    "register slot {slot} of {opcode:?}",
                );
            }
        }
    }

    /// Every instruction `polyasm-format` can encode, in table order, with a
    /// register in each slot its operation names and nothing in each slot the
    /// operation leaves unnamed and the encoding therefore omits.
    fn atomic_instructions() -> impl Iterator<Item = AtomicInstruction> {
        (Opcode::AtomicLoadI8.tag()..=Opcode::AtomicFence.tag()).map(|tag| {
            let opcode = Opcode::from_tag(tag).unwrap();
            let Some(operation) = AtomicOperation::from_opcode(opcode) else {
                return AtomicInstruction::Fence;
            };
            AtomicInstruction::Access(AtomicAccess {
                operation,
                spelling: AtomicSpelling::from_opcode(opcode).unwrap(),
                destination: named(opcode).destination.then_some(Register::R3),
                base: Register::R4,
                offset: -8,
                source: named(opcode).source.then_some(Register::R5),
            })
        })
    }

    #[test]
    fn decodes_every_atomic_instruction_the_emitter_can_encode() {
        for instruction in atomic_instructions() {
            let code = encode_atomic(instruction).unwrap();
            let program = decode(&[function(&code)]).unwrap();
            let decoded = &program.body(7)[0];

            assert_eq!(decoded.opcode, instruction.opcode(),);
            for end in 1..code.len() {
                let error = decode(&[function(&code[..end])]).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::InvalidModule);
                assert_eq!(error.function(), Some(7));
            }
            let AtomicInstruction::Access(access) = instruction else {
                assert_eq!(decoded.regs, [None; SCHEMA_SLOTS]);
                assert_eq!(decoded.immediate, 0);
                continue;
            };
            assert_eq!(
                decoded.regs,
                [
                    access.destination(),
                    Some(access.base()),
                    access.source(),
                    None,
                    None,
                    None,
                ],
            );
            assert_eq!(decoded.immediate, i64::from(access.offset()));
        }
    }

    /// A compare-and-swap names every register slot the encoding has, so each
    /// of them is range-checked, and an opcode past the table's end is refused.
    #[test]
    fn rejects_an_atomic_register_and_an_opcode_outside_the_table() {
        let mut code = encode_atomic(AtomicInstruction::Access(AtomicAccess {
            operation: AtomicOperation::CompareAndSwap,
            spelling: AtomicSpelling::I32Little,
            destination: Some(Register::R3),
            base: Register::R4,
            offset: 0,
            source: Some(Register::R5),
        }))
        .unwrap();

        for slot in [3, 4, code.len() - 1] {
            let mut named = code.clone();
            named[slot] = 32;
            assert_eq!(
                decode(&[function(&named)]).unwrap_err().kind(),
                ErrorKind::InvalidModule,
            );
        }

        code[1..3].copy_from_slice(&422_u16.to_le_bytes());
        assert_eq!(
            decode(&[function(&code)]).unwrap_err().kind(),
            ErrorKind::InvalidModule,
        );
    }

    #[test]
    fn xpcadd_accepts_a_linked_data_address() {
        let program =
            decode(&[function(&[220, 2, 0, 4, 240, 255, 255, 255, 1])])
                .unwrap();
        let instruction = &program.body(7)[0];

        assert_eq!(instruction.opcode, Opcode::Xpcadd);
        assert_eq!(instruction.immediate, 0);
    }

    /// Dedicated ePipe and runtime rows preserve each named register slot and
    /// carry no raw operation selector.
    #[test]
    fn decodes_dedicated_epipe_and_runtime_rows() {
        struct Case {
            opcode: Opcode,
            operands: &'static [u8],
            registers: [Option<Register>; SCHEMA_SLOTS],
        }

        let cases = [
            Case {
                opcode: Opcode::EpipeRunHost,
                operands: &[0, 1, 2, 3],
                registers: [
                    Some(Register::R0),
                    Some(Register::R1),
                    Some(Register::R2),
                    Some(Register::R3),
                    None,
                    None,
                ],
            },
            Case {
                opcode: Opcode::RuntimeWorkRead,
                operands: &[4],
                registers: [Some(Register::R4), None, None, None, None, None],
            },
            Case {
                opcode: Opcode::RuntimeWorkAbort,
                operands: &[5],
                registers: [Some(Register::R5), None, None, None, None, None],
            },
            Case {
                opcode: Opcode::RuntimeWorkWake,
                operands: &[6],
                registers: [Some(Register::R6), None, None, None, None, None],
            },
            Case {
                opcode: Opcode::RuntimeWorkWakeCurrent,
                operands: &[],
                registers: [None; SCHEMA_SLOTS],
            },
        ];

        for Case {
            opcode,
            operands,
            registers,
        } in cases
        {
            let encoded = 323_u16
                .checked_add(opcode.tag() - Opcode::AtomicLoadI8.tag())
                .expect("a dedicated opcode fits the extended encoding");
            let mut code = vec![220];
            code.extend_from_slice(&encoded.to_le_bytes());
            code.extend_from_slice(operands);

            let program = decode(&[function(&code)])
                .unwrap_or_else(|_| panic!("{opcode:?} carries a schema"));
            let instruction = &program.body(7)[0];

            assert_eq!(instruction.opcode, opcode);
            assert_eq!(instruction.regs, registers);
            assert_eq!(instruction.aux, 0);
        }
    }

    #[test]
    fn decode_preserves_parameter_types_and_banks() {
        let params = vec![
            AbiParam::normal(AbiType::F32),
            AbiParam::normal(AbiType::I32),
            AbiParam::normal(AbiType::F64),
            AbiParam::normal(AbiType::I64),
        ];
        let mut raw = function(&[1]);
        raw.params = params.clone();

        let program = decode(&[raw]).unwrap();

        assert_eq!(program.function_by_record(7).unwrap().params, params);
    }
    /// One operand shape per scalar float form the emitter can encode, with
    /// a distinct register in each slot the form names and a zero in each
    /// slot it leaves unnamed. The last slice lists byte-sized register
    /// positions; packed registers are intrinsically confined to five bits.
    ///
    /// The two guarded forms name four slots and not one. Their operand word
    /// packs a base, a bound and a guest address beside a sixteen-bit half, and
    /// the decode lifts those three into the slots so that everything which
    /// walks registers can see them; what stays in the auxiliary field is the
    /// half alone. The word is built with the format's own packer, so this
    /// states the promotion and not the bit positions. Those are held by
    /// `polyasm_format`'s own round trip, which walks every register the file
    /// can name through all three fields at once.
    fn float_instructions() -> [(
        Vec<u8>,
        u32,
        [Option<Register>; SCHEMA_SLOTS],
        i64,
        u32,
        &'static [usize],
    ); 13] {
        let g32 = GuardedRegisters {
            address: G32_ADDRESS,
            base: G32_BASE,
            bound: G32_BOUND,
        }
        .into_word(G32_IMMEDIATE)
        .expect("a fixture register fits the guarded word")
        .to_le_bytes();
        [
            (
                vec![220, 45, 0, 3, 4],
                45,
                [
                    Some(Register::R3),
                    Some(Register::R4),
                    None,
                    None,
                    None,
                    None,
                ],
                0,
                0,
                &[3, 4],
            ),
            (
                vec![220, 60, 0, 5, 6],
                60,
                [
                    Some(Register::R5),
                    Some(Register::R6),
                    None,
                    None,
                    None,
                    None,
                ],
                0,
                0,
                &[3, 4],
            ),
            (
                vec![220, 128, 0, 7, 8],
                128,
                [
                    Some(Register::R7),
                    Some(Register::R8),
                    None,
                    None,
                    None,
                    None,
                ],
                0,
                0,
                &[3, 4],
            ),
            (
                vec![220, 86, 0, 131, 20],
                86,
                [
                    Some(Register::R3),
                    Some(Register::R4),
                    Some(Register::R5),
                    None,
                    None,
                    None,
                ],
                0,
                0,
                &[],
            ),
            (
                vec![220, 113, 0, 131, 20],
                113,
                [
                    Some(Register::R3),
                    Some(Register::R4),
                    Some(Register::R5),
                    None,
                    None,
                    None,
                ],
                0,
                0,
                &[],
            ),
            (
                vec![220, 20, 0, 3, 4, 248, 255, 255, 255],
                20,
                [
                    Some(Register::R3),
                    Some(Register::R4),
                    None,
                    None,
                    None,
                    None,
                ],
                -8,
                0,
                &[3, 4],
            ),
            (
                vec![220, 26, 0, 4, 8, 0, 0, 0, 3],
                26,
                [
                    Some(Register::R3),
                    Some(Register::R4),
                    None,
                    None,
                    None,
                    None,
                ],
                8,
                0,
                &[3, 8],
            ),
            (
                vec![220, 28, 0, 3, 4, 248, 255, 255, 255],
                28,
                [
                    Some(Register::R3),
                    Some(Register::R4),
                    None,
                    None,
                    None,
                    None,
                ],
                -8,
                0,
                &[3, 4],
            ),
            (
                vec![220, 31, 0, 4, 8, 0, 0, 0, 3],
                31,
                [
                    Some(Register::R3),
                    Some(Register::R4),
                    None,
                    None,
                    None,
                    None,
                ],
                8,
                0,
                &[3, 8],
            ),
            (
                vec![220, 32, 0, 3, g32[0], g32[1], g32[2], g32[3]],
                32,
                [
                    Some(Register::R3),
                    Some(G32_BASE),
                    Some(G32_BOUND),
                    Some(G32_ADDRESS),
                    None,
                    None,
                ],
                0,
                u32::from(G32_IMMEDIATE),
                &[3],
            ),
            (
                vec![220, 35, 0, g32[0], g32[1], g32[2], g32[3], 3],
                35,
                [
                    Some(Register::R3),
                    Some(G32_BASE),
                    Some(G32_BOUND),
                    Some(G32_ADDRESS),
                    None,
                    None,
                ],
                0,
                u32::from(G32_IMMEDIATE),
                &[7],
            ),
            (
                vec![220, 50, 0, 3, 4, 5],
                50,
                [
                    Some(Register::R3),
                    Some(Register::R4),
                    Some(Register::R5),
                    None,
                    None,
                    None,
                ],
                0,
                0,
                &[3, 4, 5],
            ),
            (
                vec![220, 58, 0, 3, 4, 5, 6],
                58,
                [
                    Some(Register::R3),
                    Some(Register::R4),
                    Some(Register::R5),
                    Some(Register::R6),
                    None,
                    None,
                ],
                0,
                0,
                &[3, 4, 5, 6],
            ),
        ]
    }

    #[test]
    fn decodes_every_scalar_float_shape_and_rejects_each_truncation() {
        for (code, opcode, registers, immediate, aux, ..) in
            float_instructions()
        {
            let program = decode(&[function(&code)]).unwrap();
            let decoded = &program.body(7)[0];

            assert_eq!(
                decoded.opcode,
                Opcode::from_tag(
                    Opcode::Trap.tag()
                        + u16::try_from(opcode)
                            .expect("a fixture opcode fits a tag"),
                )
                .unwrap(),
            );
            assert_eq!(decoded.regs, registers);
            assert_eq!(decoded.immediate, immediate);
            assert_eq!(decoded.aux, aux);
            for end in 1..code.len() {
                let error = decode(&[function(&code[..end])]).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::InvalidModule);
                assert_eq!(error.function(), Some(7));
            }
        }
    }

    /// Every scalar float operand names an explicit byte-sized register; each
    /// such slot is independently range-checked.
    #[test]
    fn rejects_a_float_register_outside_the_bank() {
        for (code, .., slots) in float_instructions() {
            for slot in slots {
                let mut named = code.clone();
                named[*slot] = 32;
                assert_eq!(
                    decode(&[function(&named)]).unwrap_err().kind(),
                    ErrorKind::InvalidModule,
                );
            }
        }
    }

    /// A vector row that gained a wire schema is decoded by it.
    ///
    /// The other side of the walk above, and what keeps it from passing by
    /// refusing everything. Each of these five carries a different schema: a
    /// move, an addressed load, a widening load, a lane index and a lane
    /// insert. A decode refusing one of them leaves every machine below
    /// unable to see a step an image plainly holds. The move is the plainest:
    /// its two operand bytes are the whole difference between a vector
    /// register a body may copy and one it may only add to and store.
    #[test]
    fn a_vector_row_that_declares_a_schema_is_decoded_by_it() {
        for (opcode, operands) in [
            (Opcode::Vmov, [1, 2].as_slice()),
            (Opcode::VLoad128O32, [1, 2, 8, 0, 0, 0].as_slice()),
            (Opcode::VLoad8x8SZ, [3, 4, 16, 0, 0, 0].as_slice()),
            (Opcode::XExtractV8x16, [5, 6, 3].as_slice()),
            (Opcode::VInsertX32, [7, 8, 9, 2].as_slice()),
        ] {
            let mut code = vec![220];
            code.extend_from_slice(
                &(opcode.tag() - Opcode::Trap.tag()).to_le_bytes(),
            );
            code.extend_from_slice(operands);
            let program = decode(&[function(&code)])
                .unwrap_or_else(|_| panic!("{opcode:?} carries a schema"));
            let decoded = program
                .instructions
                .first()
                .expect("a decoded body holds its instruction");

            assert_eq!(decoded.opcode, opcode);
        }
    }

    /// A sixteen-byte immediate survives the decode that reads it.
    ///
    /// `Vconst128` and `VShuffle` name a hundred and twenty-eight bits, which
    /// is wider than either of the two immediates an instruction otherwise
    /// carries, and every bit of it has to reach [`Instruction::mask`]: a
    /// decode that kept ninety-six of them would hand a machine a constant
    /// that is not the one the image spelled and nothing below would notice.
    #[test]
    fn a_sixteen_byte_immediate_reaches_the_step_whole() {
        /// Sixteen bytes counting up, so no byte can stand in for another.
        const COUNTED: u128 = 0x0f0e_0d0c_0b0a_0908_0706_0504_0302_0100;

        for (opcode, registers) in [
            (Opcode::Vconst128, [1].as_slice()),
            (Opcode::VShuffle, [1, 2, 3].as_slice()),
        ] {
            let mut code = vec![220];
            code.extend_from_slice(
                &(opcode.tag() - Opcode::Trap.tag()).to_le_bytes(),
            );
            code.extend_from_slice(registers);
            code.extend_from_slice(&COUNTED.to_le_bytes());
            let program = decode(&[function(&code)])
                .unwrap_or_else(|_| panic!("{opcode:?} carries a schema"));
            let decoded = program
                .instructions
                .first()
                .expect("a decoded body holds its instruction");

            assert_eq!(decoded.opcode, opcode);
            assert_eq!(decoded.mask, COUNTED, "{opcode:?}");
        }
    }
}
