extern crate alloc;

use alloc::vec::Vec;

use polyasm_format::{
    access::{AddressFamily, GuardedRegisters, access, guarded_immediate},
    error::{Error as FormatError, ErrorKind as FormatErrorKind},
    executable::{
        self, AbiParam, AtomicOperation, Opcode, OperandLayout,
        PACKED_REGISTER_BITS, PACKED_REGISTER_MASK,
    },
    ir::{Program as IrProgram, Record as IrRecord, Step as IrStep},
    register::Register,
    result::Result as FormatResult,
    syscall::{self, Id},
};

use ::wasm_direct_core::primitive::{Primitive, ShortPrimitive};

use crate::portable::site::Site;

use crate::{
    consts::{
        ACCESS_GROUP, BUCKET_SHIFT, BUCKETS_PAST_THE_LAST, FIRST_ACCESS,
        NO_REGISTER, PACKED_SHIFT_AMOUNT_MASK,
    },
    portable::{
        abi::REGISTER_SET_WIDTH,
        error::{Error, ErrorKind, Result},
        link::RawFunction,
    },
};

#[derive(Clone, Debug)]
pub struct Instruction {
    pub aux: u32,
    pub immediate: i64,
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
    pub regs: [u8; 6],
    /// Program-wide index of the instruction at `immediate`, absent where
    /// this opcode names no target.
    ///
    /// Only a control transfer that reads `immediate` as a target consults
    /// this; every other opcode leaves it absent. `None` is that absence
    /// itself, and no reserved index, so an opcode that never had a target
    /// cannot be mistaken for one whose target resolved to the reserved
    /// value.
    pub target_index: Option<u32>,
    /// Program-wide indices of the jump-table arms, resolved in place.
    pub targets: Vec<u32>,
}

/// One of the closed bulk-memory helper records a guest names.
///
/// A closed set, because a machine has to answer each
/// of these its own way (a host routine, an inline expansion, a DMA engine),
/// and a helper nothing here understands must arrive as `None`, and never as
/// a name the machine would silently call.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MemoryHelper {
    /// `memcpy`, whose ranges the guest promises do not overlap.
    Copy,
    /// `memmove`, whose ranges may overlap.
    Move,
    /// `memset`.
    Set,
    /// `memcmp`.
    Compare,
}

impl MemoryHelper {
    /// Answers the helper one tag names, or `None` where it names none.
    ///
    /// The inverse of [`MemoryHelper::to_tag`]. It is an exhaustive match and
    /// not a cast back through the discriminant, so renumbering a variant
    /// cannot leave the two directions disagreeing: a tag crosses the
    /// `Machine` boundary as a `u32` and both sides read it here.
    #[inline]
    pub const fn from_tag(tag: u32) -> Option<Self> {
        match tag {
            0 => Some(Self::Copy),
            1 => Some(Self::Move),
            2 => Some(Self::Set),
            3 => Some(Self::Compare),
            _ => None,
        }
    }

    /// Answers the tag one helper is carried as across a `Machine` boundary.
    ///
    /// [`crate::machine::Machine::emit_memory`] takes a `u32` rather than
    /// this type so that a machine crate need not name the decoder's types,
    /// and this is the one place that number is decided.
    #[inline]
    pub const fn to_tag(self) -> u32 {
        match self {
            Self::Copy => 0,
            Self::Move => 1,
            Self::Set => 2,
            Self::Compare => 3,
        }
    }

    /// Answers the helper one record name is, or `None` where it is not one.
    pub fn named(name: &str) -> Option<Self> {
        match name {
            "__polyasm_internal_memcpy" => Some(Self::Copy),
            "__polyasm_internal_memmove" => Some(Self::Move),
            "__polyasm_internal_memset" => Some(Self::Set),
            "__polyasm_internal_memcmp" => Some(Self::Compare),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Function {
    /// Program-wide index of this function's first decoded instruction.
    pub first: u32,
    /// Decoded instruction count, so `first..first + count` is this body.
    pub count: u32,
    /// Whether this body is one of the compiler's closed memory helpers.
    pub memory_helper: Option<MemoryHelper>,
    /// The name the compiler gave this body, kept for emitted symbols.
    pub name: ::alloc::string::String,
    pub params: Vec<AbiParam>,
    pub record: u32,
    pub returns: Vec<AbiParam>,
    pub start: u32,
}

/// One decoded program: every instruction in one program counter order, and
/// the functions as ranges over it.
///
/// The flat instruction vector is what makes a fetch an indexed load. The
/// decoded program counters ascend strictly across the whole vector (proven
/// once, in [`decode`]), so one binary search over it answers exactly what the
/// per-function search nested inside a per-function search answered, and every
/// transfer whose target is known at decode time never performs it.
#[derive(Clone, Debug)]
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

    pub fn host_calls(&self) -> impl Iterator<Item = Id> + '_ {
        self.instructions.iter().filter_map(|instruction| {
            (instruction.opcode == Opcode::CallIndirectHost)
                .then(|| {
                    u8::try_from(instruction.aux).ok().and_then(Id::from_byte)
                })
                .flatten()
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

/// Returns the ordinal inside PolyASM's named primary instruction family.
pub const fn primary_index(opcode: Opcode) -> Option<u32> {
    let tag = opcode.tag();
    let first = Opcode::Nop.tag();
    let last = Opcode::XSelect64.tag();
    if tag < first || tag > last {
        None
    } else {
        Some(u32::from(tag.wrapping_sub(first)))
    }
}

/// Returns the ordinal inside PolyASM's named secondary instruction family.
pub const fn secondary_index(opcode: Opcode) -> Option<u32> {
    let tag = opcode.tag();
    let first = Opcode::Trap.tag();
    let last = Opcode::AtomicLoadI8.tag().wrapping_sub(1);
    if tag < first || tag > last {
        None
    } else {
        Some(u32::from(tag.wrapping_sub(first)))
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
        let first = u32::try_from(instructions.len())
            .map_err(|_| invalid(Site::new(function.record, function.start)))?;
        decode_function(function, &mut instructions)?;
        let count = u32::try_from(instructions.len())
            .map_err(|_| invalid(Site::new(function.record, function.start)))?
            .checked_sub(first)
            .ok_or_else(|| {
                invalid(Site::new(function.record, function.start))
            })?;
        function
            .start
            .checked_add(function.code_size)
            .ok_or_else(|| {
                invalid(Site::new(function.record, function.start))
            })?;
        decoded.push(Function {
            first,
            count,
            memory_helper: function.memory_helper,
            name: function.name.clone(),
            params: function.params.clone(),
            record: function.record,
            returns: function.returns.clone(),
            start: function.start,
        });
    }
    let disordered = instructions.windows(2).find_map(|pair| match pair {
        [first, second] if first.pc >= second.pc => Some(second.pc),
        _ => None,
    });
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
        let index = u32::try_from(index)
            .map_err(|_| invalid(Site::new(function.record, function.start)))?;
        let slot = usize::try_from(function.record)
            .ok()
            .and_then(|record| table.get_mut(record))
            .ok_or_else(|| {
                invalid(Site::new(function.record, function.start))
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

fn decode_function(
    function: &RawFunction,
    instructions: &mut Vec<Instruction>,
) -> Result<()> {
    let frames =
        executable::instructions(&function.code, function.code_size)
            .map_err(|_| invalid(Site::new(function.record, function.start)))?;
    let mut pc = function.start;
    for frame in frames {
        let next = pc
            .checked_add(u32::from(frame.advance()))
            .ok_or_else(|| invalid(Site::new(function.record, pc)))?;
        let operands = pc
            .checked_add(u32::from(frame.operand_offset()))
            .ok_or_else(|| invalid(Site::new(function.record, pc)))?;
        let mut cursor =
            Cursor::new(function.record, operands, frame.operands());
        let mut decoded =
            decode_instruction(&mut cursor, frame.opcode(), pc, next)?;
        decoded.function = function.record;
        instructions
            .try_reserve(1)
            .map_err(|_| invalid(Site::new(function.record, pc)))?;
        instructions.push(decoded);
        if !cursor.is_empty() {
            return Err(invalid(Site::new(function.record, pc)));
        }
        pc = next;
    }
    Ok(())
}

fn decode_instruction(
    cursor: &mut Cursor<'_>,
    opcode: Opcode,
    pc: u32,
    next: u32,
) -> Result<Instruction> {
    let mut instruction = Instruction {
        aux: 0,
        immediate: 0,
        mask: 0,
        function: 0,
        next,
        next_index: None,
        opcode,
        pc,
        regs: [0; 6],
        target_index: None,
        targets: Vec::new(),
    };
    match opcode.operand_layout() {
        OperandLayout::None => {}
        OperandLayout::Target => {
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::RegistersTarget(registers) => {
            let named = instruction
                .regs
                .get_mut(..usize::from(registers))
                .ok_or_else(|| invalid(Site::new(cursor.function, pc)))?;
            for register in named {
                *register = cursor.reg()?;
            }
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::Register => instruction.regs[0] = cursor.reg()?,
        OperandLayout::RegisterTarget => {
            instruction.regs[0] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::TwoRegistersTarget => {
            instruction.regs[0] = cursor.reg()?;
            instruction.regs[1] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::RegisterImmediate8Target => {
            instruction.regs[0] = cursor.reg()?;
            instruction.aux = u32::from(cursor.byte()?);
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::RegisterImmediate32Target => {
            instruction.regs[0] = cursor.reg()?;
            instruction.aux = cursor.u32()?;
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::JumpTable => {
            instruction.regs[0] = cursor.reg()?;
            let count = usize::try_from(cursor.u32()?)
                .ok()
                .filter(|count| *count != 0)
                .ok_or_else(|| invalid(Site::new(cursor.function, pc)))?;
            instruction
                .targets
                .try_reserve_exact(count)
                .map_err(|_| invalid(Site::new(cursor.function, pc)))?;
            for _ in 0..count {
                let origin = cursor.pc();
                instruction.targets.push(cursor.target(origin)?);
            }
        }
        OperandLayout::TwoRegisters => {
            instruction.regs[0] = cursor.reg()?;
            instruction.regs[1] = cursor.reg()?;
        }
        OperandLayout::RegisterI8 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.byte()?.cast_signed());
        }
        OperandLayout::RegisterI16 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.i16()?);
        }
        OperandLayout::RegisterI32 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.i32()?);
        }
        OperandLayout::RegisterI64 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.immediate = cursor.i64()?;
        }
        OperandLayout::PackedRegisters => {
            instruction.regs = packed_registers(cursor.u16()?);
        }
        OperandLayout::PackedU6 => {
            instruction.regs = packed_u6(cursor.u16()?);
        }
        OperandLayout::TwoRegistersU8 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.regs[1] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.byte()?);
        }
        OperandLayout::TwoRegistersI8 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.regs[1] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.byte()?.cast_signed());
        }
        OperandLayout::TwoRegistersU32 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.regs[1] = cursor.reg()?;
            instruction.aux = cursor.u32()?;
        }
        OperandLayout::FourRegisters => {
            for register in &mut instruction.regs[..4] {
                *register = cursor.reg()?;
            }
        }
        OperandLayout::AddressOffset => {
            if let Some(primary) = primary_index(opcode) {
                decode_primary_address(cursor, primary, &mut instruction)?;
            } else if let Some(load) = vector_access(opcode) {
                decode_vector_address(cursor, load, &mut instruction)?;
            } else {
                decode_secondary_address(cursor, opcode, &mut instruction)?;
            }
        }
        OperandLayout::AddressGuarded => {
            let primary = primary_index(opcode)
                .ok_or_else(|| unsupported(Site::new(cursor.function, pc)))?;
            decode_primary_address(cursor, primary, &mut instruction)?;
        }
        OperandLayout::U32 => {
            let primary = primary_index(opcode)
                .ok_or_else(|| unsupported(Site::new(cursor.function, pc)))?;
            if matches!(primary, 170 | 171) {
                instruction.immediate = i64::from(cursor.u16()?);
                instruction.aux = u32::from(cursor.u16()?);
            } else {
                instruction.aux = cursor.u32()?;
            }
        }
        OperandLayout::Byte => {
            let id = cursor.byte()?;
            if opcode == Opcode::CallIndirectHost
                && syscall::by_id(id).is_none()
            {
                return Err(unsupported(Site::new(cursor.function, pc)));
            }
            instruction.aux = u32::from(id);
        }
        OperandLayout::RegisterU32 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.aux = cursor.u32()?;
        }
        OperandLayout::U32Register => {
            instruction.aux = cursor.u32()?;
            instruction.regs[0] = cursor.reg()?;
        }
        OperandLayout::ThreeRegisters => {
            for register in &mut instruction.regs[..3] {
                *register = cursor.reg()?;
            }
        }
        OperandLayout::ThreeRegistersU8 => {
            for register in &mut instruction.regs[..3] {
                *register = cursor.reg()?;
            }
            instruction.aux = u32::from(cursor.byte()?);
        }
        OperandLayout::RegisterU128 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.mask = cursor.u128()?;
        }
        OperandLayout::ThreeRegistersU128 => {
            for register in &mut instruction.regs[..3] {
                *register = cursor.reg()?;
            }
            instruction.mask = cursor.u128()?;
        }
        OperandLayout::SixRegisters => {
            for register in &mut instruction.regs {
                *register = cursor.reg()?;
            }
        }
        OperandLayout::Atomic => {
            decode_atomic(cursor, opcode, pc, &mut instruction)?
        }
        OperandLayout::Unsupported => {
            return Err(unsupported(Site::new(cursor.function, pc)));
        }
    }
    promote_guarded(opcode, &mut instruction);
    Ok(instruction)
}

/// Lifts a guarded access's packed registers into the step's own slots.
///
/// A guarded address carries one register byte (the value), and a word that
/// packs three more: the base of the linear memory, the bound the access is
/// held to and the guest address. Until `polyasm_format` stated that packing,
/// this decode read the word into `aux` and stopped, so those three registers
/// reached nothing that walks registers. Register allocation, step replacement
/// and a plugin renumbering registers all read the slots and nothing else, and
/// a register living inside an immediate is data to every one of them.
///
/// Keyed on the access family and not on the operand schema, because the schema
/// cannot say it: `RegisterU32` is carried by a guarded float load and by
/// `FConst32` alike, and only one of the two packs registers. Reading the
/// family instead means the three schemas that spell a guarded access
/// (`AddressGuarded`, `RegisterU32` and `U32Register`) are all served here once
/// rather than each restating the split.
///
/// `aux` keeps the word's immediate half. What that half means is still the
/// opcode's answer: `G32` reads one displacement in it and `G32Bne` two.
fn promote_guarded(opcode: Opcode, instruction: &mut Instruction) {
    let guarded = access(opcode)
        .is_some_and(|shape| matches!(shape.family, AddressFamily::Guarded));
    if !guarded {
        return;
    }
    let named = GuardedRegisters::from_word(instruction.aux);
    instruction.regs[1] = named.base.number();
    instruction.regs[2] = named.bound.number();
    instruction.regs[3] = named.address.number();
    instruction.aux = u32::from(guarded_immediate(instruction.aux));
}

fn decode_primary_address(
    cursor: &mut Cursor<'_>,
    opcode: u32,
    instruction: &mut Instruction,
) -> Result<()> {
    let local = opcode.wrapping_sub(FIRST_ACCESS) % ACCESS_GROUP;
    let compact = opcode >= 148;
    if local < 6 {
        instruction.regs[0] = cursor.reg()?;
    }
    if compact {
        instruction.aux = cursor.u32()?;
    } else {
        instruction.regs[1] = cursor.reg()?;
        instruction.immediate = i64::from(cursor.i32()?);
    }
    if local >= 6 {
        instruction.regs[0] = cursor.reg()?;
    }
    Ok(())
}

/// Answers whether one opcode is a byte-vector access, and whether it loads.
///
/// PolyASM's vector bank sits outside the named primary and secondary
/// instruction families, so neither ordinal answers for one of these.
const fn vector_access(opcode: Opcode) -> Option<bool> {
    match opcode {
        Opcode::VectorLoadX128
        | Opcode::VectorLoadX256
        | Opcode::VectorLoadX512 => Some(true),
        Opcode::VectorStoreX128
        | Opcode::VectorStoreX256
        | Opcode::VectorStoreX512 => Some(false),
        _ => None,
    }
}

/// Decodes the address one byte-vector access names.
///
/// A load names its vector destination before the address it reads; a store
/// names its base and its displacement before the vector register it reads.
/// Either way slot zero holds the vector and slot one the base, because that
/// is what [`::polyasm_format::bank::banks`] declares for both rows and what
/// every reader of a step goes by: a walk hands `regs[0]` to `emit_store` as
/// the register read from and `regs[1]` as the base.
///
/// The wire order and the slot order part for a store, and taking the wire
/// order for both put the base in the slot declared to be the vector and the
/// vector in the slot declared to be the address. Both hold small numbers, so
/// the swap forms an address and stores something; nothing refused it, and no
/// walk reached a vector store to notice.
fn decode_vector_address(
    cursor: &mut Cursor<'_>,
    load: bool,
    instruction: &mut Instruction,
) -> Result<()> {
    if load {
        instruction.regs[0] = cursor.reg()?;
        instruction.regs[1] = cursor.reg()?;
        instruction.immediate = i64::from(cursor.i32()?);
    } else {
        instruction.regs[1] = cursor.reg()?;
        instruction.immediate = i64::from(cursor.i32()?);
        instruction.regs[0] = cursor.reg()?;
    }
    Ok(())
}

fn decode_secondary_address(
    cursor: &mut Cursor<'_>,
    opcode: Opcode,
    instruction: &mut Instruction,
) -> Result<()> {
    let operation = secondary_index(opcode).ok_or_else(|| {
        unsupported(Site::new(cursor.function, instruction.pc))
    })?;
    let load = matches!(operation, 13..=16 | 20 | 21 | 24 | 25 | 28 | 29);
    if load {
        instruction.regs[0] = cursor.reg()?;
    }
    instruction.regs[1] = cursor.reg()?;
    instruction.immediate = i64::from(cursor.i32()?);
    if !load {
        instruction.regs[0] = cursor.reg()?;
    }
    Ok(())
}

fn decode_atomic(
    cursor: &mut Cursor<'_>,
    opcode: Opcode,
    pc: u32,
    instruction: &mut Instruction,
) -> Result<()> {
    if opcode == Opcode::AtomicFence {
        return Ok(());
    }
    let operation = AtomicOperation::from_opcode(opcode)
        .ok_or_else(|| unsupported(Site::new(cursor.function, pc)))?;
    if operation.names_destination() {
        instruction.regs[0] = cursor.reg()?;
    }
    instruction.regs[1] = cursor.reg()?;
    instruction.immediate = i64::from(cursor.i32()?);
    if operation.names_source() {
        instruction.regs[2] = cursor.reg()?;
    }
    Ok(())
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
            return Err(invalid(Site::new(function.record, function.start)));
        };
        let last = first.checked_add(count).ok_or_else(|| {
            invalid(Site::new(function.record, function.start))
        })?;
        for slot in first..last {
            let instruction =
                program.instructions.get(slot).ok_or_else(|| {
                    invalid(Site::new(function.record, function.start))
                })?;
            let record = function.record;
            let pc = instruction.pc;
            let target = u32::try_from(instruction.immediate).ok();
            let resolved = match primary_index(instruction.opcode) {
                Some(2..=6) => match target {
                    Some(target) if entries.binary_search(&target).is_ok() => {
                        index_of(target)
                    }
                    _ => return Err(invalid(Site::new(record, pc))),
                },
                Some(8 | 10..=63) => match target.and_then(index_of) {
                    Some(index)
                        if usize::try_from(index).is_ok_and(|index| {
                            (first..last).contains(&index)
                        }) =>
                    {
                        Some(index)
                    }
                    _ => return Err(invalid(Site::new(record, pc))),
                },
                None if instruction.opcode == Opcode::Xpcadd => {
                    if target.is_none() {
                        return Err(invalid(Site::new(record, pc)));
                    }
                    None
                }
                _ => None,
            };
            let mut arms = Vec::new();
            arms.try_reserve_exact(instruction.targets.len())
                .map_err(|_| invalid(Site::new(record, pc)))?;
            for arm in &instruction.targets {
                match index_of(*arm) {
                    Some(index)
                        if usize::try_from(index).is_ok_and(|index| {
                            (first..last).contains(&index)
                        }) =>
                    {
                        arms.push(index)
                    }
                    _ => return Err(invalid(Site::new(record, pc))),
                }
            }
            let next = index_of(instruction.next);
            let instruction = program
                .instructions
                .get_mut(slot)
                .ok_or_else(|| invalid(Site::new(record, pc)))?;
            instruction.next_index = next;
            instruction.target_index = resolved;
            instruction.targets = arms;
        }
    }
    Ok(())
}

fn packed_registers(bits: u16) -> [u8; 6] {
    [
        packed_field(bits, 0, PACKED_REGISTER_MASK),
        packed_field(bits, PACKED_REGISTER_BITS, PACKED_REGISTER_MASK),
        packed_field(bits, PACKED_REGISTER_BITS * 2, PACKED_REGISTER_MASK),
        NO_REGISTER,
        NO_REGISTER,
        NO_REGISTER,
    ]
}

/// Answers one field of a packed operand, masked before it is narrowed.
///
/// The mask is what makes the narrowing lossless, so a field wider than a
/// byte cannot arrive here. A field that somehow did answers zero, which is
/// register zero and is refused wherever the step's registers are checked.
#[inline]
fn packed_field(bits: u16, shift: u16, mask: u16) -> u8 {
    u8::try_from((bits >> shift) & mask).unwrap_or(NO_REGISTER)
}

fn packed_u6(bits: u16) -> [u8; 6] {
    [
        packed_field(bits, 0, PACKED_REGISTER_MASK),
        packed_field(bits, PACKED_REGISTER_BITS, PACKED_REGISTER_MASK),
        packed_field(bits, PACKED_REGISTER_BITS * 2, PACKED_SHIFT_AMOUNT_MASK),
        NO_REGISTER,
        NO_REGISTER,
        NO_REGISTER,
    ]
}

/// One decode failure at the instruction the walk had reached.
#[inline]
fn invalid(site: Site) -> Error {
    Error::at_site(ErrorKind::InvalidModule, site)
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
    Error::at(ErrorKind::InvalidModule, None, Some(pc))
}

/// One decode refusal of an opcode this decoder declines to walk.
#[inline]
fn unsupported(site: Site) -> Error {
    Error::at_site(ErrorKind::UnsupportedInstruction, site)
}

struct Cursor<'a> {
    base: u32,
    bytes: &'a [u8],
    function: u32,
    position: usize,
}

impl<'a> Cursor<'a> {
    const fn new(function: u32, base: u32, bytes: &'a [u8]) -> Self {
        Self {
            base,
            bytes,
            function,
            position: 0,
        }
    }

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
        self.take(N)?
            .first_chunk::<N>()
            .copied()
            .ok_or_else(|| invalid(Site::new(self.function, pc)))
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

    fn reg(&mut self) -> Result<u8> {
        let pc = self.pc();
        let register = self.byte()?;
        if usize::from(register) >= REGISTER_SET_WIDTH {
            return Err(invalid(Site::new(self.function, pc)));
        }
        Ok(register)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let pc = self.pc();
        let end = self
            .position
            .checked_add(len)
            .ok_or_else(|| invalid(Site::new(self.function, pc)))?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| invalid(Site::new(self.function, pc)))?;
        self.position = end;
        Ok(bytes)
    }

    fn target(&mut self, instruction: u32) -> Result<u32> {
        let origin = instruction;
        let offset = i64::from(self.i32()?);
        i64::from(origin)
            .checked_add(offset)
            .and_then(|target| u32::try_from(target).ok())
            .ok_or_else(|| invalid(Site::new(self.function, origin)))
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

    /// Answers how many steps one record carries.
    #[inline]
    fn steps(&self, record: u32) -> u32 {
        self.function_by_record(record)
            .map_or(0, |function| function.count)
    }

    /// Answers one step by its index in one record.
    ///
    /// Every transfer is answered as an index **within the record**, because
    /// that is what the trait names and what survives a plugin rewriting the
    /// steps around it, while this program resolves transfers to program-wide
    /// indices for the machine's sake. The subtraction here is the whole of
    /// the difference between the two, and a target that leaves the record is
    /// answered as no target at all, and never as a step of some other body.
    fn step(&self, record: u32, index: u32) -> Option<IrStep> {
        let function = self.function_by_record(record)?;
        if index >= function.count {
            return None;
        }
        let instruction = self
            .instructions
            .get(usize::try_from(function.first.checked_add(index)?).ok()?)?;
        let mut registers =
            [Register::ZERO; ::polyasm_format::ir::STEP_REGISTERS];
        let held = registers.len().min(instruction.regs.len());
        for (slot, number) in
            registers.iter_mut().zip(instruction.regs.get(..held)?)
        {
            *slot = Register::new(*number);
        }
        Some(IrStep {
            opcode: instruction.opcode,
            registers,
            immediate: instruction.immediate,
            auxiliary: instruction.aux,
            mask: instruction.mask,
            target: local_target(function, instruction.target_index),
            callee: self.entered(instruction),
            pc: instruction.pc,
        })
    }

    /// Answers the record one call step enters.
    ///
    /// A delegation, so this and [`IrProgram::step`]'s own `callee` field are
    /// one resolution read two ways. Two walks of the function table would be
    /// two statements of what a call enters, and a machine reading one while a
    /// plugin read the other would be told two different things about the same
    /// step.
    fn callee(&self, record: u32, index: u32) -> Option<u32> {
        let function = self.function_by_record(record)?;
        if index >= function.count {
            return None;
        }
        let instruction = self
            .instructions
            .get(usize::try_from(function.first.checked_add(index)?).ok()?)?;
        self.entered(instruction)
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
    fn replace_step(
        &mut self,
        _record: u32,
        _index: u32,
        _step: IrStep,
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
        _record: u32,
        _index: u32,
        _step: IrStep,
    ) -> FormatResult<()> {
        Err(FormatError::module(FormatErrorKind::InvalidSection))
    }

    /// Answers success, because nothing can be staged.
    #[inline]
    fn commit(&mut self) -> FormatResult<()> {
        Ok(())
    }

    /// Writes one step's jump-table arms into `arms`, as record-local indices.
    ///
    /// The caller owns the buffer and its length bounds the answer, so
    /// reading a table allocates nothing. An arm that leaves the record is
    /// written as `None`, for the same reason a transfer that does leaves
    /// [`::polyasm_format::ir::Step::target`] absent: the trait's target is
    /// an index into one record, and a number that is not one would be read
    /// as if it are.
    fn table(
        &self,
        record: u32,
        index: u32,
        arms: &mut [Option<u32>],
    ) -> usize {
        let Some(function) = self.function_by_record(record) else {
            return 0;
        };
        if index >= function.count {
            return 0;
        }
        let Some(instruction) =
            function.first.checked_add(index).and_then(|slot| {
                self.instructions.get(usize::try_from(slot).ok()?)
            })
        else {
            return 0;
        };
        let written = instruction.targets.len().min(arms.len());
        for (slot, target) in arms
            .iter_mut()
            .zip(instruction.targets.iter())
            .take(written)
        {
            *slot = local_target(function, Some(*target));
        }
        written
    }

    /// Answers no linked read-only data.
    ///
    /// The constants a guest addresses belong to the artifact that holds the
    /// image, not to the decoded instructions, and this struct is only the
    /// latter. Answering an empty slice says so rather than handing back
    /// bytes that would be some other section's.
    #[inline]
    /// Answers the wide immediate one step carries.
    ///
    /// The decode keeps it (a byte shuffle's mask is read off the wire into
    /// the instruction beside its registers), and this accessor is where the
    /// trait hands it over: without one, a `Step` is built with the mask
    /// dropped and every machine sees a shuffle with no mask. A step that
    /// names no shuffle carries zero, which is the number the decode leaves
    /// there.
    fn mask(&self, record: u32, index: u32) -> u128 {
        let Some(function) = self.function_by_record(record) else {
            return 0;
        };
        if index >= function.count {
            return 0;
        }
        function
            .first
            .checked_add(index)
            .and_then(|slot| self.instructions.get(usize::try_from(slot).ok()?))
            .map_or(0, |instruction| instruction.mask)
    }

    fn constants(&self) -> &[u8] {
        &[]
    }
}

impl Program {
    /// Answers the record one instruction enters, by ordinal.
    ///
    /// This program resolves every transfer to a program-wide instruction
    /// index, so what a call enters stands here and only has to be named:
    /// the index is turned into an ordinal by finding the function whose first
    /// instruction it is. A call landing anywhere else answers `None`, because
    /// entering a body part-way through is a jump and not a call.
    fn entered(&self, instruction: &Instruction) -> Option<u32> {
        if !::polyasm_format::transfer::calls_direct(instruction.opcode) {
            return None;
        }
        let target = instruction.target_index?;
        let entered = self
            .functions
            .iter()
            .find(|held| held.first == target && held.count > 0)?;
        Some(entered.record)
    }
}

/// Answers one program-wide transfer index as an index within its record.
///
/// `None` where the transfer is never resolved or where it leaves the
/// record, because the trait's target is an index into one record and a
/// number that is not one would be read as if it are.
fn local_target(function: &Function, resolved: Option<u32>) -> Option<u32> {
    let local = resolved?.checked_sub(function.first)?;
    (local < function.count).then_some(local)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use polyasm_format::executable::{
        ATOMIC_SPELLINGS, AtomicSpelling, InstructionRecord, InstructionStream,
        ScalarType as AbiType,
    };

    use super::*;

    /// The guest address register the guarded fixture word names.
    ///
    /// The four numbers below are distinct so that a promotion writing the
    /// right count of slots in the wrong order still fails: every slot holds
    /// a value no other slot holds.
    const G32_ADDRESS: u8 = 4;

    /// The linear-memory base register the guarded fixture word names.
    const G32_BASE: u8 = 1;

    /// The bound register the guarded fixture word names.
    const G32_BOUND: u8 = 2;

    /// The immediate half the guarded fixture word carries.
    const G32_IMMEDIATE: u16 = 8;

    fn function(code: &[u8]) -> RawFunction {
        let stream = executable_records(code)
            .and_then(|records| InstructionStream::new(&records).ok());
        RawFunction {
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
            memory_helper: None,
            name: ::alloc::string::String::new(),
            params: Vec::new(),
            record: 7,
            returns: Vec::new(),
            start: 16,
        }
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
                InstructionRecord::new(
                    opcode,
                    u16::try_from(prefix + len).ok()?,
                    u16::try_from(prefix).ok()?,
                    tail[..len].to_vec(),
                )
                .ok()
                .map(|record| (record, len))
            })?;
            records.push(record);
            cursor += prefix + operands;
        }
        Some(records)
    }

    #[derive(Copy, Clone)]
    struct AtomicAccess {
        operation: AtomicOperation,
        spelling: AtomicSpelling,
        destination: u8,
        base: u8,
        offset: i32,
        source: u8,
    }

    impl AtomicAccess {
        const fn new(
            operation: AtomicOperation,
            spelling: AtomicSpelling,
            destination: u8,
            base: u8,
            offset: i32,
            source: u8,
        ) -> Self {
            Self {
                operation,
                spelling,
                destination,
                base,
                offset,
                source,
            }
        }

        const fn operation(self) -> AtomicOperation {
            self.operation
        }

        const fn spelling(self) -> AtomicSpelling {
            self.spelling
        }

        const fn destination(self) -> u8 {
            self.destination
        }

        const fn base(self) -> u8 {
            self.base
        }

        const fn offset(self) -> i32 {
            self.offset
        }

        const fn source(self) -> u8 {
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
            if access.operation().names_destination() {
                bytes.push(access.destination());
            }
            bytes.push(access.base());
            bytes.extend_from_slice(&access.offset().to_le_bytes());
            if access.operation().names_source() {
                bytes.push(access.source());
            }
        }
        Some(bytes)
    }

    #[test]
    fn decodes_integer_control_flow_before_execution() {
        let program =
            decode(&[function(&[66, 0, 10, 0, 7, 0, 0, 0, 1, 1])]).unwrap();
        let _ = program.function_by_record(7).unwrap();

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

    #[test]
    fn distinguishes_packed_registers_from_u6_immediates() {
        let program =
            decode(&[function(&[72, 0, 0x84, 108, 0, 0xfc, 1])]).unwrap();
        let instructions = program.body(7);

        assert_eq!(instructions[0].regs, [0, 0, 1, 0, 0, 0]);
        assert_eq!(instructions[1].regs, [0, 0, 63, 0, 0, 0]);
    }

    #[test]
    fn decodes_every_wide_integer_extension_and_rejects_each_truncation() {
        let cases = [
            (vec![220, 50, 1, 0, 1, 2, 3, 4, 5], 306, [0, 1, 2, 3, 4, 5]),
            (vec![220, 51, 1, 5, 4, 3, 2, 1, 0], 307, [5, 4, 3, 2, 1, 0]),
            (vec![220, 52, 1, 6, 7, 8, 9], 308, [6, 7, 8, 9, 0, 0]),
            (
                vec![220, 53, 1, 10, 11, 12, 13],
                309,
                [10, 11, 12, 13, 0, 0],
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
            assert_eq!(instruction.regs, registers);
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
        assert_eq!(instructions[0].regs[0], 7);
        assert_eq!(instructions[0].aux, f32_bits);
        assert_eq!(instructions[1].opcode, Opcode::FConst64);
        assert_eq!(instructions[1].regs[0], 11);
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
    #[test]
    fn decodes_and_validates_float_o32_accesses_and_bitcast() {
        for opcode in [20u16, 21, 22, 23, 24, 25, 26, 27, 44, 45, 46, 47] {
            let bitcast = opcode >= 44;
            let load = matches!(opcode, 20 | 21 | 24 | 25);
            let mut code = vec![220, 0, 0];
            code[1..3].copy_from_slice(&opcode.to_le_bytes());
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
                [5, 6, 0, 0, 0, 0]
            } else {
                [3, 4, 0, 0, 0, 0]
            };
            let immediate = if bitcast { 0 } else { -8 };

            let program = decode(&[function(&code)]).unwrap();
            let instruction = &program.body(7)[0];

            assert_eq!(
                instruction.opcode,
                Opcode::from_tag(Opcode::Trap.tag() + opcode).unwrap(),
            );
            assert_eq!(instruction.regs, registers, "registers for {opcode}");
            assert_eq!(instruction.immediate, immediate, "offset {opcode}");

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
                    "register slot {slot} of {opcode}",
                );
            }
        }
    }

    /// Every instruction `polyasm-format` can encode, in table order, with a
    /// register in each slot its operation names and a zero in each slot the
    /// operation leaves unnamed and the encoding therefore omits.
    fn atomic_instructions() -> impl Iterator<Item = AtomicInstruction> {
        (Opcode::AtomicLoadI8.tag()..=Opcode::AtomicFence.tag()).map(|tag| {
            let opcode = Opcode::from_tag(tag).unwrap();
            let Some(operation) = AtomicOperation::from_opcode(opcode) else {
                return AtomicInstruction::Fence;
            };
            AtomicInstruction::Access(AtomicAccess::new(
                operation,
                AtomicSpelling::from_opcode(opcode).unwrap(),
                u8::from(operation.names_destination()) * 3,
                4,
                -8,
                u8::from(operation.names_source()) * 5,
            ))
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
                assert_eq!(decoded.regs, [0; 6]);
                assert_eq!(decoded.immediate, 0);
                continue;
            };
            assert_eq!(
                decoded.regs,
                [
                    access.destination(),
                    access.base(),
                    access.source(),
                    0,
                    0,
                    0,
                ],
            );
            assert_eq!(decoded.immediate, i64::from(access.offset()));
        }
    }

    /// A compare-and-swap names every register slot the encoding has, so each
    /// of them is range-checked, and an opcode past the table's end is refused.
    #[test]
    fn rejects_an_atomic_register_and_an_opcode_outside_the_table() {
        let mut code =
            encode_atomic(AtomicInstruction::Access(AtomicAccess::new(
                AtomicOperation::CompareAndSwap,
                AtomicSpelling::I32Little,
                3,
                4,
                0,
                5,
            )))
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
    fn float_instructions()
    -> [(Vec<u8>, u32, [u8; 6], i64, u32, &'static [usize]); 13] {
        let g32 = GuardedRegisters {
            address: Register::new(G32_ADDRESS),
            base: Register::new(G32_BASE),
            bound: Register::new(G32_BOUND),
        }
        .into_word(G32_IMMEDIATE)
        .expect("a fixture register fits the guarded word")
        .to_le_bytes();
        [
            (
                vec![220, 45, 0, 3, 4],
                45,
                [3, 4, 0, 0, 0, 0],
                0,
                0,
                &[3, 4],
            ),
            (
                vec![220, 60, 0, 5, 6],
                60,
                [5, 6, 0, 0, 0, 0],
                0,
                0,
                &[3, 4],
            ),
            (
                vec![220, 128, 0, 7, 8],
                128,
                [7, 8, 0, 0, 0, 0],
                0,
                0,
                &[3, 4],
            ),
            (vec![220, 86, 0, 131, 20], 86, [3, 4, 5, 0, 0, 0], 0, 0, &[]),
            (
                vec![220, 113, 0, 131, 20],
                113,
                [3, 4, 5, 0, 0, 0],
                0,
                0,
                &[],
            ),
            (
                vec![220, 20, 0, 3, 4, 248, 255, 255, 255],
                20,
                [3, 4, 0, 0, 0, 0],
                -8,
                0,
                &[3, 4],
            ),
            (
                vec![220, 26, 0, 4, 8, 0, 0, 0, 3],
                26,
                [3, 4, 0, 0, 0, 0],
                8,
                0,
                &[3, 8],
            ),
            (
                vec![220, 28, 0, 3, 4, 248, 255, 255, 255],
                28,
                [3, 4, 0, 0, 0, 0],
                -8,
                0,
                &[3, 4],
            ),
            (
                vec![220, 31, 0, 4, 8, 0, 0, 0, 3],
                31,
                [3, 4, 0, 0, 0, 0],
                8,
                0,
                &[3, 8],
            ),
            (
                vec![220, 32, 0, 3, g32[0], g32[1], g32[2], g32[3]],
                32,
                [3, G32_BASE, G32_BOUND, G32_ADDRESS, 0, 0],
                0,
                u32::from(G32_IMMEDIATE),
                &[3],
            ),
            (
                vec![220, 35, 0, g32[0], g32[1], g32[2], g32[3], 3],
                35,
                [3, G32_BASE, G32_BOUND, G32_ADDRESS, 0, 0],
                0,
                u32::from(G32_IMMEDIATE),
                &[7],
            ),
            (
                vec![220, 50, 0, 3, 4, 5],
                50,
                [3, 4, 5, 0, 0, 0],
                0,
                0,
                &[3, 4, 5],
            ),
            (
                vec![220, 58, 0, 3, 4, 5, 6],
                58,
                [3, 4, 5, 6, 0, 0],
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

    /// An opcode the registry declares no wire schema for is refused before
    /// it can execute.
    ///
    /// The refusal belongs to the schema and never to the vector *bank*:
    /// `VectorLoadX128` names that bank and decodes, because its row carries
    /// an operand schema. What is refused is a row whose schema is
    /// [`OperandLayout::Unsupported`], and a list of escaped tags standing
    /// here for that is a table beside the registry that goes short the
    /// moment a row gains one. So the registry answers instead, over exactly
    /// the escaped window the decoder above reads, named by the two opcodes
    /// that bound it and never by the number between them.
    #[test]
    fn rejects_the_opcodes_the_registry_declares_no_schema_for() {
        let first = Opcode::Trap.tag();
        let mut refused = 0;
        for tag in first..Opcode::AtomicLoadI8.tag() {
            let Some(opcode) = Opcode::from_tag(tag) else {
                continue;
            };
            if !matches!(opcode.operand_layout(), OperandLayout::Unsupported) {
                continue;
            }
            refused += 1;
            let mut code = vec![220];
            code.extend_from_slice(&(tag - first).to_le_bytes());
            code.extend_from_slice(&[0, 0, 0, 0, 0]);
            assert_eq!(
                decode(&[function(&code)]).unwrap_err().kind(),
                ErrorKind::InvalidModule,
                "{opcode:?} decoded, and its row declares no schema to \
                 decode it by",
            );
        }

        assert!(
            refused > 100,
            "only {refused} rows in the escaped window declare no schema, so \
             this walk is asserting about almost nothing",
        );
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
