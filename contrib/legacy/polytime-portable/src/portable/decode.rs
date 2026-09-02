extern crate alloc;

use alloc::vec::Vec;

use polyasm_format::{
    error::{Error as FormatError, ErrorKind as FormatErrorKind},
    executable::{
        self, AbiParam, AtomicOperation, Opcode, OperandLayout,
        PACKED_REGISTER_BITS, PACKED_REGISTER_MASK,
    },
    ir::{Program as IrProgram, Record as IrRecord, Step as IrStep},
    result::Result as FormatResult,
    syscall::{self, Id},
};

use crate::{
    consts::{ACCESS_GROUP, BUCKET_SHIFT, FIRST_ACCESS},
    error::{Error, ErrorKind, Result},
    portable::{abi::REGISTER_SET_WIDTH, link::RawFunction},
};

#[derive(Clone, Debug)]
pub struct Instruction {
    pub aux: u32,
    pub immediate: i64,
    /// Wide immediate of the byte shuffle, zero for every other opcode.
    ///
    /// Byte `i` of the mask names where output lane `i` reads from: zero
    /// through fifteen index the first source, sixteen through thirty-one the
    /// second, and a vector wider than 128 bits applies the same mask to every
    /// 128-bit lane on its own.
    pub mask: u128,
    /// Record number of the function this instruction was decoded from.
    ///
    /// Every diagnostic the machine raises names it, and carrying it on the
    /// instruction is what lets one fetch be a single indexed load.
    pub function: u32,
    pub next: u32,
    /// Program-wide index of the instruction at `next`, absent where the
    /// following program counter names no decoded instruction.
    ///
    /// An `Option` rather than a reserved index because the last instruction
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
    /// rather than a reserved index, so an opcode that never had a target
    /// cannot be mistaken for one whose target resolved to the reserved
    /// value.
    pub target_index: Option<u32>,
    /// Program-wide indices of the jump-table arms, resolved in place.
    pub targets: Vec<u32>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MemoryHelper {
    Copy,
    Move,
    Set,
    Compare,
}

impl MemoryHelper {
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
/// decoded program counters ascend strictly across the whole vector -- proven
/// once, in [`decode`] -- so one binary search over it answers exactly what
/// the per-function search nested inside a per-function search answered, and
/// every transfer whose target is known at decode time never performs it.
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
        self.instructions.get(index as usize)
    }

    #[inline]
    pub fn function_by_record(&self, record: u32) -> Option<&Function> {
        let index = (*self.by_record.get(record as usize)?)?;
        self.functions.get(index as usize)
    }

    pub fn host_calls(&self) -> impl Iterator<Item = Id> + '_ {
        self.instructions.iter().filter_map(|instruction| {
            (instruction.opcode == Opcode::CallIndirectHost)
                .then(|| Id::from_byte(instruction.aux as u8))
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
        let mut index = *self.buckets.get((pc >> BUCKET_SHIFT) as usize)?;
        while let Some(instruction) = self.instructions.get(index as usize) {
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
    #[cfg(feature = "runtime-jit")]
    pub fn records(&self) -> impl Iterator<Item = u32> + '_ {
        self.functions.iter().map(|function| function.record)
    }

    /// Returns the record whose body begins at one linked program counter.
    #[cfg(feature = "runtime-jit")]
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
    /// order in which both callees are already compiled.
    #[cfg(feature = "runtime-jit")]
    pub fn record_count(&self) -> usize {
        self.functions.len()
    }

    /// Returns the entry-table slot one record owns.
    ///
    /// Records are numbered by the image, not densely, so the slot is the
    /// record's position in this table rather than the record number itself.
    #[cfg(feature = "runtime-jit")]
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
    #[cfg(feature = "runtime-jit")]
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
    #[cfg(feature = "runtime-jit")]
    pub fn body_of(&self, record: u32) -> Option<(u32, &[Instruction])> {
        let function = self.function_by_record(record)?;
        let first = function.first as usize;
        let body = self
            .instructions
            .get(first..first + function.count as usize)?;
        Some((function.first, body))
    }

    /// Returns this function's decoded body.
    #[cfg(test)]
    pub fn body(&self, record: u32) -> &[Instruction] {
        let function = self
            .function_by_record(record)
            .unwrap_or_else(|| unreachable!("no such record"));
        let first = function.first as usize;
        &self.instructions[first..first + function.count as usize]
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
        Some(tag.wrapping_sub(first) as u32)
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
        Some(tag.wrapping_sub(first) as u32)
    }
}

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
        .map_err(|_| invalid(0, 0))?;
    let mut instructions = Vec::new();
    for function in functions {
        let first = u32::try_from(instructions.len())
            .map_err(|_| invalid(function.record, function.start))?;
        decode_function(function, &mut instructions)?;
        let count = u32::try_from(instructions.len())
            .map_err(|_| invalid(function.record, function.start))?
            .checked_sub(first)
            .ok_or_else(|| invalid(function.record, function.start))?;
        // The linked extent has to name a 32-bit code range even though the
        // decoded body, not the range, is what the machine now fetches from.
        function
            .start
            .checked_add(function.code_size)
            .ok_or_else(|| invalid(function.record, function.start))?;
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
        return Err(invalid(u32::MAX, pc));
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
/// under record `r`, so a lookup is one indexed load rather than a scan over
/// every decoded function. A record no function carries stays `None`.
fn record_index(functions: &[Function]) -> Result<Vec<Option<u32>>> {
    let len = functions
        .iter()
        .map(|function| function.record as usize + 1)
        .max()
        .unwrap_or(0);
    let mut table = Vec::new();
    table
        .try_reserve_exact(len)
        .map_err(|_| invalid(u32::MAX, u32::MAX))?;
    table.resize(len, None);
    for (index, function) in functions.iter().enumerate() {
        let index = u32::try_from(index)
            .map_err(|_| invalid(function.record, function.start))?;
        let slot = table
            .get_mut(function.record as usize)
            .ok_or_else(|| invalid(function.record, function.start))?;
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
    let count = ((last >> BUCKET_SHIFT) as usize)
        .checked_add(2)
        .ok_or_else(|| invalid(u32::MAX, last))?;
    let mut buckets = Vec::new();
    buckets
        .try_reserve_exact(count)
        .map_err(|_| invalid(u32::MAX, last))?;
    let mut index = 0_u32;
    for bucket in 0..count {
        let base = (bucket as u32) << BUCKET_SHIFT;
        while instructions
            .get(index as usize)
            .is_some_and(|instruction| instruction.pc < base)
        {
            index = index
                .checked_add(1)
                .ok_or_else(|| invalid(u32::MAX, last))?;
        }
        buckets.push(index);
    }
    Ok(buckets)
}

fn decode_function(
    function: &RawFunction,
    instructions: &mut Vec<Instruction>,
) -> Result<()> {
    let frames = executable::instructions(&function.code, function.code_size)
        .map_err(|_| invalid(function.record, function.start))?;
    let mut pc = function.start;
    for frame in frames {
        let next = pc
            .checked_add(u32::from(frame.advance()))
            .ok_or_else(|| invalid(function.record, pc))?;
        let operands = pc
            .checked_add(u32::from(frame.operand_offset()))
            .ok_or_else(|| invalid(function.record, pc))?;
        let mut cursor =
            Cursor::new(function.record, operands, frame.operands());
        let mut decoded =
            decode_instruction(&mut cursor, frame.opcode(), pc, next)?;
        decoded.function = function.record;
        instructions
            .try_reserve(1)
            .map_err(|_| invalid(function.record, pc))?;
        instructions.push(decoded);
        if !cursor.is_empty() {
            return Err(invalid(function.record, pc));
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
                .ok_or_else(|| invalid(cursor.function, pc))?;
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
                .ok_or_else(|| invalid(cursor.function, pc))?;
            instruction
                .targets
                .try_reserve_exact(count)
                .map_err(|_| invalid(cursor.function, pc))?;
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
            instruction.immediate = i64::from(cursor.byte()? as i8);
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
            instruction.immediate = i64::from(cursor.byte()? as i8);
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
                .ok_or_else(|| unsupported(cursor.function, pc))?;
            decode_primary_address(cursor, primary, &mut instruction)?;
        }
        OperandLayout::U32 => {
            let primary = primary_index(opcode)
                .ok_or_else(|| unsupported(cursor.function, pc))?;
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
                return Err(unsupported(cursor.function, pc));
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
            return Err(unsupported(cursor.function, pc));
        }
    }
    Ok(instruction)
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
/// names its vector source after the address it writes. Either way `regs[0]`
/// is the destination and `regs[1]` the source, which is the pairing the
/// lowering reads back.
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
        instruction.regs[0] = cursor.reg()?;
        instruction.immediate = i64::from(cursor.i32()?);
        instruction.regs[1] = cursor.reg()?;
    }
    Ok(())
}

fn decode_secondary_address(
    cursor: &mut Cursor<'_>,
    opcode: Opcode,
    instruction: &mut Instruction,
) -> Result<()> {
    let operation = secondary_index(opcode)
        .ok_or_else(|| unsupported(cursor.function, instruction.pc))?;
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
        .ok_or_else(|| unsupported(cursor.function, pc))?;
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
/// This states the same admission rule the per-instruction search used to
/// restate on every fetch: a call names a function entry, a jump or branch
/// names an instruction inside the function it leaves, and a jump table names
/// one per arm. Resolving each accepted target to its program-wide index here
/// is what lets the machine transfer control without searching for it.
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
        let first = function.first as usize;
        let last = first
            .checked_add(function.count as usize)
            .ok_or_else(|| invalid(function.record, function.start))?;
        for slot in first..last {
            let instruction = program
                .instructions
                .get(slot)
                .ok_or_else(|| invalid(function.record, function.start))?;
            let record = function.record;
            let pc = instruction.pc;
            let target = u32::try_from(instruction.immediate).ok();
            let resolved = match primary_index(instruction.opcode) {
                Some(2..=6) => match target {
                    Some(target) if entries.binary_search(&target).is_ok() => {
                        index_of(target)
                    }
                    _ => return Err(invalid(record, pc)),
                },
                Some(8 | 10..=63) => match target.and_then(index_of) {
                    Some(index)
                        if (first..last).contains(&(index as usize)) =>
                    {
                        Some(index)
                    }
                    _ => return Err(invalid(record, pc)),
                },
                // xpcadd materializes either a code or a linear-memory data
                // address. Its consumer, not the decoder, determines which
                // address space must contain the value.
                None if instruction.opcode == Opcode::Xpcadd => {
                    if target.is_none() {
                        return Err(invalid(record, pc));
                    }
                    None
                }
                _ => None,
            };
            let mut arms = Vec::new();
            arms.try_reserve_exact(instruction.targets.len())
                .map_err(|_| invalid(record, pc))?;
            for arm in &instruction.targets {
                match index_of(*arm) {
                    Some(index)
                        if (first..last).contains(&(index as usize)) =>
                    {
                        arms.push(index)
                    }
                    _ => return Err(invalid(record, pc)),
                }
            }
            let next = index_of(instruction.next);
            let instruction = program
                .instructions
                .get_mut(slot)
                .ok_or_else(|| invalid(record, pc))?;
            instruction.next_index = next;
            instruction.target_index = resolved;
            instruction.targets = arms;
        }
    }
    Ok(())
}

fn packed_registers(bits: u16) -> [u8; 6] {
    [
        (bits & PACKED_REGISTER_MASK) as u8,
        ((bits >> PACKED_REGISTER_BITS) & PACKED_REGISTER_MASK) as u8,
        ((bits >> (2 * PACKED_REGISTER_BITS)) & PACKED_REGISTER_MASK) as u8,
        0,
        0,
        0,
    ]
}

fn packed_u6(bits: u16) -> [u8; 6] {
    [
        (bits & 0x1f) as u8,
        ((bits >> 5) & 0x1f) as u8,
        ((bits >> 10) & 0x3f) as u8,
        0,
        0,
        0,
    ]
}

#[inline]
fn invalid(function: u32, pc: u32) -> Error {
    Error::new(ErrorKind::InvalidModule, function, pc)
}

#[inline]
fn unsupported(function: u32, pc: u32) -> Error {
    Error::new(ErrorKind::UnsupportedInstruction, function, pc)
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
    /// The width is a type parameter rather than a length argument, so the
    /// step from the taken slice to the array the little-endian constructors
    /// want is proved by the signature. Each of the six widths used to assert
    /// that step after the fact, at the one place a short read would have
    /// been reported as a broken invariant rather than as a truncated image.
    #[inline]
    fn chunk<const N: usize>(&mut self) -> Result<[u8; N]> {
        let pc = self.pc();
        self.take(N)?
            .first_chunk::<N>()
            .copied()
            .ok_or_else(|| invalid(self.function, pc))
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
            .saturating_add(self.position.min(u32::MAX as usize) as u32)
    }

    fn reg(&mut self) -> Result<u8> {
        let pc = self.pc();
        let register = self.byte()?;
        if usize::from(register) >= REGISTER_SET_WIDTH {
            return Err(invalid(self.function, pc));
        }
        Ok(register)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let pc = self.pc();
        let end = self
            .position
            .checked_add(len)
            .ok_or_else(|| invalid(self.function, pc))?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| invalid(self.function, pc))?;
        self.position = end;
        Ok(bytes)
    }

    fn target(&mut self, instruction: u32) -> Result<u32> {
        let origin = instruction;
        let offset = i64::from(self.i32()?);
        i64::from(origin)
            .checked_add(offset)
            .and_then(|target| u32::try_from(target).ok())
            .ok_or_else(|| invalid(self.function, origin))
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
/// than a chain of concrete types: the artifact already decodes a `.poly`
/// container into this struct and every lane already walks it, so answering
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
    /// A decoded program carries no single entry -- a work artifact is
    /// entered at whichever record its lifecycle table names -- so this
    /// answers `None`. A backend that walks every record never reads it, and
    /// one that wants a single entry is told there is none rather than being
    /// given the first body by accident.
    #[inline]
    fn entry(&self) -> Option<u32> {
        None
    }

    /// Answers one past the highest record number this program defines.
    ///
    /// The record table is sparse -- the image numbers records and this
    /// program keeps a slot for every number up to the highest -- so the
    /// count is the span a walk of `0..records()` has to cover, and an
    /// ordinal naming no body answers `None` from [`IrProgram::record`].
    #[inline]
    fn records(&self) -> u32 {
        self.by_record.len() as u32
    }

    /// Answers what one record is, apart from the steps in it.
    ///
    /// `pc` is the linked program counter the record's first instruction was
    /// given and `code_size` is how far one fetch of the whole body advances
    /// it, read off the last instruction's own `next` rather than summed, so
    /// a body whose steps are not contiguous still answers its true span.
    fn record(&self, ordinal: u32) -> Option<IrRecord> {
        let function = self.function_by_record(ordinal)?;
        let last = function.first.checked_add(function.count)?.checked_sub(1);
        let end = last
            .and_then(|index| self.instructions.get(index as usize))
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
    /// Borrowed from the name the decode already kept for emitted symbols, so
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
    /// answered as no target at all rather than as a step of some other body.
    fn step(&self, record: u32, index: u32) -> Option<IrStep> {
        let function = self.function_by_record(record)?;
        if index >= function.count {
            return None;
        }
        let instruction =
            self.instructions.get(
                function.first.checked_add(index)? as usize,
            )?;
        let mut registers = [0_u8; ::polyasm_format::ir::STEP_REGISTERS];
        let held = registers.len().min(instruction.regs.len());
        registers
            .get_mut(..held)?
            .copy_from_slice(instruction.regs.get(..held)?);
        Some(IrStep {
            opcode: instruction.opcode,
            registers,
            immediate: instruction.immediate,
            auxiliary: instruction.aux,
            target: local_target(function, instruction.target_index),
            pc: instruction.pc,
        })
    }

    /// Answers the record one call step enters.
    ///
    /// This program resolves every transfer to a program-wide instruction
    /// index, so the callee is already here; [`IrProgram::step`] narrows a
    /// target to its own record and drops it, and this is the accessor that
    /// hands it back. The index is turned into an ordinal by finding the
    /// function whose instructions contain it, and a call landing anywhere
    /// but that function's first instruction answers `None` rather than an
    /// ordinal, because entering a body part-way through is not a call.
    fn callee(&self, record: u32, index: u32) -> Option<u32> {
        let function = self.function_by_record(record)?;
        if index >= function.count {
            return None;
        }
        let instruction =
            self.instructions.get(
                function.first.checked_add(index)? as usize,
            )?;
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
    /// Every index this program holds -- the flat instruction vector, the
    /// per-record ranges and the program-counter buckets -- is a position in
    /// one array, so an inserted step moves all of them at once. Repairing
    /// that is the decode's work and not a plugin's, which is why the answer
    /// here is a refusal and not a silent partial rewrite.
    #[inline]
    fn stage(
        &mut self,
        _record: u32,
        _index: u32,
        _step: IrStep,
    ) -> FormatResult<()> {
        Err(FormatError::module(FormatErrorKind::InvalidSection))
    }

    /// Answers success, because nothing can have been staged.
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
    /// as if it were.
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
        let Some(instruction) = function
            .first
            .checked_add(index)
            .and_then(|slot| self.instructions.get(slot as usize))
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
    fn constants(&self) -> &[u8] {
        &[]
    }
}

/// Answers one program-wide transfer index as an index within its record.
///
/// `None` where the transfer was never resolved or where it leaves the
/// record, because the trait's target is an index into one record and a
/// number that is not one would be read as if it were.
fn local_target(function: &Function, resolved: Option<u32>) -> Option<u32> {
    let local = resolved?.checked_sub(function.first)?;
    (local < function.count).then_some(local)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use polyasm_format::executable::{
        AtomicSpelling, InstructionRecord, InstructionStream,
        ScalarType as AbiType,
    };

    use super::*;

    fn function(code: &[u8]) -> RawFunction {
        let stream = executable_records(code)
            .and_then(|records| InstructionStream::new(&records).ok());
        RawFunction {
            code: stream.as_ref().map_or_else(
                || code.to_vec(),
                |stream| stream.bytes().to_vec(),
            ),
            code_size: stream
                .as_ref()
                .map_or(code.len() as u32, InstructionStream::code_size),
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
                    prefix as u16,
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
                        + (access.operation() as u16) * 7
                        + access.spelling() as u16,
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
                Opcode::from_tag(Opcode::Trap.tag() + opcode as u16).unwrap(),
            );
            assert_eq!(instruction.regs, registers);
            for end in 1..code.len() {
                let error = decode(&[function(&code[..end])]).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::InvalidModule);
                assert_eq!(error.function(), 7);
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
        assert_eq!(instructions[1].immediate as u64, f64_bits);
    }

    #[test]
    fn decodes_and_validates_float_o32_accesses_and_bitcast() {
        // The `o32` float suite is four operations over two byte orders and
        // two widths. A load names its value register before the base, a
        // store after it, and nothing else separates the eight; a bitcast
        // names two registers and no memory at all, in either direction and
        // at either width.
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

            // Every prefix of a complete encoding is truncated, never a
            // shorter instruction that happens to parse.
            for end in 1..code.len() {
                let error = decode(&[function(&code[..end])]).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::InvalidModule);
                assert_eq!(error.function(), 7);
            }

            // Both register slots the encoding names are range-checked.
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
                assert_eq!(error.function(), 7);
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

        // A compare-and-swap names every register slot the encoding has.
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
    fn float_instructions()
    -> [(Vec<u8>, u32, [u8; 6], i64, u32, &'static [usize]); 13] {
        let g32 = ((2_u32 << 21) | (3 << 16) | 8).to_le_bytes();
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
                [3, 0, 0, 0, 0, 0],
                0,
                u32::from_le_bytes(g32),
                &[3],
            ),
            (
                vec![220, 35, 0, g32[0], g32[1], g32[2], g32[3], 3],
                35,
                [3, 0, 0, 0, 0, 0],
                0,
                u32::from_le_bytes(g32),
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
                Opcode::from_tag(Opcode::Trap.tag() + opcode as u16).unwrap(),
            );
            assert_eq!(decoded.regs, registers);
            assert_eq!(decoded.immediate, immediate);
            assert_eq!(decoded.aux, aux);
            for end in 1..code.len() {
                let error = decode(&[function(&code[..end])]).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::InvalidModule);
                assert_eq!(error.function(), 7);
            }
        }
    }

    #[test]
    fn rejects_a_float_register_outside_the_bank() {
        // Every scalar float operand names an explicit byte-sized register;
        // each such slot is independently range-checked.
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

    #[test]
    fn rejects_the_vector_opcodes_the_machine_has_no_bank_for() {
        // The float set is scalar throughout; a 128-bit opcode names a bank
        // the machine does not have and is refused before it can execute.
        for opcode in [36_u16, 43, 90, 129, 158, 232, 291, 305] {
            let mut code = vec![220];
            code.extend_from_slice(&opcode.to_le_bytes());
            code.extend_from_slice(&[0, 0, 0, 0, 0]);
            assert_eq!(
                decode(&[function(&code)]).unwrap_err().kind(),
                ErrorKind::InvalidModule,
            );
        }
    }
}
