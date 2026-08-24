extern crate alloc;

use alloc::vec::Vec;

use polyasm_format::{
    executable::{self, AbiParam, AtomicOperation, Opcode, OperandLayout},
    syscall::{self, Id},
};

use crate::{
    error::{Error, ErrorKind, Result},
    portable::link::RawFunction,
};

#[derive(Clone, Debug)]
pub(super) struct Instruction {
    pub(super) aux: u32,
    pub(super) immediate: i64,
    pub(super) next: u32,
    pub(super) opcode: Opcode,
    pub(super) pc: u32,
    pub(super) regs: [u8; 6],
    pub(super) targets: Vec<u32>,
}

#[derive(Clone, Debug)]
pub(super) struct Function {
    pub(super) end: u32,
    pub(super) instructions: Vec<Instruction>,
    pub(super) params: Vec<AbiParam>,
    pub(super) record: u32,
    pub(super) returns: Vec<AbiParam>,
    pub(super) start: u32,
}

impl Function {
    #[inline]
    pub(super) fn instruction(&self, pc: u32) -> Option<&Instruction> {
        self.instructions
            .binary_search_by_key(&pc, |instruction| instruction.pc)
            .ok()
            .map(|index| &self.instructions[index])
    }
}

#[derive(Clone, Debug)]
pub(super) struct Program {
    functions: Vec<Function>,
}

impl Program {
    #[inline]
    pub(super) fn instruction(
        &self,
        pc: u32,
    ) -> Option<(&Function, &Instruction)> {
        let function = self.functions.get(
            self.functions
                .partition_point(|function| function.start <= pc)
                .checked_sub(1)?,
        )?;
        if pc >= function.end {
            return None;
        }
        Some((function, function.instruction(pc)?))
    }

    pub(super) fn function_by_pc(&self, pc: u32) -> Option<&Function> {
        self.functions
            .binary_search_by_key(&pc, |function| function.start)
            .ok()
            .map(|index| &self.functions[index])
    }

    pub(super) fn function_by_record(&self, record: u32) -> Option<&Function> {
        self.functions
            .iter()
            .find(|function| function.record == record)
    }

    pub(super) fn host_calls(&self) -> impl Iterator<Item = Id> + '_ {
        self.functions
            .iter()
            .flat_map(|function| &function.instructions)
            .filter_map(|instruction| {
                (instruction.opcode == Opcode::CallIndirectHost)
                    .then(|| Id::from_byte(instruction.aux as u8))
                    .flatten()
            })
    }
}

/// Returns the ordinal inside PolyASM's named primary instruction family.
pub(super) const fn primary_index(opcode: Opcode) -> Option<u32> {
    let tag = opcode.tag();
    let first = Opcode::Nop.tag();
    let last = Opcode::XSelect64.tag();
    if tag < first || tag > last {
        None
    } else {
        Some((tag - first) as u32)
    }
}

/// Returns the ordinal inside PolyASM's named secondary instruction family.
pub(super) const fn secondary_index(opcode: Opcode) -> Option<u32> {
    let tag = opcode.tag();
    let first = Opcode::Trap.tag();
    let last = Opcode::AtomicLoadI8.tag() - 1;
    if tag < first || tag > last {
        None
    } else {
        Some((tag - first) as u32)
    }
}

pub(super) fn decode(functions: &[RawFunction]) -> Result<Program> {
    let mut decoded = Vec::new();
    decoded
        .try_reserve_exact(functions.len())
        .map_err(|_| invalid(0, 0))?;
    for function in functions {
        decoded.push(decode_function(function)?);
    }
    let program = Program { functions: decoded };
    validate_targets(&program)?;
    Ok(program)
}

fn decode_function(function: &RawFunction) -> Result<Function> {
    let mut instructions = Vec::new();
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
        instructions.push(decode_instruction(
            &mut cursor,
            frame.opcode(),
            pc,
            next,
        )?);
        if !cursor.is_empty() {
            return Err(invalid(function.record, pc));
        }
        pc = next;
    }
    let end = function
        .start
        .checked_add(function.code_size)
        .ok_or_else(|| invalid(function.record, function.start))?;
    Ok(Function {
        end,
        instructions,
        params: function.params.clone(),
        record: function.record,
        returns: function.returns.clone(),
        start: function.start,
    })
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
        next,
        opcode,
        pc,
        regs: [0; 6],
        targets: Vec::new(),
    };
    match opcode.operand_layout() {
        OperandLayout::None => {}
        OperandLayout::Target => {
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        OperandLayout::RegistersTarget(registers) => {
            for register in &mut instruction.regs[..usize::from(registers)] {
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
    let local = (opcode - 128) % 10;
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

fn validate_targets(program: &Program) -> Result<()> {
    for function in &program.functions {
        for instruction in &function.instructions {
            let target = u32::try_from(instruction.immediate).ok();
            let valid = match primary_index(instruction.opcode) {
                Some(2..=6) => target.is_some_and(|target| {
                    program.function_by_pc(target).is_some()
                }),
                Some(8 | 10..=63) => target.is_some_and(|target| {
                    function.instruction(target).is_some()
                }),
                // xpcadd materializes either a code or a linear-memory data
                // address. Its consumer, not the decoder, determines which
                // address space must contain the value.
                None if instruction.opcode == Opcode::Xpcadd => {
                    target.is_some()
                }
                _ => true,
            };
            if !valid
                || instruction
                    .targets
                    .iter()
                    .any(|target| function.instruction(*target).is_none())
            {
                return Err(invalid(function.record, instruction.pc));
            }
        }
    }
    Ok(())
}

fn packed_registers(bits: u16) -> [u8; 6] {
    [
        (bits & 0x1f) as u8,
        ((bits >> 5) & 0x1f) as u8,
        ((bits >> 10) & 0x1f) as u8,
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
        Ok(self.take(1)?[0])
    }

    #[inline]
    fn i16(&mut self) -> Result<i16> {
        Ok(i16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    #[inline]
    fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    #[inline]
    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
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
        if register >= 32 {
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
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    #[inline]
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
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
            params: Vec::new(),
            record: 7,
            returns: Vec::new(),
            start: 16,
        }
    }

    fn decoded_function(
        start: u32,
        end: u32,
        record: u32,
        instruction_pcs: &[u32],
    ) -> Function {
        Function {
            end,
            instructions: instruction_pcs
                .iter()
                .map(|pc| Instruction {
                    aux: 0,
                    immediate: 0,
                    next: pc.saturating_add(1),
                    opcode: Opcode::Nop,
                    pc: *pc,
                    regs: [0; 6],
                    targets: Vec::new(),
                })
                .collect(),
            params: Vec::new(),
            record,
            returns: Vec::new(),
            start,
        }
    }

    fn lookup_identity(program: &Program, pc: u32) -> Option<(u32, u32)> {
        program
            .instruction(pc)
            .map(|(function, instruction)| (function.record, instruction.pc))
    }

    fn linear_lookup_identity(
        program: &Program,
        pc: u32,
    ) -> Option<(u32, u32)> {
        let function = program
            .functions
            .iter()
            .find(|function| function.start <= pc && pc < function.end)?;
        function
            .instruction(pc)
            .map(|instruction| (function.record, instruction.pc))
    }

    #[test]
    fn program_instruction_finds_exact_starts_and_interior_instructions() {
        let program = Program {
            functions: vec![
                decoded_function(16, 28, 3, &[16, 20, 27]),
                decoded_function(32, 40, 5, &[32, 36, 39]),
            ],
        };

        assert_eq!(lookup_identity(&program, 16), Some((3, 16)));
        assert_eq!(lookup_identity(&program, 20), Some((3, 20)));
        assert_eq!(lookup_identity(&program, 32), Some((5, 32)));
        assert_eq!(lookup_identity(&program, 39), Some((5, 39)));
    }

    #[test]
    fn program_instruction_rejects_boundaries_and_alignment_gaps() {
        let program = Program {
            functions: vec![
                decoded_function(16, 28, 3, &[16, 20, 27]),
                decoded_function(32, 40, 5, &[32, 36, 39]),
            ],
        };

        for pc in [0, 15, 17, 28, 29, 30, 31, 37, 40, u32::MAX] {
            assert_eq!(lookup_identity(&program, pc), None, "pc {pc}");
        }
    }

    #[test]
    fn program_instruction_matches_linear_reference_for_large_inventory() {
        const FUNCTION_COUNT: u32 = 14_317;
        let functions = (0..FUNCTION_COUNT)
            .map(|record| {
                let start = 64 + record * 16;
                decoded_function(
                    start,
                    start + 9,
                    record,
                    &[start, start + 4, start + 8],
                )
            })
            .collect();
        let program = Program { functions };
        let pc_limit = 64_u64 + u64::from(FUNCTION_COUNT) * 16 + 32;

        for record in [0, FUNCTION_COUNT / 2, FUNCTION_COUNT - 1] {
            let start = 64 + record * 16;
            for pc in [start, start + 4, start + 8, start + 9, start + 15] {
                assert_eq!(
                    lookup_identity(&program, pc),
                    linear_lookup_identity(&program, pc),
                    "record {record}, pc {pc}",
                );
            }
        }
        for probe in 0..2_048_u64 {
            let pc = ((probe * 1_103_515_245 + 12_345) % pc_limit) as u32;
            assert_eq!(
                lookup_identity(&program, pc),
                linear_lookup_identity(&program, pc),
                "pc {pc}",
            );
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
        let function = program.function_by_record(7).unwrap();

        assert_eq!(function.instructions.len(), 4);
        assert_eq!(function.instructions[1].immediate, 25);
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
        let instructions = &program.function_by_record(7).unwrap().instructions;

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
            let instruction =
                &program.function_by_record(7).unwrap().instructions[0];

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
        let instructions = &program.function_by_record(7).unwrap().instructions;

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
            let instruction =
                &program.function_by_record(7).unwrap().instructions[0];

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
            let decoded =
                &program.function_by_record(7).unwrap().instructions[0];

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
        let instruction =
            &program.function_by_record(7).unwrap().instructions[0];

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
            let decoded =
                &program.function_by_record(7).unwrap().instructions[0];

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
