extern crate alloc;

use alloc::vec::Vec;

use polyasm_format::pulley::AbiParam;
use polyasm_format::syscall;
use polyasm_format::syscall::Id;

use crate::{
    error::{Error, ErrorKind, Result},
    portable::link::RawFunction,
};

pub(super) const EXTENDED_BASE: u32 = 1 << 16;

#[derive(Clone, Debug)]
pub(super) struct Instruction {
    pub(super) aux: u32,
    pub(super) immediate: i64,
    pub(super) next: u32,
    pub(super) opcode: u32,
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
    pub(super) fn instruction(
        &self,
        pc: u32,
    ) -> Option<(&Function, &Instruction)> {
        let function = self
            .functions
            .iter()
            .find(|function| function.start <= pc && pc < function.end)?;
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
                (instruction.opcode == EXTENDED_BASE + 1)
                    .then(|| Id::from_byte(instruction.aux as u8))
                    .flatten()
            })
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
    let mut cursor =
        Cursor::new(function.record, function.start, &function.code);
    let mut instructions = Vec::new();
    while !cursor.is_empty() {
        instructions.push(decode_instruction(&mut cursor)?);
    }
    let end = function
        .start
        .checked_add(
            u32::try_from(function.code.len())
                .map_err(|_| invalid(function.record, function.start))?,
        )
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

fn decode_instruction(cursor: &mut Cursor<'_>) -> Result<Instruction> {
    let pc = cursor.pc();
    let opcode = cursor.byte()?;
    let mut instruction = Instruction {
        aux: 0,
        immediate: 0,
        next: 0,
        opcode: u32::from(opcode),
        pc,
        regs: [0; 6],
        targets: Vec::new(),
    };
    match opcode {
        0 | 1 | 168 | 169 => {}
        2 => instruction.immediate = i64::from(cursor.target(pc)?),
        3..=6 => {
            for index in 0..usize::from(opcode - 2) {
                instruction.regs[index] = cursor.reg()?;
            }
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        7 | 9 | 66 | 67 => instruction.regs[0] = cursor.reg()?,
        8 => instruction.immediate = i64::from(cursor.target(pc)?),
        10 | 11 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        12..=23 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.regs[1] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        24..=63 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.aux = if opcode.is_multiple_of(2) {
                u32::from(cursor.byte()?)
            } else {
                cursor.u32()?
            };
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        64 => {
            instruction.regs[0] = cursor.reg()?;
            let count = cursor.u32()?;
            if count == 0 {
                return Err(invalid(cursor.function, pc));
            }
            let count = usize::try_from(count)
                .map_err(|_| invalid(cursor.function, pc))?;
            instruction
                .targets
                .try_reserve_exact(count)
                .map_err(|_| invalid(cursor.function, pc))?;
            for _ in 0..count {
                let origin = cursor.pc();
                instruction.targets.push(cursor.target(origin)?);
            }
        }
        65 | 92..=97 | 114 | 115 | 174..=181 | 208 | 209 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.regs[1] = cursor.reg()?;
        }
        68 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.byte()? as i8);
        }
        69 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.i16()?);
        }
        70 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.i32()?);
        }
        71 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.immediate = cursor.i64()?;
        }
        72
        | 75
        | 80
        | 83
        | 86
        | 89
        | 98..=107
        | 116..=127
        | 182..=190
        | 193
        | 196
        | 199
        | 202
        | 205
        | 210..=217 => {
            instruction.regs = packed_registers(cursor.u16()?);
        }
        108..=113 => instruction.regs = packed_u6(cursor.u16()?),
        73 | 76 | 81 | 84 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.regs[1] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.byte()?);
        }
        87 | 90 | 191 | 194 | 197 | 200 | 203 | 206 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.regs[1] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.byte()? as i8);
        }
        74 | 77 | 82 | 85 | 88 | 91 | 192 | 195 | 198 | 201 | 204 | 207 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.regs[1] = cursor.reg()?;
            instruction.aux = cursor.u32()?;
        }
        78 | 79 | 218 | 219 => {
            for register in &mut instruction.regs[..4] {
                *register = cursor.reg()?;
            }
        }
        128..=167 => decode_address(cursor, opcode, &mut instruction)?,
        170 | 171 => {
            instruction.immediate = i64::from(cursor.u16()?);
            instruction.aux = u32::from(cursor.u16()?);
        }
        172 | 173 => instruction.aux = cursor.u32()?,
        220 => decode_extended(cursor, pc, &mut instruction)?,
        _ => return Err(unsupported(cursor.function, pc)),
    }
    instruction.next = cursor.pc();
    Ok(instruction)
}

fn decode_address(
    cursor: &mut Cursor<'_>,
    opcode: u8,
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

fn decode_extended(
    cursor: &mut Cursor<'_>,
    pc: u32,
    instruction: &mut Instruction,
) -> Result<()> {
    let opcode = cursor.u16()?;
    instruction.opcode = EXTENDED_BASE + u32::from(opcode);
    match opcode {
        0 => {}
        1 => {
            let id = cursor.byte()?;
            if syscall::by_id(id).is_none() {
                return Err(unsupported(cursor.function, pc));
            }
            instruction.aux = u32::from(id);
        }
        2 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.target(pc)?);
        }
        3 | 4 => instruction.regs[0] = cursor.reg()?,
        5..=6 | 11..=12 | 42 | 44 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.regs[1] = cursor.reg()?;
        }
        7..=10 => instruction.regs = packed_registers(cursor.u16()?),
        13..=19 | 25 | 27 => {
            let load = opcode <= 16 || opcode == 25;
            if load {
                instruction.regs[0] = cursor.reg()?;
            }
            instruction.regs[1] = cursor.reg()?;
            instruction.immediate = i64::from(cursor.i32()?);
            if !load {
                instruction.regs[0] = cursor.reg()?;
            }
        }
        48 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.aux = cursor.u32()?;
        }
        49 => {
            instruction.regs[0] = cursor.reg()?;
            instruction.immediate = cursor.i64()?;
        }
        306 | 307 => {
            for register in &mut instruction.regs {
                *register = cursor.reg()?;
            }
        }
        308 | 309 => {
            for register in &mut instruction.regs[..4] {
                *register = cursor.reg()?;
            }
        }
        _ => return Err(unsupported(cursor.function, pc)),
    }
    Ok(())
}

fn validate_targets(program: &Program) -> Result<()> {
    for function in &program.functions {
        for instruction in &function.instructions {
            let target = u32::try_from(instruction.immediate).ok();
            let valid = match instruction.opcode {
                2..=6 => target.is_some_and(|target| {
                    program.function_by_pc(target).is_some()
                }),
                8 | 10..=63 => target.is_some_and(|target| {
                    function.instruction(target).is_some()
                }),
                // xpcadd materializes either a code or a linear-memory data
                // address. Its consumer, not the decoder, determines which
                // address space must contain the value.
                opcode if opcode == EXTENDED_BASE + 2 => target.is_some(),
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

fn invalid(function: u32, pc: u32) -> Error {
    Error::new(ErrorKind::InvalidModule, function, pc)
}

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

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn i16(&mut self) -> Result<i16> {
        Ok(i16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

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

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn function(code: &[u8]) -> RawFunction {
        RawFunction {
            code: code.to_vec(),
            params: Vec::new(),
            record: 7,
            returns: Vec::new(),
            start: 16,
        }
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
            ErrorKind::UnsupportedInstruction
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

            assert_eq!(instruction.opcode, EXTENDED_BASE + opcode);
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

        assert_eq!(instructions[0].opcode, EXTENDED_BASE + 48);
        assert_eq!(instructions[0].regs[0], 7);
        assert_eq!(instructions[0].aux, f32_bits);
        assert_eq!(instructions[1].opcode, EXTENDED_BASE + 49);
        assert_eq!(instructions[1].regs[0], 11);
        assert_eq!(instructions[1].immediate as u64, f64_bits);
    }

    #[test]
    fn decodes_and_validates_float_o32_accesses_and_bitcast() {
        let cases = [
            (
                vec![220, 25, 0, 3, 4, 248, 255, 255, 255],
                25,
                [3, 4, 0, 0, 0, 0],
                -8,
            ),
            (
                vec![220, 27, 0, 4, 8, 0, 0, 0, 3],
                27,
                [3, 4, 0, 0, 0, 0],
                8,
            ),
            (vec![220, 44, 0, 5, 6], 44, [5, 6, 0, 0, 0, 0], 0),
        ];

        for (code, opcode, registers, immediate) in cases {
            let program = decode(&[function(&code)]).unwrap();
            let instruction =
                &program.function_by_record(7).unwrap().instructions[0];

            assert_eq!(instruction.opcode, EXTENDED_BASE + opcode);
            assert_eq!(instruction.regs, registers);
            assert_eq!(instruction.immediate, immediate);
            for end in 1..code.len() {
                let error = decode(&[function(&code[..end])]).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::InvalidModule);
                assert_eq!(error.function(), 7);
            }
        }

        for code in [
            &[220, 25, 0, 32, 4, 0, 0, 0, 0][..],
            &[220, 25, 0, 3, 32, 0, 0, 0, 0],
            &[220, 27, 0, 32, 0, 0, 0, 0, 3],
            &[220, 27, 0, 4, 0, 0, 0, 0, 32],
            &[220, 44, 0, 32, 6],
            &[220, 44, 0, 5, 32],
        ] {
            assert_eq!(
                decode(&[function(code)]).unwrap_err().kind(),
                ErrorKind::InvalidModule,
            );
        }
    }

    #[test]
    fn xpcadd_accepts_a_linked_data_address() {
        let program =
            decode(&[function(&[220, 2, 0, 4, 240, 255, 255, 255, 1])])
                .unwrap();
        let instruction =
            &program.function_by_record(7).unwrap().instructions[0];

        assert_eq!(instruction.opcode, EXTENDED_BASE + 2);
        assert_eq!(instruction.immediate, 0);
    }

    #[test]
    fn decode_preserves_parameter_types_and_banks() {
        let params = vec![
            AbiParam::normal(polyasm_format::pulley::AbiType::F32),
            AbiParam::normal(polyasm_format::pulley::AbiType::I32),
            AbiParam::normal(polyasm_format::pulley::AbiType::F64),
            AbiParam::normal(polyasm_format::pulley::AbiType::I64),
        ];
        let mut raw = function(&[1]);
        raw.params = params.clone();

        let program = decode(&[raw]).unwrap();

        assert_eq!(program.function_by_record(7).unwrap().params, params);
    }
}
