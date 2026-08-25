extern crate alloc;

use alloc::vec::Vec;

use polyasm::{
    ByteOrder, Syscall,
    limits::{MAX_CODE, MAX_FUNCTIONS, MAX_MEMORY_PAGES, MAX_REGISTERS},
};
use polytime_compiler::{
    emit::wasm::{ATOMIC_SECTION, ENTRY_SECTION, SYSCALL_SECTION},
    graph::AtomicOperator,
};

use crate::{
    error::{Error, ErrorKind, Result},
    wasm::model::{
        Function, Instruction, Module, Scalar, Signature, ValueType,
    },
};

const MAGIC_VERSION: &[u8; 8] = b"\0asm\x01\0\0\0";
#[derive(Copy, Clone)]
enum InternalOperation {
    Atomic {
        operator: AtomicOperator,
        width: u8,
        order: ByteOrder,
    },
    Syscall(Syscall),
}

struct InternalMarker {
    function: u32,
    offset: u32,
    operation: InternalOperation,
    used: bool,
}

enum InternalSection {
    Atomics(Vec<InternalMarker>),
    Entry(u32),
    Syscalls(Vec<InternalMarker>),
}

pub fn decode(bytes: &[u8]) -> Result<Module> {
    let mut input = Cursor::new(bytes);
    if input.read_exact(8)? != MAGIC_VERSION {
        return invalid();
    }
    let mut types = None;
    let mut function_types = None;
    let mut memory_pages = None;
    let mut entry = None;
    let mut bodies = None;
    let mut atomic_markers = None;
    let mut syscall_markers = None;
    let mut previous = 0_u8;
    while !input.is_empty() {
        let section = input.read_u8()?;
        let length = input.read_u32()? as usize;
        let mut payload = input.sub(length)?;
        if section == 0 {
            if let Some(markers) = decode_custom_section(&mut payload)? {
                let duplicate = match markers {
                    InternalSection::Atomics(markers) => {
                        atomic_markers.replace(markers).is_some()
                    }
                    InternalSection::Entry(value) => {
                        set_entry(&mut entry, value)?;
                        false
                    }
                    InternalSection::Syscalls(markers) => {
                        syscall_markers.replace(markers).is_some()
                    }
                };
                if duplicate {
                    return invalid();
                }
            }
            continue;
        }
        if section <= previous || !matches!(section, 1 | 3 | 5 | 8 | 10) {
            return invalid();
        }
        previous = section;
        match section {
            1 => types = Some(decode_types(&mut payload)?),
            3 => function_types = Some(decode_functions(&mut payload)?),
            5 => memory_pages = Some(decode_memory(&mut payload)?),
            8 => set_entry(&mut entry, payload.read_u32()?)?,
            10 => bodies = Some(decode_code(&mut payload)?),
            _ => unreachable!(),
        }
        if !payload.is_empty() {
            return invalid();
        }
    }

    let signatures = types.ok_or_else(wasm_error)?;
    let function_types = function_types.ok_or_else(wasm_error)?;
    let bodies = bodies.ok_or_else(wasm_error)?;
    if bodies.len() != function_types.len() || bodies.is_empty() {
        return invalid();
    }
    let mut functions = function_types
        .into_iter()
        .zip(bodies)
        .map(|(signature, (locals, body))| {
            if signature as usize >= signatures.len() {
                return invalid();
            }
            let parameters = signatures[signature as usize].params.len();
            if parameters
                .checked_add(locals.len())
                .is_none_or(|count| count > MAX_REGISTERS)
            {
                return invalid();
            }
            Ok(Function {
                body,
                locals,
                signature,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut markers = atomic_markers.unwrap_or_default();
    markers.extend(syscall_markers.unwrap_or_default());
    apply_internal_markers(&mut functions, markers)?;
    let entry = entry.ok_or_else(wasm_error)?;
    functions.get(entry as usize).ok_or_else(wasm_error)?;
    let memory_pages = memory_pages.ok_or_else(wasm_error)?;
    Ok(Module {
        entry,
        functions,
        memory_pages,
        signatures,
    })
}

fn decode_types(input: &mut Cursor<'_>) -> Result<Vec<Signature>> {
    let count = input.read_count(MAX_FUNCTIONS)?;
    let mut output = Vec::with_capacity(count);
    for _ in 0..count {
        if input.read_u8()? != 0x60 {
            return invalid();
        }
        output.push(Signature {
            params: decode_value_types(input)?,
            returns: decode_value_types(input)?,
        });
    }
    Ok(output)
}

fn decode_value_types(input: &mut Cursor<'_>) -> Result<Vec<ValueType>> {
    let count = input.read_count(MAX_REGISTERS)?;
    (0..count)
        .map(|_| ValueType::from_byte(input.read_u8()?).ok_or_else(wasm_error))
        .collect()
}

fn decode_functions(input: &mut Cursor<'_>) -> Result<Vec<u32>> {
    let count = input.read_count(MAX_FUNCTIONS)?;
    (0..count).map(|_| input.read_u32()).collect()
}

fn decode_memory(input: &mut Cursor<'_>) -> Result<u32> {
    if input.read_u32()? != 1 || input.read_u8()? != 0x01 {
        return invalid();
    }
    let minimum = input.read_u32()?;
    let maximum = input.read_u32()?;
    if minimum == 0 || minimum != maximum || maximum > MAX_MEMORY_PAGES {
        return invalid();
    }
    Ok(minimum)
}

fn set_entry(entry: &mut Option<u32>, value: u32) -> Result<()> {
    if entry.is_some_and(|entry| entry != value) {
        return invalid();
    }
    *entry = Some(value);
    Ok(())
}

fn decode_code(
    input: &mut Cursor<'_>,
) -> Result<Vec<(Vec<ValueType>, Vec<Instruction>)>> {
    let count = input.read_count(MAX_FUNCTIONS)?;
    let mut output = Vec::with_capacity(count);
    for _ in 0..count {
        let length = input.read_u32()? as usize;
        let mut body = input.sub(length)?;
        let groups = body.read_count(MAX_REGISTERS)?;
        let mut locals = Vec::new();
        for _ in 0..groups {
            let count = body.read_count(MAX_REGISTERS)?;
            let ty =
                ValueType::from_byte(body.read_u8()?).ok_or_else(wasm_error)?;
            if locals
                .len()
                .checked_add(count)
                .is_none_or(|length| length > MAX_REGISTERS)
            {
                return invalid();
            }
            locals.extend(::core::iter::repeat_n(ty, count));
        }
        let mut instructions = 0_usize;
        let (code, stop) =
            decode_expression(&mut body, &mut instructions, false)?;
        if stop != Stop::End || !body.is_empty() {
            return invalid();
        }
        output.push((locals, code));
    }
    Ok(output)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Stop {
    Else,
    End,
}

fn decode_expression(
    input: &mut Cursor<'_>,
    count: &mut usize,
    allow_else: bool,
) -> Result<(Vec<Instruction>, Stop)> {
    let mut output = Vec::new();
    loop {
        *count = count.checked_add(1).ok_or_else(wasm_error)?;
        if *count > MAX_CODE {
            return invalid();
        }
        let offset =
            u32::try_from(input.position()).map_err(|_| wasm_error())?;
        let opcode = input.read_u8()?;
        let instruction = match opcode {
            0x00 => Instruction::Unreachable(offset),
            0x01 => Instruction::Nop,
            0x02 | 0x03 => {
                decode_empty_block_type(input)?;
                let (body, stop) = decode_expression(input, count, false)?;
                if stop != Stop::End {
                    return invalid();
                }
                if opcode == 0x02 {
                    Instruction::Block(body)
                } else {
                    Instruction::Loop(body)
                }
            }
            0x04 => {
                decode_empty_block_type(input)?;
                let (when_true, stop) = decode_expression(input, count, true)?;
                let when_false = if stop == Stop::Else {
                    let (body, stop) = decode_expression(input, count, false)?;
                    if stop != Stop::End {
                        return invalid();
                    }
                    body
                } else {
                    Vec::new()
                };
                Instruction::If {
                    when_false,
                    when_true,
                }
            }
            0x05 if allow_else => return Ok((output, Stop::Else)),
            0x0b => return Ok((output, Stop::End)),
            0x0c => Instruction::Branch(input.read_u32()?),
            0x0f => Instruction::Return,
            0x10 => Instruction::Call(input.read_u32()?),
            0x1b => Instruction::Select,
            0x20 => Instruction::LocalGet(input.read_u32()?),
            0x21 => Instruction::LocalSet(input.read_u32()?),
            0x22 => Instruction::LocalTee(input.read_u32()?),
            0x28..=0x2b | 0x2d | 0x2f | 0x31 | 0x33 | 0x35 => {
                Instruction::Load {
                    align: input.read_u32()?,
                    guard: super::model::MemoryGuard::Guarded,
                    offset: input.read_u32()?,
                    opcode,
                }
            }
            0x36..=0x3e => Instruction::Store {
                align: input.read_u32()?,
                guard: super::model::MemoryGuard::Guarded,
                offset: input.read_u32()?,
                opcode,
            },
            0x3f => {
                if input.read_u8()? != 0 {
                    return invalid();
                }
                Instruction::MemorySize
            }
            0x41 => Instruction::Const(Scalar::I32(input.read_i32()? as u32)),
            0x42 => Instruction::Const(Scalar::I64(input.read_i64()? as u64)),
            0x43 => Instruction::Const(Scalar::F32(u32::from_le_bytes(
                input.read_array()?,
            ))),
            0x44 => Instruction::Const(Scalar::F64(u64::from_le_bytes(
                input.read_array()?,
            ))),
            0x46..=0x66
            | 0x6a..=0x88
            | 0x8c
            | 0x92..=0x95
            | 0x9a
            | 0xa0..=0xa3
            | 0xa7
            | 0xad
            | 0xbc..=0xbf => Instruction::Numeric(opcode),
            _ => return invalid(),
        };
        output.push(instruction);
    }
}

fn decode_empty_block_type(input: &mut Cursor<'_>) -> Result<()> {
    if input.read_u8()? == 0x40 {
        Ok(())
    } else {
        invalid()
    }
}

fn decode_custom_section(
    input: &mut Cursor<'_>,
) -> Result<Option<InternalSection>> {
    let name_length = input.read_u32()? as usize;
    let name = input.read_exact(name_length)?;
    if name == ATOMIC_SECTION {
        let markers = decode_markers(input, |input| {
            let operator = AtomicOperator::from_wasm_marker(input.read_u32()?)
                .ok_or_else(wasm_error)?;
            let width =
                u8::try_from(input.read_u32()?).map_err(|_| wasm_error())?;
            if !matches!(width, 4 | 8) {
                return invalid();
            }
            let order = u8::try_from(input.read_u32()?)
                .ok()
                .and_then(ByteOrder::from_byte)
                .ok_or_else(wasm_error)?;
            Ok(InternalOperation::Atomic {
                operator,
                width,
                order,
            })
        })?;
        return Ok(Some(InternalSection::Atomics(markers)));
    }
    if name == ENTRY_SECTION {
        let entry = input.read_u32()?;
        if !input.is_empty() {
            return invalid();
        }
        return Ok(Some(InternalSection::Entry(entry)));
    }
    if name != SYSCALL_SECTION {
        return Ok(None);
    }
    let markers = decode_markers(input, |input| {
        let number =
            u16::try_from(input.read_u32()?).map_err(|_| wasm_error())?;
        Syscall::from_number(number)
            .map(InternalOperation::Syscall)
            .ok_or_else(wasm_error)
    })?;
    Ok(Some(InternalSection::Syscalls(markers)))
}

fn decode_markers(
    input: &mut Cursor<'_>,
    mut decode_operation: impl FnMut(&mut Cursor<'_>) -> Result<InternalOperation>,
) -> Result<Vec<InternalMarker>> {
    let count = input.read_count(MAX_CODE)?;
    let mut markers = Vec::with_capacity(count);
    for _ in 0..count {
        let function = input.read_u32()?;
        let offset = input.read_u32()?;
        let operation = decode_operation(input)?;
        markers.push(InternalMarker {
            function,
            offset,
            operation,
            used: false,
        });
    }
    if input.is_empty() {
        Ok(markers)
    } else {
        invalid()
    }
}

fn apply_internal_markers(
    functions: &mut [Function],
    mut markers: Vec<InternalMarker>,
) -> Result<()> {
    for (function, body) in functions.iter_mut().enumerate() {
        let function = u32::try_from(function).map_err(|_| wasm_error())?;
        apply_function_markers(function, &mut body.body, &mut markers)?;
    }
    if markers.iter().all(|marker| marker.used) {
        Ok(())
    } else {
        invalid()
    }
}

fn apply_function_markers(
    function: u32,
    instructions: &mut [Instruction],
    markers: &mut [InternalMarker],
) -> Result<()> {
    for instruction in instructions {
        if let Instruction::Unreachable(offset) = instruction
            && let Some(marker) = markers.iter_mut().find(|marker| {
                marker.function == function && marker.offset == *offset
            })
        {
            if marker.used {
                return invalid();
            }
            marker.used = true;
            *instruction = match marker.operation {
                InternalOperation::Atomic {
                    operator,
                    width,
                    order,
                } => Instruction::Atomic {
                    offset: *offset,
                    operator,
                    width,
                    order,
                },
                InternalOperation::Syscall(operation) => Instruction::Syscall {
                    offset: *offset,
                    operation,
                },
            };
            continue;
        }
        match instruction {
            Instruction::Block(body) | Instruction::Loop(body) => {
                apply_function_markers(function, body, markers)?;
            }
            Instruction::If {
                when_false,
                when_true,
            } => {
                apply_function_markers(function, when_true, markers)?;
                apply_function_markers(function, when_false, markers)?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[inline]
fn invalid<T>() -> Result<T> {
    Err(wasm_error())
}

#[inline]
const fn wasm_error() -> Error {
    Error::new(ErrorKind::InvalidWasm, u32::MAX, u32::MAX)
}

struct Cursor<'bytes> {
    bytes: &'bytes [u8],
    offset: usize,
}

impl<'bytes> Cursor<'bytes> {
    #[inline]
    const fn new(bytes: &'bytes [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }

    #[inline]
    const fn position(&self) -> usize {
        self.offset
    }

    #[inline]
    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.read_exact(N)?.try_into().map_err(|_| wasm_error())
    }

    fn read_count(&mut self, maximum: usize) -> Result<usize> {
        let count = self.read_u32()? as usize;
        if count > maximum {
            invalid()
        } else {
            Ok(count)
        }
    }

    fn read_exact(&mut self, length: usize) -> Result<&'bytes [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(wasm_error)?;
        let output = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(output)
    }

    #[inline]
    fn read_i32(&mut self) -> Result<i32> {
        self.read_signed(5).map(|value| value as i32)
    }

    #[inline]
    fn read_i64(&mut self) -> Result<i64> {
        self.read_signed(10)
    }

    fn read_signed(&mut self, maximum: usize) -> Result<i64> {
        let mut output = 0_u64;
        let mut shift = 0_u32;
        for index in 0..maximum {
            let byte = self.read_u8()?;
            output |= u64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    output |= (!0_u64) << shift;
                }
                return Ok(output as i64);
            }
            if index + 1 == maximum {
                return invalid();
            }
        }
        invalid()
    }

    fn read_u8(&mut self) -> Result<u8> {
        let byte = *self.bytes.get(self.offset).ok_or_else(wasm_error)?;
        self.offset += 1;
        Ok(byte)
    }

    fn read_u32(&mut self) -> Result<u32> {
        let mut output = 0_u32;
        for shift in (0..35).step_by(7) {
            let byte = self.read_u8()?;
            if shift == 28 && byte & 0xf0 != 0 {
                return invalid();
            }
            output |= u32::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(output);
            }
        }
        invalid()
    }

    #[inline]
    fn sub(&mut self, length: usize) -> Result<Self> {
        Ok(Self::new(self.read_exact(length)?))
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use crate::ErrorKind;

    use crate::wasm::decode::decode;

    #[test]
    fn rejects_imports_before_execution() {
        let bytes = b"\0asm\x01\0\0\0\x02\x01\0";
        assert_eq!(decode(bytes).unwrap_err().kind(), ErrorKind::InvalidWasm);
    }

    #[test]
    fn rejects_exports_before_execution() {
        let bytes = b"\0asm\x01\0\0\0\x07\x01\0";
        assert_eq!(decode(bytes).unwrap_err().kind(), ErrorKind::InvalidWasm);
    }

    #[test]
    fn rejects_memory_without_an_explicit_maximum() {
        let bytes = vec![0, 97, 115, 109, 1, 0, 0, 0, 5, 3, 1, 0, 1];
        assert_eq!(decode(&bytes).unwrap_err().kind(), ErrorKind::InvalidWasm);
    }

    #[test]
    fn rejects_memory_with_different_minimum_and_maximum() {
        let bytes = vec![0, 97, 115, 109, 1, 0, 0, 0, 5, 4, 1, 1, 1, 2];
        assert_eq!(decode(&bytes).unwrap_err().kind(), ErrorKind::InvalidWasm);
    }

    #[test]
    fn accepts_fixed_memory_and_rejects_memory_grow() {
        assert!(decode(&module(&[])).is_ok());
        let error = decode(&module(&[0x41, 0x00, 0x40, 0x00])).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidWasm);
    }

    fn module(instructions: &[u8]) -> Vec<u8> {
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        bytes.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]);
        bytes.extend_from_slice(&[3, 2, 1, 0]);
        bytes.extend_from_slice(&[5, 4, 1, 1, 1, 1]);
        bytes.extend_from_slice(&[8, 1, 0]);
        bytes.extend_from_slice(&[
            10,
            instructions.len() as u8 + 4,
            1,
            instructions.len() as u8 + 2,
            0,
        ]);
        bytes.extend_from_slice(instructions);
        bytes.push(0x0b);
        bytes
    }
}
