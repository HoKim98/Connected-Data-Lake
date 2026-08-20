extern crate alloc;

use alloc::vec::Vec;

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{Function, MemoryAddress, MemoryWidth, ValueType},
};

use super::value::{
    emit_i32_const, emit_i64_const, emit_local_get, emit_local_set,
    emit_local_tee, emit_memarg,
};

pub(super) fn emit_address(
    function: &Function,
    address: MemoryAddress,
    width: MemoryWidth,
    address_local: u32,
    memory_bytes: u64,
    output: &mut Vec<u8>,
) -> Result<()> {
    match address {
        MemoryAddress::Fixed(offset) => emit_i32_const(offset as i32, output),
        MemoryAddress::Register { base, offset, .. } => {
            emit_local_get(u32::from(base), output);
            match function.registers[base as usize] {
                ValueType::I32 | ValueType::U32 => output.push(0xad),
                ValueType::I64 | ValueType::U64 => {}
                ValueType::F32 | ValueType::F64 => {
                    return Err(Error::new(ErrorKind::InvalidMemory));
                }
            }
            emit_local_set(address_local, output);
            let magnitude = u64::from(offset.unsigned_abs());
            emit_local_get(address_local, output);
            if offset >= 0 {
                emit_i64_const((u64::MAX - magnitude) as i64, output);
                output.push(0x56);
            } else {
                emit_i64_const(magnitude as i64, output);
                output.push(0x54);
            }
            emit_trap_if(output);
            emit_local_get(address_local, output);
            emit_i64_const(magnitude as i64, output);
            output.push(if offset >= 0 { 0x7c } else { 0x7d });
            emit_local_tee(address_local, output);
            let maximum = memory_bytes
                .checked_sub(u64::from(width.bytes()))
                .ok_or(Error::new(ErrorKind::InvalidMemory))?;
            emit_i64_const(maximum as i64, output);
            output.push(0x56);
            emit_trap_if(output);
            emit_local_get(address_local, output);
            output.push(0xa7);
        }
        MemoryAddress::Stack(_) => {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
    }
    Ok(())
}

pub(super) fn emit_big_load(
    function: &Function,
    ty: ValueType,
    width: MemoryWidth,
    address: MemoryAddress,
    address_local: u32,
    memory_bytes: u64,
    output: &mut Vec<u8>,
) -> Result<()> {
    let carrier = integer_carrier(ty);
    emit_address(
        function,
        address,
        width,
        address_local,
        memory_bytes,
        output,
    )?;
    output.push(0xad);
    emit_local_set(address_local, output);
    for byte in 0..width.bytes() {
        emit_byte_address(address_local, byte, output);
        output.push(match carrier {
            ValueType::I32 => 0x2d,
            ValueType::I64 => 0x31,
            _ => unreachable!(),
        });
        emit_memarg(MemoryWidth::U8, output);
        let shift = u32::from(width.bytes() - byte - 1) * 8;
        if shift != 0 {
            match carrier {
                ValueType::I32 => {
                    emit_i32_const(shift as i32, output);
                    output.push(0x74);
                }
                ValueType::I64 => {
                    emit_i64_const(i64::from(shift), output);
                    output.push(0x86);
                }
                _ => unreachable!(),
            }
        }
        if byte != 0 {
            output.push(match carrier {
                ValueType::I32 => 0x72,
                ValueType::I64 => 0x84,
                _ => unreachable!(),
            });
        }
    }
    match ty {
        ValueType::F32 => output.push(0xbe),
        ValueType::F64 => output.push(0xbf),
        _ => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_big_store(
    function: &Function,
    ty: ValueType,
    width: MemoryWidth,
    address: MemoryAddress,
    src: u16,
    address_local: u32,
    memory_bytes: u64,
    output: &mut Vec<u8>,
) -> Result<()> {
    let carrier = integer_carrier(ty);
    emit_address(
        function,
        address,
        width,
        address_local,
        memory_bytes,
        output,
    )?;
    output.push(0xad);
    emit_local_set(address_local, output);
    for byte in 0..width.bytes() {
        emit_byte_address(address_local, byte, output);
        emit_local_get(u32::from(src), output);
        match ty {
            ValueType::F32 => output.push(0xbc),
            ValueType::F64 => output.push(0xbd),
            _ => {}
        }
        let shift = u32::from(width.bytes() - byte - 1) * 8;
        if shift != 0 {
            match carrier {
                ValueType::I32 => {
                    emit_i32_const(shift as i32, output);
                    output.push(0x76);
                }
                ValueType::I64 => {
                    emit_i64_const(i64::from(shift), output);
                    output.push(0x88);
                }
                _ => unreachable!(),
            }
        }
        output.push(match carrier {
            ValueType::I32 => 0x3a,
            ValueType::I64 => 0x3c,
            _ => unreachable!(),
        });
        emit_memarg(MemoryWidth::U8, output);
    }
    Ok(())
}

fn emit_byte_address(address_local: u32, byte: u8, output: &mut Vec<u8>) {
    emit_local_get(address_local, output);
    if byte != 0 {
        emit_i64_const(i64::from(byte), output);
        output.push(0x7c);
    }
    output.push(0xa7);
}

const fn integer_carrier(ty: ValueType) -> ValueType {
    match ty {
        ValueType::I32 | ValueType::U32 | ValueType::F32 => ValueType::I32,
        ValueType::I64 | ValueType::U64 | ValueType::F64 => ValueType::I64,
    }
}

#[inline]
fn emit_trap_if(output: &mut Vec<u8>) {
    output.extend_from_slice(&[0x04, 0x40, 0x00, 0x0b]);
}
