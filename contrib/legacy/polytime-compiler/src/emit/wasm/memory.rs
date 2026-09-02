extern crate alloc;

use alloc::vec::Vec;

use crate::{
    emit::wasm::value::{
        emit_i32_const, emit_i64_const, emit_local_get, emit_local_set,
        emit_local_tee, emit_memarg,
    },
    error::{Error, ErrorKind, Result},
    graph::{Function, MemoryAddress, MemoryWidth, ValueType},
};
use ::wasm_direct_core::primitive::{ShortPrimitive, U64Primitive};

/// Chooses between the two integer spellings one carrier type names.
///
/// A carrier outside the two integer widths is a refusal rather than an
/// impossibility claim: the caller narrowed the type before reaching here, so
/// the arm is dead, and a refusal is the form a reader can check.
macro_rules! wasm_integer_carrier {
    ($carrier:expr, $i32:expr, $i64:expr) => {
        match $carrier {
            ValueType::I32 => $i32,
            ValueType::I64 => $i64,
            _ => return Err(Error::new(ErrorKind::UnsupportedValueType)),
        }
    };
}

macro_rules! wasm_float_reinterpret {
    ($ty:expr, $output:expr, $f32:expr, $f64:expr) => {
        match $ty {
            ValueType::F32 => $output.push($f32),
            ValueType::F64 => $output.push($f64),
            _ => {}
        }
    };
}

macro_rules! wasm_big_endian_bytes {
    (
        $function:expr,
        $ty:expr,
        $width:expr,
        $address:expr,
        $address_local:expr,
        $memory_bytes:expr,
        $output:expr,
        |$carrier:ident, $byte:ident, $shift:ident| $emit:block
    ) => {{
        let $carrier = integer_carrier($ty);
        emit_address(
            $function,
            $address,
            $width,
            $address_local,
            $memory_bytes,
            $output,
        )?;
        $output.push(0xad);
        emit_local_set($address_local, $output);
        for $byte in 0..$width.bytes() {
            emit_byte_address($address_local, $byte, $output);
            let $shift = u32::from($width.bytes() - $byte - 1) * 8;
            $emit
        }
    }};
}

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
            match function.registers[base.to_usize()] {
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
                emit_i64_const(magnitude.to_i64(), output);
                output.push(0x54);
            }
            emit_trap_if(output);
            emit_local_get(address_local, output);
            emit_i64_const(magnitude.to_i64(), output);
            output.push(if offset >= 0 { 0x7c } else { 0x7d });
            emit_local_tee(address_local, output);
            let maximum = memory_bytes
                .checked_sub(u64::from(width.bytes()))
                .ok_or(Error::new(ErrorKind::InvalidMemory))?;
            emit_i64_const(maximum.to_i64(), output);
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
    wasm_big_endian_bytes!(
        function,
        ty,
        width,
        address,
        address_local,
        memory_bytes,
        output,
        |carrier, byte, shift| {
            output.push(wasm_integer_carrier!(carrier, 0x2d, 0x31));
            emit_memarg(MemoryWidth::U8, output);
            if shift != 0 {
                wasm_integer_carrier!(
                    carrier,
                    {
                        emit_i32_const(shift as i32, output);
                        output.push(0x74);
                    },
                    {
                        emit_i64_const(i64::from(shift), output);
                        output.push(0x86);
                    }
                );
            }
            if byte != 0 {
                output.push(wasm_integer_carrier!(carrier, 0x72, 0x84));
            }
        }
    );
    wasm_float_reinterpret!(ty, output, 0xbe, 0xbf);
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
    wasm_big_endian_bytes!(
        function,
        ty,
        width,
        address,
        address_local,
        memory_bytes,
        output,
        |carrier, _byte, shift| {
            emit_local_get(u32::from(src), output);
            wasm_float_reinterpret!(ty, output, 0xbc, 0xbd);
            if shift != 0 {
                wasm_integer_carrier!(
                    carrier,
                    {
                        emit_i32_const(shift as i32, output);
                        output.push(0x76);
                    },
                    {
                        emit_i64_const(i64::from(shift), output);
                        output.push(0x88);
                    }
                );
            }
            output.push(wasm_integer_carrier!(carrier, 0x3a, 0x3c));
            emit_memarg(MemoryWidth::U8, output);
        }
    );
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
