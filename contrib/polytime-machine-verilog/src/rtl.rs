//! Structural RTL spelling shared by opcode-specific emit methods.
//!
//! The methods supply literal widths, signedness and operators. No opcode
//! tag is decoded again while writing an instruction's circuit.

use ::polyasm_format::register::Register;
use ::polytime_core::Result;

use crate::sink::Sink;

/// Writes a register slice, with the signed cast selected by its instruction.
pub(crate) fn register(
    sink: &mut Sink<'_>,
    value: Register,
    bits: u32,
    file_bits: u32,
    signed: bool,
) -> Result<()> {
    if signed {
        sink.text("$signed(")?;
    }
    sink.register(value)?;
    if bits < file_bits {
        sink.text("[")?;
        sink.decimal(u64::from(bits) - 1)?;
        sink.text(":0]")?;
    }
    if signed {
        sink.text(")")?;
    }
    Ok(())
}

/// Writes a constant with exactly the bits consumed by its comparator.
pub(crate) fn constant(
    sink: &mut Sink<'_>,
    value: i64,
    bits: u32,
    signed: bool,
) -> Result<()> {
    if signed {
        sink.text("$signed(")?;
    }
    let mask = u64::MAX >> (u64::BITS - bits);
    sink.sized_hexadecimal(bits, value.cast_unsigned() & mask)?;
    if signed {
        sink.text(")")?;
    }
    Ok(())
}

macro_rules! right {
    (register, $machine:ident, $sink:ident, $operands:ident, $field:ident, $bits:ident, $signed:literal) => {
        $crate::rtl::register(
            &mut $sink,
            $operands.$field.register,
            $bits,
            $machine.options.register_bits,
            $signed,
        )
    };
    (constant, $machine:ident, $sink:ident, $operands:ident, $field:ident, $bits:ident, $signed:literal) => {
        $crate::rtl::constant(
            &mut $sink,
            i64::from($operands.$field),
            $bits,
            $signed,
        )
    };
    (signed_constant, $machine:ident, $sink:ident, $operands:ident, $field:ident, $bits:ident, $signed:literal) => {
        $crate::rtl::constant(
            &mut $sink,
            i64::from($operands.$field.cast_signed()),
            $bits,
            $signed,
        )
    };
    (zero, $machine:ident, $sink:ident, $operands:ident, $field:ident, $bits:ident, $signed:literal) => {
        $crate::rtl::constant(&mut $sink, 0, $bits, $signed)
    };
}

macro_rules! admits_right {
    (register, $machine:ident, $operands:ident, $field:ident) => {
        $machine
            .registers
            .get(usize::from($operands.$field.register.number()))
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "the operand is outside the register file"
                )
            })?;
    };
    (constant, $machine:ident, $operands:ident, $field:ident) => {};
    (signed_constant, $machine:ident, $operands:ident, $field:ident) => {};
    (zero, $machine:ident, $operands:ident, $field:ident) => {};
}

/// Expands one typed branch method, including its explicit comparator.
macro_rules! branch {
    ($method:ident, $opcode:ident, $left:ident, $right:ident($field:ident), $width:literal, $signed:literal, $operator:literal) => {
        #[inline]
        fn $method(
            &mut self,
            operands: &::polyasm_format::operands::carried::$opcode<'_>,
        ) -> ::polytime_core::Result<()> {
            self.registers
                .get(usize::from(operands.$left.register.number()))
                .ok_or_else(|| {
                    ::wasm_direct_core::error::error!(
                        InvalidInput,
                        "the operand is outside the register file"
                    )
                })?;
            $crate::rtl::admits_right!($right, self, operands, $field);
            self.opened.ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "no record is open for emission"
                )
            })?;
            let width: u32 = $width;
            let bits = width.min(self.options.register_bits);
            let room =
                self.object.get_mut(self.emitted..).ok_or_else(|| {
                    ::wasm_direct_core::error::error!(
                        StorageFull,
                        "the object buffer is too small"
                    )
                })?;
            let mut sink = $crate::sink::Sink::new(room);
            sink.indent($crate::consts::ARM)?;
            sink.sized_decimal(
                self.options.address_bits,
                u64::from(self.position),
            )?;
            sink.text(": begin\n")?;
            sink.indent($crate::consts::ARM + 1)?;
            sink.text("pc <= (")?;
            $crate::rtl::register(
                &mut sink,
                operands.$left.register,
                bits,
                self.options.register_bits,
                $signed,
            )?;
            sink.text($operator)?;
            $crate::rtl::right!(
                $right, self, sink, operands, $field, bits, $signed
            )?;
            sink.text(") ? ")?;
            sink.sized_decimal(
                self.options.address_bits,
                u64::from(operands.target),
            )?;
            sink.text(" : ")?;
            sink.sized_decimal(
                self.options.address_bits,
                u64::from(self.position) + 1,
            )?;
            sink.text(";\n")?;
            sink.indent($crate::consts::ARM)?;
            sink.text("end\n")?;
            self.emitted += sink.written();
            self.position += 1;
            Ok(())
        }
    };
}

pub(crate) use {admits_right, branch, right};
