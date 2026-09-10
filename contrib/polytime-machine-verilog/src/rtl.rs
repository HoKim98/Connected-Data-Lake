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
/// Opens a zero-filled result of an explicitly narrowed instruction.
pub(crate) fn fill(sink: &mut Sink<'_>, bits: u32) -> Result<()> {
    if bits < 64 {
        sink.text("{{(XLEN-")?;
        sink.decimal(u64::from(bits))?;
        sink.text("){1'b0}}, (")?;
    }
    Ok(())
}

/// Closes the narrowed result opened by fill.
pub(crate) fn fill_end(sink: &mut Sink<'_>, bits: u32) -> Result<()> {
    if bits < 64 {
        sink.text(")}")?;
    }
    Ok(())
}

/// Expands the common case-arm framing without selecting an operation.
macro_rules! assignment {
    ($method:ident, $opcode:ident, [$($field:ident),*], |$operands:ident, $sink:ident, $options:ident| $expression:block) => {
        #[inline]
        fn $method(
            &mut self,
            $operands: &::polyasm_format::operands::carried::$opcode<'_>,
        ) -> ::polytime_core::Result<()> {
            $(self.registers.get(usize::from($operands.$field.register.number()))
                .ok_or_else(|| ::wasm_direct_core::error::error!(InvalidInput,
                    "the operand is outside the register file"))?;)*
            self.arm(|$sink, $options, position| {
                let _ = &$options;
                $sink.indent($crate::consts::ARM)?;
                $sink.sized_decimal($options.address_bits, u64::from(position))?;
                $sink.text(": begin\n")?;
                $sink.indent($crate::consts::ARM + 1)?;
                $sink.register($operands.into.register)?;
                $sink.text(" <= ")?;
                $expression
                $sink.text(";\n")?;
                $sink.indent($crate::consts::ARM + 1)?;
                $sink.text("pc <= ")?;
                $sink.sized_decimal($options.address_bits, u64::from(position) + 1)?;
                $sink.text(";\n")?;
                $sink.indent($crate::consts::ARM)?;
                $sink.text("end\n")
            })
        }
    };
}
pub(crate) use assignment;

/// Structural circuit formatting shared by typed emit methods.
pub(crate) fn arm(
    sink: &mut Sink<'_>,
    options: &crate::options::VerilogMachineOptions,
    position: u32,
) -> Result<()> {
    sink.indent(crate::consts::ARM)?;
    sink.sized_decimal(options.address_bits, u64::from(position))?;
    sink.text(": begin")?;
    sink.newline()
}

/// Structural circuit formatting shared by typed emit methods.
pub(crate) fn arm_end(sink: &mut Sink<'_>) -> Result<()> {
    sink.indent(crate::consts::ARM)?;
    sink.text("end")?;
    sink.newline()
}

/// Structural circuit formatting shared by typed emit methods.
pub(crate) fn transfer(
    sink: &mut Sink<'_>,
    options: &crate::options::VerilogMachineOptions,
    depth: u32,
    position: u32,
) -> Result<()> {
    sink.indent(depth)?;
    sink.text("pc <= ")?;
    sink.sized_decimal(options.address_bits, u64::from(position))?;
    sink.text(";")?;
    sink.newline()
}

/// Structural circuit formatting shared by typed emit methods.
pub(crate) fn address(
    sink: &mut Sink<'_>,
    options: &crate::options::VerilogMachineOptions,
    base: Register,
    offset: i64,
) -> Result<()> {
    sink.indent(crate::consts::ARM + 2)?;
    sink.text("mem_address <= ")?;
    sink.register(base)?;
    sink.text("[ALEN-1:0]")?;
    if offset < 0 {
        sink.text(" - ")?;
        sink.sized_decimal(options.address_bits, offset.unsigned_abs())?;
    } else {
        sink.text(" + ")?;
        sink.sized_decimal(options.address_bits, offset.unsigned_abs())?;
    }
    sink.text(";")?;
    sink.newline()
}

/// Opens the memory phase and faults before driving the port for a null-checked
/// address whose base is zero.
pub(crate) fn memory_phase(
    sink: &mut Sink<'_>,
    base: Register,
    null_checked: bool,
) -> Result<()> {
    sink.indent(crate::consts::ARM + 1)?;
    if null_checked {
        sink.text("if (")?;
        sink.register(base)?;
        sink.text(" == {XLEN{1'b0}}) begin")?;
        sink.newline()?;
        sink.indent(crate::consts::ARM + 2)?;
        sink.text("trapped <= 1'b1; trap_kind <= 8'd1; done <= 1'b1;")?;
        sink.newline()?;
        sink.indent(crate::consts::ARM + 1)?;
        sink.text("end else if (phase == 32'd0) begin")?;
    } else {
        sink.text("if (phase == 32'd0) begin")?;
    }
    sink.newline()
}

/// Structural circuit formatting shared by typed emit methods.
pub(crate) fn widened(
    sink: &mut Sink<'_>,
    options: &crate::options::VerilogMachineOptions,
    source: &str,
    bits: u32,
    signed: bool,
) -> Result<()> {
    if bits >= options.register_bits {
        return sink.text(source);
    }
    sink.text("{{(XLEN-")?;
    sink.decimal(u64::from(bits))?;
    sink.text("){")?;
    if signed {
        sink.text(source)?;
        sink.text("[")?;
        sink.decimal(u64::from(bits) - 1)?;
        sink.text("]")?;
    } else {
        sink.text("1'b0")?;
    }
    sink.text("}}, ")?;
    sink.text(source)?;
    sink.text("[")?;
    sink.decimal(u64::from(bits) - 1)?;
    sink.text(":0]}")
}

/// Expands a load with the width and extension fixed by its typed instruction.
macro_rules! load {
    ($method:ident, $opcode:ident, $bits:literal, $signed:literal, $null_checked:literal) => {
        #[inline]
        fn $method(
            &mut self,
            operands: &::polyasm_format::operands::carried::$opcode<'_>,
        ) -> ::polytime_core::Result<()> {
            for register in [operands.value.register, operands.base.register] {
                self.registers
                    .get(usize::from(register.number()))
                    .ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            InvalidInput,
                            "the operand is outside the register file"
                        )
                    })?;
            }
            if $bits > self.options.register_bits {
                ::wasm_direct_core::error::bail!(
                    Unsupported,
                    "the memory value is wider than the register file"
                )
            }
            self.arm(|sink, options, position| {
                let into = operands.value.register;
                let base = operands.base.register;
                let offset = i64::from(operands.displacement);
                let enables = (1u64 << ($bits / 8)) - 1;
                $crate::rtl::arm(sink, options, position)?;
                $crate::rtl::memory_phase(sink, base, $null_checked)?;
                $crate::rtl::address(sink, options, base, offset)?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_read <= 1'b1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_strobe <= ")?;
                sink.sized_hexadecimal(8, enables)?;
                sink.text(";")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= 32'd1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text(
                    "end else if (phase + 32'd1 >= MEMORY_CYCLES) begin",
                )?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.register(into)?;
                sink.text(" <= ")?;
                $crate::rtl::widened(
                    sink,
                    options,
                    "mem_rdata",
                    $bits,
                    $signed,
                )?;
                sink.text(";")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_read <= 1'b0;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= 32'd0;")?;
                sink.newline()?;
                $crate::rtl::transfer(
                    sink,
                    options,
                    $crate::consts::ARM + 2,
                    position + 1,
                )?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("end else begin")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= phase + 32'd1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("end")?;
                sink.newline()?;
                $crate::rtl::arm_end(sink)
            })
        }
    };
}
pub(crate) use load;

/// Expands a store with the width and extension fixed by its typed instruction.
macro_rules! store {
    ($method:ident, $opcode:ident, $bits:literal, $signed:literal, $null_checked:literal) => {
        #[inline]
        fn $method(
            &mut self,
            operands: &::polyasm_format::operands::carried::$opcode<'_>,
        ) -> ::polytime_core::Result<()> {
            for register in [operands.value.register, operands.base.register] {
                self.registers
                    .get(usize::from(register.number()))
                    .ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            InvalidInput,
                            "the operand is outside the register file"
                        )
                    })?;
            }
            if $bits > self.options.register_bits {
                ::wasm_direct_core::error::bail!(
                    Unsupported,
                    "the memory value is wider than the register file"
                )
            }
            self.arm(|sink, options, position| {
                let from = operands.value.register;
                let base = operands.base.register;
                let offset = i64::from(operands.displacement);
                let enables = (1u64 << ($bits / 8)) - 1;
                $crate::rtl::arm(sink, options, position)?;
                $crate::rtl::memory_phase(sink, base, $null_checked)?;
                $crate::rtl::address(sink, options, base, offset)?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_wdata <= ")?;
                sink.register(from)?;
                sink.text(";")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_write <= 1'b1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_strobe <= ")?;
                sink.sized_hexadecimal(8, enables)?;
                sink.text(";")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= 32'd1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text(
                    "end else if (phase + 32'd1 >= MEMORY_CYCLES) begin",
                )?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_write <= 1'b0;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= 32'd0;")?;
                sink.newline()?;
                $crate::rtl::transfer(
                    sink,
                    options,
                    $crate::consts::ARM + 2,
                    position + 1,
                )?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("end else begin")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_write <= 1'b0;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= phase + 32'd1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("end")?;
                sink.newline()?;
                $crate::rtl::arm_end(sink)
            })
        }
    };
}
pub(crate) use store;

// Byte permutation is structural; each typed atomic fixes its byte order.
fn ordered(
    sink: &mut Sink<'_>,
    source: &str,
    bits: u32,
    big_endian: bool,
) -> Result<()> {
    if !big_endian || bits == u8::BITS {
        sink.text(source)?;
        sink.text("[")?;
        sink.decimal(u64::from(bits - 1))?;
        sink.text(":0]")?;
        return Ok(());
    }
    sink.text("{")?;
    let bytes = bits / u8::BITS;
    for byte in 0..bytes {
        if byte != 0 {
            sink.text(", ")?;
        }
        let low = byte * u8::BITS;
        sink.text(source)?;
        sink.text("[")?;
        sink.decimal(u64::from(low + u8::BITS - 1))?;
        sink.text(":")?;
        sink.decimal(u64::from(low))?;
        sink.text("]")?;
    }
    sink.text("}")
}

/// Writes one ordered memory value zero-extended to the design word.
pub(crate) fn ordered_wide(
    sink: &mut Sink<'_>,
    options: &crate::options::VerilogMachineOptions,
    source: &str,
    bits: u32,
    big_endian: bool,
) -> Result<()> {
    if bits < options.register_bits {
        sink.text("{{(XLEN-")?;
        sink.decimal(u64::from(bits))?;
        sink.text("){1'b0}}, ")?;
        ordered(sink, source, bits, big_endian)?;
        sink.text("}")
    } else {
        ordered(sink, source, bits, big_endian)
    }
}

// Each arm expands its operation expression without decoding an opcode tag.
macro_rules! atomic_expression {
    (CompareAndSwap, $sink:ident, $bits:ident, $into:ident, $operand:ident) => {{
        $sink.text("(atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0] == ")?;
        $sink.register($into)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]) ? ")?;
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0] : atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
    }};
    (Add, $sink:ident, $bits:ident, $into:ident, $operand:ident) => {{
        $sink.text("atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0] + ")?;
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
    }};
    (Sub, $sink:ident, $bits:ident, $into:ident, $operand:ident) => {{
        $sink.text("atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0] - ")?;
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
    }};
    (And, $sink:ident, $bits:ident, $into:ident, $operand:ident) => {{
        $sink.text("atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0] & ")?;
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
    }};
    (Or, $sink:ident, $bits:ident, $into:ident, $operand:ident) => {{
        $sink.text("atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0] | ")?;
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
    }};
    (Xor, $sink:ident, $bits:ident, $into:ident, $operand:ident) => {{
        $sink.text("atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0] ^ ")?;
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
    }};
    (Nand, $sink:ident, $bits:ident, $into:ident, $operand:ident) => {{
        $sink.text("~(atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0] & ")?;
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0])")?;
    }};
    (Exchange, $sink:ident, $bits:ident, $into:ident, $operand:ident) => {{
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
    }};
    (SignedMin, $sink:ident, $bits:ident, $into:ident, $operand:ident) => {{
        let signed = true;
        let minimum = true;
        $sink.text("(")?;
        if signed {
            $sink.text("$signed(")?;
        }
        $sink.text("atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
        if signed {
            $sink.text(")")?;
        }
        $sink.text(if minimum { " < " } else { " > " })?;
        if signed {
            $sink.text("$signed(")?;
        }
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
        if signed {
            $sink.text(")")?;
        }
        $sink.text(") ? atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0] : ")?;
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
    }};
    (SignedMax, $sink:ident, $bits:ident, $into:ident, $operand:ident) => {{
        let signed = true;
        let minimum = false;
        $sink.text("(")?;
        if signed {
            $sink.text("$signed(")?;
        }
        $sink.text("atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
        if signed {
            $sink.text(")")?;
        }
        $sink.text(if minimum { " < " } else { " > " })?;
        if signed {
            $sink.text("$signed(")?;
        }
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
        if signed {
            $sink.text(")")?;
        }
        $sink.text(") ? atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0] : ")?;
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
    }};
    (UnsignedMin, $sink:ident, $bits:ident, $into:ident, $operand:ident) => {{
        let signed = false;
        let minimum = true;
        $sink.text("(")?;
        if signed {
            $sink.text("$signed(")?;
        }
        $sink.text("atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
        if signed {
            $sink.text(")")?;
        }
        $sink.text(if minimum { " < " } else { " > " })?;
        if signed {
            $sink.text("$signed(")?;
        }
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
        if signed {
            $sink.text(")")?;
        }
        $sink.text(") ? atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0] : ")?;
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
    }};
    (UnsignedMax, $sink:ident, $bits:ident, $into:ident, $operand:ident) => {{
        let signed = false;
        let minimum = false;
        $sink.text("(")?;
        if signed {
            $sink.text("$signed(")?;
        }
        $sink.text("atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
        if signed {
            $sink.text(")")?;
        }
        $sink.text(if minimum { " < " } else { " > " })?;
        if signed {
            $sink.text("$signed(")?;
        }
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
        if signed {
            $sink.text(")")?;
        }
        $sink.text(") ? atomic_write[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0] : ")?;
        $sink.register($operand)?;
        $sink.text("[")?;
        $sink.decimal(u64::from($bits - 1))?;
        $sink.text(":0]")?;
    }};
}
pub(crate) use atomic_expression;

/// Expands the atomic load circuit with literal width and byte order.
macro_rules! atomic_load {
    ($method:ident, $opcode:ident, $bits:literal, $big_endian:literal) => {
        #[inline]
        fn $method(
            &mut self,
            operands: &::polyasm_format::operands::carried::$opcode<'_>,
        ) -> ::polytime_core::Result<()> {
            for register in [operands.into.register, operands.base.register] {
                self.registers
                    .get(usize::from(register.number()))
                    .ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            InvalidInput,
                            "the operand is outside the register file"
                        )
                    })?;
            }
            if $bits > self.options.register_bits {
                ::wasm_direct_core::error::bail!(
                    Unsupported,
                    "the atomic value is wider than the register file"
                )
            }
            self.arm(|sink, options, position| {
                let bits: u32 = $bits;
                let enables = (1u64 << ($bits / 8)) - 1;
                let into = operands.into.register;
                let base = operands.base.register;
                let offset = i64::from(operands.displacement);
                $crate::rtl::arm(sink, options, position)?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("if (phase == 32'd0) begin")?;
                sink.newline()?;
                $crate::rtl::address(sink, options, base, offset)?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_lock <= 1'b1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_read <= 1'b1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_strobe <= ")?;
                sink.sized_hexadecimal(8, enables)?;
                sink.text(";")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= 32'd1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("end else if (phase == 32'd1) begin")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("atomic_result <= ")?;
                $crate::rtl::ordered_wide(
                    sink,
                    options,
                    "mem_rdata",
                    bits,
                    $big_endian,
                )?;
                sink.text(";")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_read <= 1'b0;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= 32'd2;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text(
                    "end else if (phase + 32'd1 >= ATOMIC_CYCLES) begin",
                )?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.register(into)?;
                sink.text(" <= atomic_result;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_lock <= 1'b0;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= 32'd0;")?;
                sink.newline()?;
                $crate::rtl::transfer(
                    sink,
                    options,
                    $crate::consts::ARM + 2,
                    position + 1,
                )?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("end else begin")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= phase + 32'd1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("end")?;
                sink.newline()?;
                $crate::rtl::arm_end(sink)
            })
        }
    };
}
pub(crate) use atomic_load;

/// Expands the atomic store circuit with literal width and byte order.
macro_rules! atomic_store {
    ($method:ident, $opcode:ident, $bits:literal, $big_endian:literal) => {
        #[inline]
        fn $method(
            &mut self,
            operands: &::polyasm_format::operands::carried::$opcode<'_>,
        ) -> ::polytime_core::Result<()> {
            for register in [operands.base.register, operands.operand.register]
            {
                self.registers
                    .get(usize::from(register.number()))
                    .ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            InvalidInput,
                            "the operand is outside the register file"
                        )
                    })?;
            }
            if $bits > self.options.register_bits {
                ::wasm_direct_core::error::bail!(
                    Unsupported,
                    "the atomic value is wider than the register file"
                )
            }
            self.arm(|sink, options, position| {
                let bits: u32 = $bits;
                let enables = (1u64 << ($bits / 8)) - 1;
                let base = operands.base.register;
                let operand = operands.operand.register;
                let offset = i64::from(operands.displacement);
                $crate::rtl::arm(sink, options, position)?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("if (phase == 32'd0) begin")?;
                sink.newline()?;
                $crate::rtl::address(sink, options, base, offset)?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("atomic_write = ")?;
                sink.register(operand)?;
                sink.text(";")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_wdata <= ")?;
                $crate::rtl::ordered_wide(
                    sink,
                    options,
                    "atomic_write",
                    bits,
                    $big_endian,
                )?;
                sink.text(";")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_lock <= 1'b1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_write <= 1'b1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_strobe <= ")?;
                sink.sized_hexadecimal(8, enables)?;
                sink.text(";")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= 32'd1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("end else if (phase == 32'd1) begin")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_write <= 1'b0;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= 32'd2;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text(
                    "end else if (phase + 32'd1 >= ATOMIC_CYCLES) begin",
                )?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_lock <= 1'b0;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= 32'd0;")?;
                sink.newline()?;
                $crate::rtl::transfer(
                    sink,
                    options,
                    $crate::consts::ARM + 2,
                    position + 1,
                )?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("end else begin")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= phase + 32'd1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("end")?;
                sink.newline()?;
                $crate::rtl::arm_end(sink)
            })
        }
    };
}
pub(crate) use atomic_store;

/// Expands the atomic circuit with literal width and byte order.
macro_rules! atomic {
    ($method:ident, $opcode:ident, $bits:literal, $big_endian:literal, $operation:ident) => {
        #[inline]
        fn $method(
            &mut self,
            operands: &::polyasm_format::operands::carried::$opcode<'_>,
        ) -> ::polytime_core::Result<()> {
            for register in [
                operands.into.register,
                operands.base.register,
                operands.operand.register,
            ] {
                self.registers
                    .get(usize::from(register.number()))
                    .ok_or_else(|| {
                        ::wasm_direct_core::error::error!(
                            InvalidInput,
                            "the operand is outside the register file"
                        )
                    })?;
            }
            if $bits > self.options.register_bits {
                ::wasm_direct_core::error::bail!(
                    Unsupported,
                    "the atomic value is wider than the register file"
                )
            }
            self.arm(|sink, options, position| {
                let bits: u32 = $bits;
                let enables = (1u64 << ($bits / 8)) - 1;
                let into = operands.into.register;
                let base = operands.base.register;
                let operand = operands.operand.register;
                let offset = i64::from(operands.displacement);
                $crate::rtl::arm(sink, options, position)?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("if (phase == 32'd0) begin")?;
                sink.newline()?;
                $crate::rtl::address(sink, options, base, offset)?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_lock <= 1'b1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_read <= 1'b1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_strobe <= ")?;
                sink.sized_hexadecimal(8, enables)?;
                sink.text(";")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= 32'd1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("end else if (phase == 32'd1) begin")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("atomic_write = ")?;
                $crate::rtl::ordered_wide(
                    sink,
                    options,
                    "mem_rdata",
                    bits,
                    $big_endian,
                )?;
                sink.text(";")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("atomic_result <= atomic_write;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("atomic_write[")?;
                sink.decimal(u64::from(bits - 1))?;
                sink.text(":0] = ")?;
                $crate::rtl::atomic_expression!(
                    $operation, sink, bits, into, operand
                );
                sink.text(";")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_wdata <= ")?;
                $crate::rtl::ordered_wide(
                    sink,
                    options,
                    "atomic_write",
                    bits,
                    $big_endian,
                )?;
                sink.text(";")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_read <= 1'b0;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_write <= 1'b1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= 32'd2;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text(
                    "end else if (phase + 32'd1 >= ATOMIC_CYCLES) begin",
                )?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.register(into)?;
                sink.text(" <= atomic_result;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_write <= 1'b0;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_lock <= 1'b0;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= 32'd0;")?;
                sink.newline()?;
                $crate::rtl::transfer(
                    sink,
                    options,
                    $crate::consts::ARM + 2,
                    position + 1,
                )?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("end else begin")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("mem_write <= 1'b0;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 2)?;
                sink.text("phase <= phase + 32'd1;")?;
                sink.newline()?;
                sink.indent($crate::consts::ARM + 1)?;
                sink.text("end")?;
                sink.newline()?;
                $crate::rtl::arm_end(sink)
            })
        }
    };
}
pub(crate) use atomic;
