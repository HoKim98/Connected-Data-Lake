//! Every PolyASM opcode has its own typed WGSL lowering.

use super::ShaderMachine;
use crate::artifact::Selected;
use ::core::fmt::Write;
use ::polytime_core::{
    Result,
    machine::{Called, Emitter, Finishing, Labeled, Selecting, Trapped},
};
use ::wasm_direct_core::{
    error::{Error, ErrorKind},
    primitive::SplitPrimitive,
};

impl Emitter for ShaderMachine {
    type Emit = Selected;

    const REGISTERS: usize = 32;

    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        let mut machine = Self::default();
        machine.emit(selecting.opcode)?;
        let selected = selecting
            .into
            .first_mut()
            .ok_or_else(|| Error::from_kind(ErrorKind::OutOfMemory))?;
        let length = machine.body.len();
        let destination = selected
            .bytes
            .get_mut(..length)
            .ok_or_else(|| Error::from_kind(ErrorKind::OutOfMemory))?;
        destination.copy_from_slice(machine.body.as_bytes());
        selected.length = length;
        Ok(1)
    }

    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        let mut length = 0usize;
        for selected in finishing.emits {
            let end = length
                .checked_add(selected.length)
                .ok_or_else(|| Error::from_kind(ErrorKind::OutOfMemory))?;
            finishing
                .into
                .get_mut(length..end)
                .ok_or_else(|| Error::from_kind(ErrorKind::OutOfMemory))?
                .copy_from_slice(&selected.bytes[..selected.length]);
            length = end;
        }
        Ok(length)
    }

    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.opened.is_some() || self.records.contains(&record) {
            return Err(Error::from_kind(ErrorKind::InvalidInput));
        }
        self.opened = Some(record);
        self.body.clear();
        self.slots.clear();
        Ok(())
    }

    #[inline]
    fn close(&mut self) -> Result<usize> {
        let record = self
            .opened
            .take()
            .ok_or_else(|| Error::from_kind(ErrorKind::InvalidInput))?;
        let length = self.body.len();
        writeln!(self.source, "fn record_{record}() {{")
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
        for slot in &self.slots {
            writeln!(
                self.source,
                "var slot_{index}: Integer;\nvar initialized_{index}: bool;",
                index = slot.index
            )
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
        }
        writeln!(self.source, "{}\n}}", self.body)
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))?;
        self.records.push(record);
        Ok(length)
    }

    #[inline]
    fn emit_label(&mut self, _labeled: Labeled) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn emit_call_foreign(&mut self, _called: Called) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_trap(&mut self, _trapped: Trapped) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Nop(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        self.body.push_str("return;\n");
        Ok(())
    }

    #[inline]
    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        writeln!(
            self.body,
            "record_{record}();\nif execution_status != 0u {{ return; }}",
            record = operands.record
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        _operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from};\nx{into}_upper = x{from}_upper;",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.into.register);
        writeln!(
            self.body,
            "x{into} = 0u;\nx{into}_upper = 0u;",
            into = operands.into.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.into.register);
        writeln!(
            self.body,
            "x{into} = 1u;\nx{into}_upper = 0u;",
            into = operands.into.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.into.register);
        writeln!(
            self.body,
            "x{into} = {immediate}u;\nx{into}_upper = {upper}u;",
            into = operands.into.register.number(),
            upper = i64::from(operands.immediate).cast_unsigned().high_half(),
            immediate = i32::from(operands.immediate).cast_unsigned()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.into.register);
        writeln!(
            self.body,
            "x{into} = {immediate}u;\nx{into}_upper = {upper}u;",
            into = operands.into.register.number(),
            upper = i64::from(operands.immediate).cast_unsigned().high_half(),
            immediate = i32::from(operands.immediate).cast_unsigned()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.into.register);
        writeln!(
            self.body,
            "x{into} = {immediate}u;\nx{into}_upper = {upper}u;",
            into = operands.into.register.number(),
            upper = i64::from(operands.immediate).cast_unsigned().high_half(),
            immediate = operands.immediate.cast_unsigned()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.into.register);
        writeln!(
            self.body,
            "x{into} = {lower}u;\nx{into}_upper = {upper}u;",
            into = operands.into.register.number(),
            lower = operands.immediate.cast_unsigned().low_half(),
            upper = operands.immediate.cast_unsigned().high_half()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = x{lhs} + x{rhs};\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from} + {immediate}u;\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number(),
            immediate = operands.immediate
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from} + {immediate}u;\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number(),
            immediate = operands.immediate
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register)
            .with(operands.addend.register);
        writeln!(
            self.body,
            "x{into} = x{lhs} * x{rhs} + x{addend};\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number(),
            addend = operands.addend.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = x{lhs} - x{rhs};\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from} - {immediate}u;\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number(),
            immediate = operands.immediate
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from} - {immediate}u;\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number(),
            immediate = operands.immediate
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = x{lhs} * x{rhs};\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from} * {immediate}u;\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number(),
            immediate = i32::from(operands.immediate).cast_unsigned()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from} * {immediate}u;\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number(),
            immediate = operands.immediate
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = countTrailingZeros(x{from});\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = countLeadingZeros(x{from});\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = countOneBits(x{from});\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(self.body, "x{into} = (x{lhs} << (x{rhs} & 31u)) | (x{lhs} >> ((32u - x{rhs}) & 31u));\nx{into}_upper = 0u;", into = operands.into.register.number(), lhs = operands.lhs.register.number(), rhs = operands.rhs.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(self.body, "x{into} = (x{lhs} >> (x{rhs} & 31u)) | (x{lhs} << ((32u - x{rhs}) & 31u));\nx{into}_upper = 0u;", into = operands.into.register.number(), lhs = operands.lhs.register.number(), rhs = operands.rhs.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = x{lhs} << (x{rhs} & 31u);\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = bitcast<u32>(bitcast<i32>(x{lhs}) >> (x{rhs} & 31u));\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = x{lhs} >> (x{rhs} & 31u);\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = 0u - x{from};\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = select(0u, 1u, x{lhs} == x{rhs});\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = select(0u, 1u, x{lhs} != x{rhs});\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(self.body, "x{into} = select(0u, 1u, bitcast<i32>(x{lhs}) < bitcast<i32>(x{rhs}));\nx{into}_upper = 0u;", into = operands.into.register.number(), lhs = operands.lhs.register.number(), rhs = operands.rhs.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(self.body, "x{into} = select(0u, 1u, bitcast<i32>(x{lhs}) <= bitcast<i32>(x{rhs}));\nx{into}_upper = 0u;", into = operands.into.register.number(), lhs = operands.lhs.register.number(), rhs = operands.rhs.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = select(0u, 1u, x{lhs} < x{rhs});\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = select(0u, 1u, x{lhs} <= x{rhs});\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.base.register)
            .with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 1u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = ((memory[(address) >> 4u][((address) >> 2u) & 3u] >> (((address) & 3u) * 8u)) & 255u);\nx{value} = value;\nx{value}_upper = 0u;\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.base.register)
            .with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 1u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = ((memory[(address) >> 4u][((address) >> 2u) & 3u] >> (((address) & 3u) * 8u)) & 255u);\nx{value} = bitcast<u32>(bitcast<i32>(value << 24u) >> 24u);\nx{value}_upper = 0u;\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.base.register)
            .with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 2u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = ((memory[(address) >> 4u][((address) >> 2u) & 3u] >> (((address) & 3u) * 8u)) & 255u) | (((memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] >> (((address + 1u) & 3u) * 8u)) & 255u) << 8u);\nx{value} = value;\nx{value}_upper = 0u;\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.base.register)
            .with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 2u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = ((memory[(address) >> 4u][((address) >> 2u) & 3u] >> (((address) & 3u) * 8u)) & 255u) | (((memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] >> (((address + 1u) & 3u) * 8u)) & 255u) << 8u);\nx{value} = bitcast<u32>(bitcast<i32>(value << 16u) >> 16u);\nx{value}_upper = 0u;\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.base.register)
            .with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 4u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = ((memory[(address) >> 4u][((address) >> 2u) & 3u] >> (((address) & 3u) * 8u)) & 255u) | (((memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] >> (((address + 1u) & 3u) * 8u)) & 255u) << 8u) | (((memory[(address + 2u) >> 4u][((address + 2u) >> 2u) & 3u] >> (((address + 2u) & 3u) * 8u)) & 255u) << 16u) | (((memory[(address + 3u) >> 4u][((address + 3u) >> 2u) & 3u] >> (((address + 3u) & 3u) * 8u)) & 255u) << 24u);\nx{value} = value;\nx{value}_upper = 0u;\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.base.register)
            .with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 1u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = x{value};\nmemory[(address) >> 4u][((address) >> 2u) & 3u] = (memory[(address) >> 4u][((address) >> 2u) & 3u] & ~(255u << (((address) & 3u) * 8u))) | (((value & 255u) & 255u) << (((address) & 3u) * 8u));\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.base.register)
            .with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 2u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = x{value};\nmemory[(address) >> 4u][((address) >> 2u) & 3u] = (memory[(address) >> 4u][((address) >> 2u) & 3u] & ~(255u << (((address) & 3u) * 8u))) | (((value & 255u) & 255u) << (((address) & 3u) * 8u));\nmemory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] = (memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] & ~(255u << (((address + 1u) & 3u) * 8u))) | ((((value >> 8u) & 255u) & 255u) << (((address + 1u) & 3u) * 8u));\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.base.register)
            .with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 4u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = x{value};\nmemory[(address) >> 4u][((address) >> 2u) & 3u] = (memory[(address) >> 4u][((address) >> 2u) & 3u] & ~(255u << (((address) & 3u) * 8u))) | (((value & 255u) & 255u) << (((address) & 3u) * 8u));\nmemory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] = (memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] & ~(255u << (((address + 1u) & 3u) * 8u))) | ((((value >> 8u) & 255u) & 255u) << (((address + 1u) & 3u) * 8u));\nmemory[(address + 2u) >> 4u][((address + 2u) >> 2u) & 3u] = (memory[(address + 2u) >> 4u][((address + 2u) >> 2u) & 3u] & ~(255u << (((address + 2u) & 3u) * 8u))) | ((((value >> 16u) & 255u) & 255u) << (((address + 2u) & 3u) * 8u));\nmemory[(address + 3u) >> 4u][((address + 3u) >> 2u) & 3u] = (memory[(address + 3u) >> 4u][((address + 3u) >> 2u) & 3u] & ~(255u << (((address + 3u) & 3u) * 8u))) | ((((value >> 24u) & 255u) & 255u) << (((address + 3u) & 3u) * 8u));\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from};\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = x{lhs} & x{rhs};\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from} & {immediate}u;\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number(),
            immediate = i32::from(operands.immediate).cast_unsigned()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from} & {immediate}u;\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number(),
            immediate = operands.immediate
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = x{lhs} | x{rhs};\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from} | {immediate}u;\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number(),
            immediate = i32::from(operands.immediate).cast_unsigned()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from} | {immediate}u;\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number(),
            immediate = operands.immediate
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = x{lhs} ^ x{rhs};\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from} ^ {immediate}u;\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number(),
            immediate = i32::from(operands.immediate).cast_unsigned()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = x{from} ^ {immediate}u;\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number(),
            immediate = operands.immediate
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.condition.register)
            .with(operands.if_true.register)
            .with(operands.if_false.register);
        writeln!(
            self.body,
            "x{into} = select(x{if_false}, x{if_true}, x{condition} != 0u);\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            condition = operands.condition.register.number(),
            if_true = operands.if_true.register.number(),
            if_false = operands.if_false.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        _operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(self.body, "x{into} = ((x{from} & 255u) << 8u) | ((x{from} >> 8u) & 255u);\nx{into}_upper = 0u;",
            into = operands.into.register.number(), from = operands.from.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(self.body, "x{into} = (x{from} << 24u) | ((x{from} & 65280u) << 8u) | ((x{from} >> 8u) & 65280u) | (x{from} >> 24u);\nx{into}_upper = 0u;",
            into = operands.into.register.number(), from = operands.from.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(self.body, "{{\nlet lower = x{from};\nlet upper = x{from}_upper;\nx{into} = (upper << 24u) | ((upper & 65280u) << 8u) | ((upper >> 8u) & 65280u) | (upper >> 24u);\nx{into}_upper = (lower << 24u) | ((lower & 65280u) << 8u) | ((lower >> 8u) & 65280u) | (lower >> 24u);\n}}",
            into = operands.into.register.number(), from = operands.from.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.value.register);
        self.slots.insert(operands.slot);
        writeln!(self.body, "slot_{slot} = Integer(x{value}, x{value}_upper);\ninitialized_{slot} = true;",
            slot = operands.slot.index, value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.answer.register);
        self.slots.insert(operands.slot);
        writeln!(self.body, "if !initialized_{slot} {{ execution_status = 2u; return; }}\nx{answer} = slot_{slot}.lower;\nx{answer}_upper = slot_{slot}.upper;",
            slot = operands.slot.index, answer = operands.answer.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.base.register)
            .with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 2u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = (((memory[(address) >> 4u][((address) >> 2u) & 3u] >> (((address) & 3u) * 8u)) & 255u) << 8u) | ((memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] >> (((address + 1u) & 3u) * 8u)) & 255u);\nx{value} = value;\nx{value}_upper = 0u;\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.base.register)
            .with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 2u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = (((memory[(address) >> 4u][((address) >> 2u) & 3u] >> (((address) & 3u) * 8u)) & 255u) << 8u) | ((memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] >> (((address + 1u) & 3u) * 8u)) & 255u);\nx{value} = bitcast<u32>(bitcast<i32>(value << 16u) >> 16u);\nx{value}_upper = 0u;\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.base.register)
            .with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 4u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = (((memory[(address) >> 4u][((address) >> 2u) & 3u] >> (((address) & 3u) * 8u)) & 255u) << 24u) | (((memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] >> (((address + 1u) & 3u) * 8u)) & 255u) << 16u) | (((memory[(address + 2u) >> 4u][((address + 2u) >> 2u) & 3u] >> (((address + 2u) & 3u) * 8u)) & 255u) << 8u) | ((memory[(address + 3u) >> 4u][((address + 3u) >> 2u) & 3u] >> (((address + 3u) & 3u) * 8u)) & 255u);\nx{value} = value;\nx{value}_upper = 0u;\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.base.register)
            .with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 2u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = x{value};\nmemory[(address) >> 4u][((address) >> 2u) & 3u] = (memory[(address) >> 4u][((address) >> 2u) & 3u] & ~(255u << (((address) & 3u) * 8u))) | ((((value >> 8u) & 255u) & 255u) << (((address) & 3u) * 8u));\nmemory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] = (memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] & ~(255u << (((address + 1u) & 3u) * 8u))) | (((value & 255u) & 255u) << (((address + 1u) & 3u) * 8u));\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        self.integer_used = self
            .integer_used
            .with(operands.base.register)
            .with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 4u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = x{value};\nmemory[(address) >> 4u][((address) >> 2u) & 3u] = (memory[(address) >> 4u][((address) >> 2u) & 3u] & ~(255u << (((address) & 3u) * 8u))) | ((((value >> 24u) & 255u) & 255u) << (((address) & 3u) * 8u));\nmemory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] = (memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] & ~(255u << (((address + 1u) & 3u) * 8u))) | ((((value >> 16u) & 255u) & 255u) << (((address + 1u) & 3u) * 8u));\nmemory[(address + 2u) >> 4u][((address + 2u) >> 2u) & 3u] = (memory[(address + 2u) >> 4u][((address + 2u) >> 2u) & 3u] & ~(255u << (((address + 2u) & 3u) * 8u))) | ((((value >> 8u) & 255u) & 255u) << (((address + 2u) & 3u) * 8u));\nmemory[(address + 3u) >> 4u][((address + 3u) >> 2u) & 3u] = (memory[(address + 3u) >> 4u][((address + 3u) >> 2u) & 3u] & ~(255u << (((address + 3u) & 3u) * 8u))) | (((value & 255u) & 255u) << (((address + 3u) & 3u) * 8u));\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.base.register);
        self.floating_used = self.floating_used.with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 4u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = (((memory[(address) >> 4u][((address) >> 2u) & 3u] >> (((address) & 3u) * 8u)) & 255u) << 24u) | (((memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] >> (((address + 1u) & 3u) * 8u)) & 255u) << 16u) | (((memory[(address + 2u) >> 4u][((address + 2u) >> 2u) & 3u] >> (((address + 2u) & 3u) * 8u)) & 255u) << 8u) | ((memory[(address + 3u) >> 4u][((address + 3u) >> 2u) & 3u] >> (((address + 3u) & 3u) * 8u)) & 255u);\nf{value} = bitcast<f32>(value);\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.base.register);
        self.floating_used = self.floating_used.with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 4u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = bitcast<u32>(f{value});\nmemory[(address) >> 4u][((address) >> 2u) & 3u] = (memory[(address) >> 4u][((address) >> 2u) & 3u] & ~(255u << (((address) & 3u) * 8u))) | ((((value >> 24u) & 255u) & 255u) << (((address) & 3u) * 8u));\nmemory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] = (memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] & ~(255u << (((address + 1u) & 3u) * 8u))) | ((((value >> 16u) & 255u) & 255u) << (((address + 1u) & 3u) * 8u));\nmemory[(address + 2u) >> 4u][((address + 2u) >> 2u) & 3u] = (memory[(address + 2u) >> 4u][((address + 2u) >> 2u) & 3u] & ~(255u << (((address + 2u) & 3u) * 8u))) | ((((value >> 8u) & 255u) & 255u) << (((address + 2u) & 3u) * 8u));\nmemory[(address + 3u) >> 4u][((address + 3u) >> 2u) & 3u] = (memory[(address + 3u) >> 4u][((address + 3u) >> 2u) & 3u] & ~(255u << (((address + 3u) & 3u) * 8u))) | (((value & 255u) & 255u) << (((address + 3u) & 3u) * 8u));\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.base.register);
        self.floating_used = self.floating_used.with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 4u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = ((memory[(address) >> 4u][((address) >> 2u) & 3u] >> (((address) & 3u) * 8u)) & 255u) | (((memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] >> (((address + 1u) & 3u) * 8u)) & 255u) << 8u) | (((memory[(address + 2u) >> 4u][((address + 2u) >> 2u) & 3u] >> (((address + 2u) & 3u) * 8u)) & 255u) << 16u) | (((memory[(address + 3u) >> 4u][((address + 3u) >> 2u) & 3u] >> (((address + 3u) & 3u) * 8u)) & 255u) << 24u);\nf{value} = bitcast<f32>(value);\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.base.register);
        self.floating_used = self.floating_used.with(operands.value.register);
        writeln!(self.body,
            "{{\nlet base = x{base};\nlet offset = {displacement}u;\nlet address = base + offset;\nif (((offset & 2147483648u) == 0u) && address < base) || (((offset & 2147483648u) != 0u) && address > base) || address > memory_bytes || 4u > memory_bytes - address {{ execution_status = 1u; return; }}\nlet value = bitcast<u32>(f{value});\nmemory[(address) >> 4u][((address) >> 2u) & 3u] = (memory[(address) >> 4u][((address) >> 2u) & 3u] & ~(255u << (((address) & 3u) * 8u))) | (((value & 255u) & 255u) << (((address) & 3u) * 8u));\nmemory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] = (memory[(address + 1u) >> 4u][((address + 1u) >> 2u) & 3u] & ~(255u << (((address + 1u) & 3u) * 8u))) | ((((value >> 8u) & 255u) & 255u) << (((address + 1u) & 3u) * 8u));\nmemory[(address + 2u) >> 4u][((address + 2u) >> 2u) & 3u] = (memory[(address + 2u) >> 4u][((address + 2u) >> 2u) & 3u] & ~(255u << (((address + 2u) & 3u) * 8u))) | ((((value >> 16u) & 255u) & 255u) << (((address + 2u) & 3u) * 8u));\nmemory[(address + 3u) >> 4u][((address + 3u) >> 2u) & 3u] = (memory[(address + 3u) >> 4u][((address + 3u) >> 2u) & 3u] & ~(255u << (((address + 3u) & 3u) * 8u))) | ((((value >> 24u) & 255u) & 255u) << (((address + 3u) & 3u) * 8u));\n}}",
            base = operands.base.register.number(),
            displacement = operands.displacement.cast_unsigned(),
            value = operands.value.register.number())
            .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "f{into} = f{from};",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat32<
            '_,
        >,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.into.register);
        self.floating_used = self.floating_used.with(operands.from.register);
        writeln!(
            self.body,
            "x{into} = bitcast<u32>(f{from});\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BitcastIntFromFloat64<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt32<
            '_,
        >,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.from.register);
        self.floating_used = self.floating_used.with(operands.into.register);
        writeln!(
            self.body,
            "f{into} = bitcast<f32>(x{from});",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::BitcastFloatFromInt64<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        self.floating_used = self.floating_used.with(operands.into.register);
        writeln!(
            self.body,
            "f{into} = bitcast<f32>({value}u);",
            into = operands.into.register.number(),
            value = operands.value
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.into.register);
        self.floating_used = self
            .floating_used
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = select(0u, 1u, f{lhs} == f{rhs});\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.into.register);
        self.floating_used = self
            .floating_used
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = select(0u, 1u, f{lhs} != f{rhs});\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.into.register);
        self.floating_used = self
            .floating_used
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = select(0u, 1u, f{lhs} < f{rhs});\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.into.register);
        self.floating_used = self
            .floating_used
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "x{into} = select(0u, 1u, f{lhs} <= f{rhs});\nx{into}_upper = 0u;",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.condition.register);
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.if_true.register)
            .with(operands.if_false.register);
        writeln!(
            self.body,
            "f{into} = select(f{if_false}, f{if_true}, x{condition} != 0u);",
            into = operands.into.register.number(),
            condition = operands.condition.register.number(),
            if_true = operands.if_true.register.number(),
            if_false = operands.if_false.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.from.register);
        self.floating_used = self.floating_used.with(operands.into.register);
        writeln!(
            self.body,
            "f{into} = f32(bitcast<i32>(x{from}));",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        self.integer_used = self.integer_used.with(operands.from.register);
        self.floating_used = self.floating_used.with(operands.into.register);
        writeln!(
            self.body,
            "f{into} = f32(x{from});",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        _operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "f{into} = f{lhs} + f{rhs};",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "f{into} = f{lhs} - f{rhs};",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "f{into} = f{lhs} * f{rhs};",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.lhs.register)
            .with(operands.rhs.register);
        writeln!(
            self.body,
            "f{into} = f{lhs} / f{rhs};",
            into = operands.into.register.number(),
            lhs = operands.lhs.register.number(),
            rhs = operands.rhs.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "f{into} = trunc(f{from});",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "f{into} = floor(f{from});",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "f{into} = ceil(f{from});",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "f{into} = round(f{from});",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "f{into} = sqrt(f{from});",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fexp32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fexp32<'_>,
    ) -> Result<()> {
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "f{into} = exp(f{from});",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "f{into} = -f{from};",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        self.floating_used = self
            .floating_used
            .with(operands.into.register)
            .with(operands.from.register);
        writeln!(
            self.body,
            "f{into} = abs(f{from});",
            into = operands.into.register.number(),
            from = operands.from.register.number()
        )
        .map_err(|_| Error::from_kind(ErrorKind::OutOfMemory))
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        _operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        _operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        _operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicNandI16Little<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicNandI32Little<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicNandI64Little<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        _operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorCompareEq8X128<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorShiftLeft8X128<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorCompareSlt8X128<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorCompareUlt8X128<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorCompareEq8X256<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorShiftLeft8X256<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorCompareEq8X512<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorShiftLeft8X512<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorLoadX128O64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorLoadX128O64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorStoreX128O64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorStoreX128O64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorLoadX256O64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorLoadX256O64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorStoreX256O64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorStoreX256O64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorLoadX512O64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorLoadX512O64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorStoreX512O64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorStoreX512O64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        _operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        _operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        _operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        _operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        _operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        _operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        _operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        _operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        _operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        _operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        _operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        _operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        _operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        _operands: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<
            '_,
        >,
    ) -> Result<()> {
        Err(Error::from_kind(ErrorKind::Unsupported))
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketDataLoad8Abs requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketDataLoad16BeAbs requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketDataLoad32BeAbs requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketDataLoad8Ind requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketDataLoad16BeInd requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketDataLoad32BeInd requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketMacLoad8Abs requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketMacLoad16BeAbs requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketMacLoad32BeAbs requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketMacLoad8Ind requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketMacLoad16BeInd requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketMacLoad32BeInd requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketNetworkLoad8Abs requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketNetworkLoad16BeAbs requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketNetworkLoad32BeAbs requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<
            '_,
        >,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketNetworkLoad8Ind requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketNetworkLoad16BeInd requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketNetworkLoad32BeInd requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketDataStart requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketDataEnd requires a packet context; WGSL exposes only private linear memory"
        )
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "PacketDataRange requires a packet context; WGSL exposes only private linear memory"
        )
    }
}
