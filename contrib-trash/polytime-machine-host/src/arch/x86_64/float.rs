//! Fixed floating-register assignments for one native record.
//!
//! The low 64 bits of each chosen XMM register are authoritative between
//! calls. Every file access is rewritten, including integer bitcasts, so a
//! branch needs no reconciliation. Calls publish and reload the whole bank.

use super::*;
pub(super) use crate::consts::arch::x86_64::float::CAPACITY;

#[derive(Copy, Clone, Debug)]
pub(crate) struct FloatSeat {
    memory: Memory,
    register: Vector,
    reload: bool,
}

impl Assembler<'_> {
    pub(super) fn floating_indexed_load(
        &mut self,
        load: ::polytime_core::machine::FloatingIndexedLoad,
    ) -> Result<bool> {
        use ::polyasm_format::width::Width;
        let address_size = match load.address_width {
            Width::Low => OperandSize::Doubleword,
            Width::Whole => OperandSize::Quadword,
            Width::Sixteen => return Ok(false),
        };
        let selector = match load.value_width {
            Width::Low => Selector::ScalarSingle,
            Width::Whole => Selector::ScalarDouble,
            Width::Sixteen => return Ok(false),
        };
        let Ok(scale) = Scale::try_from(load.scale) else {
            return Ok(false);
        };
        let base = slot(Slot { guest: load.base })?;
        let index = slot(Slot { guest: load.index })?;
        let into = floating_slot(FloatingSlot { guest: load.into })?;
        if !self.integer_readable(base) || !self.integer_readable(index) {
            return Ok(false);
        }
        self.floating_repair()?;
        // Only an immediately adjacent load leaves this exact index in
        // RAX. Repair and landing/call boundaries must be checked first.
        let cached_index = self.adjacent_index(index, address_size);
        let destination = self
            .floating
            .iter()
            .flatten()
            .find(|seat| seat.memory == into)
            .map(|seat| seat.register);
        let target = destination.unwrap_or(vector_scratch());
        let (address_base, displacement) =
            match self.take_data_displacement(base, load.displacement) {
                Some(displacement) => (linear_memory(), displacement),
                None => {
                    self.integer_operand(
                        address_scratch(),
                        base,
                        address_size,
                        Primary::Load,
                    )?;
                    self.rex(Rex {
                        size: OperandSize::Quadword,
                        register: address_scratch().extended(),
                        index: Extended::Low,
                        base: linear_memory().extended(),
                    })?;
                    self.byte(Byte {
                        value: Primary::AddIntoRegister.byte(),
                    })?;
                    self.modrm(ModRm {
                        mode: Mode::Direct,
                        register: address_scratch().field(),
                        memory: linear_memory().field(),
                    })?;
                    (address_scratch(), load.displacement)
                }
            };
        let native_index = self.integer_source(index).filter(|_| {
            address_size == OperandSize::Quadword
                || self.seats.at(index) == Seated::Cleared
        });
        let native_index = match native_index {
            Some(register) => register,
            None => {
                if !cached_index {
                    self.integer_operand(
                        scratch(),
                        index,
                        address_size,
                        Primary::Load,
                    )?;
                }
                scratch()
            }
        };
        // MOVSS/MOVSD from memory clear the unused low-cell bits and copy
        // NaN payloads without executing a floating-point conversion.
        self.byte(Byte {
            value: selector.byte(),
        })?;
        self.rex(Rex {
            size: OperandSize::Doubleword,
            register: target.extended(),
            index: native_index.extended(),
            base: address_base.extended(),
        })?;
        self.escape()?;
        self.byte(Byte {
            value: Escaped::VectorLoadUnaligned.byte(),
        })?;
        self.indexed_address(IndexedAddress {
            register: target.field(),
            base: address_base,
            index: native_index,
            scale,
            displacement,
        })?;
        if destination.is_none() {
            self.float_memory(target, into, false, false)?;
        }
        self.prefixed = None;
        self.held = None;
        self.loaded = None;
        self.preceding = None;
        self.clearings = Clearings::joined();
        if native_index == scratch() {
            self.remember_adjacent_index(index, address_size);
        }
        Ok(true)
    }

    /// Transfer exact low bits directly between the two resident banks.
    /// MOVD clears the destination's upper bits; MOVQ keeps all 64 source
    /// bits, including signaling NaNs, without executing floating arithmetic.
    pub(super) fn floating_bitcast(
        &mut self,
        integer: Slot,
        floating: FloatingSlot,
        size: OperandSize,
        into_float: bool,
    ) -> Result<bool> {
        let integer = slot(integer)?;
        let floating = floating_slot(floating)?;
        let Some(vector) = self
            .floating
            .iter()
            .flatten()
            .find(|seat| seat.memory == floating)
            .map(|seat| seat.register)
        else {
            return Ok(false);
        };
        let Some(register) = (if into_float {
            self.integer_source(integer)
        } else {
            self.integer_destination(integer)
        }) else {
            return Ok(false);
        };
        self.floating_repair()?;
        self.byte(Byte {
            value: Selector::PackedDouble.byte(),
        })?;
        self.rex(Rex {
            size,
            register: vector.extended(),
            index: Extended::Low,
            base: register.extended(),
        })?;
        self.escape()?;
        self.byte(Byte {
            value: if into_float { 0x6e } else { 0x7e },
        })?;
        self.modrm(ModRm {
            mode: Mode::Direct,
            register: vector.field(),
            memory: register.field(),
        })?;
        if !into_float {
            self.integer_written(integer, size);
        } else {
            self.prefixed = None;
            self.held = None;
            self.loaded = None;
            self.preceding = None;
            self.clearings = Clearings::joined();
        }
        Ok(true)
    }

    pub(super) fn floating_house(
        &mut self,
        named: Residence<'_>,
    ) -> Result<()> {
        if matches!(self.residency, Residency::Unseated) {
            return Ok(());
        }
        for offer in named.seats.iter().take(CAPACITY) {
            let memory = floating_slot(FloatingSlot {
                guest: offer.register,
            })?;
            if self
                .floating
                .iter()
                .flatten()
                .any(|seat| seat.memory == memory)
            {
                continue;
            }
            let index = self.floating.iter().position(Option::is_none).unwrap();
            // XMM0..3 are already used by scalar/vector rows and bulk copies.
            let register = Vector::ALL[index + 4];
            self.floating[index] = Some(FloatSeat {
                memory,
                register,
                reload: false,
            });
            self.float_stack_adjust(ArithmeticExtension::Subtract)?;
            self.float_memory(
                register,
                Memory {
                    base: Register::Rsp,
                    displacement: 0,
                },
                false,
                true,
            )?;
            self.float_memory(register, memory, true, false)?;
        }
        Ok(())
    }

    /// Copy a floating cell without a round trip through the integer unit.
    pub(super) fn floating_move(
        &mut self,
        into: FloatingSlot,
        from: FloatingSlot,
    ) -> Result<()> {
        self.floating_repair()?;
        let into = floating_slot(into)?;
        let from = floating_slot(from)?;
        if into == from {
            return Ok(());
        }
        let source = self
            .floating
            .iter()
            .flatten()
            .find(|seat| seat.memory == from)
            .map(|seat| seat.register);
        let destination = self
            .floating
            .iter()
            .flatten()
            .find(|seat| seat.memory == into)
            .map(|seat| seat.register);
        let source = match source {
            Some(register) => register,
            None => {
                let register = vector_scratch();
                self.float_memory(register, from, true, false)?;
                register
            }
        };
        match destination {
            Some(register) => {
                self.byte(Byte {
                    value: Selector::PackedDouble.byte(),
                })?;
                self.rex(Rex {
                    size: OperandSize::Doubleword,
                    register: register.extended(),
                    index: Extended::Low,
                    base: source.extended(),
                })?;
                self.escape()?;
                self.byte(Byte {
                    value: Escaped::VectorLoadAligned.byte(),
                })?;
                self.modrm(ModRm {
                    mode: Mode::Direct,
                    register: register.field(),
                    memory: source.field(),
                })?;
            }
            None => self.float_memory(source, into, false, false)?,
        }
        self.prefixed = None;
        self.held = None;
        self.loaded = None;
        self.preceding = None;
        self.clearings = Clearings::joined();
        Ok(())
    }

    /// Arithmetic uses its resident destination directly unless loading
    /// the left operand there would destroy a distinct right operand. The
    /// operands keep their order: SSE NaN payload selection observes it.
    pub(super) fn floating_binary64(
        &mut self,
        into: FloatingSlot,
        lhs: FloatingSlot,
        rhs: FloatingSlot,
        operation: Escaped,
    ) -> Result<bool> {
        let into = floating_slot(into)?;
        let lhs = floating_slot(lhs)?;
        let rhs = floating_slot(rhs)?;
        let Some(destination) = self
            .floating
            .iter()
            .flatten()
            .find(|seat| seat.memory == into)
            .map(|seat| seat.register)
        else {
            return Ok(false);
        };
        if into == rhs && into != lhs {
            return Ok(false);
        }
        self.floating_repair()?;
        if into != lhs {
            let source = self
                .floating
                .iter()
                .flatten()
                .find(|seat| seat.memory == lhs)
                .map(|seat| seat.register);
            match source {
                Some(source) => {
                    self.byte(Byte {
                        value: Selector::PackedDouble.byte(),
                    })?;
                    self.rex(Rex {
                        size: OperandSize::Doubleword,
                        register: destination.extended(),
                        index: Extended::Low,
                        base: source.extended(),
                    })?;
                    self.escape()?;
                    self.byte(Byte {
                        value: Escaped::VectorLoadAligned.byte(),
                    })?;
                    self.modrm(ModRm {
                        mode: Mode::Direct,
                        register: destination.field(),
                        memory: source.field(),
                    })?;
                }
                None => self.float_memory(destination, lhs, true, false)?,
            }
        }
        let source = self
            .floating
            .iter()
            .flatten()
            .find(|seat| seat.memory == rhs)
            .map(|seat| seat.register);
        self.byte(Byte {
            value: Selector::ScalarDouble.byte(),
        })?;
        self.rex(Rex {
            size: OperandSize::Doubleword,
            register: destination.extended(),
            index: Extended::Low,
            base: source.map_or(rhs.base.extended(), Vector::extended),
        })?;
        self.escape()?;
        self.byte(Byte {
            value: operation.byte(),
        })?;
        match source {
            Some(source) => self.modrm(ModRm {
                mode: Mode::Direct,
                register: destination.field(),
                memory: source.field(),
            })?,
            None => self.filed(Address {
                register: destination.field(),
                memory: rhs,
            })?,
        }
        self.prefixed = None;
        self.held = None;
        self.loaded = None;
        self.preceding = None;
        self.clearings = Clearings::joined();
        Ok(true)
    }

    fn float_stack_adjust(
        &mut self,
        operation: ArithmeticExtension,
    ) -> Result<()> {
        self.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: Register::Rsp.extended(),
        })?;
        self.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.modrm(ModRm {
            mode: Mode::Direct,
            register: operation.field(),
            memory: Register::Rsp.field(),
        })?;
        self.immediate_doubleword(ImmediateDoubleword { value: 16 })?;
        self.prefixed = None;
        Ok(())
    }

    /// Uses raw memory encoding: synchronization must bypass residency.
    fn float_memory(
        &mut self,
        register: Vector,
        memory: Memory,
        load: bool,
        whole: bool,
    ) -> Result<()> {
        if !whole {
            self.byte(Byte {
                value: Selector::ScalarDouble.byte(),
            })?;
        }
        self.rex(Rex {
            size: OperandSize::Doubleword,
            register: register.extended(),
            index: Extended::Low,
            base: memory.base.extended(),
        })?;
        self.escape()?;
        self.byte(Byte {
            value: if load {
                Escaped::VectorLoadUnaligned.byte()
            } else {
                Escaped::VectorStoreUnaligned.byte()
            },
        })?;
        self.filed(Address {
            register: register.field(),
            memory,
        })?;
        self.prefixed = None;
        self.preceding = None;
        Ok(())
    }

    pub(super) fn floating_flush(&mut self) -> Result<()> {
        self.floating_repair()?;
        for seat in self.floating.into_iter().flatten() {
            self.float_memory(seat.register, seat.memory, false, false)?;
        }
        Ok(())
    }

    pub(super) fn floating_reload(&mut self) -> Result<()> {
        for seat in self.floating.into_iter().flatten() {
            self.float_memory(seat.register, seat.memory, true, false)?;
        }
        for seat in self.floating.iter_mut().flatten() {
            seat.reload = false;
        }
        Ok(())
    }

    /// Complete a memory fallback only after its trailing immediate has
    /// been emitted. MOVSD preserves flags at branch and select boundaries.
    pub(super) fn floating_repair(&mut self) -> Result<()> {
        for seat in self
            .floating
            .into_iter()
            .flatten()
            .filter(|seat| seat.reload)
        {
            self.float_memory(seat.register, seat.memory, true, false)?;
        }
        for seat in self.floating.iter_mut().flatten() {
            seat.reload = false;
        }
        Ok(())
    }

    /// Insert synchronization before the unfinished opcode, preserving its
    /// legacy selector and REX prefix. Its memory operand and any immediate
    /// are still emitted by the original instruction afterwards.
    fn floating_synchronize(
        &mut self,
        mut asking: Asking,
        publish: Option<FloatSeat>,
    ) -> Result<Asking> {
        let Some(mut prefixed) = asking.prefixed else {
            bail!(InvalidData, "a floating instruction has no recorded prefix")
        };
        let opcode = prefixed.began
            + usize::from(matches!(
                prefixed.prefix.presence(),
                Presence::Written
            ));
        // CMOV is the only selector-free escaped floating access emitted
        // here. The last byte of its predecessor coincides with a selector at
        // times (for example an immediate ending in F2); it belongs to that
        // completed instruction and stays where it is.
        let conditional_move = self
            .into
            .get(opcode + 1)
            .is_some_and(|value| (0x40..=0x4f).contains(value));
        let selector = self.into.get(opcode) == Some(&0x0f)
            && !conditional_move
            && prefixed.began > 0
            && matches!(self.into[prefixed.began - 1], 0x66 | 0xf2 | 0xf3);
        let start = prefixed.began - usize::from(selector);
        let count = self.written - start;
        let mut saved = [0_u8; 8];
        let Some(saved_bytes) = saved.get_mut(..count) else {
            bail!(
                InvalidData,
                "a floating instruction prefix exceeds eight bytes"
            )
        };
        saved_bytes.copy_from_slice(&self.into[start..self.written]);
        self.written = start;
        self.floating_repair()?;
        if let Some(seat) = publish {
            self.float_memory(seat.register, seat.memory, false, false)?;
        }
        prefixed.began = self.written + usize::from(selector);
        for value in saved_bytes {
            self.byte(Byte { value: *value })?;
        }
        asking.prefixed = Some(prefixed);
        self.prefixed = None;
        Ok(asking)
    }

    pub(super) fn floating_restore(&mut self) -> Result<()> {
        for seat in self.floating.into_iter().rev().flatten() {
            self.float_memory(
                seat.register,
                Memory {
                    base: Register::Rsp,
                    displacement: 0,
                },
                true,
                true,
            )?;
            self.float_stack_adjust(ArithmeticExtension::Add)?;
        }
        Ok(())
    }

    fn float_integer_transfer(
        &mut self,
        vector: Vector,
        integer: Named,
        size: OperandSize,
        to_float: bool,
    ) -> Result<()> {
        self.byte(Byte {
            value: Selector::PackedDouble.byte(),
        })?;
        self.rex(Rex {
            size,
            register: vector.extended(),
            index: Extended::Low,
            base: integer.extended,
        })?;
        self.escape()?;
        self.byte(Byte {
            value: if to_float {
                Escaped::VectorLoadDoubleword.byte()
            } else {
                Escaped::VectorStoreDoubleword.byte()
            },
        })?;
        self.modrm(ModRm {
            mode: Mode::Direct,
            register: vector.field(),
            memory: integer.field,
        })
    }

    /// Replaces the still-unfinished instruction's memory operand by its
    /// fixed XMM register. Only that instruction's prefix/opcode is rewound;
    /// no previously completed instruction or branch displacement moves.
    pub(super) fn floating_address(
        &mut self,
        mut asking: Asking,
    ) -> Result<bool> {
        let Some(seat) = self
            .floating
            .iter()
            .flatten()
            .find(|seat| seat.memory == asking.address.memory)
            .copied()
        else {
            return Ok(false);
        };
        if self.floating.iter().flatten().any(|seat| seat.reload) {
            asking = self.floating_synchronize(asking, None)?;
        }
        let Some(prefixed) = asking.prefixed else {
            bail!(
                Unsupported,
                "a resident floating access has no instruction prefix"
            )
        };
        let after_rex = prefixed.began
            + usize::from(matches!(
                prefixed.prefix.presence(),
                Presence::Written
            ));
        let opcode =
            self.into.get(after_rex..self.written).ok_or_else(|| {
                error!(
                    InvalidData,
                    "floating access has an invalid instruction span"
                )
            })?;
        let mut saved = [0_u8; 4];
        if opcode.len() > saved.len() {
            bail!(
                Unsupported,
                "a resident floating access has an unsupported opcode width"
            )
        }
        let count = opcode.len();
        saved[..count].copy_from_slice(opcode);
        let integer = Named {
            field: asking.address.register,
            extended: prefixed.prefix.register,
        };
        match asking.opcode {
            Some(Primary::Load) | Some(Primary::Store)
                if matches!(
                    prefixed.prefix.size,
                    OperandSize::Doubleword | OperandSize::Quadword
                ) && (asking.opcode == Some(Primary::Load)
                    || prefixed.prefix.size == OperandSize::Quadword) =>
            {
                self.written = prefixed.began;
                self.float_integer_transfer(
                    seat.register,
                    integer,
                    prefixed.prefix.size,
                    matches!(asking.opcode, Some(Primary::Store)),
                )?;
            }
            _ if count == 2
                && saved[0] == 0x0f
                && (0x40..=0x4f).contains(&saved[1]) =>
            {
                // FSelect reads a floating cell with an integer cmov. R11 is
                // the emitter's address scratch, unused by those rows; movq
                // preserves the flags the condition already established.
                self.written = prefixed.began;
                let temporary = address_scratch();
                self.float_integer_transfer(
                    seat.register,
                    Named {
                        field: temporary.field(),
                        extended: temporary.extended(),
                    },
                    prefixed.prefix.size,
                    false,
                )?;
                self.rex(Rex {
                    base: temporary.extended(),
                    ..prefixed.prefix
                })?;
                for value in &saved[..count] {
                    self.byte(Byte { value: *value })?;
                }
                self.modrm(ModRm {
                    mode: Mode::Direct,
                    register: asking.address.register,
                    memory: temporary.field(),
                })?;
            }
            _ if count == 2 && saved == [0x0f, 0x7e, 0, 0] => {
                // MOVQ xmm,m64 uses integer register operands in its direct
                // form, so a floating destination needs a scalar XMM move.
                if prefixed.began == 0
                    || self.into[prefixed.began - 1]
                        != Selector::PackedDouble.byte()
                {
                    bail!(
                        Unsupported,
                        "a floating MOVQ store has no packed selector"
                    )
                }
                self.written = prefixed.began - 1;
                self.byte(Byte {
                    value: Selector::PackedDouble.byte(),
                })?;
                self.rex(Rex {
                    size: OperandSize::Doubleword,
                    register: seat.register.extended(),
                    index: Extended::Low,
                    base: prefixed.prefix.register,
                })?;
                self.escape()?;
                self.byte(Byte {
                    value: Escaped::VectorLoadAligned.byte(),
                })?;
                self.modrm(ModRm {
                    mode: Mode::Direct,
                    register: seat.register.field(),
                    memory: asking.address.register,
                })?;
            }
            _ if count == 2
                && saved[0] == 0x0f
                && matches!(saved[1], 0x10 | 0x11)
                && prefixed.began > 0
                && self.into[prefixed.began - 1]
                    == Selector::ScalarDouble.byte() =>
            {
                // A guest floating cell owns only the low 64 XMM bits.
                // Copying the whole native register removes MOVSD's false
                // dependency on its destination's previous upper half.
                // The native caller's complete XMM value is saved/restored
                // separately at record boundaries.
                self.written = prefixed.began - 1;
                self.byte(Byte {
                    value: Selector::PackedDouble.byte(),
                })?;
                self.rex(Rex {
                    base: seat.register.extended(),
                    ..prefixed.prefix
                })?;
                self.escape()?;
                self.byte(Byte {
                    value: if saved[1] == 0x10 {
                        Escaped::VectorLoadAligned.byte()
                    } else {
                        Escaped::VectorStoreAligned.byte()
                    },
                })?;
                self.modrm(ModRm {
                    mode: Mode::Direct,
                    register: asking.address.register,
                    memory: seat.register.field(),
                })?;
            }
            _ if count >= 2
                && saved[0] == 0x0f
                && matches!(
                    saved[1],
                    0x10 | 0x11
                        | 0x2c
                        | 0x3a
                        | 0x51
                        | 0x58
                        | 0x59
                        | 0x5a
                        | 0x5c
                        | 0x5d
                        | 0x5e
                        | 0x5f
                        | 0xc2
                ) =>
            {
                // Scalar SSE loads, arithmetic, conversions, comparisons,
                // and rounding all accept an XMM source in the r/m field.
                self.written = prefixed.began;
                self.rex(Rex {
                    base: seat.register.extended(),
                    ..prefixed.prefix
                })?;
                for value in &saved[..count] {
                    self.byte(Byte { value: *value })?;
                }
                self.modrm(ModRm {
                    mode: Mode::Direct,
                    register: asking.address.register,
                    memory: seat.register.field(),
                })?;
            }
            _ => {
                // Retain the original memory form for any instruction whose
                // direct register form is still unestablished. This also
                // preserves the other bits of a partial floating-cell write.
                asking = self.floating_synchronize(asking, Some(seat))?;
                self.filed(asking.address)?;
                for housed in self.floating.iter_mut().flatten() {
                    if housed.memory == seat.memory {
                        housed.reload = true;
                    }
                }
            }
        }
        // The integer peephole records describe integer writes alone, so a
        // rewritten XMM transfer clears them. Its guest-register residence
        // remains valid independently.
        self.prefixed = None;
        self.held = None;
        self.loaded = None;
        self.preceding = None;
        self.clearings = Clearings::joined();
        Ok(true)
    }
}
