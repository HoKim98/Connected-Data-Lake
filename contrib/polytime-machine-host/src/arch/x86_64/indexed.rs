//! Linear-memory accesses using resident integer cells directly.

use super::*;

pub(super) struct OffsetIntegerLoad {
    pub(super) into: Slot,
    pub(super) base: Slot,
    pub(super) address_size: OperandSize,
    pub(super) value_size: OperandSize,
    pub(super) displacement: i32,
}

pub(super) struct OffsetIntegerStore {
    pub(super) value: Slot,
    pub(super) base: Slot,
    pub(super) address_size: OperandSize,
    pub(super) value_size: OperandSize,
    pub(super) displacement: i32,
}

pub(super) struct IndexedIntegerLoad {
    pub(super) into: Slot,
    pub(super) base: Slot,
    pub(super) index: Slot,
    pub(super) address_size: OperandSize,
    pub(super) value_size: OperandSize,
    pub(super) scale: Scale,
    pub(super) displacement: i32,
}

impl Assembler<'_> {
    /// Reusing this index requires that zero instructions intervene since it
    /// was remembered. Existing load records are discarded at labels and
    /// calls; byte equality also rejects every intervening machine
    /// instruction.
    pub(super) fn adjacent_index(
        &self,
        index: Memory,
        size: OperandSize,
    ) -> bool {
        self.loaded.is_some_and(|held| {
            held.memory == index
                && held.register == scratch()
                && held.size == size
                && held.ended == self.written
        })
    }

    /// The floating indexed load consumes RAX only as an address input.
    /// Its final bytes therefore leave the same index standing in RAX.
    pub(super) fn remember_adjacent_index(
        &mut self,
        index: Memory,
        size: OperandSize,
    ) {
        self.loaded = Some(Held {
            memory: index,
            register: scratch(),
            size,
            ended: self.written,
            stepped: self.stepped,
        });
    }

    /// Write a fresh resident value without copying it through RAX. A
    /// narrow base is truncated separately so base/value aliases preserve
    /// every bit of the original value when the store is eight bytes wide.
    pub(super) fn integer_offset_store(
        &mut self,
        store: OffsetIntegerStore,
    ) -> Result<bool> {
        let value = slot(store.value)?;
        let base = slot(store.base)?;
        if !self.integer_readable(value) || !self.integer_readable(base) {
            return Ok(false);
        }
        let Some(source) = self.integer_source(value) else {
            return Ok(false);
        };
        let native_base = self.integer_source(base).filter(|_| {
            store.address_size == OperandSize::Quadword
                || self.seats.at(base) == Seated::Cleared
        });
        let native_base = match native_base {
            Some(register) => register,
            None => {
                self.integer_operand(
                    address_scratch(),
                    base,
                    store.address_size,
                    Primary::Load,
                )?;
                address_scratch()
            }
        };
        self.rex(Rex {
            size: store.value_size,
            register: source.extended(),
            index: native_base.extended(),
            base: linear_memory().extended(),
        })?;
        self.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.indexed_address(IndexedAddress {
            register: source.field(),
            base: linear_memory(),
            index: native_base,
            scale: Scale::Byte,
            displacement: store.displacement,
        })?;
        // The guest cells are unchanged. Forget cached reads and scratch
        // records so a following load observes this memory write.
        self.prefixed = None;
        self.held = None;
        self.loaded = None;
        self.preceding = None;
        self.clearings = Clearings::joined();
        Ok(true)
    }

    /// Form linear-memory + guest-base + signed displacement directly in
    /// the load. A low address still needs a truncating scratch copy unless
    /// the current path proves the resident base's upper half is clear.
    pub(super) fn integer_offset_load(
        &mut self,
        load: OffsetIntegerLoad,
    ) -> Result<bool> {
        let into = slot(load.into)?;
        let base = slot(load.base)?;
        let Some(destination) = self.integer_destination(into) else {
            return Ok(false);
        };
        if !self.integer_readable(base) {
            return Ok(false);
        }
        let native_base = self.integer_source(base).filter(|_| {
            load.address_size == OperandSize::Quadword
                || self.seats.at(base) == Seated::Cleared
        });
        let native_base = match native_base {
            Some(register) => register,
            None => {
                self.integer_operand(
                    scratch(),
                    base,
                    load.address_size,
                    Primary::Load,
                )?;
                scratch()
            }
        };
        // Address inputs are read before the destination is written, so a
        // load into its own guest base retains the original address.
        self.rex(Rex {
            size: load.value_size,
            register: destination.extended(),
            index: native_base.extended(),
            base: linear_memory().extended(),
        })?;
        self.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.indexed_address(IndexedAddress {
            register: destination.field(),
            base: linear_memory(),
            index: native_base,
            scale: Scale::Byte,
            displacement: load.displacement,
        })?;
        self.integer_written(into, load.value_size);
        Ok(true)
    }

    pub(super) fn integer_indexed_load(
        &mut self,
        load: IndexedIntegerLoad,
    ) -> Result<bool> {
        let into = slot(load.into)?;
        let base = slot(load.base)?;
        let index = slot(load.index)?;
        let Some(destination) = self.integer_destination(into) else {
            return Ok(false);
        };
        if !self.integer_readable(base) || !self.integer_readable(index) {
            return Ok(false);
        }
        let cached_index = self.adjacent_index(index, load.address_size);
        // Keep the original row's address-width truncation. A narrow index
        // bypasses its zero-extending copy only when its upper bits are
        // already known to be zero on this path.
        let (address_base, displacement) =
            match self.take_data_displacement(base, load.displacement) {
                Some(displacement) => (linear_memory(), displacement),
                None => {
                    self.integer_operand(
                        address_scratch(),
                        base,
                        load.address_size,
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
            load.address_size == OperandSize::Quadword
                || self.seats.at(index) == Seated::Cleared
        });
        let native_index = match native_index {
            Some(register) => register,
            None => {
                if !cached_index {
                    self.integer_operand(
                        scratch(),
                        index,
                        load.address_size,
                        Primary::Load,
                    )?;
                }
                scratch()
            }
        };
        // Native load addressing reads both address operands before writing
        // the destination, so destination/base/index aliases remain valid.
        self.rex(Rex {
            size: load.value_size,
            register: destination.extended(),
            index: native_index.extended(),
            base: address_base.extended(),
        })?;
        self.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.indexed_address(IndexedAddress {
            register: destination.field(),
            base: address_base,
            index: native_index,
            scale: load.scale,
            displacement,
        })?;
        self.integer_written(into, load.value_size);
        Ok(true)
    }
}
