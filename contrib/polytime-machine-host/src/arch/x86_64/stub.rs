//! x86-64 native entry stubs.

use ::alloc::vec::Vec;
use ::core::mem;
use ::polyasm_format::register::Register as GuestRegister;
#[cfg(target_arch = "x86_64")]
use ::polyasm_format::{syscall::PointerWidth, work::Role};
use ::wasm_direct_core::{
    error::error,
    primitive::{BigPrimitive, SignedPrimitive, SplitPrimitive},
    result::Result,
};

use super::emitter::Emission;
#[cfg(target_arch = "x86_64")]
use super::{ArithmeticExtension, SetExtension, guest_frame, linear_memory};
use super::{
    Condition, Conditioned, Escaped, Extended, Folded, ModRm, Mode,
    OperandSize, Presence, Primary, Register, Rex, Scale, ShiftExtension, Sib,
    TransferExtension, address_scratch, instruction_relative, register_file,
    scaled_index_follows, scratch, word_bytes,
};
#[cfg(target_arch = "x86_64")]
use crate::native::{
    NativeEntryStub, NativeManifestLengthStub, NativeManifestPointerStub,
    NativeTrapStub,
};
use crate::native::{
    NativeIndirectStub, NativeStub, NativeStubRelocation, NativeStubTarget,
};

#[derive(Copy, Clone)]
struct RegisterCopy {
    destination: Register,
    source: Register,
}

#[derive(Copy, Clone)]
struct RegisterImmediate {
    destination: Register,
    value: u32,
}

#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone)]
struct GuestRegisterLoad {
    destination: Register,
    source: GuestRegister,
}

#[derive(Copy, Clone)]
struct GuestRegisterStore {
    destination: GuestRegister,
    source: Register,
}

#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone)]
struct RegisterFieldLoad {
    base: Register,
    destination: Register,
    displacement: i8,
    size: OperandSize,
}

#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone)]
struct RegisterFieldStore {
    base: Register,
    displacement: i8,
    source: Register,
}

#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone)]
struct ResolvedAddress {
    base: Register,
    destination: Register,
    offset: Register,
}

#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone)]
struct RegisterComparison {
    register: Register,
    value: u32,
}

#[derive(Copy, Clone)]
struct SymbolAddress {
    destination: Register,
    target: NativeStubTarget,
}

#[cfg(target_arch = "x86_64")]
#[derive(Copy, Clone)]
struct FileSlotStore {
    slot: u32,
    source: Register,
}

#[derive(Copy, Clone)]
struct IndexedEntryLoad {
    base: Register,
    destination: Register,
    displacement: i8,
    index: Register,
}

#[derive(Copy, Clone)]
struct TransferLanding {
    field_offset: u64,
    target_offset: u64,
}

#[derive(Default)]
struct StubEmission {
    code: Vec<u8>,
    relocations: Vec<NativeStubRelocation>,
}

impl StubEmission {
    #[inline]
    fn offset(&self) -> u64 {
        u64::from_usize(self.code.len())
    }

    #[inline]
    fn prefix(&mut self, prefix: Rex) {
        if prefix.presence() == Presence::Written {
            self.code.push(prefix.byte());
        }
    }

    #[inline]
    fn operands(&mut self, operands: ModRm) {
        self.code.push(operands.byte());
    }

    #[inline]
    fn index(&mut self, index: Sib) {
        self.code.push(index.byte());
    }

    #[inline]
    fn copy(&mut self, copied: RegisterCopy) {
        let RegisterCopy {
            destination,
            source,
        } = copied;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: source.extended(),
            index: Extended::Low,
            base: destination.extended(),
        });
        self.code.push(Primary::Store.byte());
        self.operands(ModRm {
            mode: Mode::Direct,
            register: source.field(),
            memory: destination.field(),
        });
    }

    #[inline]
    fn subtract(&mut self, subtracted: RegisterCopy) {
        let RegisterCopy {
            destination,
            source,
        } = subtracted;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: source.extended(),
            index: Extended::Low,
            base: destination.extended(),
        });
        self.code.push(Primary::SubtractFromMemory.byte());
        self.operands(ModRm {
            mode: Mode::Direct,
            register: source.field(),
            memory: destination.field(),
        });
    }

    #[inline]
    fn clear(&mut self, register: Register) {
        self.prefix(Rex {
            size: OperandSize::Doubleword,
            register: register.extended(),
            index: Extended::Low,
            base: register.extended(),
        });
        self.code.push(Primary::ExclusiveOrIntoMemory.byte());
        self.operands(ModRm {
            mode: Mode::Direct,
            register: register.field(),
            memory: register.field(),
        });
    }

    #[inline]
    fn place(&mut self, placed: RegisterImmediate) {
        let RegisterImmediate { destination, value } = placed;
        self.prefix(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: destination.extended(),
        });
        self.code
            .push(Primary::LoadImmediateIntoRegister.folded(Folded {
                register: destination,
            }));
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    #[inline]
    fn store_guest_register(&mut self, stored: GuestRegisterStore) {
        let GuestRegisterStore {
            destination,
            source,
        } = stored;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: source.extended(),
            index: Extended::Low,
            base: register_file().extended(),
        });
        self.code.push(Primary::Store.byte());
        self.operands(ModRm {
            mode: Mode::DisplacementDoubleword,
            register: source.field(),
            memory: register_file().field(),
        });
        self.code.extend_from_slice(
            &(i32::from(destination.number())
                * i32::from(crate::consts::WORD_BYTES))
            .to_le_bytes(),
        );
    }

    #[inline]
    fn address_symbol(&mut self, addressed: SymbolAddress) {
        let SymbolAddress {
            destination,
            target,
        } = addressed;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: destination.extended(),
            index: Extended::Low,
            base: Extended::Low,
        });
        self.code.push(Primary::LoadAddress.byte());
        self.operands(ModRm {
            mode: Mode::Indirect,
            register: destination.field(),
            memory: instruction_relative(),
        });
        self.relocations.push(NativeStubRelocation {
            offset: self.offset(),
            target,
        });
        self.code.extend_from_slice(&i32::default().to_le_bytes());
    }

    #[inline]
    fn compare_registers(&mut self, compared: RegisterCopy) {
        let RegisterCopy {
            destination,
            source,
        } = compared;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: source.extended(),
            index: Extended::Low,
            base: destination.extended(),
        });
        self.code.push(Primary::CompareWithMemory.byte());
        self.operands(ModRm {
            mode: Mode::Direct,
            register: source.field(),
            memory: destination.field(),
        });
    }

    #[inline]
    fn halve(&mut self, register: Register) {
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register.extended(),
        });
        self.code.push(0xd1);
        self.operands(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::ShiftRightLogical.field(),
            memory: register.field(),
        });
    }

    #[inline]
    fn add(&mut self, added: RegisterCopy) {
        let RegisterCopy {
            destination,
            source,
        } = added;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: source.extended(),
            index: Extended::Low,
            base: destination.extended(),
        });
        self.code.push(Primary::AddIntoMemory.byte());
        self.operands(ModRm {
            mode: Mode::Direct,
            register: source.field(),
            memory: destination.field(),
        });
    }

    #[inline]
    fn double(&mut self, doubled: RegisterCopy) {
        let RegisterCopy {
            destination,
            source,
        } = doubled;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: destination.extended(),
            index: source.extended(),
            base: source.extended(),
        });
        self.code.push(Primary::LoadAddress.byte());
        self.operands(ModRm {
            mode: Mode::Indirect,
            register: destination.field(),
            memory: scaled_index_follows(),
        });
        self.index(Sib {
            scale: Scale::Byte,
            index: source.field(),
            base: source.field(),
        });
    }

    #[inline]
    fn load_index_entry(&mut self, loaded: IndexedEntryLoad) {
        let IndexedEntryLoad {
            base,
            destination,
            displacement,
            index,
        } = loaded;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: destination.extended(),
            index: index.extended(),
            base: base.extended(),
        });
        self.code.push(Primary::Load.byte());
        self.operands(ModRm {
            mode: Mode::DisplacementByte,
            register: destination.field(),
            memory: scaled_index_follows(),
        });
        self.index(Sib {
            scale: Scale::Quadword,
            index: index.field(),
            base: base.field(),
        });
        self.code.push(displacement.to_unsigned());
    }

    #[inline]
    fn step_past(&mut self, stepped: RegisterCopy) {
        let RegisterCopy {
            destination,
            source,
        } = stepped;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: destination.extended(),
            index: Extended::Low,
            base: source.extended(),
        });
        self.code.push(Primary::LoadAddress.byte());
        self.operands(ModRm {
            mode: Mode::DisplacementByte,
            register: destination.field(),
            memory: source.field(),
        });
        self.code.push(1);
    }

    #[inline]
    fn enter_register(&mut self, register: Register) {
        self.prefix(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register.extended(),
        });
        self.code.push(Primary::Transfer.byte());
        self.operands(ModRm {
            mode: Mode::Direct,
            register: TransferExtension::JumpNear.field(),
            memory: register.field(),
        });
    }

    #[inline]
    fn jump(&mut self) -> u64 {
        self.code.push(Primary::JumpRelative.byte());
        let field_offset = self.offset();
        self.code.extend_from_slice(&i32::default().to_le_bytes());
        field_offset
    }

    #[inline]
    fn jump_when(&mut self, condition: Condition) -> u64 {
        self.code.push(super::escape());
        self.code.push(
            Escaped::JumpOnCondition.conditioned(Conditioned { condition }),
        );
        let field_offset = self.offset();
        self.code.extend_from_slice(&i32::default().to_le_bytes());
        field_offset
    }

    #[inline]
    fn land(&mut self, field_offset: u64) -> Result<()> {
        self.land_at(TransferLanding {
            field_offset,
            target_offset: self.offset(),
        })
    }

    #[inline]
    fn land_at(&mut self, landed: TransferLanding) -> Result<()> {
        let TransferLanding {
            field_offset,
            target_offset,
        } = landed;
        let width = mem::size_of::<i32>();
        let field = usize::try_from(field_offset).map_err(|_| {
            error!(InvalidData, "a native transfer field is outside its stub")
        })?;
        let after = field_offset
            .checked_add(u64::from_usize(width))
            .and_then(|offset| i64::try_from(offset).ok())
            .ok_or_else(|| {
                error!(InvalidData, "a native transfer ends outside its stub")
            })?;
        let target = i64::try_from(target_offset).map_err(|_| {
            error!(InvalidData, "a native transfer target is outside its stub")
        })?;
        let distance = target
            .checked_sub(after)
            .and_then(|distance| i32::try_from(distance).ok())
            .ok_or_else(|| {
                error!(
                    Unsupported,
                    "a native transfer reaches beyond its field"
                )
            })?;
        let slot = field
            .checked_add(width)
            .and_then(|end| self.code.get_mut(field..end))
            .ok_or_else(|| {
                error!(
                    InvalidData,
                    "a native transfer field is outside its stub"
                )
            })?;
        slot.copy_from_slice(&distance.to_le_bytes());
        Ok(())
    }

    #[inline]
    fn answer(&mut self) {
        self.code.push(Primary::Return.byte());
    }

    #[inline]
    fn finish(self) -> NativeStub {
        NativeStub {
            code: self.code,
            relocations: self.relocations,
        }
    }
}

#[cfg(target_arch = "x86_64")]
impl StubEmission {
    #[inline]
    fn push(&mut self, register: Register) {
        self.prefix(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register.extended(),
        });
        self.code
            .push(Primary::PushRegister.folded(Folded { register }));
    }

    #[inline]
    fn pop(&mut self, register: Register) {
        self.prefix(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register.extended(),
        });
        self.code
            .push(Primary::PopRegister.folded(Folded { register }));
    }

    /// Sets the flags from `register` against itself: zero flag on a zero
    /// word.
    #[inline]
    fn flag_zero(&mut self, register: Register) {
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: register.extended(),
            index: Extended::Low,
            base: register.extended(),
        });
        self.code.push(Primary::FlagAndRegisterAgainstMemory.byte());
        self.operands(ModRm {
            mode: Mode::Direct,
            register: register.field(),
            memory: register.field(),
        });
    }

    fn place_word(&mut self, destination: Register, value: u64) {
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: destination.extended(),
        });
        self.code
            .push(Primary::LoadImmediateIntoRegister.folded(Folded {
                register: destination,
            }));
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    #[inline]
    fn load_guest_register(&mut self, loaded: GuestRegisterLoad) {
        let GuestRegisterLoad {
            destination,
            source,
        } = loaded;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: destination.extended(),
            index: Extended::Low,
            base: register_file().extended(),
        });
        self.code.push(Primary::Load.byte());
        self.operands(ModRm {
            mode: Mode::DisplacementDoubleword,
            register: destination.field(),
            memory: register_file().field(),
        });
        self.code.extend_from_slice(
            &(i32::from(source.number())
                * i32::from(crate::consts::WORD_BYTES))
            .to_le_bytes(),
        );
    }

    #[inline]
    fn load_field(&mut self, loaded: RegisterFieldLoad) {
        let RegisterFieldLoad {
            base,
            destination,
            displacement,
            size,
        } = loaded;
        self.prefix(Rex {
            size,
            register: destination.extended(),
            index: Extended::Low,
            base: base.extended(),
        });
        self.code.push(Primary::Load.byte());
        self.operands(ModRm {
            mode: Mode::DisplacementByte,
            register: destination.field(),
            memory: base.field(),
        });
        self.code.push(displacement.to_unsigned());
    }

    #[inline]
    fn store_field(&mut self, stored: RegisterFieldStore) {
        let RegisterFieldStore {
            base,
            displacement,
            source,
        } = stored;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: source.extended(),
            index: Extended::Low,
            base: base.extended(),
        });
        self.code.push(Primary::Store.byte());
        self.operands(ModRm {
            mode: Mode::DisplacementByte,
            register: source.field(),
            memory: base.field(),
        });
        self.code.push(displacement.to_unsigned());
    }

    #[inline]
    fn resolve(&mut self, resolved: ResolvedAddress) {
        let ResolvedAddress {
            base,
            destination,
            offset,
        } = resolved;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: destination.extended(),
            index: offset.extended(),
            base: base.extended(),
        });
        self.code.push(Primary::LoadAddress.byte());
        self.operands(ModRm {
            mode: Mode::Indirect,
            register: destination.field(),
            memory: scaled_index_follows(),
        });
        self.index(Sib {
            scale: Scale::Byte,
            index: offset.field(),
            base: base.field(),
        });
    }

    #[inline]
    fn compare(&mut self, compared: RegisterComparison) {
        let RegisterComparison { register, value } = compared;
        self.prefix(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register.extended(),
        });
        self.code
            .push(Primary::ArithmeticByImmediateDoubleword.byte());
        self.operands(ModRm {
            mode: Mode::Direct,
            register: ArithmeticExtension::Compare.field(),
            memory: register.field(),
        });
        self.code.extend_from_slice(&value.to_le_bytes());
    }

    #[inline]
    fn set_if_unequal(&mut self, register: Register) {
        self.prefix(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register.extended(),
        });
        self.code.push(super::escape());
        self.code
            .push(Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::NotEqual,
            }));
        self.operands(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: register.field(),
        });
    }

    #[inline]
    fn copy_if_unequal(&mut self, copied: RegisterCopy) {
        let RegisterCopy {
            destination,
            source,
        } = copied;
        self.prefix(Rex {
            size: OperandSize::Doubleword,
            register: destination.extended(),
            index: Extended::Low,
            base: source.extended(),
        });
        self.code.push(super::escape());
        self.code
            .push(Escaped::MoveOnCondition.conditioned(Conditioned {
                condition: Condition::NotEqual,
            }));
        self.operands(ModRm {
            mode: Mode::Direct,
            register: destination.field(),
            memory: source.field(),
        });
    }

    #[inline]
    fn carry_if_unequal(&mut self, copied: RegisterCopy) {
        let RegisterCopy {
            destination,
            source,
        } = copied;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: destination.extended(),
            index: Extended::Low,
            base: source.extended(),
        });
        self.code.push(super::escape());
        self.code
            .push(Escaped::MoveOnCondition.conditioned(Conditioned {
                condition: Condition::NotEqual,
            }));
        self.operands(ModRm {
            mode: Mode::Direct,
            register: destination.field(),
            memory: source.field(),
        });
    }

    #[inline]
    fn resolve_thread_local(&mut self, target: NativeStubTarget) {
        self.code.extend_from_slice(&[0x66, 0x48, 0x8d, 0x3d]);
        self.relocations.push(NativeStubRelocation {
            offset: self.offset(),
            target,
        });
        self.code.extend_from_slice(&i32::default().to_le_bytes());
        self.code.extend_from_slice(&[0x66, 0x66, 0x48, 0xe8]);
        self.relocations.push(NativeStubRelocation {
            offset: self.offset(),
            target: NativeStubTarget::ThreadLocalResolver,
        });
        self.code.extend_from_slice(&i32::default().to_le_bytes());
    }

    #[inline]
    fn store_file_slot(&mut self, stored: FileSlotStore) -> Result<()> {
        let FileSlotStore { slot, source } = stored;
        let displacement = usize::try_from(slot)
            .ok()
            .and_then(|slot| slot.checked_mul(word_bytes()))
            .and_then(|bytes| i32::try_from(bytes).ok())
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "guest register-file slot {slot} is outside a native displacement"
                )
            })?;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: source.extended(),
            index: Extended::Low,
            base: register_file().extended(),
        });
        self.code.push(Primary::Store.byte());
        self.operands(ModRm {
            mode: Mode::DisplacementDoubleword,
            register: source.field(),
            memory: register_file().field(),
        });
        self.code.extend_from_slice(&displacement.to_le_bytes());
        Ok(())
    }

    #[inline]
    fn read_through(&mut self, loaded: RegisterCopy) {
        let RegisterCopy {
            destination,
            source,
        } = loaded;
        self.prefix(Rex {
            size: OperandSize::Quadword,
            register: destination.extended(),
            index: Extended::Low,
            base: source.extended(),
        });
        self.code.push(Primary::Load.byte());
        self.operands(ModRm {
            mode: Mode::DisplacementByte,
            register: destination.field(),
            memory: source.field(),
        });
        self.code.push(i8::default().to_unsigned());
    }

    #[inline]
    fn enter_record(&mut self, record: u32) {
        self.code.push(Primary::CallRelative.byte());
        self.relocations.push(NativeStubRelocation {
            offset: self.offset(),
            target: NativeStubTarget::Record(record),
        });
        self.code.extend_from_slice(&i32::default().to_le_bytes());
    }

    /// Continues in `record` on this stub's own frame: the body answers the
    /// caller the stub was entered by.
    #[inline]
    fn continue_in_record(&mut self, record: u32) {
        self.code.push(Primary::JumpRelative.byte());
        self.relocations.push(NativeStubRelocation {
            offset: self.offset(),
            target: NativeStubTarget::Record(record),
        });
        self.code.extend_from_slice(&i32::default().to_le_bytes());
    }
}

impl Emission<'_> {
    /// Emits the native binary-search dispatcher for indirect guest calls.
    #[inline]
    pub fn emit_indirect_stub(
        &self,
        command: NativeIndirectStub,
    ) -> Result<NativeStub> {
        let NativeIndirectStub { indexed_records } = command;
        let index = Register::R10;
        let high = Register::Rcx;
        let low = Register::R8;
        let probe = Register::R9;
        let value = Register::Rdx;
        let mut stub = StubEmission::default();
        stub.address_symbol(SymbolAddress {
            destination: index,
            target: NativeStubTarget::IndirectIndex,
        });
        stub.place(RegisterImmediate {
            destination: high,
            value: indexed_records,
        });
        stub.clear(low);
        let search = stub.offset();
        stub.compare_registers(RegisterCopy {
            destination: low,
            source: high,
        });
        let missing = stub.jump_when(Condition::NotBelow);
        stub.copy(RegisterCopy {
            destination: probe,
            source: high,
        });
        stub.subtract(RegisterCopy {
            destination: probe,
            source: low,
        });
        stub.halve(probe);
        stub.add(RegisterCopy {
            destination: probe,
            source: low,
        });
        stub.double(RegisterCopy {
            destination: value,
            source: probe,
        });
        stub.load_index_entry(IndexedEntryLoad {
            base: index,
            destination: scratch(),
            displacement: 0,
            index: value,
        });
        stub.compare_registers(RegisterCopy {
            destination: scratch(),
            source: address_scratch(),
        });
        let found = stub.jump_when(Condition::Equal);
        let higher = stub.jump_when(Condition::Below);
        stub.copy(RegisterCopy {
            destination: high,
            source: probe,
        });
        let narrowed = stub.jump();
        stub.land_at(TransferLanding {
            field_offset: narrowed,
            target_offset: search,
        })?;
        stub.land(higher)?;
        stub.step_past(RegisterCopy {
            destination: low,
            source: probe,
        });
        let widened = stub.jump();
        stub.land_at(TransferLanding {
            field_offset: widened,
            target_offset: search,
        })?;
        stub.land(found)?;
        stub.load_index_entry(IndexedEntryLoad {
            base: index,
            destination: scratch(),
            displacement: i8::try_from(word_bytes()).map_err(|_| {
                error!(
                    Unsupported,
                    "a native word exceeds an index displacement"
                )
            })?,
            index: value,
        });
        stub.enter_register(scratch());
        stub.land(missing)?;
        stub.place(RegisterImmediate {
            destination: scratch(),
            value: u32::default(),
        });
        stub.store_guest_register(GuestRegisterStore {
            destination: GuestRegister::R0,
            source: scratch(),
        });
        stub.place(RegisterImmediate {
            destination: scratch(),
            value: self.options.status_trapped,
        });
        stub.answer();
        Ok(stub.finish())
    }
}

#[cfg(target_arch = "x86_64")]
impl Emission<'_> {
    /// Keep the guest bases across a host C call and return its native
    /// status; a declined call continues in the callee body.
    pub fn emit_offload_stub(
        &self,
        command: crate::native::NativeOffloadStub,
    ) -> Result<NativeStub> {
        let mut stub = StubEmission::default();
        stub.push(register_file());
        stub.push(linear_memory());
        stub.push(Register::R11);
        for (destination, value) in
            [(Register::Rdx, command.context), (scratch(), command.entry)]
        {
            stub.place_word(destination, value);
        }
        // The indirect call consumes the function address in RAX.
        stub.code.extend_from_slice(&[0xff, 0xd0]);
        stub.pop(Register::R11);
        stub.pop(linear_memory());
        stub.pop(register_file());
        // The declined status leaves the guest register file and stack as
        // the call site handed them over, so the body runs as a direct call.
        stub.compare(RegisterComparison {
            register: scratch(),
            value: crate::library::OFFLOAD_DECLINED.low_half(),
        });
        let answered = stub.jump_when(Condition::NotEqual);
        stub.continue_in_record(command.record);
        stub.land(answered)?;
        stub.answer();
        Ok(stub.finish())
    }

    /// Emits the native body to which every unavailable record is bound.
    #[inline]
    pub fn emit_trap_stub(
        &self,
        command: NativeTrapStub,
    ) -> Result<NativeStub> {
        let NativeTrapStub {} = command;
        let mut stub = StubEmission::default();
        stub.place(RegisterImmediate {
            destination: scratch(),
            value: u32::default(),
        });
        stub.store_guest_register(GuestRegisterStore {
            destination: GuestRegister::R0,
            source: scratch(),
        });
        stub.place(RegisterImmediate {
            destination: scratch(),
            value: self.options.status_trapped,
        });
        stub.answer();
        Ok(stub.finish())
    }

    /// Emits the native reader returning one work's manifest address.
    #[inline]
    pub fn emit_manifest_pointer_stub(
        &self,
        command: NativeManifestPointerStub,
    ) -> Result<NativeStub> {
        let NativeManifestPointerStub {} = command;
        let mut stub = StubEmission::default();
        stub.address_symbol(SymbolAddress {
            destination: scratch(),
            target: NativeStubTarget::Manifest,
        });
        stub.answer();
        Ok(stub.finish())
    }

    /// Emits the native reader returning one work's manifest length.
    #[inline]
    pub fn emit_manifest_length_stub(
        &self,
        command: NativeManifestLengthStub,
    ) -> Result<NativeStub> {
        let NativeManifestLengthStub { byte_length } = command;
        let mut stub = StubEmission::default();
        stub.place(RegisterImmediate {
            destination: scratch(),
            value: byte_length,
        });
        stub.answer();
        Ok(stub.finish())
    }

    /// Enters the image's heap records through their ordinary integer ABI.
    pub fn emit_record_stub(
        &self,
        command: crate::native::NativeRecordStub,
    ) -> Result<NativeStub> {
        let crate::native::NativeRecordStub {
            record,
            stack_pointer,
        } = command;
        let saved_argument = Register::Rbx;
        let saved_scratch = Register::R13;
        let mut stub = StubEmission::default();
        stub.push(saved_argument);
        stub.push(saved_scratch);
        stub.push(guest_frame());
        stub.copy(RegisterCopy {
            destination: saved_argument,
            source: register_file(),
        });
        stub.resolve_thread_local(NativeStubTarget::LinearMemoryBase);
        stub.copy(RegisterCopy {
            destination: saved_scratch,
            source: scratch(),
        });
        stub.resolve_thread_local(NativeStubTarget::IntegerRegisterFile);
        stub.copy(RegisterCopy {
            destination: register_file(),
            source: scratch(),
        });
        stub.read_through(RegisterCopy {
            destination: linear_memory(),
            source: saved_scratch,
        });
        stub.address_symbol(SymbolAddress {
            destination: scratch(),
            target: NativeStubTarget::IndirectDispatcher,
        });
        stub.store_file_slot(FileSlotStore {
            slot: self.options.indirect_dispatch_slot,
            source: scratch(),
        })?;
        stub.place_word(scratch(), stack_pointer);
        stub.store_guest_register(GuestRegisterStore {
            destination: GuestRegister::R30,
            source: scratch(),
        });
        for (displacement, destination) in [
            (0, GuestRegister::R0),
            (8, GuestRegister::R1),
            (16, GuestRegister::R2),
        ] {
            stub.load_field(RegisterFieldLoad {
                base: saved_argument,
                destination: scratch(),
                displacement,
                size: OperandSize::Quadword,
            });
            stub.store_guest_register(GuestRegisterStore {
                destination,
                source: scratch(),
            });
        }
        stub.enter_record(record);
        stub.load_guest_register(GuestRegisterLoad {
            destination: saved_scratch,
            source: GuestRegister::R0,
        });
        stub.store_field(RegisterFieldStore {
            base: saved_argument,
            displacement: 0,
            source: saved_scratch,
        });
        stub.pop(guest_frame());
        stub.pop(saved_scratch);
        stub.pop(saved_argument);
        stub.answer();
        Ok(stub.finish())
    }

    /// Emits one native guest-work lifecycle entry point.
    #[inline]
    pub fn emit_entry_stub(
        &self,
        command: NativeEntryStub,
    ) -> Result<NativeStub> {
        let NativeEntryStub {
            heap_record,
            pointer_width,
            record,
            role,
            stack_pointer,
        } = command;
        if pointer_width == PointerWidth::Bits32
            && stack_pointer > u64::from(u32::MAX)
        {
            return Err(error!(
                InvalidData,
                "the guest stack pointer exceeds its address width"
            ));
        }
        let layout_bytes = u32::try_from(
            ::polytime_core::consts::guest_layout_bytes(pointer_width),
        )
        .map_err(|_| {
            error!(
                InvalidData,
                "the guest layout block exceeds its address width"
            )
        })?;
        let layout_alignment = u32::try_from(
            ::polytime_core::consts::guest_layout_align(pointer_width),
        )
        .map_err(|_| {
            error!(
                InvalidData,
                "the guest layout alignment exceeds its address width"
            )
        })?;
        let guest_field_bytes =
            ::polytime_core::consts::guest_layout_field_bytes(pointer_width);
        let field_size = match pointer_width {
            PointerWidth::Bits32 => OperandSize::Doubleword,
            PointerWidth::Bits64 => OperandSize::Quadword,
        };
        let saved_argument = Register::Rbx;
        let saved_scratch = Register::R13;
        let first_scratch = Register::Rcx;
        let second_scratch = Register::Rdx;
        let mut stub = StubEmission::default();
        stub.push(saved_argument);
        stub.push(saved_scratch);
        stub.push(guest_frame());
        stub.copy(RegisterCopy {
            destination: saved_argument,
            source: register_file(),
        });
        stub.resolve_thread_local(NativeStubTarget::LinearMemoryBase);
        stub.copy(RegisterCopy {
            destination: saved_scratch,
            source: scratch(),
        });
        stub.resolve_thread_local(NativeStubTarget::IntegerRegisterFile);
        stub.copy(RegisterCopy {
            destination: register_file(),
            source: scratch(),
        });
        stub.read_through(RegisterCopy {
            destination: linear_memory(),
            source: saved_scratch,
        });
        stub.address_symbol(SymbolAddress {
            destination: scratch(),
            target: NativeStubTarget::IndirectDispatcher,
        });
        stub.store_file_slot(FileSlotStore {
            slot: self.options.indirect_dispatch_slot,
            source: scratch(),
        })?;
        stub.place_word(scratch(), stack_pointer);
        stub.store_guest_register(GuestRegisterStore {
            destination: GuestRegister::R30,
            source: scratch(),
        });
        match role {
            Role::Alloc => {
                stub.place(RegisterImmediate {
                    destination: scratch(),
                    value: layout_bytes,
                });
                stub.store_guest_register(GuestRegisterStore {
                    destination: GuestRegister::R0,
                    source: scratch(),
                });
                stub.place(RegisterImmediate {
                    destination: scratch(),
                    value: layout_alignment,
                });
                stub.store_guest_register(GuestRegisterStore {
                    destination: GuestRegister::R1,
                    source: scratch(),
                });
                stub.enter_record(heap_record);
                stub.load_guest_register(GuestRegisterLoad {
                    destination: saved_scratch,
                    source: GuestRegister::R0,
                });
                stub.enter_record(record);
                stub.load_guest_register(GuestRegisterLoad {
                    destination: scratch(),
                    source: GuestRegister::R0,
                });
                stub.resolve(ResolvedAddress {
                    base: linear_memory(),
                    destination: first_scratch,
                    offset: saved_scratch,
                });
                for field in 0..::polytime_core::consts::GUEST_LAYOUT_FIELDS {
                    let read = field
                        .checked_mul(guest_field_bytes)
                        .and_then(|bytes| i8::try_from(bytes).ok())
                        .ok_or_else(|| {
                            error!(
                                InvalidData,
                                "a guest layout field is unreachable"
                            )
                        })?;
                    let written = field
                        .checked_mul(mem::size_of::<usize>())
                        .and_then(|bytes| i8::try_from(bytes).ok())
                        .ok_or_else(|| {
                            error!(
                                InvalidData,
                                "a host layout field is unreachable"
                            )
                        })?;
                    stub.load_field(RegisterFieldLoad {
                        base: first_scratch,
                        destination: second_scratch,
                        displacement: read,
                        size: field_size,
                    });
                    stub.store_field(RegisterFieldStore {
                        base: saved_argument,
                        displacement: written,
                        source: second_scratch,
                    });
                }
                stub.flag_zero(scratch());
                stub.resolve(ResolvedAddress {
                    base: linear_memory(),
                    destination: first_scratch,
                    offset: scratch(),
                });
                stub.carry_if_unequal(RegisterCopy {
                    destination: scratch(),
                    source: first_scratch,
                });
            }
            Role::Start | Role::Poll => {
                stub.subtract(RegisterCopy {
                    destination: saved_argument,
                    source: linear_memory(),
                });
                stub.store_guest_register(GuestRegisterStore {
                    destination: GuestRegister::R0,
                    source: saved_argument,
                });
                stub.enter_record(record);
                stub.copy(RegisterCopy {
                    destination: first_scratch,
                    source: scratch(),
                });
                stub.load_guest_register(GuestRegisterLoad {
                    destination: second_scratch,
                    source: GuestRegister::R0,
                });
                stub.clear(scratch());
                stub.flag_zero(second_scratch);
                stub.set_if_unequal(scratch());
                stub.compare(RegisterComparison {
                    register: first_scratch,
                    value: self.options.status_returned,
                });
                stub.place(RegisterImmediate {
                    destination: first_scratch,
                    value: 2,
                });
                stub.copy_if_unequal(RegisterCopy {
                    destination: scratch(),
                    source: first_scratch,
                });
            }
            Role::Drop | Role::Dealloc => {
                stub.subtract(RegisterCopy {
                    destination: saved_argument,
                    source: linear_memory(),
                });
                stub.store_guest_register(GuestRegisterStore {
                    destination: GuestRegister::R0,
                    source: saved_argument,
                });
                stub.enter_record(record);
            }
        }
        stub.pop(guest_frame());
        stub.pop(saved_scratch);
        stub.pop(saved_argument);
        stub.answer();
        Ok(stub.finish())
    }
}
