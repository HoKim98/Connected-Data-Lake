//! RV64GC native entry stubs.

use ::alloc::vec::Vec;
#[cfg(target_arch = "riscv64")]
use ::core::mem;
#[cfg(target_arch = "riscv64")]
use ::polyasm_format::{
    register::Register as GuestRegister, syscall::PointerWidth, work::Role,
};
use ::wasm_direct_core::{
    error::error, primitive::SplitPrimitive, result::Result,
};

use super::emitter::Emission;
use super::{Register, word_bytes};
#[cfg(target_arch = "riscv64")]
use crate::native::{
    NativeEntryStub, NativeManifestLengthStub, NativeManifestPointerStub,
    NativeTrapStub,
};
use crate::native::{
    NativeIndirectStub, NativeStub, NativeStubRelocation, NativeStubTarget,
};

#[derive(Clone, Copy)]
struct IntegerImmediate {
    destination: Register,
    source: Register,
    immediate: i32,
}

#[cfg(target_arch = "riscv64")]
#[derive(Clone, Copy)]
struct IntegerRegisters {
    destination: Register,
    lhs: Register,
    rhs: Register,
}

#[cfg(target_arch = "riscv64")]
#[derive(Clone, Copy)]
struct EncodedInteger {
    registers: IntegerRegisters,
    funct3: u32,
    funct7: u32,
}

#[derive(Clone, Copy)]
struct IntegerLoad {
    destination: Register,
    base: Register,
    offset: i32,
}

#[derive(Clone, Copy)]
struct EncodedLoad {
    loaded: IntegerLoad,
    funct3: u32,
}

#[derive(Clone, Copy)]
struct IntegerStore {
    source: Register,
    base: Register,
    offset: i32,
}

#[derive(Clone, Copy)]
struct ShiftImmediate {
    destination: Register,
    source: Register,
    amount: u32,
}

#[derive(Clone, Copy)]
struct StubImmediate {
    destination: Register,
    value: u64,
}

#[derive(Clone, Copy)]
struct StubBranch {
    condition: StubCondition,
    lhs: Register,
    rhs: Register,
    displacement: i32,
}

#[cfg(target_arch = "riscv64")]
#[derive(Clone, Copy)]
struct StubPendingBranch {
    condition: StubCondition,
    lhs: Register,
    rhs: Register,
}

#[derive(Clone, Copy)]
struct StubJumpRegister {
    destination: Register,
    base: Register,
}

#[derive(Clone, Copy)]
struct StubAddress {
    destination: Register,
    target: NativeStubTarget,
}

#[cfg(target_arch = "riscv64")]
#[derive(Clone, Copy)]
struct StubTransfer {
    patch: usize,
}

#[derive(Clone, Copy)]
enum StubCondition {
    #[cfg(target_arch = "riscv64")]
    Equal,
    NotEqual,
}

impl StubCondition {
    #[inline]
    const fn bits(self) -> u32 {
        match self {
            #[cfg(target_arch = "riscv64")]
            Self::Equal => 0,
            Self::NotEqual => 1,
        }
    }
}

#[derive(Default)]
struct StubEmission {
    code: Vec<u8>,
    relocations: Vec<NativeStubRelocation>,
}

impl StubEmission {
    #[inline]
    fn offset(&self) -> Result<u64> {
        u64::try_from(self.code.len())
            .map_err(|_| error!(InvalidData, "an RV64 stub is too wide"))
    }

    #[inline]
    fn word(&mut self, instruction: u32) {
        self.code.extend_from_slice(&instruction.to_le_bytes());
    }

    #[inline]
    fn addi(&mut self, added: IntegerImmediate) -> Result<()> {
        let IntegerImmediate {
            destination,
            source,
            immediate,
        } = added;
        if !(-2048..=2047).contains(&immediate) {
            return Err(error!(
                Unsupported,
                "an RV64 stub I-immediate is outside twelve bits"
            ));
        }
        self.word(
            ((immediate.cast_unsigned() & 0x0fff) << 20)
                | (source.bits() << 15)
                | (destination.bits() << 7)
                | 0x13,
        );
        Ok(())
    }

    #[inline]
    fn slli(&mut self, shifted: ShiftImmediate) -> Result<()> {
        let ShiftImmediate {
            destination,
            source,
            amount,
        } = shifted;
        if amount >= u64::BITS {
            return Err(error!(
                Unsupported,
                "an RV64 stub shift exceeds its register"
            ));
        }
        self.word(
            (amount << 20)
                | (source.bits() << 15)
                | (1 << 12)
                | (destination.bits() << 7)
                | 0x13,
        );
        Ok(())
    }

    #[inline]
    fn ori(&mut self, immediate: IntegerImmediate) -> Result<()> {
        let IntegerImmediate {
            destination,
            source,
            immediate,
        } = immediate;
        if !(0..=0x7ff).contains(&immediate) {
            return Err(error!(
                Unsupported,
                "an RV64 stub OR immediate is outside eleven positive bits"
            ));
        }
        self.word(
            (immediate.cast_unsigned() << 20)
                | (source.bits() << 15)
                | (6 << 12)
                | (destination.bits() << 7)
                | 0x13,
        );
        Ok(())
    }

    #[inline]
    fn immediate(&mut self, placed: StubImmediate) -> Result<()> {
        let StubImmediate { destination, value } = placed;
        self.addi(IntegerImmediate {
            destination,
            source: Register::Zero,
            immediate: ((value >> 60) & 0x0f).low_half().cast_signed(),
        })?;
        for shift in (0..=56_u32).rev().step_by(4) {
            self.slli(ShiftImmediate {
                destination,
                source: destination,
                amount: 4,
            })?;
            self.ori(IntegerImmediate {
                destination,
                source: destination,
                immediate: ((value >> shift) & 0x0f).low_half().cast_signed(),
            })?;
        }
        Ok(())
    }

    #[inline]
    fn address(&mut self, addressed: StubAddress) -> Result<()> {
        let StubAddress {
            destination,
            target,
        } = addressed;
        let offset = self.offset()?;
        self.word((destination.bits() << 7) | 0x17);
        self.addi(IntegerImmediate {
            destination,
            source: destination,
            immediate: 0,
        })?;
        self.relocations
            .push(NativeStubRelocation { offset, target });
        Ok(())
    }

    #[inline]
    fn load(&mut self, encoded: EncodedLoad) -> Result<()> {
        let EncodedLoad { loaded, funct3 } = encoded;
        let IntegerLoad {
            destination,
            base,
            offset,
        } = loaded;
        if !(-2048..=2047).contains(&offset) {
            return Err(error!(
                Unsupported,
                "an RV64 stub load offset is outside twelve bits"
            ));
        }
        self.word(
            ((offset.cast_unsigned() & 0x0fff) << 20)
                | (base.bits() << 15)
                | (funct3 << 12)
                | (destination.bits() << 7)
                | 0x03,
        );
        Ok(())
    }

    #[inline]
    fn load_doubleword(&mut self, loaded: IntegerLoad) -> Result<()> {
        self.load(EncodedLoad { loaded, funct3: 3 })
    }

    #[inline]
    fn store_doubleword(&mut self, stored: IntegerStore) -> Result<()> {
        let IntegerStore {
            source,
            base,
            offset,
        } = stored;
        if !(-2048..=2047).contains(&offset) {
            return Err(error!(
                Unsupported,
                "an RV64 stub store offset is outside twelve bits"
            ));
        }
        let immediate = offset.cast_unsigned() & 0x0fff;
        self.word(
            ((immediate >> 5) << 25)
                | (source.bits() << 20)
                | (base.bits() << 15)
                | (3 << 12)
                | ((immediate & 0x1f) << 7)
                | 0x23,
        );
        Ok(())
    }

    #[inline]
    fn branch(&mut self, branch: StubBranch) -> Result<()> {
        let StubBranch {
            condition,
            lhs,
            rhs,
            displacement,
        } = branch;
        if displacement & 1 != 0 {
            return Err(error!(
                InvalidData,
                "an RV64 stub branch is unaligned"
            ));
        }
        if !(-4096..=4094).contains(&displacement) {
            return Err(error!(
                Unsupported,
                "an RV64 stub conditional target is out of range"
            ));
        }
        let immediate = displacement.cast_unsigned();
        self.word(
            (((immediate >> 12) & 1) << 31)
                | (((immediate >> 5) & 0x3f) << 25)
                | (rhs.bits() << 20)
                | (lhs.bits() << 15)
                | (condition.bits() << 12)
                | (((immediate >> 1) & 0x0f) << 8)
                | (((immediate >> 11) & 1) << 7)
                | 0x63,
        );
        Ok(())
    }

    #[inline]
    fn jump_register(&mut self, jumped: StubJumpRegister) {
        let StubJumpRegister { destination, base } = jumped;
        self.word((base.bits() << 15) | (destination.bits() << 7) | 0x67);
    }

    #[inline]
    fn returns(&mut self) {
        self.jump_register(StubJumpRegister {
            destination: Register::Zero,
            base: Register::Ra,
        });
    }

    #[inline]
    fn finish(self) -> NativeStub {
        NativeStub {
            code: self.code,
            relocations: self.relocations,
        }
    }
}

#[cfg(target_arch = "riscv64")]
impl StubEmission {
    #[inline]
    fn integer(&mut self, encoded: EncodedInteger) {
        let EncodedInteger {
            registers,
            funct3,
            funct7,
        } = encoded;
        let IntegerRegisters {
            destination,
            lhs,
            rhs,
        } = registers;
        self.word(
            (funct7 << 25)
                | (rhs.bits() << 20)
                | (lhs.bits() << 15)
                | (funct3 << 12)
                | (destination.bits() << 7)
                | 0x33,
        );
    }

    #[inline]
    fn add(&mut self, registers: IntegerRegisters) {
        self.integer(EncodedInteger {
            registers,
            funct3: 0,
            funct7: 0,
        });
    }

    #[inline]
    fn sub(&mut self, registers: IntegerRegisters) {
        self.integer(EncodedInteger {
            registers,
            funct3: 0,
            funct7: 0x20,
        });
    }

    #[inline]
    fn sltu(&mut self, registers: IntegerRegisters) {
        self.integer(EncodedInteger {
            registers,
            funct3: 3,
            funct7: 0,
        });
    }

    #[inline]
    fn local_call(&mut self, target: NativeStubTarget) -> Result<()> {
        let offset = self.offset()?;
        self.word((Register::Ra.bits() << 7) | 0x6f);
        self.relocations
            .push(NativeStubRelocation { offset, target });
        Ok(())
    }

    #[inline]
    fn external_call(&mut self, target: NativeStubTarget) -> Result<()> {
        let offset = self.offset()?;
        self.word((Register::Ra.bits() << 7) | 0x17);
        self.word(
            (Register::Ra.bits() << 15) | (Register::Ra.bits() << 7) | 0x67,
        );
        self.relocations
            .push(NativeStubRelocation { offset, target });
        Ok(())
    }

    #[inline]
    fn resolve_thread_local(&mut self, addressed: StubAddress) -> Result<()> {
        let StubAddress {
            destination,
            target,
        } = addressed;
        self.address(StubAddress {
            destination: Register::A0,
            target,
        })?;
        self.external_call(NativeStubTarget::ThreadLocalResolver)?;
        self.addi(IntegerImmediate {
            destination,
            source: Register::A0,
            immediate: 0,
        })
    }

    #[inline]
    fn load_word_unsigned(&mut self, loaded: IntegerLoad) -> Result<()> {
        self.load(EncodedLoad { loaded, funct3: 6 })
    }

    #[inline]
    fn pending_branch(&mut self, branch: StubPendingBranch) -> StubTransfer {
        let StubPendingBranch {
            condition,
            lhs,
            rhs,
        } = branch;
        let patch = self.code.len();
        self.word(
            (rhs.bits() << 20)
                | (lhs.bits() << 15)
                | (condition.bits() << 12)
                | 0x63,
        );
        StubTransfer { patch }
    }

    #[inline]
    fn pending_jump(&mut self) -> StubTransfer {
        let patch = self.code.len();
        self.word(0x6f);
        StubTransfer { patch }
    }

    #[inline]
    fn land(&mut self, transfer: StubTransfer) -> Result<()> {
        let landing = self.code.len();
        let end = transfer
            .patch
            .checked_add(mem::size_of::<u32>())
            .ok_or_else(|| error!(InvalidData, "an RV64 stub branch wraps"))?;
        let Some(bytes) = self.code.get_mut(transfer.patch..end) else {
            return Err(error!(
                InvalidData,
                "an RV64 stub branch lies outside its code"
            ));
        };
        let instruction =
            u32::from_le_bytes(bytes.try_into().map_err(|_| {
                error!(InvalidData, "an RV64 stub branch is torn")
            })?);
        let from = i64::try_from(transfer.patch).map_err(|_| {
            error!(Unsupported, "an RV64 stub branch is too wide")
        })?;
        let to = i64::try_from(landing).map_err(|_| {
            error!(Unsupported, "an RV64 stub landing is too wide")
        })?;
        let displacement = to
            .checked_sub(from)
            .ok_or_else(|| error!(Unsupported, "an RV64 stub branch wraps"))?;
        if displacement & 1 != 0 {
            return Err(error!(
                InvalidData,
                "an RV64 stub landing is unaligned"
            ));
        }
        let patched = match instruction & 0x7f {
            0x63 => {
                if !(-4096..=4094).contains(&displacement) {
                    return Err(error!(
                        Unsupported,
                        "an RV64 stub conditional target is out of range"
                    ));
                }
                let immediate = displacement as u32;
                (instruction & 0x01ff_f07f)
                    | (((immediate >> 12) & 1) << 31)
                    | (((immediate >> 5) & 0x3f) << 25)
                    | (((immediate >> 1) & 0x0f) << 8)
                    | (((immediate >> 11) & 1) << 7)
            }
            0x6f => {
                if !(-(1_i64 << 20)..=(1_i64 << 20) - 2).contains(&displacement)
                {
                    return Err(error!(
                        Unsupported,
                        "an RV64 stub jump target is out of range"
                    ));
                }
                let immediate = displacement as u32;
                (instruction & 0x0000_0fff)
                    | (((immediate >> 20) & 1) << 31)
                    | (((immediate >> 1) & 0x03ff) << 21)
                    | (((immediate >> 11) & 1) << 20)
                    | (((immediate >> 12) & 0x00ff) << 12)
            }
            _ => {
                return Err(error!(
                    InvalidData,
                    "an RV64 stub transfer is neither branch nor JAL"
                ));
            }
        };
        bytes.copy_from_slice(&patched.to_le_bytes());
        Ok(())
    }
}

impl Emission<'_> {
    /// Emits the computed-record dispatcher entry.
    #[inline]
    pub fn emit_indirect_stub(
        &self,
        command: NativeIndirectStub,
    ) -> Result<NativeStub> {
        let mut stub = StubEmission::default();
        stub.address(StubAddress {
            destination: Register::T1,
            target: NativeStubTarget::IndirectIndex,
        })?;
        for _ in 0..command.indexed_records {
            stub.load_doubleword(IntegerLoad {
                destination: Register::T2,
                base: Register::T1,
                offset: 0,
            })?;
            stub.branch(StubBranch {
                condition: StubCondition::NotEqual,
                lhs: Register::A0,
                rhs: Register::T2,
                displacement: 12,
            })?;
            stub.load_doubleword(IntegerLoad {
                destination: Register::T3,
                base: Register::T1,
                offset: i32::try_from(word_bytes()).map_err(|_| {
                    error!(InvalidData, "an RV64 word is too wide")
                })?,
            })?;
            stub.jump_register(StubJumpRegister {
                destination: Register::Zero,
                base: Register::T3,
            });
            stub.addi(IntegerImmediate {
                destination: Register::T1,
                source: Register::T1,
                immediate: i32::try_from(word_bytes() * 2).map_err(|_| {
                    error!(InvalidData, "an RV64 index entry is too wide")
                })?,
            })?;
        }
        stub.addi(IntegerImmediate {
            destination: Register::T0,
            source: Register::Zero,
            immediate: 0,
        })?;
        stub.store_doubleword(IntegerStore {
            source: Register::T0,
            base: Register::S1,
            offset: 0,
        })?;
        stub.immediate(StubImmediate {
            destination: Register::A0,
            value: u64::from(self.options.status_trapped),
        })?;
        stub.returns();
        Ok(stub.finish())
    }
}

#[cfg(target_arch = "riscv64")]
impl Emission<'_> {
    /// Emits the body used for a record that stops.
    #[inline]
    pub fn emit_trap_stub(
        &self,
        _command: NativeTrapStub,
    ) -> Result<NativeStub> {
        let mut stub = StubEmission::default();
        stub.addi(IntegerImmediate {
            destination: Register::T0,
            source: Register::Zero,
            immediate: 0,
        })?;
        stub.store_doubleword(IntegerStore {
            source: Register::T0,
            base: Register::S1,
            offset: 0,
        })?;
        stub.immediate(StubImmediate {
            destination: Register::A0,
            value: u64::from(self.options.status_trapped),
        })?;
        stub.returns();
        Ok(stub.finish())
    }

    /// Emits a manifest-address reader.
    #[inline]
    pub fn emit_manifest_pointer_stub(
        &self,
        _command: NativeManifestPointerStub,
    ) -> Result<NativeStub> {
        let mut stub = StubEmission::default();
        stub.address(StubAddress {
            destination: Register::A0,
            target: NativeStubTarget::Manifest,
        })?;
        stub.returns();
        Ok(stub.finish())
    }

    /// Emits a manifest-length reader.
    #[inline]
    pub fn emit_manifest_length_stub(
        &self,
        command: NativeManifestLengthStub,
    ) -> Result<NativeStub> {
        let mut stub = StubEmission::default();
        stub.immediate(StubImmediate {
            destination: Register::A0,
            value: u64::from(command.byte_length),
        })?;
        stub.returns();
        Ok(stub.finish())
    }

    /// Emits one externally visible lifecycle entry.
    #[inline]
    /// Enters the image's heap records through their ordinary integer ABI.
    pub fn emit_record_stub(
        &self,
        command: crate::native::NativeRecordStub,
    ) -> Result<NativeStub> {
        let crate::native::NativeRecordStub {
            record,
            stack_pointer,
        } = command;
        let word = i32::try_from(word_bytes())
            .map_err(|_| error!(InvalidData, "an RV64 word is too wide"))?;
        let mut stub = StubEmission::default();

        stub.addi(IntegerImmediate {
            destination: Register::Sp,
            source: Register::Sp,
            immediate: -64,
        })?;
        for (source, offset) in [
            (Register::Ra, 56),
            (Register::S0, 48),
            (Register::S1, 40),
            (Register::S2, 32),
            (Register::S3, 24),
            (Register::S4, 16),
        ] {
            stub.store_doubleword(IntegerStore {
                source,
                base: Register::Sp,
                offset,
            })?;
        }
        stub.addi(IntegerImmediate {
            destination: Register::S3,
            source: Register::A0,
            immediate: 0,
        })?;

        stub.resolve_thread_local(StubAddress {
            destination: Register::S2,
            target: NativeStubTarget::LinearMemoryBase,
        })?;
        stub.load_doubleword(IntegerLoad {
            destination: Register::S2,
            base: Register::S2,
            offset: 0,
        })?;
        stub.resolve_thread_local(StubAddress {
            destination: Register::S1,
            target: NativeStubTarget::IntegerRegisterFile,
        })?;
        stub.address(StubAddress {
            destination: Register::T0,
            target: NativeStubTarget::IndirectDispatcher,
        })?;
        let dispatch_offset =
            u64::from(self.options.indirect_dispatch_slot)
                .checked_mul(u64::try_from(word_bytes()).map_err(|_| {
                    error!(InvalidData, "an RV64 word is too wide")
                })?)
                .ok_or_else(|| {
                    error!(InvalidData, "the indirect dispatch slot wraps")
                })?;
        stub.immediate(StubImmediate {
            destination: Register::T1,
            value: dispatch_offset,
        })?;
        stub.add(IntegerRegisters {
            destination: Register::T1,
            lhs: Register::S1,
            rhs: Register::T1,
        });
        stub.store_doubleword(IntegerStore {
            source: Register::T0,
            base: Register::T1,
            offset: 0,
        })?;
        stub.immediate(StubImmediate {
            destination: Register::T0,
            value: stack_pointer,
        })?;
        stub.store_doubleword(IntegerStore {
            source: Register::T0,
            base: Register::S1,
            offset: i32::from(GuestRegister::R30.number()) * word,
        })?;

        for index in 0..3_i32 {
            stub.load_doubleword(IntegerLoad {
                destination: Register::T0,
                base: Register::S3,
                offset: index * word,
            })?;
            stub.store_doubleword(IntegerStore {
                source: Register::T0,
                base: Register::S1,
                offset: index * word,
            })?;
        }
        stub.local_call(NativeStubTarget::Record(record))?;
        stub.load_doubleword(IntegerLoad {
            destination: Register::T0,
            base: Register::S1,
            offset: 0,
        })?;
        stub.store_doubleword(IntegerStore {
            source: Register::T0,
            base: Register::S3,
            offset: 0,
        })?;
        for (destination, offset) in [
            (Register::S4, 16),
            (Register::S3, 24),
            (Register::S2, 32),
            (Register::S1, 40),
            (Register::S0, 48),
            (Register::Ra, 56),
        ] {
            stub.load_doubleword(IntegerLoad {
                destination,
                base: Register::Sp,
                offset,
            })?;
        }
        stub.addi(IntegerImmediate {
            destination: Register::Sp,
            source: Register::Sp,
            immediate: 64,
        })?;
        stub.returns();
        Ok(stub.finish())
    }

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
        let stack_pointer = match pointer_width {
            PointerWidth::Bits32 => {
                u64::from(u32::try_from(stack_pointer).map_err(|_| {
                    error!(
                        InvalidData,
                        "the guest stack pointer exceeds its address width"
                    )
                })?)
            }
            PointerWidth::Bits64 => stack_pointer,
        };
        let layout_bytes = u64::try_from(
            ::polytime_core::consts::guest_layout_bytes(pointer_width),
        )
        .map_err(|_| error!(InvalidData, "the guest layout is too wide"))?;
        let layout_alignment = u64::try_from(
            ::polytime_core::consts::guest_layout_align(pointer_width),
        )
        .map_err(|_| {
            error!(InvalidData, "the guest layout alignment is too wide")
        })?;
        let guest_field_bytes =
            ::polytime_core::consts::guest_layout_field_bytes(pointer_width);
        let word = i32::try_from(word_bytes())
            .map_err(|_| error!(InvalidData, "an RV64 word is too wide"))?;
        let mut stub = StubEmission::default();

        stub.addi(IntegerImmediate {
            destination: Register::Sp,
            source: Register::Sp,
            immediate: -64,
        })?;
        for (source, offset) in [
            (Register::Ra, 56),
            (Register::S0, 48),
            (Register::S1, 40),
            (Register::S2, 32),
            (Register::S3, 24),
            (Register::S4, 16),
        ] {
            stub.store_doubleword(IntegerStore {
                source,
                base: Register::Sp,
                offset,
            })?;
        }
        stub.addi(IntegerImmediate {
            destination: Register::S3,
            source: Register::A0,
            immediate: 0,
        })?;

        stub.resolve_thread_local(StubAddress {
            destination: Register::S2,
            target: NativeStubTarget::LinearMemoryBase,
        })?;
        stub.load_doubleword(IntegerLoad {
            destination: Register::S2,
            base: Register::S2,
            offset: 0,
        })?;
        stub.resolve_thread_local(StubAddress {
            destination: Register::S1,
            target: NativeStubTarget::IntegerRegisterFile,
        })?;
        stub.address(StubAddress {
            destination: Register::T0,
            target: NativeStubTarget::IndirectDispatcher,
        })?;
        let dispatch_offset =
            u64::from(self.options.indirect_dispatch_slot)
                .checked_mul(u64::try_from(word_bytes()).map_err(|_| {
                    error!(InvalidData, "an RV64 word is too wide")
                })?)
                .ok_or_else(|| {
                    error!(InvalidData, "the indirect dispatch slot wraps")
                })?;
        stub.immediate(StubImmediate {
            destination: Register::T1,
            value: dispatch_offset,
        })?;
        stub.add(IntegerRegisters {
            destination: Register::T1,
            lhs: Register::S1,
            rhs: Register::T1,
        });
        stub.store_doubleword(IntegerStore {
            source: Register::T0,
            base: Register::T1,
            offset: 0,
        })?;
        stub.immediate(StubImmediate {
            destination: Register::T0,
            value: stack_pointer,
        })?;
        stub.store_doubleword(IntegerStore {
            source: Register::T0,
            base: Register::S1,
            offset: i32::from(GuestRegister::R30.number()) * word,
        })?;

        match role {
            Role::Alloc => {
                stub.immediate(StubImmediate {
                    destination: Register::T0,
                    value: layout_bytes,
                })?;
                stub.store_doubleword(IntegerStore {
                    source: Register::T0,
                    base: Register::S1,
                    offset: i32::from(GuestRegister::R0.number()) * word,
                })?;
                stub.immediate(StubImmediate {
                    destination: Register::T0,
                    value: layout_alignment,
                })?;
                stub.store_doubleword(IntegerStore {
                    source: Register::T0,
                    base: Register::S1,
                    offset: i32::from(GuestRegister::R1.number()) * word,
                })?;
                stub.local_call(NativeStubTarget::Record(heap_record))?;
                stub.load_doubleword(IntegerLoad {
                    destination: Register::S4,
                    base: Register::S1,
                    offset: i32::from(GuestRegister::R0.number()) * word,
                })?;
                stub.local_call(NativeStubTarget::Record(record))?;
                stub.load_doubleword(IntegerLoad {
                    destination: Register::T0,
                    base: Register::S1,
                    offset: i32::from(GuestRegister::R0.number()) * word,
                })?;
                stub.add(IntegerRegisters {
                    destination: Register::T1,
                    lhs: Register::S2,
                    rhs: Register::S4,
                });
                for field in 0..::polytime_core::consts::GUEST_LAYOUT_FIELDS {
                    let guest = field
                        .checked_mul(guest_field_bytes)
                        .ok_or_else(|| {
                            error!(InvalidData, "a guest layout field wraps")
                        })?;
                    let host =
                        field.checked_mul(mem::size_of::<usize>()).ok_or_else(
                            || error!(InvalidData, "a host layout field wraps"),
                        )?;
                    let loaded = IntegerLoad {
                        destination: Register::T2,
                        base: Register::T1,
                        offset: i32::try_from(guest).map_err(|_| {
                            error!(
                                InvalidData,
                                "a guest layout field is unreachable"
                            )
                        })?,
                    };
                    match pointer_width {
                        PointerWidth::Bits32 => {
                            stub.load_word_unsigned(loaded)?;
                        }
                        PointerWidth::Bits64 => {
                            stub.load_doubleword(loaded)?;
                        }
                    }
                    stub.store_doubleword(IntegerStore {
                        source: Register::T2,
                        base: Register::S3,
                        offset: i32::try_from(host).map_err(|_| {
                            error!(
                                InvalidData,
                                "a host layout field is unreachable"
                            )
                        })?,
                    })?;
                }
                stub.addi(IntegerImmediate {
                    destination: Register::A0,
                    source: Register::Zero,
                    immediate: 0,
                })?;
                let empty = stub.pending_branch(StubPendingBranch {
                    condition: StubCondition::Equal,
                    lhs: Register::T0,
                    rhs: Register::Zero,
                });
                stub.add(IntegerRegisters {
                    destination: Register::A0,
                    lhs: Register::S2,
                    rhs: Register::T0,
                });
                stub.land(empty)?;
            }
            Role::Start | Role::Poll => {
                stub.sub(IntegerRegisters {
                    destination: Register::T0,
                    lhs: Register::S3,
                    rhs: Register::S2,
                });
                stub.store_doubleword(IntegerStore {
                    source: Register::T0,
                    base: Register::S1,
                    offset: i32::from(GuestRegister::R0.number()) * word,
                })?;
                stub.local_call(NativeStubTarget::Record(record))?;
                stub.load_doubleword(IntegerLoad {
                    destination: Register::T0,
                    base: Register::S1,
                    offset: i32::from(GuestRegister::R0.number()) * word,
                })?;
                stub.sltu(IntegerRegisters {
                    destination: Register::A1,
                    lhs: Register::Zero,
                    rhs: Register::T0,
                });
                stub.immediate(StubImmediate {
                    destination: Register::T1,
                    value: u64::from(self.options.status_returned),
                })?;
                let abnormal = stub.pending_branch(StubPendingBranch {
                    condition: StubCondition::NotEqual,
                    lhs: Register::A0,
                    rhs: Register::T1,
                });
                stub.addi(IntegerImmediate {
                    destination: Register::A0,
                    source: Register::A1,
                    immediate: 0,
                })?;
                let done = stub.pending_jump();
                stub.land(abnormal)?;
                stub.addi(IntegerImmediate {
                    destination: Register::A0,
                    source: Register::Zero,
                    immediate: 2,
                })?;
                stub.land(done)?;
            }
            Role::Drop | Role::Dealloc => {
                stub.sub(IntegerRegisters {
                    destination: Register::T0,
                    lhs: Register::S3,
                    rhs: Register::S2,
                });
                stub.store_doubleword(IntegerStore {
                    source: Register::T0,
                    base: Register::S1,
                    offset: i32::from(GuestRegister::R0.number()) * word,
                })?;
                stub.local_call(NativeStubTarget::Record(record))?;
            }
        }

        for (destination, offset) in [
            (Register::S4, 16),
            (Register::S3, 24),
            (Register::S2, 32),
            (Register::S1, 40),
            (Register::S0, 48),
            (Register::Ra, 56),
        ] {
            stub.load_doubleword(IntegerLoad {
                destination,
                base: Register::Sp,
                offset,
            })?;
        }
        stub.addi(IntegerImmediate {
            destination: Register::Sp,
            source: Register::Sp,
            immediate: 64,
        })?;
        stub.returns();
        Ok(stub.finish())
    }
}
