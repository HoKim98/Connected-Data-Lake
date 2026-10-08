//! AArch64 native entry stubs.

use ::alloc::vec::Vec;
use ::core::mem;
#[cfg(target_arch = "aarch64")]
use ::polyasm_format::{
    register::Register as GuestRegister, syscall::PointerWidth, work::Role,
};
use ::wasm_direct_core::{
    error::error,
    primitive::{SplitPrimitive, U64Primitive},
    result::Result,
};

use super::emitter::Emission;
use super::{Immediate, Register};
#[cfg(target_arch = "aarch64")]
use crate::native::{
    NativeEntryStub, NativeManifestLengthStub, NativeManifestPointerStub,
    NativeTrapStub,
};
use crate::native::{
    NativeIndirectStub, NativeStub, NativeStubRelocation, NativeStubTarget,
};

#[derive(Default)]
struct StubEmission {
    code: Vec<u8>,
    relocations: Vec<NativeStubRelocation>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StubLanding {
    patch: u64,
    landing: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StubAddress {
    destination: Register,
    target: NativeStubTarget,
}

impl StubEmission {
    #[inline]
    fn offset(&self) -> u64 {
        self.code.len().to_u64()
    }

    #[inline]
    fn word(&mut self, word: u32) {
        self.code.extend_from_slice(&word.to_le_bytes());
    }

    #[inline]
    fn immediate(&mut self, placed: Immediate) {
        let Immediate { destination, value } = placed;
        self.word(
            0xd280_0000
                | ((value & 0xffff).low_half() << 5)
                | destination.bits(),
        );
        for shift in 1..4_u32 {
            self.word(
                0xf280_0000
                    | (shift << 21)
                    | (((value >> (shift * 16)) & 0xffff).low_half() << 5)
                    | destination.bits(),
            );
        }
    }

    #[inline]
    fn jump(&mut self) -> u64 {
        let patch = self.offset();
        self.word(0x1400_0000);
        patch
    }

    #[inline]
    fn conditional(&mut self, condition: super::Condition) -> u64 {
        let patch = self.offset();
        self.word(0x5400_0000 | condition.bits());
        patch
    }

    #[inline]
    fn land(&mut self, patch: u64) -> Result<()> {
        self.land_at(StubLanding {
            patch,
            landing: self.offset(),
        })
    }

    #[inline]
    fn land_at(&mut self, landed: StubLanding) -> Result<()> {
        let StubLanding { patch, landing } = landed;
        let patch = usize::try_from(patch)
            .map_err(|_| error!(InvalidData, "a stub branch is too wide"))?;
        let end = patch
            .checked_add(mem::size_of::<u32>())
            .ok_or_else(|| error!(InvalidData, "a stub branch wraps"))?;
        let Some(bytes) = self.code.get_mut(patch..end) else {
            return Err(error!(
                InvalidData,
                "a stub branch is outside its code"
            ));
        };
        let original = u32::from_le_bytes(
            bytes
                .try_into()
                .map_err(|_| error!(InvalidData, "a stub branch is torn"))?,
        );
        let distance = i64::try_from(landing)
            .ok()
            .and_then(|to| i64::try_from(patch).ok().map(|from| to - from))
            .ok_or_else(|| error!(Unsupported, "a stub branch is too far"))?;
        if distance & 3 != 0 {
            return Err(error!(InvalidData, "a stub branch is unaligned"));
        }
        let words = distance / 4;
        let conditional = original & 0xff00_0010 == 0x5400_0000;
        let (mask, shifted, lower, upper) = if conditional {
            (0x00ff_ffe0, true, -(1_i64 << 18), (1_i64 << 18) - 1)
        } else {
            (0x03ff_ffff, false, -(1_i64 << 25), (1_i64 << 25) - 1)
        };
        if !(lower..=upper).contains(&words) {
            return Err(error!(Unsupported, "a stub branch is out of range"));
        }
        let field = words.cast_unsigned().low_half()
            & if shifted { 0x7ffff } else { mask };
        let patched =
            (original & !mask) | if shifted { field << 5 } else { field };
        bytes.copy_from_slice(&patched.to_le_bytes());
        Ok(())
    }

    #[inline]
    fn address(&mut self, addressed: StubAddress) {
        let StubAddress {
            destination,
            target,
        } = addressed;
        let page = self.offset();
        self.word(0x9000_0000 | destination.bits());
        self.relocations.push(NativeStubRelocation {
            offset: page,
            target,
        });
        let low = self.offset();
        self.word(0x9100_0000 | (destination.bits() << 5) | destination.bits());
        self.relocations.push(NativeStubRelocation {
            offset: low,
            target,
        });
    }

    #[inline]
    fn returns(&mut self) {
        self.word(0xd65f_03c0);
    }

    #[inline]
    fn finish(self) -> NativeStub {
        NativeStub {
            code: self.code,
            relocations: self.relocations,
        }
    }
}

#[cfg(target_arch = "aarch64")]
impl StubEmission {
    #[inline]
    fn call(&mut self, target: NativeStubTarget) {
        let offset = self.offset();
        self.word(0x9400_0000);
        self.relocations
            .push(NativeStubRelocation { offset, target });
    }

    #[inline]
    fn resolve_thread_local(&mut self, addressed: StubAddress) {
        let StubAddress {
            destination,
            target,
        } = addressed;
        let page = self.offset();
        self.word(0x9000_0000 | Register::X0.bits());
        self.relocations.push(NativeStubRelocation {
            offset: page,
            target,
        });
        let low = self.offset();
        self.word(
            0x9100_0000 | (Register::X0.bits() << 5) | Register::X0.bits(),
        );
        self.relocations.push(NativeStubRelocation {
            offset: low,
            target,
        });
        self.call(NativeStubTarget::ThreadLocalResolver);
        self.word(0xd503_201f);
        self.word(
            0xaa00_03e0 | (Register::X0.bits() << 16) | destination.bits(),
        );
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
            destination: Register::X9,
            target: NativeStubTarget::IndirectIndex,
        });
        stub.immediate(Immediate {
            destination: Register::X10,
            value: u64::from(command.indexed_records),
        });
        stub.immediate(Immediate {
            destination: Register::X11,
            value: 0,
        });
        let search = stub.offset();
        stub.word(0xeb0a_017f);
        let missing = stub.conditional(super::Condition::CarrySet);
        stub.word(0xcb0b_014c);
        stub.word(0xd341_fd8c);
        stub.word(0x8b0b_018c);
        stub.word(0xd37c_ed8d);
        stub.word(0x8b0d_012d);
        stub.word(0xf940_01ae);
        stub.word(0xeb00_01df);
        let found = stub.conditional(super::Condition::Equal);
        let lower = stub.conditional(super::Condition::CarryClear);
        stub.word(0xaa0c_03ea);
        let repeat_lower = stub.jump();
        stub.land(lower)?;
        stub.word(0x9100_058b);
        let repeat_upper = stub.jump();
        stub.land(found)?;
        stub.word(0xf940_05b0);
        stub.word(0xd61f_0200);
        stub.land(missing)?;
        stub.word(0xf900_027f);
        stub.immediate(Immediate {
            destination: Register::X0,
            value: u64::from(self.options.status_trapped),
        });
        stub.returns();
        let end = stub.offset();
        stub.land_at(StubLanding {
            patch: repeat_lower,
            landing: search,
        })?;
        stub.land_at(StubLanding {
            patch: repeat_upper,
            landing: search,
        })?;
        debug_assert_eq!(end, stub.offset());
        Ok(stub.finish())
    }
}

#[cfg(target_arch = "aarch64")]
impl Emission<'_> {
    /// Emits the body used for a record that stops.
    #[inline]
    pub fn emit_trap_stub(
        &self,
        _command: NativeTrapStub,
    ) -> Result<NativeStub> {
        let mut stub = StubEmission::default();
        stub.immediate(Immediate {
            destination: Register::X9,
            value: 0,
        });
        stub.word(
            0xf900_0000
                | (u32::from(GuestRegister::R0.number()) << 10)
                | (Register::X19.bits() << 5)
                | Register::X9.bits(),
        );
        stub.immediate(Immediate {
            destination: Register::X0,
            value: u64::from(self.options.status_trapped),
        });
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
            destination: Register::X0,
            target: NativeStubTarget::Manifest,
        });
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
        stub.immediate(Immediate {
            destination: Register::X0,
            value: u64::from(command.byte_length),
        });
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
        let mut stub = StubEmission::default();
        stub.word(0xa9bd_53f3);
        stub.word(0xa901_5bf5);
        stub.word(0xf900_13fe);
        stub.word(0xaa00_03f6);
        stub.resolve_thread_local(StubAddress {
            destination: Register::X20,
            target: NativeStubTarget::LinearMemoryBase,
        });
        stub.word(0xf940_0294);
        stub.resolve_thread_local(StubAddress {
            destination: Register::X19,
            target: NativeStubTarget::IntegerRegisterFile,
        });
        stub.address(StubAddress {
            destination: Register::X9,
            target: NativeStubTarget::IndirectDispatcher,
        });
        stub.immediate(Immediate {
            destination: Register::X10,
            value: u64::from(self.options.indirect_dispatch_slot) << 3,
        });
        stub.word(
            0x8b00_0000
                | (Register::X10.bits() << 16)
                | (Register::X19.bits() << 5)
                | Register::X10.bits(),
        );
        stub.word(
            0xf900_0000 | (Register::X10.bits() << 5) | Register::X9.bits(),
        );
        stub.immediate(Immediate {
            destination: Register::X9,
            value: stack_pointer,
        });
        stub.word(
            0xf900_0000
                | (u32::from(GuestRegister::R30.number()) << 10)
                | (Register::X19.bits() << 5)
                | Register::X9.bits(),
        );
        for index in 0..3_u32 {
            stub.word(
                0xf940_0000
                    | (index << 10)
                    | (Register::X22.bits() << 5)
                    | Register::X9.bits(),
            );
            stub.word(
                0xf900_0000
                    | (index << 10)
                    | (Register::X19.bits() << 5)
                    | Register::X9.bits(),
            );
        }
        stub.call(NativeStubTarget::Record(record));
        stub.word(
            0xf940_0000 | (Register::X19.bits() << 5) | Register::X9.bits(),
        );
        stub.word(
            0xf900_0000 | (Register::X22.bits() << 5) | Register::X9.bits(),
        );
        stub.word(0xf940_13fe);
        stub.word(0xa941_5bf5);
        stub.word(0xa8c3_53f3);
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
        let mut stub = StubEmission::default();
        stub.word(0xa9bd_53f3);
        stub.word(0xa901_5bf5);
        stub.word(0xf900_13fe);
        stub.word(0xaa00_03f6);
        stub.resolve_thread_local(StubAddress {
            destination: Register::X20,
            target: NativeStubTarget::LinearMemoryBase,
        });
        stub.word(0xf940_0294);
        stub.resolve_thread_local(StubAddress {
            destination: Register::X19,
            target: NativeStubTarget::IntegerRegisterFile,
        });
        stub.address(StubAddress {
            destination: Register::X9,
            target: NativeStubTarget::IndirectDispatcher,
        });
        stub.immediate(Immediate {
            destination: Register::X10,
            value: u64::from(self.options.indirect_dispatch_slot) << 3,
        });
        stub.word(
            0x8b00_0000
                | (Register::X10.bits() << 16)
                | (Register::X19.bits() << 5)
                | Register::X10.bits(),
        );
        stub.word(
            0xf900_0000 | (Register::X10.bits() << 5) | Register::X9.bits(),
        );
        stub.immediate(Immediate {
            destination: Register::X9,
            value: stack_pointer,
        });
        stub.word(
            0xf900_0000
                | (u32::from(GuestRegister::R30.number()) << 10)
                | (Register::X19.bits() << 5)
                | Register::X9.bits(),
        );
        match role {
            Role::Alloc => {
                stub.immediate(Immediate {
                    destination: Register::X9,
                    value: layout_bytes,
                });
                stub.word(
                    0xf900_0000
                        | (u32::from(GuestRegister::R0.number()) << 10)
                        | (Register::X19.bits() << 5)
                        | Register::X9.bits(),
                );
                stub.immediate(Immediate {
                    destination: Register::X9,
                    value: layout_alignment,
                });
                stub.word(
                    0xf900_0000
                        | (u32::from(GuestRegister::R1.number()) << 10)
                        | (Register::X19.bits() << 5)
                        | Register::X9.bits(),
                );
                stub.call(NativeStubTarget::Record(heap_record));
                stub.word(
                    0xf940_0000
                        | (u32::from(GuestRegister::R0.number()) << 10)
                        | (Register::X19.bits() << 5)
                        | Register::X21.bits(),
                );
                stub.call(NativeStubTarget::Record(record));
                stub.word(
                    0xf940_0000
                        | (u32::from(GuestRegister::R0.number()) << 10)
                        | (Register::X19.bits() << 5)
                        | Register::X9.bits(),
                );
                stub.word(0x8b15_028a);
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
                    match pointer_width {
                        PointerWidth::Bits32 => {
                            let field =
                                u32::try_from(guest / mem::size_of::<u32>())
                                    .map_err(|_| {
                                        error!(
                                            InvalidData,
                                            "a guest layout field is too wide"
                                        )
                                    })?;
                            stub.word(
                                0xb940_0000
                                    | (field << 10)
                                    | (Register::X10.bits() << 5)
                                    | Register::X11.bits(),
                            );
                        }
                        PointerWidth::Bits64 => {
                            let field =
                                u32::try_from(guest / mem::size_of::<u64>())
                                    .map_err(|_| {
                                        error!(
                                            InvalidData,
                                            "a guest layout field is too wide"
                                        )
                                    })?;
                            stub.word(
                                0xf940_0000
                                    | (field << 10)
                                    | (Register::X10.bits() << 5)
                                    | Register::X11.bits(),
                            );
                        }
                    }
                    let host_field = u32::try_from(
                        host / mem::size_of::<u64>(),
                    )
                    .map_err(|_| {
                        error!(InvalidData, "a host layout field is too wide")
                    })?;
                    stub.word(
                        0xf900_0000
                            | (host_field << 10)
                            | (Register::X22.bits() << 5)
                            | Register::X11.bits(),
                    );
                }
                stub.word(0xeb1f_013f);
                stub.word(0x8b09_028a);
                stub.word(0x9a9f_1140);
            }
            Role::Start | Role::Poll => {
                stub.word(0xcb14_02c9);
                stub.word(
                    0xf900_0000
                        | (u32::from(GuestRegister::R0.number()) << 10)
                        | (Register::X19.bits() << 5)
                        | Register::X9.bits(),
                );
                stub.call(NativeStubTarget::Record(record));
                stub.word(
                    0xf940_0000
                        | (u32::from(GuestRegister::R0.number()) << 10)
                        | (Register::X19.bits() << 5)
                        | Register::X9.bits(),
                );
                stub.word(0xeb1f_013f);
                stub.word(0x1a9f_07ea);
                stub.immediate(Immediate {
                    destination: Register::X11,
                    value: u64::from(self.options.status_returned),
                });
                stub.word(0x6b0b_001f);
                stub.immediate(Immediate {
                    destination: Register::X11,
                    value: 2,
                });
                stub.word(0x9a8b_014a);
                stub.word(0xaa0a_03e0);
            }
            Role::Drop | Role::Dealloc => {
                stub.word(0xcb14_02c9);
                stub.word(
                    0xf900_0000
                        | (u32::from(GuestRegister::R0.number()) << 10)
                        | (Register::X19.bits() << 5)
                        | Register::X9.bits(),
                );
                stub.call(NativeStubTarget::Record(record));
            }
        }
        stub.word(0xf940_13fe);
        stub.word(0xa941_5bf5);
        stub.word(0xa8c3_53f3);
        stub.returns();
        Ok(stub.finish())
    }
}
