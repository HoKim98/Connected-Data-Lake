//! The AArch64 host emitter.

use ::polyasm_format::{
    executable::Opcode, fault::fault, ir::Program, operands::carried, saved,
    syscall::Id,
};
use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::{Calling, Environment},
    machine::{
        Bounding, Called, Emitter, Finishing, Labeled, Machine, Selecting,
        Trapped,
    },
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive, SplitPrimitive, U64Primitive},
};

use super::{
    Assembler, Condition, GuestLoad, GuestStore, Immediate, VectorRegister,
    Width, register_file, scratch, second_scratch, vector_bytes, word_bytes,
};
use crate::{
    native::{
        Entered, NativeMachineInput, NativeMachineOutput, NativeStubAbi,
        Pending,
    },
    options::NativeMachineOptions,
    record::{Resolved, Waiting},
};

/// Which file one elementary operand or answer word sits in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Seat {
    /// An integer guest register.
    Integer(::polyasm_format::register::Register),
    /// A floating guest register.
    Float(::polyasm_format::register::Register),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Opened {
    record: u32,
    code: usize,
}

/// One AArch64 native emission.
#[derive(Debug)]
pub struct Emission<'lent> {
    /// The status a body answers when it ran to its end.
    pub status_returned: u32,

    /// The status a body answers when it reached a trap.
    pub status_trapped: u32,

    /// The status a resident offload entry answers when the call stays with
    /// its source body.
    #[cfg_attr(
        not(target_arch = "aarch64"),
        expect(
            dead_code,
            reason = "callers read it where this machine is the host's own"
        )
    )]
    pub status_declined: u64,

    pub(super) private: crate::private::Layout,
    pub(super) freestanding: bool,
    /// Byte count from which a freestanding MemoryCopy first enters the
    /// target's bulk-copy routine ([`crate::raw::Aarch64BulkCopy`]).
    pub(super) bulk_copy: Option<u64>,
    /// Operator rows a freestanding image answers through target routines,
    /// one bit per [`::polyasm_format::operator::ROWS`] index
    /// ([`crate::raw::Aarch64Operator`]).
    pub(super) operators: u32,
    pub(crate) assembler: Assembler<'lent>,
    pub(crate) options: NativeMachineOptions,
    pub(crate) data_placements:
        &'lent [::polytime_core::portable::link::DataPlacement],
    function_placements: &'lent [(u32, u32)],
    capabilities: Capabilities,
    linear: &'lent mut [u8],
    file: &'lent mut [u64],
    opened: Option<Opened>,
    record: Option<usize>,
    landings: &'lent mut [Option<usize>],
    transfers: &'lent mut [Option<Waiting>],
    pub(crate) pending: &'lent mut [Option<Pending>],
    stub_abi: NativeStubAbi,
    pc: Option<u32>,
}

impl<'lent> Emission<'lent> {
    /// Binds symbolic data ordinals to the guest image's actual placements.
    #[inline]
    pub(crate) fn bind_data(
        &mut self,
        binding: crate::NativeDataBindings<'lent>,
    ) {
        self.data_placements = binding.placements;
    }

    /// Keeps function values in the PolyASM PC address space for a
    /// freestanding dispatcher whose table stores target text offsets.
    pub(crate) fn bind_functions(&mut self, placements: &'lent [(u32, u32)]) {
        self.function_placements = placements;
    }

    /// Continues past a call whose callee answered `status_returned` in W0
    /// and hands every other status on to this record's caller: one `cbz`
    /// when the returned status is zero, a compare and `b.eq` otherwise.
    fn continue_when_returned(&mut self) -> Result<()> {
        let returned = if self.status_returned == 0 {
            self.assembler.pending_zero(super::Register::X0)?
        } else {
            self.assembler.immediate(Immediate {
                destination: super::Register::X9,
                value: u64::from(self.status_returned),
            })?;
            self.assembler.word(0x6b09_001f)?; // cmp w0, w9
            self.assembler.pending_conditional(Condition::Equal)?
        };
        self.assembler.returns()?;
        let continuation = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: returned,
            landing: continuation,
        })
    }

    fn return_fault(&mut self, reason: u32) -> Result<()> {
        if self.freestanding {
            self.assembler.immediate(Immediate {
                destination: scratch(),
                value: u64::from(reason),
            })?;
            self.assembler.store_guest(GuestStore {
                destination: ::polyasm_format::register::Register::R0,
                source: scratch(),
                width: Width::Doubleword,
            })?;
            self.assembler.trap(self.status_trapped)
        } else {
            self.assembler.fault(reason)
        }
    }

    /// Creates one AArch64 native machine from named borrowed storage.
    #[inline]
    pub(crate) fn create(creating: NativeMachineInput<'lent>) -> Result<Self> {
        let NativeMachineInput {
            code,
            data_placements,
            function_placements,
            capabilities,
            landings,
            linear_memory,
            pending_relocations,
            register_file,
            waiting_transfers,
        } = creating;
        let options = NativeMachineOptions::default();
        let dispatch_slot = usize::try_from(options.indirect_dispatch_slot)
            .map_err(|_| {
                error!(Unsupported, "the dispatch slot is too wide")
            })?;
        let dispatch_bytes = dispatch_slot
            .checked_add(1)
            .and_then(|slots| slots.checked_mul(word_bytes()))
            .ok_or_else(|| {
                error!(Unsupported, "the register file is too wide")
            })?;
        Ok(Self {
            data_placements,
            function_placements,
            private: crate::private::Layout::default(),
            freestanding: false,
            bulk_copy: None,
            operators: 0,
            assembler: Assembler {
                into: code,
                written: 0,
                page_log: false,
            },
            status_returned: crate::consts::options::STATUS_RETURNED,
            status_trapped: crate::consts::options::STATUS_TRAPPED,
            status_declined: crate::consts::options::STATUS_DECLINED,
            options,
            capabilities,
            linear: linear_memory,
            file: register_file,
            opened: None,
            record: None,
            landings,
            transfers: waiting_transfers,
            pending: pending_relocations,
            stub_abi: NativeStubAbi {
                relative_relocation_addend: 0,
                index_address_offset: word_bytes(),
                index_alignment: u64::try_from(vector_bytes()).map_err(
                    |_| {
                        error!(
                            Unsupported,
                            "the native index alignment is too wide"
                        )
                    },
                )?,
                index_entry_bytes: vector_bytes(),
                register_file_alignment:
                    ::polytime_core::geometry::guest_page_bytes(),
                register_file_bytes: crate::file::register_file_bytes()
                    .max(dispatch_bytes),
                text_alignment: vector_bytes(),
            },
            pc: None,
        })
    }

    /// Answers one elementary row by entering its host entry.
    ///
    /// The operand words are read whole out of their slots into `x0` and
    /// `x1`, the link register is kept across the call as a runtime-work
    /// entry keeps it, and the answer word in `x0` is written whole into the
    /// answering slot.
    fn elementary(
        &mut self,
        row: Opcode,
        into: Seat,
        left: Seat,
        right: Option<Seat>,
    ) -> Result<()> {
        for (argument, seat) in [(0_u32, Some(left)), (1, right)] {
            match seat {
                None => {}
                Some(Seat::Integer(register)) => {
                    self.assembler.load_guest(GuestLoad {
                        destination: if argument == 0 {
                            super::Register::X0
                        } else {
                            super::Register::X1
                        },
                        source: register,
                        width: Width::Doubleword,
                    })?
                }
                Some(Seat::Float(register)) => {
                    let offset = super::floating_offset(register)?;
                    self.assembler.immediate(Immediate {
                        destination: scratch(),
                        value: u64::from(offset),
                    })?;
                    self.assembler.word(0x8b09_0269)?; // add x9, x19, x9
                    self.assembler.word(0xf940_0120 | argument)?; // ldr x<n>, [x9]
                }
            }
        }
        self.assembler.word(0xf81f_0ffe)?;
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no relocation slot remains for a host entry")
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::Elementary(row),
        });
        self.assembler.word(0xf841_07fe)?;
        match into {
            Seat::Integer(register) => self.assembler.store_guest(GuestStore {
                destination: register,
                source: super::Register::X0,
                width: Width::Doubleword,
            }),
            Seat::Float(register) => {
                let offset = super::floating_offset(register)?;
                self.assembler.immediate(Immediate {
                    destination: scratch(),
                    value: u64::from(offset),
                })?;
                self.assembler.word(0x8b09_0269)?; // add x9, x19, x9
                self.assembler.word(0xf900_0120) // str x0, [x9]
            }
        }
    }

    /// Answers one operator row by entering its host entry
    /// `fn(descriptor, memory) -> u64` with the descriptor address the row's
    /// register holds and a memory word of zero, which the entry reads as the
    /// linear memory this thread publishes, and writes the status word into
    /// guest register zero exactly where the call the row is answers.
    ///
    /// A freestanding image enters the target's routine for the row's
    /// opcode with the descriptor in guest R0, and takes the `Call1` the row
    /// carries where the routine declines the row or where the target holds
    /// no routine for it.
    fn operator(
        &mut self,
        row: Opcode,
        call: ::polyasm_format::operands::Call1,
    ) -> Result<()> {
        if self.freestanding {
            let routed = ::polyasm_format::operator::ROWS
                .iter()
                .position(|held| *held == row)
                .is_some_and(|index| self.operators & (1 << index) != 0);
            if !routed {
                return self.emit_Call1(&call);
            }
            self.assembler.load_guest(GuestLoad {
                destination: scratch(),
                source: call.argument0.register,
                width: Width::Doubleword,
            })?;
            self.assembler.store_guest(GuestStore {
                destination: ::polyasm_format::register::Register::R0,
                source: scratch(),
                width: Width::Doubleword,
            })?;
            // X1 = 0 enters the routine's row answer, X1 = 1 its exit.
            self.assembler.immediate(Immediate {
                destination: super::Register::X1,
                value: 0,
            })?;
            self.operator_routine(row)?;
            self.assembler.immediate(Immediate {
                destination: super::Register::X9,
                value: crate::raw::OPERATOR_DECLINED,
            })?;
            self.assembler.word(0xeb09_001f)?; // cmp x0, x9
            let declined =
                self.assembler.pending_conditional(Condition::Equal)?;
            self.continue_when_returned()?;
            let answered = self.assembler.pending_jump()?;
            let landing = self.assembler.written;
            self.assembler.resolve(Resolved {
                transfer: declined,
                landing,
            })?;
            // The call the row carries, the descriptor kept on the native
            // stack across it; then the routine's exit with the descriptor
            // in X0, and the call's status.
            self.assembler.load_guest(GuestLoad {
                destination: scratch(),
                source: call.argument0.register,
                width: Width::Doubleword,
            })?;
            self.assembler.word(0xf81f_0fe9)?; // str x9, [sp, #-16]!
            self.assembler.store_guest(GuestStore {
                destination: ::polyasm_format::register::Register::R0,
                source: scratch(),
                width: Width::Doubleword,
            })?;
            self.assembler.word(0xf81f_0ffe)?; // str x30, [sp, #-16]!
            let transfer = self.assembler.pending_call()?;
            let Some(cell) =
                self.pending.iter_mut().find(|cell| cell.is_none())
            else {
                bail!(
                    OutOfMemory,
                    "no relocation slot remains for record {}",
                    call.record
                )
            };
            *cell = Some(Pending {
                source_pc: None,
                transfer,
                entered: Entered::Record(call.record),
            });
            self.assembler.word(0xf841_07fe)?; // ldr x30, [sp], #16
            self.assembler.word(0xaa00_03ea)?; // mov x10, x0
            self.assembler.word(0xf841_07e0)?; // ldr x0, [sp], #16
            self.assembler.word(0xf81f_0fea)?; // str x10, [sp, #-16]!
            self.assembler.immediate(Immediate {
                destination: super::Register::X1,
                value: 1,
            })?;
            self.operator_routine(row)?;
            self.assembler.word(0xf841_07e0)?; // ldr x0, [sp], #16
            self.continue_when_returned()?;
            let landing = self.assembler.written;
            return self.assembler.resolve(Resolved {
                transfer: answered,
                landing,
            });
        }
        let descriptor = call.argument0.register;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X0,
            source: descriptor,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X1,
            value: 0,
        })?;
        self.assembler.word(0xf81f_0ffe)?;
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no relocation slot remains for a host entry")
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::Operator(row),
        });
        self.assembler.word(0xf841_07fe)?;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R0,
            source: super::Register::X0,
            width: Width::Doubleword,
        })
    }

    /// `bl` to the target routine of operator row `row`, the link saved
    /// around it.
    fn operator_routine(&mut self, row: Opcode) -> Result<()> {
        self.assembler.word(0xf81f_0ffe)?; // str x30, [sp, #-16]!
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "no relocation slot remains for an operator routine"
            )
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::Operator(row),
        });
        self.assembler.word(0xf841_07fe) // ldr x30, [sp], #16
    }

    /// Returns all AArch64 products written so far.
    #[inline]
    #[must_use]
    pub fn output(&self) -> NativeMachineOutput<'_> {
        NativeMachineOutput {
            code: &self.assembler.into[..self.assembler.written],
            current_offset: self.assembler.written,
            pending_relocations: self.pending,
            record_offset: self.record,
            stub_abi: self.stub_abi,
        }
    }
}

/// Builds one AArch64 native machine over the storage a caller lends, every
/// setting at its default.
impl<'lent> TryFrom<NativeMachineInput<'lent>> for Emission<'lent> {
    type Error = ::wasm_direct_core::error::Error;

    #[inline]
    fn try_from(creating: NativeMachineInput<'lent>) -> Result<Self> {
        Self::create(creating)
    }
}

impl Environment for Emission<'_> {
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.linear
    }

    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        self.file
    }

    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "record {record} is being emitted, so entering it stops here"
        )
    }

    #[inline]
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        bail!(
            Unsupported,
            "host operation {} is being emitted, so calling it stops here",
            calling.ordinal
        )
    }
}

/// Answers every operator row through its operator host entry; expanded
/// over `polyasm_format::operator_table`.
pub(crate) macro host_operators {
    ($($method:ident => $row:ident;)+) => {$(
        #[doc = concat!("Answers `", stringify!($row), "` through its operator host entry.")]
        #[inline]
        fn $method(&mut self, operands: &carried::$row<'_>) -> Result<()> {
            self.operator(Opcode::$row, ::polyasm_format::operands::Call1 { argument0: operands.argument0, record: operands.record })
        }
    )+},
}

impl Emitter for Emission<'_> {
    type Emit = ();

    const REGISTERS: usize = ::polyasm_format::executable::REGISTER_SET_WIDTH;

    ::polyasm_format::operator_table!(host_operators);

    #[inline]
    fn emit_XSpill64(
        &mut self,
        operands: &carried::XSpill64<'_>,
    ) -> Result<()> {
        let carried::XSpill64 { slot, value } = *operands;
        let offset = self.private.offset(slot)?;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xf900_0000
                | ((offset.cast_unsigned() / 8) << 10)
                | (super::Register::X28.bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: 1,
        })?;
        self.assembler.word(
            0xf900_0000
                | (((offset.cast_unsigned() + 8) / 8) << 10)
                | (super::Register::X28.bits() << 5)
                | scratch().bits(),
        )
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        operands: &carried::XRestore64<'_>,
    ) -> Result<()> {
        let carried::XRestore64 { answer, slot } = *operands;
        let offset = self.private.offset(slot)?;
        self.assembler.word(
            0xf940_0000
                | (((offset.cast_unsigned() + 8) / 8) << 10)
                | (super::Register::X28.bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.word(0xf100_001f | (scratch().bits() << 5))?;
        let initialized =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        if self.freestanding {
            self.return_fault(
                ::polyasm_format::fault::Reason::Unsupported.code(),
            )?;
        } else {
            self.assembler.word(0xd420_0000)?;
        }
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: initialized,
            landing,
        })?;
        self.assembler.word(
            0xf940_0000
                | ((offset.cast_unsigned() / 8) << 10)
                | (super::Register::X28.bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: answer.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Nop(&mut self, operands: &carried::Nop<'_>) -> Result<()> {
        let carried::Nop {} = *operands;
        self.assembler.nop()
    }

    #[inline]
    fn emit_Ret(&mut self, operands: &carried::Ret<'_>) -> Result<()> {
        let carried::Ret {} = *operands;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_returned),
        })?;
        self.assembler.returns()
    }

    #[inline]
    fn emit_Call(&mut self, operands: &carried::Call<'_>) -> Result<()> {
        let carried::Call { record } = *operands;
        self.assembler.word(0xf81f_0ffe)?;
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "no relocation slot remains for record {record}"
            )
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::Record(record),
        });
        self.assembler.word(0xf841_07fe)?;
        self.continue_when_returned()
    }

    #[inline]
    fn emit_Call1(&mut self, operands: &carried::Call1<'_>) -> Result<()> {
        let carried::Call1 { argument0, record } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: argument0.register,
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R0,
            source: scratch(),
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf81f_0ffe)?;
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "no relocation slot remains for record {record}"
            )
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::Record(record),
        });
        self.assembler.word(0xf841_07fe)?;
        self.continue_when_returned()
    }

    #[inline]
    fn emit_Call2(&mut self, operands: &carried::Call2<'_>) -> Result<()> {
        let carried::Call2 {
            argument0,
            argument1,
            record,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: argument0.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: argument1.register,
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R0,
            source: scratch(),
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R1,
            source: second_scratch(),
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf81f_0ffe)?;
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "no relocation slot remains for record {record}"
            )
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::Record(record),
        });
        self.assembler.word(0xf841_07fe)?;
        self.continue_when_returned()
    }

    #[inline]
    fn emit_Call3(&mut self, operands: &carried::Call3<'_>) -> Result<()> {
        let carried::Call3 {
            argument0,
            argument1,
            argument2,
            record,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X9,
            source: argument0.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X10,
            source: argument1.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: argument2.register,
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R0,
            source: super::Register::X9,
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R1,
            source: super::Register::X10,
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R2,
            source: super::Register::X11,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf81f_0ffe)?;
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "no relocation slot remains for record {record}"
            )
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::Record(record),
        });
        self.assembler.word(0xf841_07fe)?;
        self.continue_when_returned()
    }

    #[inline]
    fn emit_Call4(&mut self, operands: &carried::Call4<'_>) -> Result<()> {
        let carried::Call4 {
            argument0,
            argument1,
            argument2,
            argument3,
            record,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X9,
            source: argument0.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X10,
            source: argument1.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: argument2.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: argument3.register,
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R0,
            source: super::Register::X9,
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R1,
            source: super::Register::X10,
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R2,
            source: super::Register::X11,
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R3,
            source: super::Register::X12,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf81f_0ffe)?;
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "no relocation slot remains for record {record}"
            )
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::Record(record),
        });
        self.assembler.word(0xf841_07fe)?;
        self.continue_when_returned()
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &carried::CallIndirect<'_>,
    ) -> Result<()> {
        let carried::CallIndirect { target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X0,
            source: target.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(self.options.indirect_dispatch_slot) << 3,
        })?;
        self.assembler.word(
            0x8b00_0000
                | (scratch().bits() << 16)
                | (register_file().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.word(
            0xf940_0000 | (scratch().bits() << 5) | super::Register::X16.bits(),
        )?;
        self.assembler.word(0xf81f_0ffe)?;
        self.assembler
            .word(0xd63f_0000 | (super::Register::X16.bits() << 5))?;
        self.assembler.word(0xf841_07fe)?;
        self.continue_when_returned()
    }

    #[inline]
    fn emit_Jump(&mut self, operands: &carried::Jump<'_>) -> Result<()> {
        let carried::Jump { target } = *operands;
        let transfer = self.assembler.pending_jump()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIf(&mut self, operands: &carried::BrIf<'_>) -> Result<()> {
        let carried::BrIf { condition, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: condition.register,
            width: Width::Doubleword,
        })?;
        self.assembler
            .word(0xeb00_001f | (scratch().bits() << 16) | (31 << 5))?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfNot(&mut self, operands: &carried::BrIfNot<'_>) -> Result<()> {
        let carried::BrIfNot { condition, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: condition.register,
            width: Width::Doubleword,
        })?;
        self.assembler
            .word(0xeb00_001f | (scratch().bits() << 16) | (31 << 5))?;
        let transfer = self.assembler.pending_conditional(Condition::Equal)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        let carried::BrIfXeq32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Equal)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        let carried::BrIfXneq32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        let carried::BrIfXslt32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Less)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        let carried::BrIfXslteq32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::LessOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &carried::BrIfXult32<'_>,
    ) -> Result<()> {
        let carried::BrIfXult32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        let carried::BrIfXulteq32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self
            .assembler
            .pending_conditional(Condition::BelowOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        let carried::BrIfXeq64 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Equal)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        let carried::BrIfXneq64 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        let carried::BrIfXslt64 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Less)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        let carried::BrIfXslteq64 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::LessOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &carried::BrIfXult64<'_>,
    ) -> Result<()> {
        let carried::BrIfXult64 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        let carried::BrIfXulteq64 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self
            .assembler
            .pending_conditional(Condition::BelowOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXeq32I8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i8::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Equal)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXeq32I32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Equal)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXneq32I8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i8::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXneq32I32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXslt32I8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i8::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Less)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXslt32I32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Less)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgt32I8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i8::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::Greater)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgt32I32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::Greater)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXslteq32I8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i8::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::LessOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXslteq32I32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::LessOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgteq32I8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i8::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self
            .assembler
            .pending_conditional(Condition::GreaterOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgteq32I32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self
            .assembler
            .pending_conditional(Condition::GreaterOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXult32U8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXult32U32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXulteq32U8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self
            .assembler
            .pending_conditional(Condition::BelowOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXulteq32U32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self
            .assembler
            .pending_conditional(Condition::BelowOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXugt32U8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXugt32U32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXugteq32U8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarrySet)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXugteq32U32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0x6b00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarrySet)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXeq64I8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i8::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Equal)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXeq64I32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i32::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Equal)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXneq64I8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i8::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXneq64I32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i32::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXslt64I8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i8::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Less)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXslt64I32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i32::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Less)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgt64I8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i8::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::Greater)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgt64I32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i32::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::Greater)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXslteq64I8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i8::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::LessOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXslteq64I32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i32::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::LessOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgteq64I8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i8::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self
            .assembler
            .pending_conditional(Condition::GreaterOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgteq64I32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i32::from_ne_bytes(rhs.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self
            .assembler
            .pending_conditional(Condition::GreaterOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXult64U8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXult64U32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXulteq64U8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self
            .assembler
            .pending_conditional(Condition::BelowOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXulteq64U32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self
            .assembler
            .pending_conditional(Condition::BelowOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXugt64U8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXugt64U32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXugteq64U8 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarrySet)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXugteq64U32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(
            0xeb00_001f
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5),
        )?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarrySet)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &carried::BrTable32<'_>,
    ) -> Result<()> {
        let carried::BrTable32 { index, arms } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: index.register,
            width: Width::Word,
        })?;
        for (ordinal, arm) in arms.iter().enumerate() {
            let Some(landing) = *arm else { continue };
            self.assembler.immediate(Immediate {
                destination: second_scratch(),
                value: ordinal.to_u64(),
            })?;
            self.assembler.word(0x6b0a_013f)?;
            let transfer =
                self.assembler.pending_conditional(Condition::Equal)?;
            let Some(cell) =
                self.transfers.iter_mut().find(|cell| cell.is_none())
            else {
                bail!(
                    OutOfMemory,
                    "no transfer slot remains for step {landing}"
                )
            };
            *cell = Some(Waiting { landing, transfer });
        }
        Ok(())
    }

    #[inline]
    fn emit_Xmov(&mut self, operands: &carried::Xmov<'_>) -> Result<()> {
        let carried::Xmov { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xzero(&mut self, operands: &carried::Xzero<'_>) -> Result<()> {
        let carried::Xzero { into } = *operands;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: 0,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xone(&mut self, operands: &carried::Xone<'_>) -> Result<()> {
        let carried::Xone { into } = *operands;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: 1,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xconst8(&mut self, operands: &carried::Xconst8<'_>) -> Result<()> {
        let carried::Xconst8 { into, immediate } = *operands;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: i64::from(immediate).cast_unsigned(),
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &carried::Xconst16<'_>,
    ) -> Result<()> {
        let carried::Xconst16 { into, immediate } = *operands;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: i64::from(immediate).cast_unsigned(),
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &carried::Xconst32<'_>,
    ) -> Result<()> {
        let carried::Xconst32 { into, immediate } = *operands;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: i64::from(immediate).cast_unsigned(),
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &carried::Xconst64<'_>,
    ) -> Result<()> {
        let carried::Xconst64 { into, immediate } = *operands;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: immediate.cast_unsigned(),
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xadd32(&mut self, operands: &carried::Xadd32<'_>) -> Result<()> {
        let carried::Xadd32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x0b00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &carried::Xadd32U8<'_>,
    ) -> Result<()> {
        let carried::Xadd32U8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(immediate),
        })?;
        self.assembler.word(
            0x0b00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &carried::Xadd32U32<'_>,
    ) -> Result<()> {
        let carried::Xadd32U32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(immediate),
        })?;
        self.assembler.word(
            0x0b00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xadd64(&mut self, operands: &carried::Xadd64<'_>) -> Result<()> {
        let carried::Xadd64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x8b00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &carried::Xadd64U8<'_>,
    ) -> Result<()> {
        let carried::Xadd64U8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(immediate),
        })?;
        self.assembler.word(
            0x8b00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &carried::Xadd64U32<'_>,
    ) -> Result<()> {
        let carried::Xadd64U32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(immediate),
        })?;
        self.assembler.word(
            0x8b00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmadd32(&mut self, operands: &carried::Xmadd32<'_>) -> Result<()> {
        let carried::Xmadd32 {
            into,
            lhs,
            rhs,
            addend,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X9,
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X10,
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: addend.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x1b00_0000
                | (super::Register::X10.bits() << 16)
                | (super::Register::X11.bits() << 10)
                | (super::Register::X9.bits() << 5)
                | super::Register::X9.bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: super::Register::X9,
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmadd64(&mut self, operands: &carried::Xmadd64<'_>) -> Result<()> {
        let carried::Xmadd64 {
            into,
            lhs,
            rhs,
            addend,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X9,
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X10,
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: addend.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9b00_0000
                | (super::Register::X10.bits() << 16)
                | (super::Register::X11.bits() << 10)
                | (super::Register::X9.bits() << 5)
                | super::Register::X9.bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: super::Register::X9,
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xsub32(&mut self, operands: &carried::Xsub32<'_>) -> Result<()> {
        let carried::Xsub32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x4b00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &carried::Xsub32U8<'_>,
    ) -> Result<()> {
        let carried::Xsub32U8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(immediate),
        })?;
        self.assembler.word(
            0x4b00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &carried::Xsub32U32<'_>,
    ) -> Result<()> {
        let carried::Xsub32U32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(immediate),
        })?;
        self.assembler.word(
            0x4b00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xsub64(&mut self, operands: &carried::Xsub64<'_>) -> Result<()> {
        let carried::Xsub64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xcb00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &carried::Xsub64U8<'_>,
    ) -> Result<()> {
        let carried::Xsub64U8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(immediate),
        })?;
        self.assembler.word(
            0xcb00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &carried::Xsub64U32<'_>,
    ) -> Result<()> {
        let carried::Xsub64U32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(immediate),
        })?;
        self.assembler.word(
            0xcb00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XMul32(&mut self, operands: &carried::XMul32<'_>) -> Result<()> {
        let carried::XMul32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x1b00_7c00
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &carried::Xmul32S8<'_>,
    ) -> Result<()> {
        let carried::Xmul32S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(immediate).cast_unsigned(),
        })?;
        self.assembler.word(
            0x1b00_7c00
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &carried::Xmul32S32<'_>,
    ) -> Result<()> {
        let carried::Xmul32S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(immediate),
        })?;
        self.assembler.word(
            0x1b00_7c00
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XMul64(&mut self, operands: &carried::XMul64<'_>) -> Result<()> {
        let carried::XMul64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9b00_7c00
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &carried::Xmul64S8<'_>,
    ) -> Result<()> {
        let carried::Xmul64S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(immediate).cast_unsigned(),
        })?;
        self.assembler.word(
            0x9b00_7c00
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &carried::Xmul64S32<'_>,
    ) -> Result<()> {
        let carried::Xmul64S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i32::from_ne_bytes(immediate.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0x9b00_7c00
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xctz32(&mut self, operands: &carried::Xctz32<'_>) -> Result<()> {
        let carried::Xctz32 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler
            .word(0x5ac0_0000 | (scratch().bits() << 5) | scratch().bits())?;
        self.assembler
            .word(0x5ac0_1000 | (scratch().bits() << 5) | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xctz64(&mut self, operands: &carried::Xctz64<'_>) -> Result<()> {
        let carried::Xctz64 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler
            .word(0xdac0_0000 | (scratch().bits() << 5) | scratch().bits())?;
        self.assembler
            .word(0xdac0_1000 | (scratch().bits() << 5) | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xclz32(&mut self, operands: &carried::Xclz32<'_>) -> Result<()> {
        let carried::Xclz32 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler
            .word(0x5ac0_1000 | (scratch().bits() << 5) | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xclz64(&mut self, operands: &carried::Xclz64<'_>) -> Result<()> {
        let carried::Xclz64 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler
            .word(0xdac0_1000 | (scratch().bits() << 5) | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        let carried::Xpopcnt32 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x1e27_0120 | (scratch().bits() << 5))?;
        self.assembler.word(0x0e20_5800)?;
        self.assembler.word(0x2e30_3800)?;
        self.assembler.word(0x0e02_3c00 | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        let carried::Xpopcnt64 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x9e67_0120 | (scratch().bits() << 5))?;
        self.assembler.word(0x0e20_5800)?;
        self.assembler.word(0x2e30_3800)?;
        self.assembler.word(0x0e02_3c00 | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        let carried::Xlowbits32U6 { into, from, by } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        let surviving = u32::from(by) % u32::BITS;
        let mask = 1_u64.wrapping_shl(surviving).wrapping_sub(1);
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: mask,
        })?;
        self.assembler.word(
            0x0a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        let carried::Xlowbits64U6 { into, from, by } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        let mask = 1_u64.wrapping_shl(u32::from(by)).wrapping_sub(1);
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: mask,
        })?;
        self.assembler.word(
            0x8a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        let carried::XaddBrIfXneq32I32 {
            lhs,
            by,
            rhs,
            landing,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(by).cast_unsigned(),
        })?;
        self.assembler.word(0x0b0a_0129)?;
        self.assembler.store_guest(GuestStore {
            destination: lhs.register,
            source: scratch(),
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {landing}")
        };
        *cell = Some(Waiting { landing, transfer });
        Ok(())
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        let carried::XaddBrIfXneq64I32 {
            lhs,
            by,
            rhs,
            landing,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(by).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.store_guest(GuestStore {
            destination: lhs.register,
            source: scratch(),
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(rhs).cast_unsigned(),
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {landing}")
        };
        *cell = Some(Waiting { landing, transfer });
        Ok(())
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        operands: &carried::Xacc32U32<'_>,
    ) -> Result<()> {
        let carried::Xacc32U32 { lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(0x0b0a_0129)?;
        self.assembler.store_guest(GuestStore {
            destination: lhs.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        operands: &carried::Xacc64U32<'_>,
    ) -> Result<()> {
        let carried::Xacc64U32 { lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.store_guest(GuestStore {
            destination: lhs.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        operands: &carried::Xand32U32<'_>,
    ) -> Result<()> {
        let carried::Xand32U32 { lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(0x0a0a_0129)?;
        self.assembler.store_guest(GuestStore {
            destination: lhs.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        operands: &carried::Xand64U32<'_>,
    ) -> Result<()> {
        let carried::Xand64U32 { lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(rhs),
        })?;
        self.assembler.word(0x8a0a_0129)?;
        self.assembler.store_guest(GuestStore {
            destination: lhs.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xrotl32(&mut self, operands: &carried::Xrotl32<'_>) -> Result<()> {
        let carried::Xrotl32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler
            .word(0x4b00_03ea | (second_scratch().bits() << 16))?;
        self.assembler.word(
            0x1ac0_2c00
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xrotl64(&mut self, operands: &carried::Xrotl64<'_>) -> Result<()> {
        let carried::Xrotl64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler
            .word(0xcb00_03ea | (second_scratch().bits() << 16))?;
        self.assembler.word(
            0x9ac0_2c00
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xrotr32(&mut self, operands: &carried::Xrotr32<'_>) -> Result<()> {
        let carried::Xrotr32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x1ac0_2c00
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xrotr64(&mut self, operands: &carried::Xrotr64<'_>) -> Result<()> {
        let carried::Xrotr64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9ac0_2c00
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xshl32(&mut self, operands: &carried::Xshl32<'_>) -> Result<()> {
        let carried::Xshl32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x1ac0_2000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xshr32S(&mut self, operands: &carried::Xshr32S<'_>) -> Result<()> {
        let carried::Xshr32S { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x1ac0_2800
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xshr32U(&mut self, operands: &carried::Xshr32U<'_>) -> Result<()> {
        let carried::Xshr32U { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x1ac0_2400
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xshl64(&mut self, operands: &carried::Xshl64<'_>) -> Result<()> {
        let carried::Xshl64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9ac0_2000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xshr64S(&mut self, operands: &carried::Xshr64S<'_>) -> Result<()> {
        let carried::Xshr64S { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9ac0_2800
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xshr64U(&mut self, operands: &carried::Xshr64U<'_>) -> Result<()> {
        let carried::Xshr64U { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9ac0_2400
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &carried::Xshl32U6<'_>,
    ) -> Result<()> {
        let carried::Xshl32U6 { into, from, by } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(by),
        })?;
        self.assembler.word(
            0x1ac0_2000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        let carried::Xshr32SU6 { into, from, by } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(by),
        })?;
        self.assembler.word(
            0x1ac0_2800
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        let carried::Xshr32UU6 { into, from, by } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(by),
        })?;
        self.assembler.word(
            0x1ac0_2400
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &carried::Xshl64U6<'_>,
    ) -> Result<()> {
        let carried::Xshl64U6 { into, from, by } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(by),
        })?;
        self.assembler.word(
            0x9ac0_2000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        let carried::Xshr64SU6 { into, from, by } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(by),
        })?;
        self.assembler.word(
            0x9ac0_2800
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        let carried::Xshr64UU6 { into, from, by } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(by),
        })?;
        self.assembler.word(
            0x9ac0_2400
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xneg32(&mut self, operands: &carried::Xneg32<'_>) -> Result<()> {
        let carried::Xneg32 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler
            .word(0x4b00_03e0 | (scratch().bits() << 16) | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xneg64(&mut self, operands: &carried::Xneg64<'_>) -> Result<()> {
        let carried::Xneg64 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler
            .word(0xcb00_03e0 | (scratch().bits() << 16) | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xeq64(&mut self, operands: &carried::Xeq64<'_>) -> Result<()> {
        let carried::Xeq64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::Equal.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xneq64(&mut self, operands: &carried::Xneq64<'_>) -> Result<()> {
        let carried::Xneq64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::NotEqual.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xslt64(&mut self, operands: &carried::Xslt64<'_>) -> Result<()> {
        let carried::Xslt64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::Less.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &carried::Xslteq64<'_>,
    ) -> Result<()> {
        let carried::Xslteq64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::LessOrEqual.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xult64(&mut self, operands: &carried::Xult64<'_>) -> Result<()> {
        let carried::Xult64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::CarryClear.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &carried::Xulteq64<'_>,
    ) -> Result<()> {
        let carried::Xulteq64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::BelowOrEqual.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xeq32(&mut self, operands: &carried::Xeq32<'_>) -> Result<()> {
        let carried::Xeq32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::Equal.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xneq32(&mut self, operands: &carried::Xneq32<'_>) -> Result<()> {
        let carried::Xneq32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::NotEqual.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xslt32(&mut self, operands: &carried::Xslt32<'_>) -> Result<()> {
        let carried::Xslt32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::Less.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &carried::Xslteq32<'_>,
    ) -> Result<()> {
        let carried::Xslteq32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::LessOrEqual.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xult32(&mut self, operands: &carried::Xult32<'_>) -> Result<()> {
        let carried::Xult32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::CarryClear.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &carried::Xulteq32<'_>,
    ) -> Result<()> {
        let carried::Xulteq32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::BelowOrEqual.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xsgt32(&mut self, operands: &carried::Xsgt32<'_>) -> Result<()> {
        let carried::Xsgt32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::Greater.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        operands: &carried::Xsgteq32<'_>,
    ) -> Result<()> {
        let carried::Xsgteq32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::GreaterOrEqual.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xugt32(&mut self, operands: &carried::Xugt32<'_>) -> Result<()> {
        let carried::Xugt32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::Above.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        operands: &carried::Xugteq32<'_>,
    ) -> Result<()> {
        let carried::Xugteq32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x6b00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::CarrySet.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xsgt64(&mut self, operands: &carried::Xsgt64<'_>) -> Result<()> {
        let carried::Xsgt64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::Greater.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        operands: &carried::Xsgteq64<'_>,
    ) -> Result<()> {
        let carried::Xsgteq64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::GreaterOrEqual.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xugt64(&mut self, operands: &carried::Xugt64<'_>) -> Result<()> {
        let carried::Xugt64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::Above.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        operands: &carried::Xugteq64<'_>,
    ) -> Result<()> {
        let carried::Xugteq64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xeb00_001f
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5),
        )?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::CarrySet.inverted() << 12)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        operands: &carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgt32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::Greater)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        operands: &carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgteq32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer = self
            .assembler
            .pending_conditional(Condition::GreaterOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        operands: &carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        let carried::BrIfXugt32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        operands: &carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        let carried::BrIfXugteq32 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarrySet)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        operands: &carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgt64 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::Greater)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        operands: &carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgteq64 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer = self
            .assembler
            .pending_conditional(Condition::GreaterOrEqual)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        operands: &carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        let carried::BrIfXugt64 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        operands: &carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        let carried::BrIfXugteq64 { lhs, rhs, target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarrySet)?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no transfer slot remains for step {target}")
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        let carried::XLoad8U32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x3940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        let carried::XLoad8S32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x39c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeU32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x7940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeS32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x79c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        let carried::XLoad64LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &carried::XStore8O32<'_>,
    ) -> Result<()> {
        let carried::XStore8O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x3900_012a)
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        let carried::XStore16LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x7900_012a)
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        let carried::XStore32LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        let carried::XStore64LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        let carried::XLoad8U32Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x3940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        let carried::XLoad8S32Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x39c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeU32Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x7940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeS32Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x79c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        let carried::XLoad64LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &carried::XStore8Z<'_>,
    ) -> Result<()> {
        let carried::XStore8Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x3900_012a)
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        let carried::XStore16LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x7900_012a)
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        let carried::XStore32LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        let carried::XStore64LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        let carried::XLoad8U32G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x3940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        let carried::XLoad8S32G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x39c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeU32G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x7940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeS32G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x79c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        let carried::XLoad64LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &carried::XStore8G32<'_>,
    ) -> Result<()> {
        let carried::XStore8G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x3900_012a)
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        let carried::XStore16LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x7900_012a)
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        let carried::XStore32LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        let carried::XStore64LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        let carried::XLoad8U32G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement & 0xff),
        })?;
        self.assembler.word(0x8b0b_014a)?;
        self.assembler.word(0xf940_014a)?;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.word(0xeb09_015f)?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement >> 8),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x3940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        let carried::XLoad8S32G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement & 0xff),
        })?;
        self.assembler.word(0x8b0b_014a)?;
        self.assembler.word(0xf940_014a)?;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.word(0xeb09_015f)?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement >> 8),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x39c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeU32G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement & 0xff),
        })?;
        self.assembler.word(0x8b0b_014a)?;
        self.assembler.word(0xf940_014a)?;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.word(0xeb09_015f)?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement >> 8),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x7940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeS32G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement & 0xff),
        })?;
        self.assembler.word(0x8b0b_014a)?;
        self.assembler.word(0xf940_014a)?;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.word(0xeb09_015f)?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement >> 8),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x79c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement & 0xff),
        })?;
        self.assembler.word(0x8b0b_014a)?;
        self.assembler.word(0xf940_014a)?;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.word(0xeb09_015f)?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement >> 8),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        let carried::XLoad64LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement & 0xff),
        })?;
        self.assembler.word(0x8b0b_014a)?;
        self.assembler.word(0xf940_014a)?;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.word(0xeb09_015f)?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement >> 8),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        let carried::XStore8G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement & 0xff),
        })?;
        self.assembler.word(0x8b0b_014a)?;
        self.assembler.word(0xf940_014a)?;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.word(0xeb09_015f)?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement >> 8),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x3900_012a)
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        let carried::XStore16LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement & 0xff),
        })?;
        self.assembler.word(0x8b0b_014a)?;
        self.assembler.word(0xf940_014a)?;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.word(0xeb09_015f)?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement >> 8),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x7900_012a)
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        let carried::XStore32LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement & 0xff),
        })?;
        self.assembler.word(0x8b0b_014a)?;
        self.assembler.word(0xf940_014a)?;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.word(0xeb09_015f)?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement >> 8),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        let carried::XStore64LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement & 0xff),
        })?;
        self.assembler.word(0x8b0b_014a)?;
        self.assembler.word(0xf940_014a)?;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.word(0xeb09_015f)?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement >> 8),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &carried::PushFrame<'_>,
    ) -> Result<()> {
        let carried::PushFrame {} = *operands;
        self.assembler.word(0xf81f_0ff5)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X21,
            source: ::polyasm_format::register::Register::R30,
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &carried::PopFrame<'_>,
    ) -> Result<()> {
        let carried::PopFrame {} = *operands;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R30,
            source: super::Register::X21,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf841_07f5)
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &carried::PushFrameSave<'_>,
    ) -> Result<()> {
        let carried::PushFrameSave { extent, preserved } = *operands;
        if !saved::preservable(preserved) {
            bail!(InvalidInput, "a frame names a register no body preserves")
        }
        self.assembler.word(0xf81f_0ff5)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X21,
            source: ::polyasm_format::register::Register::R30,
            width: Width::Doubleword,
        })?;
        let mut ordinal = 0_u32;
        for bit in 0..u32::BITS {
            if preserved & (1_u32 << bit) == 0 {
                continue;
            }
            let Some(register) = saved::named(bit) else {
                bail!(
                    InvalidInput,
                    "a frame names no register for preservation bit {bit}"
                )
            };
            let Some(offset) = saved::slot(ordinal) else {
                bail!(Unsupported, "a preserved register has no frame slot")
            };
            self.assembler.load_guest(GuestLoad {
                destination: scratch(),
                source: register,
                width: Width::Doubleword,
            })?;
            self.assembler.word(0x8b15_028a)?;
            self.assembler.immediate(Immediate {
                destination: super::Register::X11,
                value: offset.cast_unsigned(),
            })?;
            self.assembler.word(0x8b0b_014a)?;
            self.assembler.word(0xf900_0149)?;
            ordinal = ordinal.wrapping_add(1);
        }
        for extent in extent.as_slice() {
            self.assembler.load_guest(GuestLoad {
                destination: scratch(),
                source: ::polyasm_format::register::Register::R30,
                width: Width::Doubleword,
            })?;
            self.assembler.immediate(Immediate {
                destination: second_scratch(),
                value: u64::from(extent.get()),
            })?;
            self.assembler.word(0xcb0a_0129)?;
            self.assembler.store_guest(GuestStore {
                destination: ::polyasm_format::register::Register::R30,
                source: scratch(),
                width: Width::Doubleword,
            })?;
        }
        Ok(())
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        let carried::PopFrameRestore { extent, preserved } = *operands;
        if !saved::preservable(preserved) {
            bail!(InvalidInput, "a frame names a register no body restores")
        }
        for extent in extent.as_slice() {
            self.assembler.load_guest(GuestLoad {
                destination: scratch(),
                source: ::polyasm_format::register::Register::R30,
                width: Width::Doubleword,
            })?;
            self.assembler.immediate(Immediate {
                destination: second_scratch(),
                value: u64::from(extent.get()),
            })?;
            self.assembler.word(0x8b0a_0129)?;
            self.assembler.store_guest(GuestStore {
                destination: ::polyasm_format::register::Register::R30,
                source: scratch(),
                width: Width::Doubleword,
            })?;
        }
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X21,
            source: ::polyasm_format::register::Register::R30,
            width: Width::Doubleword,
        })?;
        let mut ordinal = 0_u32;
        for bit in 0..u32::BITS {
            if preserved & (1_u32 << bit) == 0 {
                continue;
            }
            let Some(register) = saved::named(bit) else {
                bail!(
                    InvalidInput,
                    "a frame names no register for restoration bit {bit}"
                )
            };
            let Some(offset) = saved::slot(ordinal) else {
                bail!(Unsupported, "a restored register has no frame slot")
            };
            self.assembler.word(0x8b15_028a)?;
            self.assembler.immediate(Immediate {
                destination: super::Register::X11,
                value: offset.cast_unsigned(),
            })?;
            self.assembler.word(0x8b0b_014a)?;
            self.assembler.word(0xf940_0149)?;
            self.assembler.store_guest(GuestStore {
                destination: register,
                source: scratch(),
                width: Width::Doubleword,
            })?;
            ordinal = ordinal.wrapping_add(1);
        }
        self.assembler.word(0xf841_07f5)
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &carried::StackAlloc32<'_>,
    ) -> Result<()> {
        let carried::StackAlloc32 { word } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: ::polyasm_format::register::Register::R30,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(word),
        })?;
        self.assembler.word(0xcb0a_0129)?;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R30,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &carried::StackFree32<'_>,
    ) -> Result<()> {
        let carried::StackFree32 { word } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: ::polyasm_format::register::Register::R30,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(word),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.store_guest(GuestStore {
            destination: ::polyasm_format::register::Register::R30,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Zext8(&mut self, operands: &carried::Zext8<'_>) -> Result<()> {
        let carried::Zext8 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xd340_0000
                | (7 << 10)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Zext16(&mut self, operands: &carried::Zext16<'_>) -> Result<()> {
        let carried::Zext16 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xd340_0000
                | (15 << 10)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Zext32(&mut self, operands: &carried::Zext32<'_>) -> Result<()> {
        let carried::Zext32 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x5300_0000
                | (31 << 10)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Sext8(&mut self, operands: &carried::Sext8<'_>) -> Result<()> {
        let carried::Sext8 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9340_0000
                | (7 << 10)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Sext16(&mut self, operands: &carried::Sext16<'_>) -> Result<()> {
        let carried::Sext16 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9340_0000
                | (15 << 10)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Sext32(&mut self, operands: &carried::Sext32<'_>) -> Result<()> {
        let carried::Sext32 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9340_0000
                | (31 << 10)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XAbs32(&mut self, operands: &carried::XAbs32<'_>) -> Result<()> {
        let carried::XAbs32 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x7100_013f)?;
        self.assembler.word(0x5a89_5529)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XAbs64(&mut self, operands: &carried::XAbs64<'_>) -> Result<()> {
        let carried::XAbs64 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf100_013f)?;
        self.assembler.word(0xda89_5529)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XDiv32S(&mut self, operands: &carried::XDiv32S<'_>) -> Result<()> {
        let carried::XDiv32S { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_015f)?;
        let nonzero =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let nonzero_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: nonzero,
            landing: nonzero_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: 0x8000_0000,
        })?;
        self.assembler.word(0x6b0b_013f)?;
        let ordinary_lhs =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::MAX,
        })?;
        self.assembler.word(0x6b0b_015f)?;
        let ordinary_rhs =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let divide = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: ordinary_lhs,
            landing: divide,
        })?;
        self.assembler.resolve(Resolved {
            transfer: ordinary_rhs,
            landing: divide,
        })?;
        self.assembler.word(0x1aca_0d29)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XDiv64S(&mut self, operands: &carried::XDiv64S<'_>) -> Result<()> {
        let carried::XDiv64S { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb1f_015f)?;
        let nonzero =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let nonzero_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: nonzero,
            landing: nonzero_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: 0x8000_0000_0000_0000,
        })?;
        self.assembler.word(0xeb0b_013f)?;
        let ordinary_lhs =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::MAX,
        })?;
        self.assembler.word(0xeb0b_015f)?;
        let ordinary_rhs =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let divide = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: ordinary_lhs,
            landing: divide,
        })?;
        self.assembler.resolve(Resolved {
            transfer: ordinary_rhs,
            landing: divide,
        })?;
        self.assembler.word(0x9aca_0d29)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XDiv32U(&mut self, operands: &carried::XDiv32U<'_>) -> Result<()> {
        let carried::XDiv32U { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_015f)?;
        let nonzero =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let nonzero_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: nonzero,
            landing: nonzero_landing,
        })?;
        self.assembler.word(0x1aca_0929)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XDiv64U(&mut self, operands: &carried::XDiv64U<'_>) -> Result<()> {
        let carried::XDiv64U { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb1f_015f)?;
        let nonzero =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let nonzero_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: nonzero,
            landing: nonzero_landing,
        })?;
        self.assembler.word(0x9aca_0929)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XRem32S(&mut self, operands: &carried::XRem32S<'_>) -> Result<()> {
        let carried::XRem32S { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_015f)?;
        let nonzero =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let divide = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: nonzero,
            landing: divide,
        })?;
        self.assembler.word(0x1aca_0d2b)?;
        self.assembler.word(0x1b0a_a569)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XRem64S(&mut self, operands: &carried::XRem64S<'_>) -> Result<()> {
        let carried::XRem64S { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb1f_015f)?;
        let nonzero =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let divide = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: nonzero,
            landing: divide,
        })?;
        self.assembler.word(0x9aca_0d2b)?;
        self.assembler.word(0x9b0a_a569)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XRem32U(&mut self, operands: &carried::XRem32U<'_>) -> Result<()> {
        let carried::XRem32U { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_015f)?;
        let nonzero =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let divide = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: nonzero,
            landing: divide,
        })?;
        self.assembler.word(0x1aca_092b)?;
        self.assembler.word(0x1b0a_a569)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XRem64U(&mut self, operands: &carried::XRem64U<'_>) -> Result<()> {
        let carried::XRem64U { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb1f_015f)?;
        let nonzero =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let divide = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: nonzero,
            landing: divide,
        })?;
        self.assembler.word(0x9aca_092b)?;
        self.assembler.word(0x9b0a_a569)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XBand32(&mut self, operands: &carried::XBand32<'_>) -> Result<()> {
        let carried::XBand32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x0a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &carried::Xband32S8<'_>,
    ) -> Result<()> {
        let carried::Xband32S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(immediate).cast_unsigned(),
        })?;
        self.assembler.word(
            0x0a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &carried::Xband32S32<'_>,
    ) -> Result<()> {
        let carried::Xband32S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(immediate),
        })?;
        self.assembler.word(
            0x0a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XBand64(&mut self, operands: &carried::XBand64<'_>) -> Result<()> {
        let carried::XBand64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x8a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &carried::Xband64S8<'_>,
    ) -> Result<()> {
        let carried::Xband64S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(immediate).cast_unsigned(),
        })?;
        self.assembler.word(
            0x8a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &carried::Xband64S32<'_>,
    ) -> Result<()> {
        let carried::Xband64S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i32::from_ne_bytes(immediate.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0x8a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XBor32(&mut self, operands: &carried::XBor32<'_>) -> Result<()> {
        let carried::XBor32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x2a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &carried::Xbor32S8<'_>,
    ) -> Result<()> {
        let carried::Xbor32S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(immediate).cast_unsigned(),
        })?;
        self.assembler.word(
            0x2a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &carried::Xbor32S32<'_>,
    ) -> Result<()> {
        let carried::Xbor32S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(immediate),
        })?;
        self.assembler.word(
            0x2a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XBor64(&mut self, operands: &carried::XBor64<'_>) -> Result<()> {
        let carried::XBor64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xaa00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &carried::Xbor64S8<'_>,
    ) -> Result<()> {
        let carried::Xbor64S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(immediate).cast_unsigned(),
        })?;
        self.assembler.word(
            0xaa00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &carried::Xbor64S32<'_>,
    ) -> Result<()> {
        let carried::Xbor64S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i32::from_ne_bytes(immediate.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xaa00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XBxor32(&mut self, operands: &carried::XBxor32<'_>) -> Result<()> {
        let carried::XBxor32 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x4a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        let carried::Xbxor32S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(immediate).cast_unsigned(),
        })?;
        self.assembler.word(
            0x4a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        let carried::Xbxor32S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(immediate),
        })?;
        self.assembler.word(
            0x4a00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XBxor64(&mut self, operands: &carried::XBxor64<'_>) -> Result<()> {
        let carried::XBxor64 { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xca00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        let carried::Xbxor64S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(immediate).cast_unsigned(),
        })?;
        self.assembler.word(
            0xca00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        let carried::Xbxor64S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(i32::from_ne_bytes(immediate.to_ne_bytes()))
                .cast_unsigned(),
        })?;
        self.assembler.word(
            0xca00_0000
                | ((second_scratch()).bits() << 16)
                | ((scratch()).bits() << 5)
                | (scratch()).bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XBnot32(&mut self, operands: &carried::XBnot32<'_>) -> Result<()> {
        let carried::XBnot32 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler
            .word(0x2a20_03e0 | (scratch().bits() << 16) | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XBnot64(&mut self, operands: &carried::XBnot64<'_>) -> Result<()> {
        let carried::XBnot64 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler
            .word(0xaa20_03e0 | (scratch().bits() << 16) | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmin32U(&mut self, operands: &carried::Xmin32U<'_>) -> Result<()> {
        let carried::Xmin32U { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        self.assembler.word(
            0x1a80_0000
                | (second_scratch().bits() << 16)
                | (Condition::CarryClear.bits() << 12)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmin32S(&mut self, operands: &carried::Xmin32S<'_>) -> Result<()> {
        let carried::Xmin32S { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        self.assembler.word(
            0x1a80_0000
                | (second_scratch().bits() << 16)
                | (Condition::Less.bits() << 12)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmax32U(&mut self, operands: &carried::Xmax32U<'_>) -> Result<()> {
        let carried::Xmax32U { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        self.assembler.word(
            0x1a80_0000
                | (second_scratch().bits() << 16)
                | (Condition::Above.bits() << 12)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmax32S(&mut self, operands: &carried::Xmax32S<'_>) -> Result<()> {
        let carried::Xmax32S { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        self.assembler.word(
            0x1a80_0000
                | (second_scratch().bits() << 16)
                | (Condition::Greater.bits() << 12)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmin64U(&mut self, operands: &carried::Xmin64U<'_>) -> Result<()> {
        let carried::Xmin64U { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        self.assembler.word(
            0x9a80_0000
                | (second_scratch().bits() << 16)
                | (Condition::CarryClear.bits() << 12)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmin64S(&mut self, operands: &carried::Xmin64S<'_>) -> Result<()> {
        let carried::Xmin64S { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        self.assembler.word(
            0x9a80_0000
                | (second_scratch().bits() << 16)
                | (Condition::Less.bits() << 12)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmax64U(&mut self, operands: &carried::Xmax64U<'_>) -> Result<()> {
        let carried::Xmax64U { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        self.assembler.word(
            0x9a80_0000
                | (second_scratch().bits() << 16)
                | (Condition::Above.bits() << 12)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xmax64S(&mut self, operands: &carried::Xmax64S<'_>) -> Result<()> {
        let carried::Xmax64S { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        self.assembler.word(
            0x9a80_0000
                | (second_scratch().bits() << 16)
                | (Condition::Greater.bits() << 12)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &carried::XSelect32<'_>,
    ) -> Result<()> {
        let carried::XSelect32 {
            into,
            condition,
            if_true,
            if_false,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: condition.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb1f_013f)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: if_true.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: if_false.register,
            width: Width::Word,
        })?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::NotEqual.bits() << 12)
                | (second_scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &carried::XSelect64<'_>,
    ) -> Result<()> {
        let carried::XSelect64 {
            into,
            condition,
            if_true,
            if_false,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: condition.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb1f_013f)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: if_true.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: if_false.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::NotEqual.bits() << 12)
                | (second_scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Trap(&mut self, operands: &carried::Trap<'_>) -> Result<()> {
        let carried::Trap { .. } = *operands;
        let Some(declared) = fault(Opcode::Trap) else {
            bail!(
                InvalidData,
                "the registry answers no reason for the one row whose whole \
                 meaning is to stop"
            )
        };
        self.return_fault(declared.reason().code())
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        operands: &carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        let carried::CallIndirectHost {
            syscall: encoded_syscall,
        } = *operands;
        let Some(syscall) = Id::from_byte(encoded_syscall) else {
            bail!(
                InvalidInput,
                "no generic host operation is registered as {encoded_syscall}"
            )
        };
        self.assembler.word(0xaa13_03e0)?;
        self.assembler.word(0xaa14_03e1)?;
        self.assembler.word(0xf81f_0ffe)?;
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "no relocation slot remains for host operation {syscall:?}"
            )
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::Host(syscall),
        });
        self.assembler.word(0xf841_07fe)
    }

    #[inline]
    fn emit_Xpcadd(&mut self, operands: &carried::Xpcadd<'_>) -> Result<()> {
        let carried::Xpcadd { into, address } = *operands;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(address),
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XmovFp(&mut self, operands: &carried::XmovFp<'_>) -> Result<()> {
        let carried::XmovFp { into } = *operands;
        // X21 is the saved unwind position, apart from the reserved guest
        // frame.
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: ::polyasm_format::register::Register::R30,
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XmovLr(&mut self, operands: &carried::XmovLr<'_>) -> Result<()> {
        let carried::XmovLr { into } = *operands;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: super::Register::X30,
            width: Width::Doubleword,
        })
    }

    /// Reverses the low two bytes and clears every bit above them.
    #[inline]
    fn emit_Bswap16(&mut self, operands: &carried::Bswap16<'_>) -> Result<()> {
        let carried::Bswap16 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler
            .word(0x5ac0_0800 | (scratch().bits() << 5) | scratch().bits())?;
        self.assembler
            .word(0x5310_7c00 | (scratch().bits() << 5) | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Bswap32(&mut self, operands: &carried::Bswap32<'_>) -> Result<()> {
        let carried::Bswap32 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler
            .word(0x5ac0_0800 | (scratch().bits() << 5) | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Bswap64(&mut self, operands: &carried::Bswap64<'_>) -> Result<()> {
        let carried::Bswap64 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler
            .word(0xdac0_0c00 | (scratch().bits() << 5) | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        let carried::Xadd32UoverflowTrap { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x2b0a_0129)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        let carried::Xadd64UoverflowTrap { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xab0a_0129)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &carried::XMulHi64S<'_>,
    ) -> Result<()> {
        let carried::XMulHi64S { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9b40_7c00
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &carried::XMulHi64U<'_>,
    ) -> Result<()> {
        let carried::XMulHi64U { into, lhs, rhs } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9bc0_7c00
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &carried::Xbmask32<'_>,
    ) -> Result<()> {
        let carried::Xbmask32 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::NotEqual.inverted() << 12)
                | scratch().bits(),
        )?;
        self.assembler
            .word(0x4b00_03e0 | (scratch().bits() << 16) | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &carried::Xbmask64<'_>,
    ) -> Result<()> {
        let carried::Xbmask64 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb1f_013f)?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::NotEqual.inverted() << 12)
                | scratch().bits(),
        )?;
        self.assembler
            .word(0xcb00_03e0 | (scratch().bits() << 16) | scratch().bits())?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        let carried::XLoad16BeU32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x7940_012a)?;
        self.assembler.word(0x5ac0_054a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        let carried::XLoad16BeS32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x7940_012a)?;
        self.assembler.word(0x5ac0_054a)?;
        self.assembler.word(0x1300_3d4a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        let carried::XLoad32BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        self.assembler.word(0x5ac0_094a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        let carried::XLoad64BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        self.assembler.word(0xdac0_0d4a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        let carried::XStore16BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x5ac0_054a)?;
        self.assembler.word(0x7900_012a)
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        let carried::XStore32BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x5ac0_094a)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        let carried::XStore64BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xdac0_0d4a)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        let carried::Fload32BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        self.assembler.word(0x5ac0_094a)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        let carried::Fload64BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        self.assembler.word(0xdac0_0d4a)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        let carried::Fstore32BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xb940_016a)?;
        self.assembler.word(0x5ac0_094a)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        let carried::Fstore64BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xf940_016a)?;
        self.assembler.word(0xdac0_0d4a)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        let carried::Fload32LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        let carried::Fload64LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        let carried::Fstore32LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xb940_016a)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        let carried::Fstore64LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xf940_016a)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        operands: &carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        let carried::Fload32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        operands: &carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        let carried::Fload64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        operands: &carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        let carried::Fstore32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xb940_016a)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        operands: &carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        let carried::Fstore64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xf940_016a)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        let carried::Fload32LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        let carried::Fload64LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        let carried::Fstore32LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xb940_016a)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        let carried::Fstore64LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xf940_016a)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        let carried::Fload32LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        let carried::Fload64LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        let carried::Fstore32LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xb940_016a)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        let carried::Fstore64LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        let offset = super::floating_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xf940_016a)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &carried::VLoad128O32<'_>,
    ) -> Result<()> {
        let carried::VLoad128O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x3dc0_0120)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        let carried::Vstore128LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0x3dc0_0160)?;
        self.assembler.word(0x3d80_0120)
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &carried::VLoad128Z<'_>,
    ) -> Result<()> {
        let carried::VLoad128Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x3dc0_0120)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        let carried::Vstore128LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0x3dc0_0160)?;
        self.assembler.word(0x3d80_0120)
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &carried::VLoad128G32<'_>,
    ) -> Result<()> {
        let carried::VLoad128G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x3dc0_0120)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        let carried::Vstore128LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0x3dc0_0160)?;
        self.assembler.word(0x3d80_0120)
    }

    #[inline]
    fn emit_Fmov(&mut self, operands: &carried::Fmov<'_>) -> Result<()> {
        let carried::Fmov { into, from } = *operands;
        let source = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(source),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf940_012a)?;
        let destination = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(destination),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_Vmov(&mut self, operands: &carried::Vmov<'_>) -> Result<()> {
        let carried::Vmov { into, from } = *operands;
        let source = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(source),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc0_0120)?;
        let destination = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(destination),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &carried::BitcastIntFromFloat32<'_>,
    ) -> Result<()> {
        let carried::BitcastIntFromFloat32 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xb940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        operands: &carried::BitcastIntFromFloat64<'_>,
    ) -> Result<()> {
        let carried::BitcastIntFromFloat64 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &carried::BitcastFloatFromInt32<'_>,
    ) -> Result<()> {
        let carried::BitcastFloatFromInt32 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        // The float cell owns 64 bits even for a 32-bit bitcast.
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        operands: &carried::BitcastFloatFromInt64<'_>,
    ) -> Result<()> {
        let carried::BitcastFloatFromInt64 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &carried::FConst32<'_>,
    ) -> Result<()> {
        let carried::FConst32 { into, value } = *operands;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: u64::from(value),
        })?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &carried::FConst64<'_>,
    ) -> Result<()> {
        let carried::FConst64 { into, immediate } = *operands;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: immediate.cast_unsigned(),
        })?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_Feq32(&mut self, operands: &carried::Feq32<'_>) -> Result<()> {
        let carried::Feq32 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400122)?;
        self.assembler.word(0x1e22_2020)?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::Equal.inverted() << 12)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Fneq32(&mut self, operands: &carried::Fneq32<'_>) -> Result<()> {
        let carried::Fneq32 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400122)?;
        self.assembler.word(0x1e22_2020)?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::NotEqual.inverted() << 12)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Flt32(&mut self, operands: &carried::Flt32<'_>) -> Result<()> {
        let carried::Flt32 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400122)?;
        self.assembler.word(0x1e22_2020)?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::Minus.inverted() << 12)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Flteq32(&mut self, operands: &carried::Flteq32<'_>) -> Result<()> {
        let carried::Flteq32 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400122)?;
        self.assembler.word(0x1e22_2020)?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::BelowOrEqual.inverted() << 12)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Feq64(&mut self, operands: &carried::Feq64<'_>) -> Result<()> {
        let carried::Feq64 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400122)?;
        self.assembler.word(0x1e62_2020)?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::Equal.inverted() << 12)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Fneq64(&mut self, operands: &carried::Fneq64<'_>) -> Result<()> {
        let carried::Fneq64 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400122)?;
        self.assembler.word(0x1e62_2020)?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::NotEqual.inverted() << 12)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Flt64(&mut self, operands: &carried::Flt64<'_>) -> Result<()> {
        let carried::Flt64 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400122)?;
        self.assembler.word(0x1e62_2020)?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::Minus.inverted() << 12)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Flteq64(&mut self, operands: &carried::Flteq64<'_>) -> Result<()> {
        let carried::Flteq64 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400122)?;
        self.assembler.word(0x1e62_2020)?;
        self.assembler.word(
            0x1a9f_07e0
                | (Condition::BelowOrEqual.inverted() << 12)
                | scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &carried::FSelect32<'_>,
    ) -> Result<()> {
        let carried::FSelect32 {
            into,
            condition,
            if_true,
            if_false,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: condition.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb1f_013f)?;
        let offset = super::floating_offset(if_true.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        let offset = super::floating_offset(if_false.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400122)?;
        self.assembler.word(0x1e22_1c20)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &carried::FSelect64<'_>,
    ) -> Result<()> {
        let carried::FSelect64 {
            into,
            condition,
            if_true,
            if_false,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: condition.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb1f_013f)?;
        let offset = super::floating_offset(if_true.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        let offset = super::floating_offset(if_false.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400122)?;
        self.assembler.word(0x1e62_1c20)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &carried::F32FromF64<'_>,
    ) -> Result<()> {
        let carried::F32FromF64 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        self.assembler.word(0x1e62_4020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &carried::F64FromF32<'_>,
    ) -> Result<()> {
        let carried::F64FromF32 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        self.assembler.word(0x1e22_c020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &carried::F32FromX32S<'_>,
    ) -> Result<()> {
        let carried::F32FromX32S { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x1e22_0120)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &carried::F32FromX32U<'_>,
    ) -> Result<()> {
        let carried::F32FromX32U { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x1e23_0120)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &carried::F32FromX64S<'_>,
    ) -> Result<()> {
        let carried::F32FromX64S { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x9e22_0120)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &carried::F32FromX64U<'_>,
    ) -> Result<()> {
        let carried::F32FromX64U { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x9e23_0120)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &carried::F64FromX32S<'_>,
    ) -> Result<()> {
        let carried::F64FromX32S { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x1e62_0120)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &carried::F64FromX32U<'_>,
    ) -> Result<()> {
        let carried::F64FromX32U { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x1e63_0120)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &carried::F64FromX64S<'_>,
    ) -> Result<()> {
        let carried::F64FromX64S { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x9e62_0120)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &carried::F64FromX64U<'_>,
    ) -> Result<()> {
        let carried::F64FromX64U { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x9e63_0120)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &carried::X32FromF32S<'_>,
    ) -> Result<()> {
        let carried::X32FromF32S { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400120)?;
        self.assembler.word(0x1e20_2000)?;
        let number =
            self.assembler.pending_conditional(Condition::NoOverflow)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let number_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: number,
            landing: number_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from((-2_147_483_648_f32).to_bits()),
        })?;
        self.assembler.word(0x1e27_0161)?;
        self.assembler.word(0x1e21_2000)?;
        let lower = self
            .assembler
            .pending_conditional(Condition::GreaterOrEqual)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let lower_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: lower,
            landing: lower_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(2_147_483_648_f32.to_bits()),
        })?;
        self.assembler.word(0x1e27_0161)?;
        self.assembler.word(0x1e21_2000)?;
        let upper = self.assembler.pending_conditional(Condition::Less)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let upper_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: upper,
            landing: upper_landing,
        })?;
        self.assembler.word(0x1e38_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &carried::X32FromF32U<'_>,
    ) -> Result<()> {
        let carried::X32FromF32U { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400120)?;
        self.assembler.word(0x1e20_2000)?;
        let number =
            self.assembler.pending_conditional(Condition::NoOverflow)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let number_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: number,
            landing: number_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from((-1_f32).to_bits()),
        })?;
        self.assembler.word(0x1e27_0161)?;
        self.assembler.word(0x1e21_2000)?;
        let lower = self.assembler.pending_conditional(Condition::Greater)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let lower_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: lower,
            landing: lower_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(4_294_967_296_f32.to_bits()),
        })?;
        self.assembler.word(0x1e27_0161)?;
        self.assembler.word(0x1e21_2000)?;
        let upper = self.assembler.pending_conditional(Condition::Less)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let upper_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: upper,
            landing: upper_landing,
        })?;
        self.assembler.word(0x1e39_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &carried::X32FromF64S<'_>,
    ) -> Result<()> {
        let carried::X32FromF64S { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400120)?;
        self.assembler.word(0x1e60_2000)?;
        let number =
            self.assembler.pending_conditional(Condition::NoOverflow)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let number_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: number,
            landing: number_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: (-2_147_483_649_f64).to_bits(),
        })?;
        self.assembler.word(0x9e67_0161)?;
        self.assembler.word(0x1e61_2000)?;
        let lower = self.assembler.pending_conditional(Condition::Greater)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let lower_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: lower,
            landing: lower_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: 2_147_483_648_f64.to_bits(),
        })?;
        self.assembler.word(0x9e67_0161)?;
        self.assembler.word(0x1e61_2000)?;
        let upper = self.assembler.pending_conditional(Condition::Less)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let upper_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: upper,
            landing: upper_landing,
        })?;
        self.assembler.word(0x1e78_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &carried::X32FromF64U<'_>,
    ) -> Result<()> {
        let carried::X32FromF64U { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400120)?;
        self.assembler.word(0x1e60_2000)?;
        let number =
            self.assembler.pending_conditional(Condition::NoOverflow)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let number_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: number,
            landing: number_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: (-1_f64).to_bits(),
        })?;
        self.assembler.word(0x9e67_0161)?;
        self.assembler.word(0x1e61_2000)?;
        let lower = self.assembler.pending_conditional(Condition::Greater)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let lower_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: lower,
            landing: lower_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: 4_294_967_296_f64.to_bits(),
        })?;
        self.assembler.word(0x9e67_0161)?;
        self.assembler.word(0x1e61_2000)?;
        let upper = self.assembler.pending_conditional(Condition::Less)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let upper_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: upper,
            landing: upper_landing,
        })?;
        self.assembler.word(0x1e79_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &carried::X64FromF32S<'_>,
    ) -> Result<()> {
        let carried::X64FromF32S { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400120)?;
        self.assembler.word(0x1e20_2000)?;
        let number =
            self.assembler.pending_conditional(Condition::NoOverflow)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let number_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: number,
            landing: number_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from((-9_223_372_036_854_775_808_f32).to_bits()),
        })?;
        self.assembler.word(0x1e27_0161)?;
        self.assembler.word(0x1e21_2000)?;
        let lower = self
            .assembler
            .pending_conditional(Condition::GreaterOrEqual)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let lower_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: lower,
            landing: lower_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(9_223_372_036_854_775_808_f32.to_bits()),
        })?;
        self.assembler.word(0x1e27_0161)?;
        self.assembler.word(0x1e21_2000)?;
        let upper = self.assembler.pending_conditional(Condition::Less)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let upper_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: upper,
            landing: upper_landing,
        })?;
        self.assembler.word(0x9e38_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &carried::X64FromF32U<'_>,
    ) -> Result<()> {
        let carried::X64FromF32U { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400120)?;
        self.assembler.word(0x1e20_2000)?;
        let number =
            self.assembler.pending_conditional(Condition::NoOverflow)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let number_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: number,
            landing: number_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from((-1_f32).to_bits()),
        })?;
        self.assembler.word(0x1e27_0161)?;
        self.assembler.word(0x1e21_2000)?;
        let lower = self.assembler.pending_conditional(Condition::Greater)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let lower_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: lower,
            landing: lower_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(18_446_744_073_709_551_616_f32.to_bits()),
        })?;
        self.assembler.word(0x1e27_0161)?;
        self.assembler.word(0x1e21_2000)?;
        let upper = self.assembler.pending_conditional(Condition::Less)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let upper_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: upper,
            landing: upper_landing,
        })?;
        self.assembler.word(0x9e39_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &carried::X64FromF64S<'_>,
    ) -> Result<()> {
        let carried::X64FromF64S { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400120)?;
        self.assembler.word(0x1e60_2000)?;
        let number =
            self.assembler.pending_conditional(Condition::NoOverflow)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let number_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: number,
            landing: number_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: (-9_223_372_036_854_775_808_f64).to_bits(),
        })?;
        self.assembler.word(0x9e67_0161)?;
        self.assembler.word(0x1e61_2000)?;
        let lower = self
            .assembler
            .pending_conditional(Condition::GreaterOrEqual)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let lower_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: lower,
            landing: lower_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: 9_223_372_036_854_775_808_f64.to_bits(),
        })?;
        self.assembler.word(0x9e67_0161)?;
        self.assembler.word(0x1e61_2000)?;
        let upper = self.assembler.pending_conditional(Condition::Less)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let upper_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: upper,
            landing: upper_landing,
        })?;
        self.assembler.word(0x9e78_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &carried::X64FromF64U<'_>,
    ) -> Result<()> {
        let carried::X64FromF64U { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400120)?;
        self.assembler.word(0x1e60_2000)?;
        let number =
            self.assembler.pending_conditional(Condition::NoOverflow)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let number_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: number,
            landing: number_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: (-1_f64).to_bits(),
        })?;
        self.assembler.word(0x9e67_0161)?;
        self.assembler.word(0x1e61_2000)?;
        let lower = self.assembler.pending_conditional(Condition::Greater)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let lower_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: lower,
            landing: lower_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: 18_446_744_073_709_551_616_f64.to_bits(),
        })?;
        self.assembler.word(0x9e67_0161)?;
        self.assembler.word(0x1e61_2000)?;
        let upper = self.assembler.pending_conditional(Condition::Less)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X0,
            value: u64::from(self.status_trapped),
        })?;
        self.assembler.returns()?;
        let upper_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: upper,
            landing: upper_landing,
        })?;
        self.assembler.word(0x9e79_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        let carried::X32FromF32SSat { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400120)?;
        self.assembler.word(0x1e38_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        operands: &carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        let carried::X32FromF32USat { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400120)?;
        self.assembler.word(0x1e39_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        operands: &carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        let carried::X32FromF64SSat { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400120)?;
        self.assembler.word(0x1e78_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        operands: &carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        let carried::X32FromF64USat { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400120)?;
        self.assembler.word(0x1e79_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        operands: &carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        let carried::X64FromF32SSat { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400120)?;
        self.assembler.word(0x9e38_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        operands: &carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        let carried::X64FromF32USat { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400120)?;
        self.assembler.word(0x9e39_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        operands: &carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        let carried::X64FromF64SSat { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400120)?;
        self.assembler.word(0x9e78_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        operands: &carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        let carried::X64FromF64USat { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400120)?;
        self.assembler.word(0x9e79_0009)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &carried::FCopySign32<'_>,
    ) -> Result<()> {
        let carried::FCopySign32 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xb940_0169)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xb940_016a)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: 0x7fff_ffff,
        })?;
        self.assembler.word(0x8a0b_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: 0x8000_0000,
        })?;
        self.assembler.word(0x8a0b_014a)?;
        self.assembler.word(0xaa0a_0129)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xb900_0169)
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &carried::FCopySign64<'_>,
    ) -> Result<()> {
        let carried::FCopySign64 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xf940_0169)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xf940_016a)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: 0x7fff_ffff_ffff_ffff,
        })?;
        self.assembler.word(0x8a0b_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: 0x8000_0000_0000_0000,
        })?;
        self.assembler.word(0x8a0b_014a)?;
        self.assembler.word(0xaa0a_0129)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b0b_026b)?;
        self.assembler.word(0xf900_0169)
    }

    #[inline]
    fn emit_Fadd32(&mut self, operands: &carried::Fadd32<'_>) -> Result<()> {
        let carried::Fadd32 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400122)?;
        self.assembler.word(0x1e22_2820)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_Fsub32(&mut self, operands: &carried::Fsub32<'_>) -> Result<()> {
        let carried::Fsub32 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400122)?;
        self.assembler.word(0x1e22_3820)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_Fmul32(&mut self, operands: &carried::Fmul32<'_>) -> Result<()> {
        let carried::Fmul32 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400122)?;
        self.assembler.word(0x1e22_0820)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_Fdiv32(&mut self, operands: &carried::Fdiv32<'_>) -> Result<()> {
        let carried::Fdiv32 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400122)?;
        self.assembler.word(0x1e22_1820)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &carried::Fmaximum32<'_>,
    ) -> Result<()> {
        let carried::Fmaximum32 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400122)?;
        self.assembler.word(0x1e22_4820)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &carried::Fminimum32<'_>,
    ) -> Result<()> {
        let carried::Fminimum32 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400122)?;
        self.assembler.word(0x1e22_5820)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &carried::Ftrunc32<'_>,
    ) -> Result<()> {
        let carried::Ftrunc32 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        self.assembler.word(0x1e25_c020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &carried::Ffloor32<'_>,
    ) -> Result<()> {
        let carried::Ffloor32 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        self.assembler.word(0x1e25_4020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_Fceil32(&mut self, operands: &carried::Fceil32<'_>) -> Result<()> {
        let carried::Fceil32 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        self.assembler.word(0x1e24_c020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &carried::Fnearest32<'_>,
    ) -> Result<()> {
        let carried::Fnearest32 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        self.assembler.word(0x1e24_4020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_Fsqrt32(&mut self, operands: &carried::Fsqrt32<'_>) -> Result<()> {
        let carried::Fsqrt32 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        self.assembler.word(0x1e21_c020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    fn emit_Fexp32(&mut self, operands: &carried::Fexp32<'_>) -> Result<()> {
        use ::wasm_direct_core::math::consts::{
            ELEMENTARY_EXP_LOWER, ELEMENTARY_EXP_TERMS, ELEMENTARY_EXP_UPPER,
            ELEMENTARY_F64_BIAS, ELEMENTARY_F64_SHIFT, ELEMENTARY_LN_2,
            ELEMENTARY_LOG2_E,
        };
        let carried::Fexp32 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?; // add x9, x19, x9
        self.assembler.word(0xbd40_0120)?; // ldr s0, [x9]
        self.assembler.word(0x1e22_c000)?; // fcvt d0, s0
        self.assembler.word(0x1e60_2000)?; // fcmp d0, d0
        let number =
            self.assembler.pending_conditional(Condition::NoOverflow)?;
        let nan = self.assembler.pending_jump()?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: number,
            landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: ELEMENTARY_EXP_UPPER.to_bits(),
        })?;
        self.assembler.word(0x9e67_0122)?; // fmov d2, x9
        self.assembler.word(0x1e62_2000)?; // fcmp d0, d2
        let upper = self.assembler.pending_conditional(Condition::Greater)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: ELEMENTARY_EXP_LOWER.to_bits(),
        })?;
        self.assembler.word(0x9e67_0122)?; // fmov d2, x9
        self.assembler.word(0x1e62_2000)?; // fcmp d0, d2
        let lower = self.assembler.pending_conditional(Condition::Less)?;

        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: ELEMENTARY_LOG2_E.to_bits(),
        })?;
        self.assembler.word(0x9e67_0122)?; // fmov d2, x9
        self.assembler.word(0x1e62_0801)?; // fmul d1, d0, d2
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: 0.5_f64.to_bits(),
        })?;
        self.assembler.word(0x9e67_0122)?; // fmov d2, x9
        self.assembler.word(0x1e60_2028)?; // fcmp d1, #0
        let positive = self
            .assembler
            .pending_conditional(Condition::GreaterOrEqual)?;
        self.assembler.word(0x1e61_4042)?; // fneg d2, d2
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: positive,
            landing,
        })?;
        self.assembler.word(0x1e62_2821)?; // fadd d1, d1, d2
        self.assembler.word(0x1e78_002a)?; // fcvtzs w10, d1
        self.assembler.word(0x1e62_0141)?; // scvtf d1, w10
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: ELEMENTARY_LN_2.to_bits(),
        })?;
        self.assembler.word(0x9e67_0122)?; // fmov d2, x9
        self.assembler.word(0x1e62_0821)?; // fmul d1, d1, d2
        self.assembler.word(0x1e61_3800)?; // fsub d0, d0, d1
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: 1.0_f64.to_bits(),
        })?;
        self.assembler.word(0x9e67_0121)?; // fmov d1, x9: term
        self.assembler.word(0x9e67_0123)?; // fmov d3, x9: sum
        for divisor in 1..=ELEMENTARY_EXP_TERMS {
            self.assembler.immediate(Immediate {
                destination: scratch(),
                value: divisor.to_f64_rounded().to_bits(),
            })?;
            self.assembler.word(0x9e67_0122)?; // fmov d2, x9
            self.assembler.word(0x1e62_1804)?; // fdiv d4, d0, d2
            self.assembler.word(0x1e64_0821)?; // fmul d1, d1, d4
            self.assembler.word(0x1e61_2863)?; // fadd d3, d3, d1
        }
        self.assembler
            .word(0x1100_014a | (ELEMENTARY_F64_BIAS.cast_unsigned() << 10))?;
        // Form the binary64 scale from the reduced exponent.
        self.assembler.word(
            0xd340_014a
                | ((64 - ELEMENTARY_F64_SHIFT) << 16)
                | ((63 - ELEMENTARY_F64_SHIFT) << 10),
        )?;
        self.assembler.word(0x9e67_0142)?; // fmov d2, x10
        self.assembler.word(0x1e62_0860)?; // fmul d0, d3, d2
        let computed = self.assembler.pending_jump()?;

        let landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: upper,
            landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: f64::INFINITY.to_bits(),
        })?;
        self.assembler.word(0x9e67_0120)?; // fmov d0, x9
        let infinite = self.assembler.pending_jump()?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: lower,
            landing,
        })?;
        self.assembler.word(0x9e67_03e0)?; // fmov d0, xzr
        let landing = self.assembler.written;
        for transfer in [nan, computed, infinite] {
            self.assembler.resolve(Resolved { transfer, landing })?;
        }
        self.assembler.word(0x1e62_4000)?; // fcvt s0, d0
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd00_0120)
    }

    #[inline]
    fn emit_Fneg32(&mut self, operands: &carried::Fneg32<'_>) -> Result<()> {
        let carried::Fneg32 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        self.assembler.word(0x1e21_4020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_Fabs32(&mut self, operands: &carried::Fabs32<'_>) -> Result<()> {
        let carried::Fabs32 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd400121)?;
        self.assembler.word(0x1e20_c020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xbd000120)
    }

    #[inline]
    fn emit_Fadd64(&mut self, operands: &carried::Fadd64<'_>) -> Result<()> {
        let carried::Fadd64 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400122)?;
        self.assembler.word(0x1e62_2820)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_Fsub64(&mut self, operands: &carried::Fsub64<'_>) -> Result<()> {
        let carried::Fsub64 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400122)?;
        self.assembler.word(0x1e62_3820)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_Fmul64(&mut self, operands: &carried::Fmul64<'_>) -> Result<()> {
        let carried::Fmul64 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400122)?;
        self.assembler.word(0x1e62_0820)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_Fdiv64(&mut self, operands: &carried::Fdiv64<'_>) -> Result<()> {
        let carried::Fdiv64 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400122)?;
        self.assembler.word(0x1e62_1820)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &carried::Fmaximum64<'_>,
    ) -> Result<()> {
        let carried::Fmaximum64 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400122)?;
        self.assembler.word(0x1e62_4820)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &carried::Fminimum64<'_>,
    ) -> Result<()> {
        let carried::Fminimum64 { into, lhs, rhs } = *operands;
        let offset = super::floating_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        let offset = super::floating_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400122)?;
        self.assembler.word(0x1e62_5820)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &carried::Ftrunc64<'_>,
    ) -> Result<()> {
        let carried::Ftrunc64 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        self.assembler.word(0x1e65_c020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &carried::Ffloor64<'_>,
    ) -> Result<()> {
        let carried::Ffloor64 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        self.assembler.word(0x1e65_4020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_Fceil64(&mut self, operands: &carried::Fceil64<'_>) -> Result<()> {
        let carried::Fceil64 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        self.assembler.word(0x1e64_c020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &carried::Fnearest64<'_>,
    ) -> Result<()> {
        let carried::Fnearest64 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        self.assembler.word(0x1e64_4020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_Fsqrt64(&mut self, operands: &carried::Fsqrt64<'_>) -> Result<()> {
        let carried::Fsqrt64 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        self.assembler.word(0x1e61_c020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_Fneg64(&mut self, operands: &carried::Fneg64<'_>) -> Result<()> {
        let carried::Fneg64 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        self.assembler.word(0x1e61_4020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_Fabs64(&mut self, operands: &carried::Fabs64<'_>) -> Result<()> {
        let carried::Fabs64 { into, from } = *operands;
        let offset = super::floating_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd400121)?;
        self.assembler.word(0x1e60_c020)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xfd000120)
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &carried::Vconst128<'_>,
    ) -> Result<()> {
        let carried::Vconst128 { into, value } = *operands;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: value.low_half(),
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: value.high_half(),
        })?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf900_012a)?;
        self.assembler.word(0xf900_052b)
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        let carried::VLoad8x8SZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0x0c40_7120)?;
        self.assembler.word(0x0f08_a400)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        let carried::VLoad8x8UZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0x0c40_7120)?;
        self.assembler.word(0x2f08_a400)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        let carried::VLoad16x4LeSZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0x0c40_7520)?;
        self.assembler.word(0x0f10_a400)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        let carried::VLoad16x4LeUZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0x0c40_7520)?;
        self.assembler.word(0x2f10_a400)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        let carried::VLoad32x2LeSZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0x0c40_7920)?;
        self.assembler.word(0x0f20_a400)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        let carried::VLoad32x2LeUZ {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0x0c40_7920)?;
        self.assembler.word(0x2f20_a400)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        let carried::XExtractV8x16 {
            into,
            from,
            immediate,
        } = *operands;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset) + u64::from(immediate),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        let carried::XExtractV16x8 {
            into,
            from,
            immediate,
        } = *operands;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset) + u64::from(immediate) * 2,
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x7940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        let carried::XExtractV32x4 {
            into,
            from,
            immediate,
        } = *operands;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset) + u64::from(immediate) * 4,
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xb940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        let carried::XExtractV64x2 {
            into,
            from,
            immediate,
        } = *operands;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset) + u64::from(immediate) * 8,
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        let carried::FExtractV32x4 {
            into,
            from,
            immediate,
        } = *operands;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset) + u64::from(immediate) * 4,
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xb940_012a)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        let carried::FExtractV64x2 {
            into,
            from,
            immediate,
        } = *operands;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset) + u64::from(immediate) * 8,
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf940_012a)?;
        let offset = super::floating_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &carried::VInsertX8<'_>,
    ) -> Result<()> {
        let carried::VInsertX8 {
            into,
            from,
            lane_source,
            lane,
        } = *operands;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: lane_source.register,
            width: Width::Doubleword,
        })?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset) + u64::from(lane),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3900_012a)
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &carried::VInsertX16<'_>,
    ) -> Result<()> {
        let carried::VInsertX16 {
            into,
            from,
            lane_source,
            lane,
        } = *operands;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: lane_source.register,
            width: Width::Doubleword,
        })?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset) + u64::from(lane) * 2,
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x7900_012a)
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &carried::VInsertX32<'_>,
    ) -> Result<()> {
        let carried::VInsertX32 {
            into,
            from,
            lane_source,
            lane,
        } = *operands;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: lane_source.register,
            width: Width::Doubleword,
        })?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset) + u64::from(lane) * 4,
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &carried::VInsertX64<'_>,
    ) -> Result<()> {
        let carried::VInsertX64 {
            into,
            from,
            lane_source,
            lane,
        } = *operands;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: lane_source.register,
            width: Width::Doubleword,
        })?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset) + u64::from(lane) * 8,
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &carried::VInsertF32<'_>,
    ) -> Result<()> {
        let carried::VInsertF32 {
            into,
            from,
            lane_source,
            lane,
        } = *operands;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::floating_offset(lane_source.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xb940_012a)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset) + u64::from(lane) * 4,
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &carried::VInsertF64<'_>,
    ) -> Result<()> {
        let carried::VInsertF64 {
            into,
            from,
            lane_source,
            lane,
        } = *operands;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::floating_offset(lane_source.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf940_012a)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset) + u64::from(lane) * 8,
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &carried::VShuffle<'_>,
    ) -> Result<()> {
        let carried::VShuffle {
            into,
            lhs,
            rhs,
            mask,
        } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler
            .word(0x3dc0_0120 | VectorRegister::V1.bits())?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: mask.low_half(),
        })?;
        self.assembler.word(0x9e67_0123)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: mask.high_half(),
        })?;
        self.assembler.word(0x4e18_1d43)?;
        self.assembler.word(0x4e03_2020)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_Xadd128(&mut self, operands: &carried::Xadd128<'_>) -> Result<()> {
        let carried::Xadd128 {
            into_low,
            into_high,
            lhs_low,
            lhs_high,
            rhs_low,
            rhs_high,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs_low.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: lhs_high.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: rhs_low.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: rhs_high.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xab0b_0129)?;
        self.assembler.word(0xba0c_014a)?;
        self.assembler.store_guest(GuestStore {
            destination: into_low.register,
            source: scratch(),
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into_high.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xsub128(&mut self, operands: &carried::Xsub128<'_>) -> Result<()> {
        let carried::Xsub128 {
            into_low,
            into_high,
            lhs_low,
            lhs_high,
            rhs_low,
            rhs_high,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs_low.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: lhs_high.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: rhs_low.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: rhs_high.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0b_0129)?;
        self.assembler.word(0xfa0c_014a)?;
        self.assembler.store_guest(GuestStore {
            destination: into_low.register,
            source: scratch(),
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into_high.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        let carried::Xwidemul64S {
            into_low,
            into_high,
            lhs,
            rhs,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9b00_7c00
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5)
                | super::Register::X11.bits(),
        )?;
        self.assembler.word(
            0x9b40_7c00
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into_low.register,
            source: super::Register::X11,
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into_high.register,
            source: super::Register::X12,
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        let carried::Xwidemul64U {
            into_low,
            into_high,
            lhs,
            rhs,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x9b00_7c00
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5)
                | super::Register::X11.bits(),
        )?;
        self.assembler.word(
            0x9bc0_7c00
                | (second_scratch().bits() << 16)
                | (scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into_low.register,
            source: super::Register::X11,
            width: Width::Doubleword,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into_high.register,
            source: super::Register::X12,
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        let carried::AtomicLoadI8 {
            into,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0x08df_fd2a)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicLoadI16Little {
            into,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0x48df_fd2a)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicLoadI16Big {
            into,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0x48df_fd2a)?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicLoadI32Little {
            into,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0x88df_fd2a)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicLoadI32Big {
            into,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0x88df_fd2a)?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicLoadI64Little {
            into,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0xc8df_fd2a)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicLoadI64Big {
            into,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0xc8df_fd2a)?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        let carried::AtomicStoreI8 {
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: operand.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x089f_fd2a)
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &carried::AtomicStoreI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicStoreI16Little {
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: operand.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x489f_fd2a)
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicStoreI16Big {
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: operand.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x489f_fd2a)
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &carried::AtomicStoreI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicStoreI32Little {
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: operand.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x889f_fd2a)
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicStoreI32Big {
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: operand.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x889f_fd2a)
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &carried::AtomicStoreI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicStoreI64Little {
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: operand.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xc89f_fd2a)
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicStoreI64Big {
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: operand.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0xc89f_fd2a)
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &carried::AtomicCompareAndSwapI8<'_>,
    ) -> Result<()> {
        let carried::AtomicCompareAndSwapI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: into.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x085f_fd2a)?;
        self.assembler.word(0x5300_1d6e)?;
        self.assembler.word(0x6b0e_015f)?;
        let failed = self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.word(0x080d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        let finished = self.assembler.pending_jump()?;
        let failure = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: failed,
            landing: failure,
        })?;
        self.assembler.word(0xd503_3f5f)?;
        let done = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: finished,
            landing: done,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicCompareAndSwapI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: into.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(0x5300_3d6e)?;
        self.assembler.word(0x6b0e_015f)?;
        let failed = self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        let finished = self.assembler.pending_jump()?;
        let failure = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: failed,
            landing: failure,
        })?;
        self.assembler.word(0xd503_3f5f)?;
        let done = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: finished,
            landing: done,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicCompareAndSwapI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: into.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x5ac0_0400
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x5300_3d6e)?;
        self.assembler.word(0x6b0e_015f)?;
        let failed = self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        let finished = self.assembler.pending_jump()?;
        let failure = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: failed,
            landing: failure,
        })?;
        self.assembler.word(0xd503_3f5f)?;
        let done = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: finished,
            landing: done,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicCompareAndSwapI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: into.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(0x6b0b_015f)?;
        let failed = self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        let finished = self.assembler.pending_jump()?;
        let failure = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: failed,
            landing: failure,
        })?;
        self.assembler.word(0xd503_3f5f)?;
        let done = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: finished,
            landing: done,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicCompareAndSwapI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: into.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0x5ac0_0800
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x6b0b_015f)?;
        let failed = self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        let finished = self.assembler.pending_jump()?;
        let failure = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: failed,
            landing: failure,
        })?;
        self.assembler.word(0xd503_3f5f)?;
        let done = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: finished,
            landing: done,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicCompareAndSwapI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: into.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(0xeb0b_015f)?;
        let failed = self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        let finished = self.assembler.pending_jump()?;
        let failure = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: failed,
            landing: failure,
        })?;
        self.assembler.word(0xd503_3f5f)?;
        let done = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: finished,
            landing: done,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicCompareAndSwapI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: into.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(
            0xdac0_0c00
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0xeb0b_015f)?;
        let failed = self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        let finished = self.assembler.pending_jump()?;
        let failure = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: failed,
            landing: failure,
        })?;
        self.assembler.word(0xd503_3f5f)?;
        let done = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: finished,
            landing: done,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        let carried::AtomicAddI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x085f_fd2a)?;
        self.assembler.word(0x0b0b_014c)?;
        self.assembler.word(0x080d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicAddI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(0x0b0b_014c)?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicAddI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x0b0b_014c)?;
        self.assembler.word(
            0x5ac0_0400
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicAddI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(0x0b0b_014c)?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicAddI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x0b0b_014c)?;
        self.assembler.word(
            0x5ac0_0800
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicAddI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(0x8b0b_014c)?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicAddI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x8b0b_014c)?;
        self.assembler.word(
            0xdac0_0c00
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        let carried::AtomicSubI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x085f_fd2a)?;
        self.assembler.word(0x4b0b_014c)?;
        self.assembler.word(0x080d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicSubI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(0x4b0b_014c)?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicSubI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x4b0b_014c)?;
        self.assembler.word(
            0x5ac0_0400
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicSubI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(0x4b0b_014c)?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicSubI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x4b0b_014c)?;
        self.assembler.word(
            0x5ac0_0800
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicSubI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(0xcb0b_014c)?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicSubI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0xcb0b_014c)?;
        self.assembler.word(
            0xdac0_0c00
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        let carried::AtomicAndI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x085f_fd2a)?;
        self.assembler.word(0x0a0b_014c)?;
        self.assembler.word(0x080d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicAndI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(0x0a0b_014c)?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicAndI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x0a0b_014c)?;
        self.assembler.word(
            0x5ac0_0400
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicAndI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(0x0a0b_014c)?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicAndI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x0a0b_014c)?;
        self.assembler.word(
            0x5ac0_0800
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicAndI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(0x8a0b_014c)?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicAndI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x8a0b_014c)?;
        self.assembler.word(
            0xdac0_0c00
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        let carried::AtomicNandI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x085f_fd2a)?;
        self.assembler.word(0x0a0b_014c)?;
        self.assembler.word(0x2a2c_03ec)?;
        self.assembler.word(0x080d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicNandI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(0x0a0b_014c)?;
        self.assembler.word(0x2a2c_03ec)?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicNandI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x0a0b_014c)?;
        self.assembler.word(0x2a2c_03ec)?;
        self.assembler.word(
            0x5ac0_0400
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicNandI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(0x0a0b_014c)?;
        self.assembler.word(0x2a2c_03ec)?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicNandI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x0a0b_014c)?;
        self.assembler.word(0x2a2c_03ec)?;
        self.assembler.word(
            0x5ac0_0800
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicNandI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(0x8a0b_014c)?;
        self.assembler.word(0xaa2c_03ec)?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicNandI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x8a0b_014c)?;
        self.assembler.word(0xaa2c_03ec)?;
        self.assembler.word(
            0xdac0_0c00
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        let carried::AtomicOrI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x085f_fd2a)?;
        self.assembler.word(0x2a0b_014c)?;
        self.assembler.word(0x080d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicOrI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(0x2a0b_014c)?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicOrI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x2a0b_014c)?;
        self.assembler.word(
            0x5ac0_0400
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicOrI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(0x2a0b_014c)?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicOrI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x2a0b_014c)?;
        self.assembler.word(
            0x5ac0_0800
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicOrI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(0xaa0b_014c)?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicOrI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0xaa0b_014c)?;
        self.assembler.word(
            0xdac0_0c00
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        let carried::AtomicXorI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x085f_fd2a)?;
        self.assembler.word(0x4a0b_014c)?;
        self.assembler.word(0x080d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicXorI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(0x4a0b_014c)?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicXorI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x4a0b_014c)?;
        self.assembler.word(
            0x5ac0_0400
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicXorI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(0x4a0b_014c)?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicXorI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x4a0b_014c)?;
        self.assembler.word(
            0x5ac0_0800
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicXorI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(0xca0b_014c)?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicXorI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0xca0b_014c)?;
        self.assembler.word(
            0xdac0_0c00
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        let carried::AtomicExchangeI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x085f_fd2a)?;
        self.assembler.word(0x2a0b_03ec)?;
        self.assembler.word(0x080d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &carried::AtomicExchangeI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicExchangeI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(0x2a0b_03ec)?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &carried::AtomicExchangeI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicExchangeI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x2a0b_03ec)?;
        self.assembler.word(
            0x5ac0_0400
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &carried::AtomicExchangeI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicExchangeI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(0x2a0b_03ec)?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &carried::AtomicExchangeI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicExchangeI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x2a0b_03ec)?;
        self.assembler.word(
            0x5ac0_0800
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &carried::AtomicExchangeI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicExchangeI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(0xaa0b_03ec)?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &carried::AtomicExchangeI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicExchangeI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0xaa0b_03ec)?;
        self.assembler.word(
            0xdac0_0c00
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMinI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x085f_fd2a)?;
        self.assembler.word(0x1300_1d4e)?;
        self.assembler.word(0x1300_1d6f)?;
        self.assembler.word(0x6b0f_01df)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Less.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x080d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMinI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(0x1300_3d4e)?;
        self.assembler.word(0x1300_3d6f)?;
        self.assembler.word(0x6b0f_01df)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Less.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &carried::AtomicSignedMinI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMinI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x1300_3d4e)?;
        self.assembler.word(0x1300_3d6f)?;
        self.assembler.word(0x6b0f_01df)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Less.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(
            0x5ac0_0400
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMinI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(0x6b0b_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Less.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &carried::AtomicSignedMinI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMinI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x6b0b_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Less.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(
            0x5ac0_0800
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMinI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(0xeb0b_015f)?;
        self.assembler.word(
            0x9a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Less.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &carried::AtomicSignedMinI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMinI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0xeb0b_015f)?;
        self.assembler.word(
            0x9a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Less.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(
            0xdac0_0c00
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMaxI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x085f_fd2a)?;
        self.assembler.word(0x1300_1d4e)?;
        self.assembler.word(0x1300_1d6f)?;
        self.assembler.word(0x6b0f_01df)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Greater.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x080d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMaxI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(0x1300_3d4e)?;
        self.assembler.word(0x1300_3d6f)?;
        self.assembler.word(0x6b0f_01df)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Greater.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &carried::AtomicSignedMaxI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMaxI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x1300_3d4e)?;
        self.assembler.word(0x1300_3d6f)?;
        self.assembler.word(0x6b0f_01df)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Greater.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(
            0x5ac0_0400
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMaxI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(0x6b0b_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Greater.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &carried::AtomicSignedMaxI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMaxI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x6b0b_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Greater.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(
            0x5ac0_0800
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMaxI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(0xeb0b_015f)?;
        self.assembler.word(
            0x9a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Greater.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &carried::AtomicSignedMaxI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicSignedMaxI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0xeb0b_015f)?;
        self.assembler.word(
            0x9a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Greater.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(
            0xdac0_0c00
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMinI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x085f_fd2a)?;
        self.assembler.word(0x5300_1d6f)?;
        self.assembler.word(0x6b0f_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::CarryClear.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x080d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMinI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(0x5300_3d6f)?;
        self.assembler.word(0x6b0f_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::CarryClear.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &carried::AtomicUnsignedMinI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMinI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x5300_3d6f)?;
        self.assembler.word(0x6b0f_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::CarryClear.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(
            0x5ac0_0400
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMinI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(0x6b0b_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::CarryClear.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &carried::AtomicUnsignedMinI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMinI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x6b0b_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::CarryClear.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(
            0x5ac0_0800
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMinI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(0xeb0b_015f)?;
        self.assembler.word(
            0x9a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::CarryClear.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &carried::AtomicUnsignedMinI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMinI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0xeb0b_015f)?;
        self.assembler.word(
            0x9a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::CarryClear.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(
            0xdac0_0c00
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMaxI8 {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x085f_fd2a)?;
        self.assembler.word(0x5300_1d6f)?;
        self.assembler.word(0x6b0f_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Above.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x080d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMaxI16Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(0x5300_3d6f)?;
        self.assembler.word(0x6b0f_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Above.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &carried::AtomicUnsignedMaxI16Big<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMaxI16Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x485f_fd2a)?;
        self.assembler.word(
            0x5ac0_0400
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x5300_3d6f)?;
        self.assembler.word(0x6b0f_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Above.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(
            0x5ac0_0400
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x480d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMaxI32Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(0x6b0b_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Above.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &carried::AtomicUnsignedMaxI32Big<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMaxI32Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0x885f_fd2a)?;
        self.assembler.word(
            0x5ac0_0800
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0x6b0b_015f)?;
        self.assembler.word(
            0x1a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Above.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(
            0x5ac0_0800
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0x880d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMaxI64Little {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(0xeb0b_015f)?;
        self.assembler.word(
            0x9a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Above.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &carried::AtomicUnsignedMaxI64Big<'_>,
    ) -> Result<()> {
        let carried::AtomicUnsignedMaxI64Big {
            into,
            base,
            displacement,
            operand,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: operand.register,
            width: Width::Doubleword,
        })?;
        let retry = self.assembler.written;
        self.assembler.word(0xc85f_fd2a)?;
        self.assembler.word(
            0xdac0_0c00
                | (second_scratch().bits() << 5)
                | second_scratch().bits(),
        )?;
        self.assembler.word(0xeb0b_015f)?;
        self.assembler.word(
            0x9a80_0000
                | (super::Register::X11.bits() << 16)
                | (Condition::Above.bits() << 12)
                | (second_scratch().bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(
            0xdac0_0c00
                | (super::Register::X12.bits() << 5)
                | super::Register::X12.bits(),
        )?;
        self.assembler.word(0xc80d_fd2c)?;
        self.assembler.word(0x6b1f_01bf)?;
        let retry_transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.resolve(Resolved {
            transfer: retry_transfer,
            landing: retry,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &carried::AtomicFence<'_>,
    ) -> Result<()> {
        let carried::AtomicFence {} = *operands;
        self.assembler.word(0xd503_3bbf)
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        let carried::VectorSplat8X128 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x4e01_0d20)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        operands: &carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        let carried::VectorLoadX128 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0xaa09_03ec)?;
        self.assembler.word(0x3dc00180)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        operands: &carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        let carried::VectorStoreX128 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b0c_028c)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_018c)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800180)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        operands: &carried::VectorCompareEq8X128<'_>,
    ) -> Result<()> {
        let carried::VectorCompareEq8X128 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x6e22_8c20)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &carried::VectorAndX128<'_>,
    ) -> Result<()> {
        let carried::VectorAndX128 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e22_1c20)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &carried::VectorOrX128<'_>,
    ) -> Result<()> {
        let carried::VectorOrX128 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4ea2_1c20)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        let carried::VectorBitmask8X128 { into, from } = *operands;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: 0,
        })?;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3940012b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 0,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940052b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 1,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940092b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 2,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39400d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 3,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940112b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 4,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940152b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 5,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940192b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 6,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39401d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 7,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940212b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 8,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940252b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 9,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940292b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 10,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39402d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 11,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940312b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 12,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940352b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 13,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940392b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 14,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39403d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 15,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        let carried::VectorSwizzle8X128 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00124)?;
        self.assembler.word(0x4e04_0005)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800125)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        operands: &carried::VectorShiftLeft8X128<'_>,
    ) -> Result<()> {
        let carried::VectorShiftLeft8X128 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf100_215f)?;
        self.assembler.word(0x5280_010b)?;
        self.assembler.word(0x9a8b_314a)?;
        self.assembler.word(0x4e01_0d42)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()> {
        let carried::VectorShiftRightUnsigned8X128 { into, lhs, rhs } =
            *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf100_215f)?;
        self.assembler.word(0x5280_010b)?;
        self.assembler.word(0x9a8b_314a)?;
        self.assembler.word(0xcb0a_03ea)?;
        self.assembler.word(0x4e01_0d42)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &carried::VectorShiftRightSigned8X128<'_>,
    ) -> Result<()> {
        let carried::VectorShiftRightSigned8X128 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf100_215f)?;
        self.assembler.word(0x5280_010b)?;
        self.assembler.word(0x9a8b_314a)?;
        self.assembler.word(0xcb0a_03ea)?;
        self.assembler.word(0x4e01_0d42)?;
        self.assembler.word(0x4e22_4420)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        let carried::VectorShuffle8X128 {
            into,
            lhs,
            rhs,
            mask,
        } = *operands;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: mask.low_half(),
        })?;
        self.assembler.word(0x9e67_0123)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: mask.high_half(),
        })?;
        self.assembler.word(0x4e18_1d43)?;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e03_2020)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        operands: &carried::VectorCompareSlt8X128<'_>,
    ) -> Result<()> {
        let carried::VectorCompareSlt8X128 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e21_3440)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        operands: &carried::VectorCompareSlteq8X128<'_>,
    ) -> Result<()> {
        let carried::VectorCompareSlteq8X128 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e21_3c40)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        operands: &carried::VectorCompareUlt8X128<'_>,
    ) -> Result<()> {
        let carried::VectorCompareUlt8X128 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x6e21_3440)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        operands: &carried::VectorCompareUlteq8X128<'_>,
    ) -> Result<()> {
        let carried::VectorCompareUlteq8X128 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x6e21_3c40)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        operands: &carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        let carried::VectorSplat8X256 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x4e01_0d20)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        operands: &carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        let carried::VectorLoadX256 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0xaa09_03ec)?;
        self.assembler.word(0x3dc00180)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        self.assembler.word(0x3dc00580)?;
        let offset = super::vector_offset(value.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        operands: &carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        let carried::VectorStoreX256 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b0c_028c)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_018c)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800180)?;
        let offset = super::vector_offset(value.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800580)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        operands: &carried::VectorCompareEq8X256<'_>,
    ) -> Result<()> {
        let carried::VectorCompareEq8X256 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x6e22_8c20)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x6e22_8c20)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &carried::VectorAndX256<'_>,
    ) -> Result<()> {
        let carried::VectorAndX256 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e22_1c20)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e22_1c20)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &carried::VectorOrX256<'_>,
    ) -> Result<()> {
        let carried::VectorOrX256 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4ea2_1c20)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4ea2_1c20)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        let carried::VectorBitmask8X256 { into, from } = *operands;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: 0,
        })?;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3940012b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 0,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940052b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 1,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940092b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 2,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39400d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 3,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940112b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 4,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940152b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 5,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940192b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 6,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39401d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 7,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940212b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 8,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940252b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 9,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940292b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 10,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39402d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 11,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940312b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 12,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940352b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 13,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940392b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 14,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39403d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 15,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940412b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 16,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940452b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 17,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940492b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 18,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39404d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 19,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940512b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 20,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940552b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 21,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940592b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 22,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39405d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 23,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940612b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 24,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940652b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 25,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940692b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 26,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39406d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 27,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940712b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 28,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940752b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 29,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940792b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 30,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39407d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 31,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        let carried::VectorSwizzle8X256 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00124)?;
        self.assembler.word(0x4e04_2005)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800125)?;
        let offset = super::vector_offset(rhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00124)?;
        self.assembler.word(0x4e04_2005)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800125)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        operands: &carried::VectorShiftLeft8X256<'_>,
    ) -> Result<()> {
        let carried::VectorShiftLeft8X256 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf100_215f)?;
        self.assembler.word(0x5280_010b)?;
        self.assembler.word(0x9a8b_314a)?;
        self.assembler.word(0x4e01_0d42)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()> {
        let carried::VectorShiftRightUnsigned8X256 { into, lhs, rhs } =
            *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf100_215f)?;
        self.assembler.word(0x5280_010b)?;
        self.assembler.word(0x9a8b_314a)?;
        self.assembler.word(0xcb0a_03ea)?;
        self.assembler.word(0x4e01_0d42)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &carried::VectorShiftRightSigned8X256<'_>,
    ) -> Result<()> {
        let carried::VectorShiftRightSigned8X256 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf100_215f)?;
        self.assembler.word(0x5280_010b)?;
        self.assembler.word(0x9a8b_314a)?;
        self.assembler.word(0xcb0a_03ea)?;
        self.assembler.word(0x4e01_0d42)?;
        self.assembler.word(0x4e22_4420)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.word(0x4e22_4420)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        let carried::VectorShuffle8X256 {
            into,
            lhs,
            rhs,
            mask,
        } = *operands;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: mask.low_half(),
        })?;
        self.assembler.word(0x9e67_0123)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: mask.high_half(),
        })?;
        self.assembler.word(0x4e18_1d43)?;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e03_2020)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e03_2020)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        operands: &carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        let carried::VectorSplat8X512 { into, from } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: from.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x4e01_0d20)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(into.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(into.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        operands: &carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        let carried::VectorLoadX512 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0xaa09_03ec)?;
        self.assembler.word(0x3dc00180)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        self.assembler.word(0x3dc00580)?;
        let offset = super::vector_offset(value.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        self.assembler.word(0x3dc00980)?;
        let offset = super::vector_offset(value.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        self.assembler.word(0x3dc00d80)?;
        let offset = super::vector_offset(value.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        operands: &carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        let carried::VectorStoreX512 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b0c_028c)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_018c)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800180)?;
        let offset = super::vector_offset(value.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800580)?;
        let offset = super::vector_offset(value.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800980)?;
        let offset = super::vector_offset(value.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800d80)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        operands: &carried::VectorCompareEq8X512<'_>,
    ) -> Result<()> {
        let carried::VectorCompareEq8X512 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x6e22_8c20)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x6e22_8c20)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x6e22_8c20)?;
        let offset = super::vector_offset(into.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x6e22_8c20)?;
        let offset = super::vector_offset(into.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &carried::VectorAndX512<'_>,
    ) -> Result<()> {
        let carried::VectorAndX512 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e22_1c20)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e22_1c20)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e22_1c20)?;
        let offset = super::vector_offset(into.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e22_1c20)?;
        let offset = super::vector_offset(into.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &carried::VectorOrX512<'_>,
    ) -> Result<()> {
        let carried::VectorOrX512 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4ea2_1c20)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4ea2_1c20)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4ea2_1c20)?;
        let offset = super::vector_offset(into.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4ea2_1c20)?;
        let offset = super::vector_offset(into.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        let carried::VectorBitmask8X512 { into, from } = *operands;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: 0,
        })?;
        let offset = super::vector_offset(from.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3940012b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 0,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940052b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 1,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940092b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 2,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39400d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 3,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940112b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 4,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940152b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 5,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940192b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 6,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39401d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 7,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940212b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 8,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940252b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 9,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940292b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 10,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39402d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 11,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940312b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 12,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940352b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 13,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940392b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 14,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39403d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 15,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940412b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 16,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940452b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 17,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940492b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 18,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39404d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 19,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940512b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 20,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940552b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 21,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940592b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 22,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39405d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 23,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940612b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 24,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940652b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 25,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940692b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 26,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39406d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 27,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940712b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 28,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940752b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 29,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940792b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 30,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39407d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 31,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940812b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 32,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940852b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 33,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940892b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 34,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39408d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 35,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940912b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 36,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940952b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 37,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940992b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 38,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x39409d2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 39,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940a12b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 40,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940a52b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 41,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940a92b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 42,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940ad2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 43,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940b12b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 44,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940b52b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 45,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940b92b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 46,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940bd2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 47,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940c12b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 48,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940c52b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 49,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940c92b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 50,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940cd2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 51,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940d12b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 52,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940d52b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 53,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940d92b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 54,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940dd2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 55,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940e12b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 56,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940e52b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 57,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940e92b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 58,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940ed2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 59,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940f12b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 60,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940f52b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 61,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940f92b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 62,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.word(0x3940fd2b)?;
        self.assembler.word(0x5307_7d6b)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X12,
            value: 63,
        })?;
        self.assembler.word(0x9acc_216b)?;
        self.assembler.word(0xaa0b_014a)?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        let carried::VectorSwizzle8X512 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(lhs.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        let offset = super::vector_offset(lhs.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00123)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00124)?;
        self.assembler.word(0x4e04_6005)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800125)?;
        let offset = super::vector_offset(rhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00124)?;
        self.assembler.word(0x4e04_6005)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800125)?;
        let offset = super::vector_offset(rhs.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00124)?;
        self.assembler.word(0x4e04_6005)?;
        let offset = super::vector_offset(into.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800125)?;
        let offset = super::vector_offset(rhs.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00124)?;
        self.assembler.word(0x4e04_6005)?;
        let offset = super::vector_offset(into.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800125)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        operands: &carried::VectorShiftLeft8X512<'_>,
    ) -> Result<()> {
        let carried::VectorShiftLeft8X512 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf100_215f)?;
        self.assembler.word(0x5280_010b)?;
        self.assembler.word(0x9a8b_314a)?;
        self.assembler.word(0x4e01_0d42)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()> {
        let carried::VectorShiftRightUnsigned8X512 { into, lhs, rhs } =
            *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf100_215f)?;
        self.assembler.word(0x5280_010b)?;
        self.assembler.word(0x9a8b_314a)?;
        self.assembler.word(0xcb0a_03ea)?;
        self.assembler.word(0x4e01_0d42)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.word(0x6e22_4420)?;
        let offset = super::vector_offset(into.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &carried::VectorShiftRightSigned8X512<'_>,
    ) -> Result<()> {
        let carried::VectorShiftRightSigned8X512 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf100_215f)?;
        self.assembler.word(0x5280_010b)?;
        self.assembler.word(0x9a8b_314a)?;
        self.assembler.word(0xcb0a_03ea)?;
        self.assembler.word(0x4e01_0d42)?;
        self.assembler.word(0x4e22_4420)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.word(0x4e22_4420)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.word(0x4e22_4420)?;
        let offset = super::vector_offset(into.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        self.assembler.word(0x4e22_4420)?;
        let offset = super::vector_offset(into.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        let carried::VectorShuffle8X512 {
            into,
            lhs,
            rhs,
            mask,
        } = *operands;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: mask.low_half(),
        })?;
        self.assembler.word(0x9e67_0123)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: mask.high_half(),
        })?;
        self.assembler.word(0x4e18_1d43)?;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e03_2020)?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e03_2020)?;
        let offset = super::vector_offset(into.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e03_2020)?;
        let offset = super::vector_offset(into.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        let offset = super::vector_offset(lhs.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00121)?;
        let offset = super::vector_offset(rhs.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00122)?;
        self.assembler.word(0x4e03_2020)?;
        let offset = super::vector_offset(into.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d800120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX128O64(
        &mut self,
        operands: &carried::VectorLoadX128O64<'_>,
    ) -> Result<()> {
        let carried::VectorLoadX128O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0xaa09_03ec)?;
        self.assembler.word(0x3dc00180)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX128O64(
        &mut self,
        operands: &carried::VectorStoreX128O64<'_>,
    ) -> Result<()> {
        let carried::VectorStoreX128O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b0c_028c)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_018c)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800180)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX256O64(
        &mut self,
        operands: &carried::VectorLoadX256O64<'_>,
    ) -> Result<()> {
        let carried::VectorLoadX256O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0xaa09_03ec)?;
        self.assembler.word(0x3dc00180)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        self.assembler.word(0x3dc00580)?;
        let offset = super::vector_offset(value.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX256O64(
        &mut self,
        operands: &carried::VectorStoreX256O64<'_>,
    ) -> Result<()> {
        let carried::VectorStoreX256O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b0c_028c)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_018c)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800180)?;
        let offset = super::vector_offset(value.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800580)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorLoadX512O64(
        &mut self,
        operands: &carried::VectorLoadX512O64<'_>,
    ) -> Result<()> {
        let carried::VectorLoadX512O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.word(0xaa09_03ec)?;
        self.assembler.word(0x3dc00180)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        self.assembler.word(0x3dc00580)?;
        let offset = super::vector_offset(value.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        self.assembler.word(0x3dc00980)?;
        let offset = super::vector_offset(value.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        self.assembler.word(0x3dc00d80)?;
        let offset = super::vector_offset(value.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3d80_0120)?;
        Ok(())
    }

    #[inline]
    fn emit_VectorStoreX512O64(
        &mut self,
        operands: &carried::VectorStoreX512O64<'_>,
    ) -> Result<()> {
        let carried::VectorStoreX512O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b0c_028c)?;
        self.assembler.immediate(Immediate {
            destination: second_scratch(),
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0a_018c)?;
        let offset = super::vector_offset(value.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800180)?;
        let offset = super::vector_offset(value.register)? + 16;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800580)?;
        let offset = super::vector_offset(value.register)? + 32;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800980)?;
        let offset = super::vector_offset(value.register)? + 48;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler.word(0x3dc00120)?;
        self.assembler.word(0x3d800d80)?;
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        let carried::XLoad8U32O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x3940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        let carried::XLoad8S32O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x39c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeU32O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x7940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeS32O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x79c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        let carried::XLoad64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &carried::XStore8O64<'_>,
    ) -> Result<()> {
        let carried::XStore8O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x3900_012a)
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        let carried::XStore16LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x7900_012a)
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        let carried::XStore32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        let carried::XStore64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        let carried::XLoad8U32G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x3940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        let carried::XLoad8S32G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x39c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeU32G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x7940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeS32G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x79c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        let carried::XLoad64LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &carried::XStore8G64<'_>,
    ) -> Result<()> {
        let carried::XStore8G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x3900_012a)
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        let carried::XStore16LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x7900_012a)
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        let carried::XStore32LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        let carried::XStore64LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeS64O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb980_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeS64Z {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b1f_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb980_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeS64G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x6b0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb980_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeS64G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement & 0xff),
        })?;
        self.assembler.word(0x8b0b_014a)?;
        self.assembler.word(0xf940_014a)?;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Word,
        })?;
        self.assembler.word(0xeb09_015f)?;
        let transfer = self.assembler.pending_conditional(Condition::Above)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(displacement >> 8),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb980_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeS64O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb980_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeS64G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: address.register,
            width: Width::Doubleword,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: bound.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let transfer =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.trap(self.status_trapped)?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: memory.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0149)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb980_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        let carried::XLoad32BeS64O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        self.assembler.word(0x5ac0_094a)?;
        self.assembler.word(0x9340_7d4a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &carried::VectorXorX128<'_>,
    ) -> Result<()> {
        let carried::VectorXorX128 { into, lhs, rhs } = *operands;
        let offset = super::vector_offset(lhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler
            .word(0x3dc0_0120 | VectorRegister::V1.bits())?;
        let offset = super::vector_offset(rhs.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler
            .word(0x3dc0_0120 | VectorRegister::V2.bits())?;
        self.assembler.word(
            0x6e20_1c00
                | (VectorRegister::V2.bits() << 16)
                | (VectorRegister::V1.bits() << 5)
                | VectorRegister::V0.bits(),
        )?;
        let offset = super::vector_offset(into.register)?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: u64::from(offset),
        })?;
        self.assembler.word(0x8b09_0269)?;
        self.assembler
            .word(0x3d80_0120 | VectorRegister::V0.bits())?;
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        let carried::XLoad8U32X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x3940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        let carried::XLoad8S32X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x39c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeU32X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x7940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeS32X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x79c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        let carried::XLoad64LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeS64X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb980_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &carried::XStore8X32<'_>,
    ) -> Result<()> {
        let carried::XStore8X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x3900_012a)
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        let carried::XStore16LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x7900_012a)
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        let carried::XStore32LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        let carried::XStore64LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Word,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Word,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        let carried::XLoad8U32X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x3940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        let carried::XLoad8S32X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x39c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeU32X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x7940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        let carried::XLoad16LeS32X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x79c0_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        let carried::XLoad64LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xf940_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        let carried::XLoad32LeS64X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0xb980_012a)?;
        self.assembler.store_guest(GuestStore {
            destination: value.register,
            source: second_scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &carried::XStore8X64<'_>,
    ) -> Result<()> {
        let carried::XStore8X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x3900_012a)
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        let carried::XStore16LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x7900_012a)
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        let carried::XStore32LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xb900_012a)
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        let carried::XStore64LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: base.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: index.register,
            width: Width::Doubleword,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: u64::from(scale),
        })?;
        self.assembler.word(0x9acb_214a)?;
        self.assembler.word(0x8b0a_0129)?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X11,
            value: i64::from(displacement).cast_unsigned(),
        })?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: value.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf900_012a)
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &carried::MemoryCopy<'_>,
    ) -> Result<()> {
        let carried::MemoryCopy {
            destination,
            source,
            count,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: destination.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: source.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b0a_028a)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: count.register,
            width: Width::Doubleword,
        })?;
        if let Some(threshold) = self.bulk_copy {
            // Bulk spans enter the target routine, which advances X9..X11
            // past the bytes it moves; the loops below copy the remainder.
            self.assembler.immediate(Immediate {
                destination: super::Register::X12,
                value: threshold,
            })?;
            self.assembler.word(0xeb0c_017f)?; // cmp x11, x12
            let small =
                self.assembler.pending_conditional(Condition::CarryClear)?;
            self.assembler.word(0xf81f_0ffe)?; // str x30, [sp, #-16]!
            let transfer = self.assembler.pending_call()?;
            let Some(cell) =
                self.pending.iter_mut().find(|cell| cell.is_none())
            else {
                bail!(
                    OutOfMemory,
                    "no relocation slot remains for the bulk copy"
                )
            };
            *cell = Some(Pending {
                source_pc: None,
                transfer,
                entered: Entered::Record(crate::raw::BULK_COPY_RECORD),
            });
            self.assembler.word(0xf841_07fe)?; // ldr x30, [sp], #16
            let landing = self.assembler.written;
            self.assembler.resolve(Resolved {
                transfer: small,
                landing,
            })?;
        }
        // Doublewords move while both addresses share 8-byte alignment, so
        // every access stays aligned on Device and Normal memory alike.
        self.assembler.word(0xaa0a_012c)?; // orr x12, x9, x10
        self.assembler.word(0xf240_099f)?; // tst x12, #7
        let unaligned =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        let wide_start = self.assembler.written;
        self.assembler.word(0xf100_217f)?; // cmp x11, #8
        let narrow =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.word(0xf840_854c)?; // ldr x12, [x10], #8
        self.assembler.word(0xf800_852c)?; // str x12, [x9], #8
        self.assembler.word(0xd100_216b)?; // sub x11, x11, #8
        let wide_repeated = self.assembler.pending_jump()?;
        self.assembler.resolve(Resolved {
            transfer: wide_repeated,
            landing: wide_start,
        })?;
        let loop_start = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: unaligned,
            landing: loop_start,
        })?;
        self.assembler.resolve(Resolved {
            transfer: narrow,
            landing: loop_start,
        })?;
        self.assembler.word(0xf100_017f)?;
        let completed = self.assembler.pending_conditional(Condition::Equal)?;
        self.assembler.word(0x3940_014c)?;
        self.assembler.word(0x3900_012c)?;
        self.assembler.word(0x9100_0529)?;
        self.assembler.word(0x9100_054a)?;
        self.assembler.word(0xd100_056b)?;
        let repeated = self.assembler.pending_jump()?;
        self.assembler.resolve(Resolved {
            transfer: repeated,
            landing: loop_start,
        })?;
        let loop_end = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: completed,
            landing: loop_end,
        })?;
        Ok(())
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &carried::MemoryMove<'_>,
    ) -> Result<()> {
        let carried::MemoryMove {
            destination,
            source,
            count,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: destination.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: source.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b0a_028a)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: count.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xeb0a_013f)?;
        let forward = self
            .assembler
            .pending_conditional(Condition::BelowOrEqual)?;
        self.assembler.word(0x8b0b_0129)?;
        self.assembler.word(0x8b0b_014a)?;
        let backward_loop = self.assembler.written;
        self.assembler.word(0xf100_017f)?;
        let backward_done =
            self.assembler.pending_conditional(Condition::Equal)?;
        self.assembler.word(0xd100_0529)?;
        self.assembler.word(0xd100_054a)?;
        self.assembler.word(0x3940_014c)?;
        self.assembler.word(0x3900_012c)?;
        self.assembler.word(0xd100_056b)?;
        let repeat_backward = self.assembler.pending_jump()?;
        self.assembler.resolve(Resolved {
            transfer: repeat_backward,
            landing: backward_loop,
        })?;
        let skip_forward = self.assembler.pending_jump()?;
        let forward_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: forward,
            landing: forward_landing,
        })?;
        let loop_start = self.assembler.written;
        self.assembler.word(0xf100_017f)?;
        let completed = self.assembler.pending_conditional(Condition::Equal)?;
        self.assembler.word(0x3940_014c)?;
        self.assembler.word(0x3900_012c)?;
        self.assembler.word(0x9100_0529)?;
        self.assembler.word(0x9100_054a)?;
        self.assembler.word(0xd100_056b)?;
        let repeated = self.assembler.pending_jump()?;
        self.assembler.resolve(Resolved {
            transfer: repeated,
            landing: loop_start,
        })?;
        let loop_end = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: completed,
            landing: loop_end,
        })?;
        let done = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: backward_done,
            landing: done,
        })?;
        self.assembler.resolve(Resolved {
            transfer: skip_forward,
            landing: done,
        })?;
        Ok(())
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &carried::MemorySet<'_>,
    ) -> Result<()> {
        let carried::MemorySet {
            destination,
            fill,
            count,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: destination.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X12,
            source: fill.register,
            width: Width::Word,
        })?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: count.register,
            width: Width::Doubleword,
        })?;
        // Aligned doublewords carry the fill byte in all eight lanes.
        self.assembler.word(0x9240_1d8c)?; // and x12, x12, #0xff
        self.assembler.word(0xb200_c3ea)?; // mov x10, #0x0101010101010101
        self.assembler.word(0x9b0a_7d8c)?; // mul x12, x12, x10
        self.assembler.word(0xf240_093f)?; // tst x9, #7
        let unaligned =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        let wide_start = self.assembler.written;
        self.assembler.word(0xf100_217f)?; // cmp x11, #8
        let narrow =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.word(0xf800_852c)?; // str x12, [x9], #8
        self.assembler.word(0xd100_216b)?; // sub x11, x11, #8
        let wide_repeated = self.assembler.pending_jump()?;
        self.assembler.resolve(Resolved {
            transfer: wide_repeated,
            landing: wide_start,
        })?;
        let loop_start = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: unaligned,
            landing: loop_start,
        })?;
        self.assembler.resolve(Resolved {
            transfer: narrow,
            landing: loop_start,
        })?;
        self.assembler.word(0xf100_017f)?;
        let completed = self.assembler.pending_conditional(Condition::Equal)?;
        self.assembler.word(0x3900_012c)?;
        self.assembler.word(0x9100_0529)?;
        self.assembler.word(0xd100_056b)?;
        let repeated = self.assembler.pending_jump()?;
        self.assembler.resolve(Resolved {
            transfer: repeated,
            landing: loop_start,
        })?;
        let done = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: completed,
            landing: done,
        })?;
        Ok(())
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &carried::MemoryCompare<'_>,
    ) -> Result<()> {
        let carried::MemoryCompare {
            answer: answered,
            lhs,
            rhs,
            count,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: lhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: rhs.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b0a_028a)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X11,
            source: count.register,
            width: Width::Doubleword,
        })?;
        // Equal 32-byte blocks advance together while both addresses are
        // 4-byte aligned. The vector loads move 4-byte elements, so every
        // element access stays aligned on Device and Normal memory alike,
        // and rows at any word-multiple stride take the vector blocks. A
        // block with a difference falls through to the byte loop, which
        // finds its first differing byte.
        self.assembler.word(0xaa0a_012c)?; // orr x12, x9, x10
        self.assembler.word(0xf240_059f)?; // tst x12, #3
        let unaligned =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        // 128-byte spans fold their differences into one register and check
        // it once; a span with a difference returns to its start for the
        // 32-byte blocks, which find the differing block.
        let wide_start = self.assembler.written;
        self.assembler.word(0xf102_017f)?; // cmp x11, #128
        let narrow =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        for word in [
            0x4cdf_2920_u32, // ld1 {v0.4s-v3.4s}, [x9], #64
            0x4cdf_2944,     // ld1 {v4.4s-v7.4s}, [x10], #64
            0x4cdf_2930,     // ld1 {v16.4s-v19.4s}, [x9], #64
            0x4cdf_2954,     // ld1 {v20.4s-v23.4s}, [x10], #64
            0x6e24_1c00,
            0x6e25_1c21,
            0x6e26_1c42,
            0x6e27_1c63, // eor v0..v3
            0x6e34_1e10,
            0x6e35_1e31,
            0x6e36_1e52,
            0x6e37_1e73, // eor v16..v19
            0x4ea1_1c00,
            0x4ea3_1c42,
            0x4eb1_1e10,
            0x4eb3_1e52, // orr pairs
            0x4ea2_1c00,
            0x4eb2_1e10,
            0x4eb0_1c00, // orr into v0
            0x6eb0_a800, // umaxv s0, v0.4s
            0x1e26_000c, // fmov w12, s0
            0x7100_019f, // cmp w12, #0
        ] {
            self.assembler.word(word)?;
        }
        let wide_differs =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.word(0xd102_016b)?; // sub x11, x11, #128
        let wide_repeated = self.assembler.pending_jump()?;
        self.assembler.resolve(Resolved {
            transfer: wide_repeated,
            landing: wide_start,
        })?;
        let rewind = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: wide_differs,
            landing: rewind,
        })?;
        self.assembler.word(0xd102_0129)?; // sub x9, x9, #128
        self.assembler.word(0xd102_014a)?; // sub x10, x10, #128
        let block_start = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: narrow,
            landing: block_start,
        })?;
        self.assembler.word(0xf100_817f)?; // cmp x11, #32
        let short =
            self.assembler.pending_conditional(Condition::CarryClear)?;
        self.assembler.word(0x4c40_a920)?; // ld1 {v0.4s, v1.4s}, [x9]
        self.assembler.word(0x4c40_a942)?; // ld1 {v2.4s, v3.4s}, [x10]
        self.assembler.word(0x6e22_8c00)?; // cmeq v0.16b, v0.16b, v2.16b
        self.assembler.word(0x6e23_8c21)?; // cmeq v1.16b, v1.16b, v3.16b
        self.assembler.word(0x4e21_1c00)?; // and v0.16b, v0.16b, v1.16b
        self.assembler.word(0x6e31_a800)?; // uminv b0, v0.16b
        self.assembler.word(0x0e01_3c0c)?; // umov w12, v0.b[0]
        self.assembler.word(0x7100_019f)?; // cmp w12, #0
        let differs = self.assembler.pending_conditional(Condition::Equal)?;
        self.assembler.word(0x9100_8129)?; // add x9, x9, #32
        self.assembler.word(0x9100_814a)?; // add x10, x10, #32
        self.assembler.word(0xd100_816b)?; // sub x11, x11, #32
        let block_repeated = self.assembler.pending_jump()?;
        self.assembler.resolve(Resolved {
            transfer: block_repeated,
            landing: block_start,
        })?;
        let loop_start = self.assembler.written;
        for transfer in [unaligned, short, differs] {
            self.assembler.resolve(Resolved {
                transfer,
                landing: loop_start,
            })?;
        }
        self.assembler.word(0xf100_017f)?;
        let equal = self.assembler.pending_conditional(Condition::Equal)?;
        self.assembler.word(0x3940_012c)?;
        self.assembler.word(0x3940_014d)?;
        self.assembler.word(0x6b0d_019f)?;
        let different =
            self.assembler.pending_conditional(Condition::NotEqual)?;
        self.assembler.word(0x9100_0529)?;
        self.assembler.word(0x9100_054a)?;
        self.assembler.word(0xd100_056b)?;
        let repeated = self.assembler.pending_jump()?;
        self.assembler.resolve(Resolved {
            transfer: repeated,
            landing: loop_start,
        })?;
        let equal_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: equal,
            landing: equal_landing,
        })?;
        self.assembler.immediate(Immediate {
            destination: super::Register::X14,
            value: 0,
        })?;
        let finished_equal = self.assembler.pending_jump()?;
        let different_landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: different,
            landing: different_landing,
        })?;
        self.assembler.word(
            0x9a9f_07e0
                | (Condition::Above.inverted() << 12)
                | super::Register::X14.bits(),
        )?;
        self.assembler.word(
            0x9a9f_07e0
                | (Condition::CarryClear.inverted() << 12)
                | super::Register::X15.bits(),
        )?;
        self.assembler.word(0xcb0f_01ce)?;
        let finished = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: finished_equal,
            landing: finished,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: answered.register,
            source: super::Register::X14,
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        let carried::MemoryCopy8 {
            destination,
            source,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: destination.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: source.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b0a_028a)?;
        self.assembler.word(0xf940_014b)?;
        self.assembler.word(0xf900_012b)
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        let carried::MemoryCopy64 {
            destination,
            source,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: destination.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.load_guest(GuestLoad {
            destination: second_scratch(),
            source: source.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b0a_028a)?;
        self.assembler
            .word(0x3dc0_0140 | VectorRegister::V0.bits())?;
        self.assembler
            .word(0x3dc0_0540 | VectorRegister::V1.bits())?;
        self.assembler
            .word(0x3dc0_0940 | VectorRegister::V2.bits())?;
        self.assembler
            .word(0x3dc0_0d40 | VectorRegister::V3.bits())?;
        self.assembler
            .word(0x3d80_0120 | VectorRegister::V0.bits())?;
        self.assembler
            .word(0x3d80_0520 | VectorRegister::V1.bits())?;
        self.assembler
            .word(0x3d80_0920 | VectorRegister::V2.bits())?;
        self.assembler.word(0x3d80_0d20 | VectorRegister::V3.bits())
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &carried::DataAddress<'_>,
    ) -> Result<()> {
        let carried::DataAddress {
            into,
            target_index,
            target_offset,
        } = *operands;
        let address = self.data_placements.iter()
            .find(|placement| placement.record.ordinal == target_index)
            .and_then(|placement| placement.start.address.checked_add(u64::from(target_offset))
                .filter(|address| *address <= placement.end.address))
            .ok_or_else(|| error!(InvalidData, "data address has no bound placement: {target_index}+{target_offset}"))?;
        self.assembler.immediate(Immediate {
            destination: scratch(),
            value: address,
        })?;
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &carried::FunctionAddress<'_>,
    ) -> Result<()> {
        let carried::FunctionAddress {
            into,
            target_index,
            target_offset,
        } = *operands;
        if let Some((_, address)) = self
            .function_placements
            .iter()
            .find(|(record, _)| *record == target_index)
        {
            self.assembler.immediate(Immediate {
                destination: scratch(),
                value: u64::from(*address) + u64::from(target_offset),
            })?;
            return self.assembler.store_guest(GuestStore {
                destination: into.register,
                source: scratch(),
                width: Width::Doubleword,
            });
        }
        let transfer = self.assembler.pending_address(scratch())?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "no relocation slot remains for function {target_index}"
            )
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::Function {
                target_index,
                target_offset,
            },
        });
        self.assembler.store_guest(GuestStore {
            destination: into.register,
            source: scratch(),
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        operands: &carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        let carried::EpipeRunHost {
            answer: answered,
            return_slot,
            command_pointer,
            command_length,
        } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: return_slot.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.word(0xf940_0120)?;
        self.assembler.load_guest(GuestLoad {
            destination: scratch(),
            source: command_pointer.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0x8b09_0289)?;
        self.assembler.word(0xf940_0121)?;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X2,
            source: command_length.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf81f_0ffe)?;
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no relocation slot remains for a host entry")
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::EpipeRunHost,
        });
        self.assembler.word(0xf841_07fe)?;
        self.assembler.store_guest(GuestStore {
            destination: answered.register,
            source: super::Register::X0,
            width: Width::Doubleword,
        })
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        let carried::RuntimeWorkRead { answer: answered } = *operands;
        self.assembler.word(0xf81f_0ffe)?;
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no relocation slot remains for a host entry")
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::RuntimeWorkRead,
        });
        self.assembler.word(0xf841_07fe)?;
        self.assembler.store_guest(GuestStore {
            destination: answered.register,
            source: super::Register::X0,
            width: Width::Doubleword,
        })
    }

    /// Answers `Fexp64` through its elementary host entry.
    #[inline]
    fn emit_Fexp64(&mut self, operands: &carried::Fexp64<'_>) -> Result<()> {
        let carried::Fexp64 { into, from } = *operands;
        self.elementary(
            Opcode::Fexp64,
            Seat::Float(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Flog32` through its elementary host entry.
    #[inline]
    fn emit_Flog32(&mut self, operands: &carried::Flog32<'_>) -> Result<()> {
        let carried::Flog32 { into, from } = *operands;
        self.elementary(
            Opcode::Flog32,
            Seat::Float(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Flog64` through its elementary host entry.
    #[inline]
    fn emit_Flog64(&mut self, operands: &carried::Flog64<'_>) -> Result<()> {
        let carried::Flog64 { into, from } = *operands;
        self.elementary(
            Opcode::Flog64,
            Seat::Float(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Fsin32` through its elementary host entry.
    #[inline]
    fn emit_Fsin32(&mut self, operands: &carried::Fsin32<'_>) -> Result<()> {
        let carried::Fsin32 { into, from } = *operands;
        self.elementary(
            Opcode::Fsin32,
            Seat::Float(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Fsin64` through its elementary host entry.
    #[inline]
    fn emit_Fsin64(&mut self, operands: &carried::Fsin64<'_>) -> Result<()> {
        let carried::Fsin64 { into, from } = *operands;
        self.elementary(
            Opcode::Fsin64,
            Seat::Float(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Fcos32` through its elementary host entry.
    #[inline]
    fn emit_Fcos32(&mut self, operands: &carried::Fcos32<'_>) -> Result<()> {
        let carried::Fcos32 { into, from } = *operands;
        self.elementary(
            Opcode::Fcos32,
            Seat::Float(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Fcos64` through its elementary host entry.
    #[inline]
    fn emit_Fcos64(&mut self, operands: &carried::Fcos64<'_>) -> Result<()> {
        let carried::Fcos64 { into, from } = *operands;
        self.elementary(
            Opcode::Fcos64,
            Seat::Float(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Ftanh32` through its elementary host entry.
    #[inline]
    fn emit_Ftanh32(&mut self, operands: &carried::Ftanh32<'_>) -> Result<()> {
        let carried::Ftanh32 { into, from } = *operands;
        self.elementary(
            Opcode::Ftanh32,
            Seat::Float(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Ftanh64` through its elementary host entry.
    #[inline]
    fn emit_Ftanh64(&mut self, operands: &carried::Ftanh64<'_>) -> Result<()> {
        let carried::Ftanh64 { into, from } = *operands;
        self.elementary(
            Opcode::Ftanh64,
            Seat::Float(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Ferf32` through its elementary host entry.
    #[inline]
    fn emit_Ferf32(&mut self, operands: &carried::Ferf32<'_>) -> Result<()> {
        let carried::Ferf32 { into, from } = *operands;
        self.elementary(
            Opcode::Ferf32,
            Seat::Float(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Ferf64` through its elementary host entry.
    #[inline]
    fn emit_Ferf64(&mut self, operands: &carried::Ferf64<'_>) -> Result<()> {
        let carried::Ferf64 { into, from } = *operands;
        self.elementary(
            Opcode::Ferf64,
            Seat::Float(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Fround32` through its elementary host entry.
    #[inline]
    fn emit_Fround32(
        &mut self,
        operands: &carried::Fround32<'_>,
    ) -> Result<()> {
        let carried::Fround32 { into, from } = *operands;
        self.elementary(
            Opcode::Fround32,
            Seat::Float(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Fround64` through its elementary host entry.
    #[inline]
    fn emit_Fround64(
        &mut self,
        operands: &carried::Fround64<'_>,
    ) -> Result<()> {
        let carried::Fround64 { into, from } = *operands;
        self.elementary(
            Opcode::Fround64,
            Seat::Float(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Fpow32` through its elementary host entry.
    #[inline]
    fn emit_Fpow32(&mut self, operands: &carried::Fpow32<'_>) -> Result<()> {
        let carried::Fpow32 { into, lhs, rhs } = *operands;
        self.elementary(
            Opcode::Fpow32,
            Seat::Float(into.register),
            Seat::Float(lhs.register),
            Some(Seat::Float(rhs.register)),
        )
    }

    /// Answers `Fpow64` through its elementary host entry.
    #[inline]
    fn emit_Fpow64(&mut self, operands: &carried::Fpow64<'_>) -> Result<()> {
        let carried::Fpow64 { into, lhs, rhs } = *operands;
        self.elementary(
            Opcode::Fpow64,
            Seat::Float(into.register),
            Seat::Float(lhs.register),
            Some(Seat::Float(rhs.register)),
        )
    }

    /// Answers `F32FromF16` through its elementary host entry.
    #[inline]
    fn emit_F32FromF16(
        &mut self,
        operands: &carried::F32FromF16<'_>,
    ) -> Result<()> {
        let carried::F32FromF16 { into, from } = *operands;
        self.elementary(
            Opcode::F32FromF16,
            Seat::Float(into.register),
            Seat::Integer(from.register),
            None,
        )
    }

    /// Answers `F32FromBf16` through its elementary host entry.
    #[inline]
    fn emit_F32FromBf16(
        &mut self,
        operands: &carried::F32FromBf16<'_>,
    ) -> Result<()> {
        let carried::F32FromBf16 { into, from } = *operands;
        self.elementary(
            Opcode::F32FromBf16,
            Seat::Float(into.register),
            Seat::Integer(from.register),
            None,
        )
    }

    /// Answers `F32FromF8E4m3` through its elementary host entry.
    #[inline]
    fn emit_F32FromF8E4m3(
        &mut self,
        operands: &carried::F32FromF8E4m3<'_>,
    ) -> Result<()> {
        let carried::F32FromF8E4m3 { into, from } = *operands;
        self.elementary(
            Opcode::F32FromF8E4m3,
            Seat::Float(into.register),
            Seat::Integer(from.register),
            None,
        )
    }

    /// Answers `F32FromF8E5m2` through its elementary host entry.
    #[inline]
    fn emit_F32FromF8E5m2(
        &mut self,
        operands: &carried::F32FromF8E5m2<'_>,
    ) -> Result<()> {
        let carried::F32FromF8E5m2 { into, from } = *operands;
        self.elementary(
            Opcode::F32FromF8E5m2,
            Seat::Float(into.register),
            Seat::Integer(from.register),
            None,
        )
    }

    /// Answers `F16FromF32` through its elementary host entry.
    #[inline]
    fn emit_F16FromF32(
        &mut self,
        operands: &carried::F16FromF32<'_>,
    ) -> Result<()> {
        let carried::F16FromF32 { into, from } = *operands;
        self.elementary(
            Opcode::F16FromF32,
            Seat::Integer(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `Bf16FromF32` through its elementary host entry.
    #[inline]
    fn emit_Bf16FromF32(
        &mut self,
        operands: &carried::Bf16FromF32<'_>,
    ) -> Result<()> {
        let carried::Bf16FromF32 { into, from } = *operands;
        self.elementary(
            Opcode::Bf16FromF32,
            Seat::Integer(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `F8E4m3FromF32` through its elementary host entry.
    #[inline]
    fn emit_F8E4m3FromF32(
        &mut self,
        operands: &carried::F8E4m3FromF32<'_>,
    ) -> Result<()> {
        let carried::F8E4m3FromF32 { into, from } = *operands;
        self.elementary(
            Opcode::F8E4m3FromF32,
            Seat::Integer(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    /// Answers `F8E5m2FromF32` through its elementary host entry.
    #[inline]
    fn emit_F8E5m2FromF32(
        &mut self,
        operands: &carried::F8E5m2FromF32<'_>,
    ) -> Result<()> {
        let carried::F8E5m2FromF32 { into, from } = *operands;
        self.elementary(
            Opcode::F8E5m2FromF32,
            Seat::Integer(into.register),
            Seat::Float(from.register),
            None,
        )
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        let carried::RuntimeWorkAbort { target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X0,
            source: target.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf81f_0ffe)?;
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no relocation slot remains for a host entry")
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::RuntimeWorkAbort,
        });
        self.assembler.word(0xf841_07fe)
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        let carried::RuntimeWorkWake { target } = *operands;
        self.assembler.load_guest(GuestLoad {
            destination: super::Register::X0,
            source: target.register,
            width: Width::Doubleword,
        })?;
        self.assembler.word(0xf81f_0ffe)?;
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no relocation slot remains for a host entry")
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::RuntimeWorkWake,
        });
        self.assembler.word(0xf841_07fe)
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        operands: &carried::RuntimeWorkWakeCurrent<'_>,
    ) -> Result<()> {
        let carried::RuntimeWorkWakeCurrent {} = *operands;
        self.assembler.word(0xf81f_0ffe)?;
        let transfer = self.assembler.pending_call()?;
        let Some(cell) = self.pending.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(OutOfMemory, "no relocation slot remains for a host entry")
        };
        *cell = Some(Pending {
            source_pc: None,
            transfer,
            entered: Entered::RuntimeWorkWakeCurrent,
        });
        self.assembler.word(0xf841_07fe)
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        _operands: &carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        _operands: &carried::PacketDataLoad16BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        _operands: &carried::PacketDataLoad32BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        _operands: &carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        _operands: &carried::PacketDataLoad16BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        _operands: &carried::PacketDataLoad32BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        _operands: &carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        _operands: &carried::PacketMacLoad16BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        _operands: &carried::PacketMacLoad32BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        _operands: &carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        _operands: &carried::PacketMacLoad16BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        _operands: &carried::PacketMacLoad32BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        _operands: &carried::PacketNetworkLoad8Abs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        _operands: &carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        _operands: &carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        _operands: &carried::PacketNetworkLoad8Ind<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        _operands: &carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        _operands: &carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        _operands: &carried::PacketDataStart<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        _operands: &carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        _operands: &carried::PacketDataRange<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "AArch64 host code has no packet-context ABI")
    }

    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        let Selecting { opcode, .. } = selecting;
        bail!(
            Unsupported,
            "{:?} at {:?} is emitted directly, outside selection",
            opcode.opcode(),
            self.pc
        )
    }

    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        bail!(
            Unsupported,
            "{} selected emissions reach a direct AArch64 writer, which finishes none",
            finishing.emits.len()
        )
    }

    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        if let Some(opened) = self.opened {
            bail!(
                InvalidInput,
                "record {record} opens while record {} remains open",
                opened.record
            )
        }
        while !self.assembler.written.is_multiple_of(vector_bytes()) {
            self.assembler.nop()?;
        }
        self.private = crate::private::Layout::default();
        self.opened = Some(Opened {
            record,
            code: self.assembler.written,
        });
        self.record = None;
        for landing in self.landings.iter_mut() {
            *landing = None;
        }
        for transfer in self.transfers.iter_mut() {
            *transfer = None;
        }
        Ok(())
    }

    #[inline]
    fn close(&mut self) -> Result<usize> {
        let Some(opened) = self.opened.take() else {
            bail!(InvalidInput, "an AArch64 record closes while none is open")
        };
        for waiting in self.transfers.iter().flatten() {
            let landing = usize::try_from(waiting.landing)
                .ok()
                .and_then(|step| self.landings.get(step).copied().flatten())
                .ok_or_else(|| {
                    error!(
                        InvalidData,
                        "record {} has no landing for step {}",
                        opened.record,
                        waiting.landing
                    )
                })?;
            self.assembler.resolve(Resolved {
                transfer: waiting.transfer,
                landing,
            })?;
        }
        self.private_entrance(opened.code)?;
        let length =
            self.assembler.written.checked_sub(opened.code).ok_or_else(
                || error!(InvalidData, "an AArch64 record precedes itself"),
            )?;
        self.record = Some(opened.code);
        Ok(length)
    }

    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        let step = usize::try_from(labeled.step).map_err(|_| {
            error!(Unsupported, "an AArch64 landing is too wide")
        })?;
        let Some(cell) = self.landings.get_mut(step) else {
            bail!(
                OutOfMemory,
                "no landing slot exists for step {}",
                labeled.step
            )
        };
        *cell = Some(self.assembler.written);
        Ok(())
    }

    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        bail!(
            Unsupported,
            "record {} belongs to another machine at {:?}",
            called.record,
            called.machine
        )
    }

    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        self.return_fault(trapped.reason.code())
    }
}

impl<P: Program + ?Sized> Machine<P> for Emission<'_> {
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        let Bounding { program, record } = bounding;
        program.length(record).to_usize()
    }
}
