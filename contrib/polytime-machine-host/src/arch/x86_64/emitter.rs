//! The one emitter this architecture exposes, and the bodies it answers rows
//! with.
//!
//! [`super`] is the alphabet: a register, an opcode byte, an operand byte, a
//! prefix. This is what is written *in* that alphabet — one implementation of
//! [`::polytime_core::machine::Emitter`], carrying one body per registry row
//! and nothing shared between two of them.
//!
//! # Why every body stands in this one file
//!
//! Not a preference. An `impl` block is one item, a trait method's body may
//! stand nowhere but inside it, and `include!` is refused in impl-item
//! position — the compiler says so by name. So a trait with five hundred and
//! fifty methods is one file of five hundred and fifty bodies, or it is a
//! file of five hundred and fifty bodies that each forward to a function next
//! door, and the second is the delegation this tree removed: a row answered
//! by a call to something shared is a row that did not answer.
//!
//! The file therefore grows with the registry, and that is the whole cost.
//! Nothing here is generated: a row is read as written, a row appears exactly
//! once, and a row nobody wrote is named by the compiler at this `impl`
//! rather than answered by a default that would have compiled.
//!
//! # What this emitter is not
//!
//! It is not a runner. [`::polytime_core::environment::Environment`] is
//! [`Emitter`]'s supertrait because a machine that steps a guest and a machine
//! that compiles one are the same trait, and this half compiles: it writes
//! bytes into what a caller lent it and never enters them. The two methods
//! that would run a guest say so where they stand.

use ::core::mem;

use ::polyasm_format::operands::carried;
use ::polytime_core::{
    Result,
    capability::Capabilities,
    environment::{Calling, Environment},
    machine::{Called, Emitter, Finishing, Selecting, Trapped},
};
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::Primitive,
};

use crate::{
    arch::x86_64::{
        Address, ArithmeticExtension, Assembler, Byte, Condition, Conditioned,
        Escaped, Extended, Folded, ImmediateByte, ImmediateDoubleword,
        ImmediateQuadword, IndexedAddress, Memory, ModRm, Mode, MoveExtension,
        OperandSize, Primary, Rex, Scale, SetExtension, ShiftExtension, Slot,
        UnaryExtension, address_scratch, answer, counting, guest_frame,
        host_stack, linear_memory, operand_word, quotient, register_file,
        repeat, scratch, shift_count, slot, string_count, string_destination,
        string_source,
    },
    native::{Entered, Pending},
    options::NativeMachineOptions,
    record::{Resolved, Waiting},
};

/// The record standing open, and where its bytes began.
///
/// One value and not two slots on the emitter, because "a record is open" and
/// "it began at byte n" are the same fact: an emitter between records has
/// neither, and an emitter that carried the byte alone would answer a length
/// for a record nobody opened.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The record being written, as the program numbers its bodies.
    pub record: u32,

    /// The byte of the lent bytes this record's code begins at.
    pub code: usize,
}

/// This processor's emitter, writing into the bytes a caller lent it.
///
/// Every slot is public and there is no `fn new`. A constructor would take the
/// slots as a positional list, and six borrowed slices of three different
/// element types accept each other's values often enough that a swapped pair
/// compiles; written as a literal, each one is named where it is filled.
///
/// The room for what emission records — where a step landed, which jumps are
/// waiting on a landing, which entries have no address yet — is lent and never
/// allocated, because a machine may be hardware and hardware has no heap. Each
/// cell holds [`Option`] and not a filled value: room that has been lent and
/// not yet written into holds *absence*, and a record genuinely landing at
/// byte zero is a real answer that a zero-filled cell could not be told from.
#[derive(Debug)]
pub struct Emission<'lent> {
    /// The bytes this emitter writes into, and how many it has spent.
    pub assembler: Assembler<'lent>,

    /// What this emitter is told about how to spell what it writes.
    pub options: NativeMachineOptions,

    /// What this machine can do, as whoever assembled it answers.
    pub capabilities: Capabilities,

    /// The guest's linear memory.
    pub linear: &'lent mut [u8],

    /// The guest's integer register file.
    pub file: &'lent mut [u64],

    /// The record standing open, where one stands.
    pub opened: Option<Opened>,

    /// The byte each step of the open record landed at, by step.
    pub landings: &'lent mut [Option<usize>],

    /// The jumps written before their landing was a byte.
    pub transfers: &'lent mut [Option<Waiting>],

    /// The entries written before their callee had an address.
    pub pendings: &'lent mut [Option<Pending>],
}

impl Environment for Emission<'_> {
    /// Answers what whoever assembled this emitter said it can do.
    #[inline]
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    /// Answers the linear memory the guest addresses.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        self.linear
    }

    /// Answers the guest's integer register file.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        self.file
    }

    /// Refuses, because this half of the machine compiles and never runs.
    ///
    /// Entering a record means transferring to bytes and letting the
    /// processor read them, and the bytes this holds are the ones it is
    /// writing: they are incomplete until [`Emitter::close`] answers, and the
    /// pages a caller lent are the caller's to make reachable. An emitter that
    /// entered them would run a record while it was being written.
    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "record {record} is being written and cannot be entered while it \
             is"
        )
    }

    /// Refuses, for the reason [`Self::enter`] refuses.
    ///
    /// A host operation is served to a guest that is running. Nothing is
    /// running here: what a guest's call becomes is bytes this emitter writes,
    /// and whoever enters those bytes serves the call they reach.
    #[inline]
    fn call(&mut self, calling: Calling<'_>) -> Result<usize> {
        let Calling { ordinal, .. } = calling;
        bail!(
            Unsupported,
            "host operation {ordinal} is written into a body here and served \
             by whoever enters it"
        )
    }
}

impl Emitter for Emission<'_> {
    /// Nothing, because this machine has one road and it is the byte road.
    ///
    /// A selection is a value a machine puts a step into so that a later walk
    /// can weigh it and write it out. Every spelling this machine has is a
    /// body below, each writing bytes through `&mut self`, and a second
    /// spelling that produced a value instead would be five hundred and fifty
    /// encodings stated twice.
    type Emit = ();

    /// The width of the guest register file, as the specification states it.
    ///
    /// Read off `polyasm-format` and never written beside it, so a file the
    /// format widens is a file this follows.
    const REGISTERS: usize = ::polyasm_format::executable::REGISTER_SET_WIDTH;

    /// Refuses, because this machine writes its bytes where it is directed.
    ///
    /// [`Self::select`] is `&self` and every one of this machine's spellings
    /// is written through `&mut self` into the bytes it was lent, so there is
    /// nothing here for a selection to reach. A backend walks this machine by
    /// opening a record, directing its rows and closing it.
    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        let Selecting { opcode, .. } = selecting;
        bail!(
            Unsupported,
            "{:?} is written into bytes as it is directed and is not selected \
             ahead of being written",
            opcode.opcode()
        )
    }

    /// Refuses, for the reason [`Self::select`] refuses.
    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        let Finishing { emits, .. } = finishing;
        bail!(
            Unsupported,
            "a selection of {} is written out by nothing, because this \
             machine selects nothing",
            emits.len()
        )
    }

    /// Opens one record and remembers the byte its code begins at.
    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        if let Some(Opened {
            record: standing, ..
        }) = self.opened
        {
            bail!(
                InvalidInput,
                "record {record} opens while record {standing} stands open"
            )
        }
        self.opened = Some(Opened {
            record,
            code: self.assembler.written,
        });
        Ok(())
    }

    /// Closes the open record, fills in every jump inside it, and answers how
    /// many bytes it occupies.
    ///
    /// This is the first point at which a jump's displacement can be written:
    /// a jump is emitted before the step it reaches is, so what it reaches is
    /// a step number until the record's last byte is placed. A jump waiting
    /// on a step nothing landed on is refused by name here rather than left
    /// carrying the empty bytes it was written with, because those bytes are
    /// a reachable displacement of zero and a body would run into itself.
    ///
    /// Both records of the record are emptied here and not at the next
    /// opening. A landing and a jump are facts about *this* record, and a
    /// record that left either standing would let the next one's jump reach
    /// into a body that has already been written.
    #[inline]
    fn close(&mut self) -> Result<usize> {
        let Some(Opened { code, record }) = self.opened.take() else {
            bail!(InvalidInput, "a record closes while none stands open")
        };
        for cell in self.transfers.iter_mut() {
            let Some(waiting) = cell.take() else {
                continue;
            };
            let at = usize::try_from(waiting.landing).map_err(|_| {
                error!(
                    Unsupported,
                    "a jump of record {record} waits on step {}, which is \
                     further than this host counts",
                    waiting.landing
                )
            })?;
            let Some(Some(landing)) = self.landings.get(at).copied() else {
                bail!(
                    InvalidData,
                    "a jump of record {record} waits on step {} and nothing \
                     landed there",
                    waiting.landing
                )
            };
            self.assembler.resolve(Resolved {
                transfer: waiting.transfer,
                landing,
            })?;
        }
        for landing in self.landings.iter_mut() {
            *landing = None;
        }
        let Some(written) = self.assembler.written.checked_sub(code) else {
            bail!(
                InvalidData,
                "record {record} opened at byte {code} and the emitter \
                 stands at byte {}",
                self.assembler.written
            )
        };
        Ok(written)
    }

    /// Marks the byte the named step of the open record lands at.
    #[inline]
    fn emit_label(&mut self, step: u32) -> Result<()> {
        let at = usize::try_from(step).map_err(|_| {
            error!(
                Unsupported,
                "a record names a step at {step}, which is further than this \
                 host counts"
            )
        })?;
        let Some(cell) = self.landings.get_mut(at) else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} landings and lands on step \
                 {step}",
                self.landings.len()
            )
        };
        *cell = Some(self.assembler.written);
        Ok(())
    }

    /// Refuses, because this machine has never been placed beside another.
    ///
    /// The trait asks every machine to say this for itself rather than
    /// inherit a default, and this is that answer said. A record on another
    /// machine is entered through a handshake with whatever owns both of
    /// them, and this host has been assembled into no such set: there is no
    /// second machine here to hand a record to, so a relative call written at
    /// this site would name a body in this image that is not the one asked
    /// for.
    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        let Called { record, .. } = called;
        bail!(
            Unsupported,
            "record {record} is placed on another machine, and this host is \
             assembled beside none"
        )
    }

    /// Writes the refusal one guard decided a site needs.
    ///
    /// The status a stopped body answers is [`NativeMachineOptions`]'s, so a
    /// build that spells it differently spells it in one place, and the
    /// register a caller reads it out of is [`answer`], which is the
    /// platform's.
    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        let Trapped { .. } = trapped;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })
    }

    /// Writes nothing that changes the guest, in one byte.
    ///
    /// The row exists because a body that has to occupy a byte without doing
    /// anything with it is a real answer — a landing that needs an address, a
    /// span padded to reach one. This processor spells it in a single byte,
    /// and that byte is what a disassembler reads back as the row.
    #[inline]
    fn emit_Nop(&mut self, operands: &carried::Nop<'_>) -> Result<()> {
        let carried::Nop {} = *operands;
        self.assembler.byte(Byte {
            value: Primary::NoOperation.byte(),
        })
    }

    /// Leaves the body, answering the status a body that ran to its end
    /// answers.
    ///
    /// Two facts and both of them stated elsewhere. What a returned body
    /// answers is [`NativeMachineOptions::status_returned`], so a build that
    /// spells it differently spells it once; and the register a caller reads
    /// that answer out of is [`answer`], which is the platform's and not this
    /// machine's.
    ///
    /// The immediate is written at the doubleword spelling and not at the
    /// quadword one. A status is a number a caller compares, the wide
    /// spelling costs four bytes more in every body this tree compiles, and a
    /// status that did not fit the narrow one is refused here by name rather
    /// than truncated into a body that would answer something else.
    #[inline]
    fn emit_Ret(&mut self, operands: &carried::Ret<'_>) -> Result<()> {
        let carried::Ret {} = *operands;
        let status =
            i32::try_from(self.options.status_returned).map_err(|_| {
                error!(
                    Unsupported,
                    "a returned body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_returned
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })
    }

    /// Enters another record of the same image.
    ///
    /// The register file is the state both sides read, so the arguments are
    /// already where the callee reads them and there is nothing to move: the
    /// call is the transfer alone.
    ///
    /// The callee has no address while this body is being written, so the
    /// four bytes the displacement occupies are left empty and where they sit
    /// is recorded. What fills them is the binder, once every record is
    /// placed, and it measures from the byte the instruction ended at because
    /// that is what a relative displacement on this processor is measured
    /// from.
    #[inline]
    fn emit_Call(&mut self, operands: &carried::Call<'_>) -> Result<()> {
        let carried::Call { record } = *operands;
        self.assembler.byte(Byte {
            value: Primary::CallRelative.byte(),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.pendings.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten entries and calls \
                 record {record} as another",
                self.pendings.len()
            )
        };
        *cell = Some(Pending {
            transfer,
            entered: Entered::Record(record),
        });
        Ok(())
    }

    /// Enters another record of the same image, which reads one argument.
    ///
    /// The argument does not reach the bytes. A guest register is a cell of
    /// the register file, the file is one allocation both records address
    /// through [`super::register_file`], and the callee reads the cell the
    /// caller wrote: there is nothing to move and no instruction to write for
    /// it.
    /// The operand is what a *walk* reads — it says the cell is live across
    /// this step — and a machine that held guest registers in host ones would
    /// write the named one back here before transferring.
    #[inline]
    fn emit_Call1(&mut self, operands: &carried::Call1<'_>) -> Result<()> {
        let carried::Call1 { record, .. } = *operands;
        self.assembler.byte(Byte {
            value: Primary::CallRelative.byte(),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.pendings.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten entries and calls \
                 record {record} as another",
                self.pendings.len()
            )
        };
        *cell = Some(Pending {
            transfer,
            entered: Entered::Record(record),
        });
        Ok(())
    }

    /// Enters another record of the same image, which reads two arguments.
    ///
    /// The arguments do not reach the bytes, for the reason
    /// [`Self::emit_Call1`]'s does not.
    #[inline]
    fn emit_Call2(&mut self, operands: &carried::Call2<'_>) -> Result<()> {
        let carried::Call2 { record, .. } = *operands;
        self.assembler.byte(Byte {
            value: Primary::CallRelative.byte(),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.pendings.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten entries and calls \
                 record {record} as another",
                self.pendings.len()
            )
        };
        *cell = Some(Pending {
            transfer,
            entered: Entered::Record(record),
        });
        Ok(())
    }

    /// Enters another record of the same image, which reads three arguments.
    ///
    /// The arguments do not reach the bytes, for the reason
    /// [`Self::emit_Call1`]'s does not.
    #[inline]
    fn emit_Call3(&mut self, operands: &carried::Call3<'_>) -> Result<()> {
        let carried::Call3 { record, .. } = *operands;
        self.assembler.byte(Byte {
            value: Primary::CallRelative.byte(),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.pendings.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten entries and calls \
                 record {record} as another",
                self.pendings.len()
            )
        };
        *cell = Some(Pending {
            transfer,
            entered: Entered::Record(record),
        });
        Ok(())
    }

    /// Leaves for another step of this same record, whatever stands between.
    ///
    /// The step it reaches has not been written yet, and on this processor
    /// what a relative jump carries is a byte count and not a step number. So
    /// the four bytes are left empty, what they are waiting for is recorded,
    /// and [`Self::close`] fills them once every step of the record is a
    /// byte — which is the first moment the count exists.
    #[inline]
    fn emit_Jump(&mut self, operands: &carried::Jump<'_>) -> Result<()> {
        let carried::Jump { target } = *operands;
        self.assembler.byte(Byte {
            value: Primary::JumpRelative.byte(),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Enters another record of the same image, which reads four arguments.
    ///
    /// The arguments do not reach the bytes, for the reason
    /// [`Self::emit_Call1`]'s does not.
    #[inline]
    fn emit_Call4(&mut self, operands: &carried::Call4<'_>) -> Result<()> {
        let carried::Call4 { record, .. } = *operands;
        self.assembler.byte(Byte {
            value: Primary::CallRelative.byte(),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.pendings.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten entries and calls \
                 record {record} as another",
                self.pendings.len()
            )
        };
        *cell = Some(Pending {
            transfer,
            entered: Entered::Record(record),
        });
        Ok(())
    }

    /// Copies a counted run of the guest's memory the row promises does not
    /// overlap.
    ///
    /// One instruction does the run. The processor's repeated byte copy reads
    /// through [`string_source`], writes through [`string_destination`] and
    /// counts down [`string_count`], names none of the three in its encoding,
    /// and is what a host `memcpy` compiles to before a library replaces it:
    /// a body that walked the run itself would spell the loop this chip
    /// already has.
    ///
    /// Two of those three registers are the ones this machine holds its own
    /// roles in, which is why the run is bracketed by saves. The file and the
    /// memory base are read by every row after this one, and the encoding
    /// gives no say in where the copy reads and writes, so the two roles are
    /// put on the stack, the copy takes their registers, and they come back
    /// before the next row runs.
    ///
    /// The guest's addresses are offsets into its own memory and the
    /// processor's are the host's, so each one is added to the memory base
    /// before it is handed over. Both are formed while the file is still
    /// reachable, and the destination is formed last because forming it is
    /// what takes the file's register away.
    ///
    /// This row asks no direction. The guest promised the runs do not
    /// overlap, so the copy is told to step towards the high end and there is
    /// nothing here to decide.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: register_file(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: linear_memory(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: count.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: string_count().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: string_count().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: source.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: destination.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: string_destination().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: string_destination().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: string_source().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: string_source(),
            }),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ClearDirection.byte(),
        })?;
        self.assembler.byte(Byte { value: repeat() })?;
        self.assembler.byte(Byte {
            value: Primary::MoveStringByte.byte(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: linear_memory(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: register_file(),
            }),
        })?;
        Ok(())
    }

    /// Copies a counted run of the guest's memory that may overlap the run it
    /// reads.
    ///
    /// The one row whose answer depends on which end the copy starts from,
    /// and the whole of what separates it from [`Self::emit_MemoryCopy`]: the
    /// two carry the same three operands and reach the same instruction. It
    /// is walked away from its own overlap — towards the low end exactly
    /// where the destination stands above the source — so no byte is read
    /// after it has been written over.
    ///
    /// The direction is decided by the processor and not by this emitter. A
    /// body is written once and run with whatever addresses the guest holds
    /// at the time, so the comparison and both spellings of the copy are
    /// written into the bytes and the chip takes one of them. The jump over
    /// the descending spelling reaches a byte of this row's own writing, so
    /// its displacement is filled here rather than at the record's close:
    /// what it waits for is a byte this body is about to write and not a step
    /// the record has yet to reach.
    ///
    /// The low-end spelling starts both addresses at the last byte of the
    /// run, which is the count added and one byte taken back — one byte
    /// because a byte is what this copy steps by, read off the width of the
    /// value it moves rather than written as a figure.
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
        let step = i8::try_from(mem::size_of::<u8>()).map_err(|_| {
            error!(
                Unsupported,
                "one byte is {} bytes wide, which no immediate this \
                 instruction carries holds",
                mem::size_of::<u8>()
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: register_file(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: linear_memory(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: count.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: string_count().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: string_count().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: source.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: destination.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: string_destination().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: string_destination().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: string_source().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: string_source(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: string_source().extended(),
            index: Extended::Low,
            base: string_destination().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithMemory.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: string_source().field(),
            memory: string_destination().field(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotAbove,
            }),
        })?;
        let ascending = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: string_source().extended(),
            index: Extended::Low,
            base: string_count().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: string_source().field(),
            memory: string_count().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: string_destination().extended(),
            index: Extended::Low,
            base: string_count().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: string_destination().field(),
            memory: string_count().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: string_source().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ArithmeticExtension::Subtract.field(),
            memory: string_source().field(),
        })?;
        self.assembler
            .immediate_byte(ImmediateByte { value: step })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: string_destination().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ArithmeticExtension::Subtract.field(),
            memory: string_destination().field(),
        })?;
        self.assembler
            .immediate_byte(ImmediateByte { value: step })?;
        self.assembler.byte(Byte {
            value: Primary::SetDirection.byte(),
        })?;
        self.assembler.byte(Byte { value: repeat() })?;
        self.assembler.byte(Byte {
            value: Primary::MoveStringByte.byte(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ClearDirection.byte(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::JumpRelative.byte(),
        })?;
        let restored = self.assembler.pending()?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: ascending,
            landing,
        })?;
        self.assembler.byte(Byte {
            value: Primary::ClearDirection.byte(),
        })?;
        self.assembler.byte(Byte { value: repeat() })?;
        self.assembler.byte(Byte {
            value: Primary::MoveStringByte.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved {
            transfer: restored,
            landing,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: linear_memory(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: register_file(),
            }),
        })?;
        Ok(())
    }

    /// Fills a counted run of the guest's memory with one byte.
    ///
    /// The second register is the byte written and not an address, which is
    /// the whole difference between this row and the two copies at the same
    /// three operands. Only the row says which it is, so only this body may
    /// say it: the value is loaded and left in the accumulator, which is
    /// where the repeated store reads what it writes.
    ///
    /// The memory base keeps its register here. The store reads no source, so
    /// only the file's register is taken, and the base is still reachable
    /// where the destination is formed from it.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: register_file(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: count.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: string_count().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: string_count().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: destination.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: fill.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: string_destination().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: string_destination(),
            }),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ClearDirection.byte(),
        })?;
        self.assembler.byte(Byte { value: repeat() })?;
        self.assembler.byte(Byte {
            value: Primary::StoreStringByte.byte(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: register_file(),
            }),
        })?;
        Ok(())
    }

    /// Compares two counted runs of the guest's memory and answers which is
    /// the greater.
    ///
    /// The only one of the four counted rows that writes a register and the
    /// only one that reads where the others write, so it carries a fourth
    /// operand and the answer is its first. The processor's repeated byte
    /// comparison stops at the first pair that differ, which is what makes
    /// the run it walks the shorter of the count and the difference.
    ///
    /// What it answers is a sign and never the difference of the two bytes.
    /// The format states the sign and states nothing about the magnitude, so
    /// the flags the comparison left are read twice — once for above and once
    /// for below — and the two answers are subtracted. That is one of three
    /// values by construction, and a body that handed back a difference would
    /// answer a number no other lane of this tree produces.
    ///
    /// The flags are set before the comparison runs as well as by it. A run
    /// of no bytes leaves the repeated comparison untouched, and the flags it
    /// would then be read at are whatever the address arithmetic above left
    /// behind; the count is tested against itself first, which says equal for
    /// a count of nothing and is overwritten by the comparison for every
    /// other count.
    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &carried::MemoryCompare<'_>,
    ) -> Result<()> {
        let carried::MemoryCompare {
            answer: into,
            lhs,
            rhs,
            count,
        } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: register_file(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: linear_memory(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: count.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: string_count().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: string_count().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: string_destination().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: string_destination().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: string_source().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: string_source(),
            }),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ClearDirection.byte(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: string_count().extended(),
            index: Extended::Low,
            base: string_count().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::TestRegisterAgainstMemory.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: string_count().field(),
            memory: string_count().field(),
        })?;
        self.assembler.byte(Byte { value: repeat() })?;
        self.assembler.byte(Byte {
            value: Primary::CompareStringByte.byte(),
        })?;
        self.assembler.rex_always(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::Above,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex_always(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: string_count().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: string_count().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: string_count().extended(),
            index: Extended::Low,
            base: string_count().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: string_count().field(),
            memory: string_count().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: string_count().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::SubtractFromRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: string_count().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: linear_memory(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: register_file(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Refuses, because a record number is not an address on this machine
    /// until every record has been placed.
    ///
    /// What this row carries is a *body's number*, read out of a guest
    /// register while the guest runs. Every other entry this emitter writes
    /// names its callee at emission and leaves the displacement to the
    /// binder, which fills it once the placements are known; a number that
    /// only exists at run time cannot be filled that way, and reaching it
    /// would take a table of placements standing in the image for a body to
    /// index. This emitter is lent no such table — it is lent bytes, a file
    /// and a memory — so an entry written here would reach whatever the
    /// number happened to name.
    ///
    /// It refuses by name rather than writing a call to somewhere, because a
    /// body that assembled and entered the wrong record is the failure this
    /// tree cannot see and this one stops the build that produced it.
    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &carried::CallIndirect<'_>,
    ) -> Result<()> {
        let carried::CallIndirect { target } = *operands;
        bail!(
            Unsupported,
            "guest register {} carries the number of the record to enter, and \
             this emitter is lent no table of placements a body could read an \
             address out of",
            target.register.number()
        )
    }

    /// Leaves for another step of this record where a guest register holds
    /// anything at all.
    ///
    /// The whole register is read and not its low half. What the row asks is
    /// whether the register is other than nothing, and a guest that put its
    /// answer above the low thirty-two bits would be read as nothing by a
    /// narrow test.
    ///
    /// The register is tested against itself rather than compared with a
    /// literal nothing: the two say the same thing about the flags and the
    /// first spells no immediate at all.
    #[inline]
    fn emit_BrIf(&mut self, operands: &carried::BrIf<'_>) -> Result<()> {
        let carried::BrIf { condition, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: condition.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::TestRegisterAgainstMemory.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotEqual,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step of this record where a guest register holds
    /// nothing.
    ///
    /// The row beside [`Self::emit_BrIf`] and the same reading of the
    /// register, taken the other way: the flags are read for equality with
    /// nothing rather than for difference from it.
    #[inline]
    fn emit_BrIfNot(&mut self, operands: &carried::BrIfNot<'_>) -> Result<()> {
        let carried::BrIfNot { condition, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: condition.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::TestRegisterAgainstMemory.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Equal,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where two guest registers agree in their low
    /// thirty-two bits.
    ///
    /// The narrow reading is the instruction's own. A comparison written
    /// without the widening prefix touches thirty-two bits of each operand
    /// and nothing above them, which is exactly what the row asks for, so
    /// nothing here masks anything.
    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        let carried::BrIfXeq32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Equal,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where two guest registers differ in their low
    /// thirty-two bits.
    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        let carried::BrIfXneq32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotEqual,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where one guest register stands below another,
    /// both read as signed thirty-two-bit numbers.
    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        let carried::BrIfXslt32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Less,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where one guest register is at most another,
    /// both read as signed thirty-two-bit numbers.
    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        let carried::BrIfXslteq32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotGreater,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where one guest register stands below another,
    /// both read as unsigned thirty-two-bit numbers.
    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &carried::BrIfXult32<'_>,
    ) -> Result<()> {
        let carried::BrIfXult32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where one guest register is at most another,
    /// both read as unsigned thirty-two-bit numbers.
    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        let carried::BrIfXulteq32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotAbove,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where two guest registers agree whole.
    ///
    /// The widening prefix is what makes the comparison read all sixty-four
    /// bits of each register, and it is the only difference between this row
    /// and the narrow one beside it.
    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        let carried::BrIfXeq64 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Equal,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where two guest registers differ anywhere.
    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        let carried::BrIfXneq64 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotEqual,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where one guest register stands below another,
    /// both read whole and as signed.
    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        let carried::BrIfXslt64 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Less,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where one guest register is at most another,
    /// both read whole and as signed.
    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        let carried::BrIfXslteq64 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotGreater,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where one guest register stands below another,
    /// both read whole and as unsigned.
    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &carried::BrIfXult64<'_>,
    ) -> Result<()> {
        let carried::BrIfXult64 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where one guest register is at most another,
    /// both read whole and as unsigned.
    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        let carried::BrIfXulteq64 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotAbove,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// equal a byte read as signed.
    ///
    /// The comparison reads the slot where it lies rather than loading it
    /// first, because this processor compares memory against an immediate in
    /// one instruction and a load before it would spend a register to say
    /// the same thing. The byte widens to four so one immediate width serves
    /// the row, and it widens by its own sign because the row names it
    /// signed.
    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXeq32I8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(i8::from_ne_bytes(rhs.to_ne_bytes())),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Equal,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// equal a doubleword.
    ///
    /// The operand arrives unsigned and the immediate this instruction
    /// carries is signed, and at four bytes against four bytes the two are
    /// the same thirty-two bits — so the bits travel across rather than a
    /// number being converted into a width it would not fit.
    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXeq32I32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Equal,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// differ from a byte read as signed.
    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXneq32I8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(i8::from_ne_bytes(rhs.to_ne_bytes())),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotEqual,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// differ from a doubleword.
    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXneq32I32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotEqual,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// sit below a byte read as signed, both read as signed.
    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXslt32I8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(i8::from_ne_bytes(rhs.to_ne_bytes())),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Less,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// sit below a doubleword, both read as signed.
    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXslt32I32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Less,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// sit above a byte read as signed, both read as signed.
    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgt32I8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(i8::from_ne_bytes(rhs.to_ne_bytes())),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Greater,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// sit above a doubleword, both read as signed.
    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgt32I32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Greater,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// do not rise above a byte read as signed, both read as signed.
    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXslteq32I8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(i8::from_ne_bytes(rhs.to_ne_bytes())),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotGreater,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// do not rise above a doubleword, both read as signed.
    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXslteq32I32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotGreater,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// do not fall below a byte read as signed, both read as signed.
    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgteq32I8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(i8::from_ne_bytes(rhs.to_ne_bytes())),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotLess,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// do not fall below a doubleword, both read as signed.
    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgteq32I32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotLess,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// sit below a byte, both read as unsigned.
    ///
    /// The byte widens by zero and not by its sign, which is the whole of
    /// what separates this row from the signed one beside it: a byte read as
    /// unsigned names a number between nothing and two hundred and
    /// fifty-five, and every one of those fits an immediate that is written
    /// four bytes wide.
    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXult32U8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(rhs),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// sit below a doubleword, both read as unsigned.
    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXult32U32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// do not rise above a byte, both read as unsigned.
    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXulteq32U8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(rhs),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotAbove,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// do not rise above a doubleword, both read as unsigned.
    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXulteq32U32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotAbove,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// sit above a byte, both read as unsigned.
    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXugt32U8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(rhs),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Above,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// sit above a doubleword, both read as unsigned.
    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXugt32U32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Above,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// do not fall below a byte, both read as unsigned.
    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXugteq32U8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(rhs),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotBelow,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a guest register's low thirty-two bits
    /// do not fall below a doubleword, both read as unsigned.
    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXugteq32U32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotBelow,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register equals a byte
    /// read as signed.
    ///
    /// The comparison is eight bytes wide and the immediate it carries is
    /// four, and the instruction widens that immediate by its own sign to
    /// meet the register — which is what a signed row asks for, so the
    /// widening the encoding performs and the widening the row means are the
    /// same widening.
    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXeq64I8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(i8::from_ne_bytes(rhs.to_ne_bytes())),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Equal,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register equals a
    /// doubleword read as signed.
    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXeq64I32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Equal,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register differs from a
    /// byte read as signed.
    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXneq64I8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(i8::from_ne_bytes(rhs.to_ne_bytes())),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotEqual,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register differs from a
    /// doubleword read as signed.
    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXneq64I32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotEqual,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register sits below a byte
    /// read as signed, both read as signed.
    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXslt64I8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(i8::from_ne_bytes(rhs.to_ne_bytes())),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Less,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register sits below a
    /// doubleword, both read as signed.
    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXslt64I32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Less,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register sits above a byte
    /// read as signed, both read as signed.
    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgt64I8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(i8::from_ne_bytes(rhs.to_ne_bytes())),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Greater,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register sits above a
    /// doubleword, both read as signed.
    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgt64I32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Greater,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register does not rise
    /// above a byte read as signed, both read as signed.
    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXslteq64I8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(i8::from_ne_bytes(rhs.to_ne_bytes())),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotGreater,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register does not rise
    /// above a doubleword, both read as signed.
    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXslteq64I32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotGreater,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register does not fall
    /// below a byte read as signed, both read as signed.
    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgteq64I8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(i8::from_ne_bytes(rhs.to_ne_bytes())),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotLess,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register does not fall
    /// below a doubleword, both read as signed.
    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        let carried::BrIfXsgteq64I32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotLess,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register sits below a
    /// byte, both read as unsigned.
    ///
    /// A byte read as unsigned is at most two hundred and fifty-five, which
    /// the immediate carries as a positive number and the instruction widens
    /// to eight bytes as itself — so the sign-widening this encoding performs
    /// changes nothing here, and the row states the number the guest wrote.
    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXult64U8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(rhs),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register sits below a
    /// doubleword, both read as unsigned.
    ///
    /// The immediate is formed in a register first, and that is the row's
    /// own sentence rather than a step around one. An eight-byte comparison
    /// against a four-byte immediate widens that immediate by its sign, and a
    /// doubleword read as unsigned may name a number whose high bit is set —
    /// which sign-widening would turn into a negative eight-byte number the
    /// guest never wrote. A four-byte write into a register fills the upper
    /// half with zeroes on this processor, so the number reaches eight bytes
    /// as itself, and the comparison then has two eight-byte operands.
    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXult64U32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister.folded(Folded {
                register: scratch(),
            }),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithMemory.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register does not rise
    /// above a byte, both read as unsigned.
    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXulteq64U8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(rhs),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotAbove,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register does not rise
    /// above a doubleword, both read as unsigned.
    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXulteq64U32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister.folded(Folded {
                register: scratch(),
            }),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithMemory.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotAbove,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register sits above a
    /// byte, both read as unsigned.
    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXugt64U8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(rhs),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Above,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register sits above a
    /// doubleword, both read as unsigned.
    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXugt64U32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister.folded(Folded {
                register: scratch(),
            }),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithMemory.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Above,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register does not fall
    /// below a byte, both read as unsigned.
    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        let carried::BrIfXugteq64U8 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: ArithmeticExtension::Compare.field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(rhs),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotBelow,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for another step where a whole guest register does not fall
    /// below a doubleword, both read as unsigned.
    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        let carried::BrIfXugteq64U32 { lhs, rhs, target } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister.folded(Folded {
                register: scratch(),
            }),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(rhs.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithMemory.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotBelow,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        let Some(cell) = self.transfers.iter_mut().find(|cell| cell.is_none())
        else {
            bail!(
                OutOfMemory,
                "a record is lent room for {} unwritten jumps and leaves for \
                 step {target} as another",
                self.transfers.len()
            )
        };
        *cell = Some(Waiting {
            landing: target,
            transfer,
        });
        Ok(())
    }

    /// Leaves for the step whichever arm of a table the guest's index names.
    ///
    /// The table is spelled as the comparisons it means, one arm at a time,
    /// and there is no table of addresses anywhere in the bytes. An address
    /// table would have to be placed among the instructions, reached by an
    /// address this record does not know until it is placed, and jumped
    /// through indirectly — three facts none of which the record holds while
    /// it is being written. A comparison per arm holds none of them: each arm
    /// is a jump waiting on a step, which is the one kind of unfinished thing
    /// this emitter already carries.
    ///
    /// An arm naming no landing writes nothing. The row hands its arms over
    /// as absences and landings, an absence is an arm that leaves for
    /// nowhere, and the arms after it keep the positions the guest gave them
    /// because the position is counted rather than taken from how many were
    /// written.
    ///
    /// Falling off the end is the row's own answer for an index no arm names:
    /// every comparison having failed, the next instruction is the one after
    /// this row.
    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &carried::BrTable32<'_>,
    ) -> Result<()> {
        let carried::BrTable32 { index, arms } = *operands;
        for (at, arm) in arms.iter().enumerate() {
            let Some(landing) = *arm else {
                continue;
            };
            let named = i32::try_from(at).map_err(|_| {
                error!(
                    Unsupported,
                    "a jump table names an arm at {at}, which is further \
                     along than an immediate reaches"
                )
            })?;
            self.assembler.rex(Rex {
                size: OperandSize::Doubleword,
                register: Extended::Low,
                index: Extended::Low,
                base: register_file().extended(),
            })?;
            self.assembler.byte(Byte {
                value: Primary::ArithmeticByImmediateDoubleword.byte(),
            })?;
            self.assembler.address(Address {
                register: ArithmeticExtension::Compare.field(),
                memory: slot(Slot {
                    guest: index.register,
                })?,
            })?;
            self.assembler
                .immediate_doubleword(ImmediateDoubleword { value: named })?;
            self.assembler.escape()?;
            self.assembler.byte(Byte {
                value: Escaped::JumpOnCondition.conditioned(Conditioned {
                    condition: Condition::Equal,
                }),
            })?;
            let transfer = self.assembler.pending()?;
            let Some(cell) =
                self.transfers.iter_mut().find(|cell| cell.is_none())
            else {
                bail!(
                    OutOfMemory,
                    "a record is lent room for {} unwritten jumps and leaves \
                     for step {landing} as another",
                    self.transfers.len()
                )
            };
            *cell = Some(Waiting { landing, transfer });
        }
        Ok(())
    }

    /// Copies one guest register into another, whole.
    ///
    /// Sixty-four bits and not thirty-two. The row states no width, so what
    /// it moves is the register, and a narrow copy would leave the upper half
    /// of the destination holding whatever it held before.
    #[inline]
    fn emit_Xmov(&mut self, operands: &carried::Xmov<'_>) -> Result<()> {
        let carried::Xmov { into, from } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Writes nothing at all into one guest register.
    ///
    /// The whole slot is written and not its low half, because the row
    /// defines every bit of the register it names. The immediate the store
    /// carries is four bytes and the store is eight wide, which is the
    /// spelling that fills the upper half with the immediate's own sign — and
    /// the sign of nothing is nothing.
    #[inline]
    fn emit_Xzero(&mut self, operands: &carried::Xzero<'_>) -> Result<()> {
        let carried::Xzero { into } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::StoreImmediate.byte(),
        })?;
        self.assembler.address(Address {
            register: MoveExtension::Immediate.field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: i32::ZERO })
    }

    /// Writes one into one guest register.
    ///
    /// The row beside [`Self::emit_Xzero`] and the same store at the same
    /// width; what differs is the number, and the number is read off the type
    /// that has one rather than written as a figure.
    #[inline]
    fn emit_Xone(&mut self, operands: &carried::Xone<'_>) -> Result<()> {
        let carried::Xone { into } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::StoreImmediate.byte(),
        })?;
        self.assembler.address(Address {
            register: MoveExtension::Immediate.field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: i32::ONE })
    }

    /// Writes a byte read as signed into one guest register.
    ///
    /// The store is eight bytes wide and the immediate it carries is four,
    /// which is the spelling that fills the upper half of the slot with the
    /// immediate's own sign — and the row names its byte signed, so the sign
    /// the encoding spreads is the sign the row means. The byte reaches four
    /// bytes the same way, so one widening is stated and the other is the
    /// instruction's.
    #[inline]
    fn emit_Xconst8(&mut self, operands: &carried::Xconst8<'_>) -> Result<()> {
        let carried::Xconst8 { into, immediate } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::StoreImmediate.byte(),
        })?;
        self.assembler.address(Address {
            register: MoveExtension::Immediate.field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(immediate),
        })
    }

    /// Writes a word read as signed into one guest register.
    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &carried::Xconst16<'_>,
    ) -> Result<()> {
        let carried::Xconst16 { into, immediate } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::StoreImmediate.byte(),
        })?;
        self.assembler.address(Address {
            register: MoveExtension::Immediate.field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(immediate),
        })
    }

    /// Writes a doubleword read as signed into one guest register.
    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &carried::Xconst32<'_>,
    ) -> Result<()> {
        let carried::Xconst32 { into, immediate } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::StoreImmediate.byte(),
        })?;
        self.assembler.address(Address {
            register: MoveExtension::Immediate.field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: immediate })
    }

    /// Writes a whole eight-byte number into one guest register.
    ///
    /// The number reaches the slot through a register, which is the row
    /// beside [`Self::emit_Xconst32`] answering a wider number than that
    /// row's store can carry: this processor writes eight bytes of immediate
    /// into a register and four into memory, so a number needing all eight is
    /// formed where eight fit and then stored.
    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &carried::Xconst64<'_>,
    ) -> Result<()> {
        let carried::Xconst64 { into, immediate } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister.folded(Folded {
                register: scratch(),
            }),
        })?;
        self.assembler
            .immediate_quadword(ImmediateQuadword { value: immediate })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Adds two guest registers at thirty-two bits.
    ///
    /// The arithmetic is narrow and the store is wide, and both halves of
    /// that are the row's sentence. A thirty-two-bit answer fills the
    /// register it is written into with zeroes above itself, and this
    /// processor does exactly that on its own: a narrow instruction clears
    /// the upper half of the register it writes. So the answer is formed
    /// narrow, and the whole register is stored — a narrow store would leave
    /// four bytes of the slot holding what the guest wrote before it.
    #[inline]
    fn emit_Xadd32(&mut self, operands: &carried::Xadd32<'_>) -> Result<()> {
        let carried::Xadd32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Adds a byte read as unsigned to a guest register at thirty-two bits.
    ///
    /// Narrow to compute and wide to store, for the reason the row above
    /// states: the arithmetic defines thirty-two bits, this processor clears
    /// the upper half of a register a narrow instruction writes, and a narrow
    /// store would leave four bytes of the slot holding what the guest wrote
    /// there before.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ArithmeticExtension::Add.field(),
            memory: scratch().field(),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(immediate),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Adds a doubleword to a guest register at thirty-two bits.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ArithmeticExtension::Add.field(),
            memory: scratch().field(),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(immediate.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Adds two guest registers whole.
    #[inline]
    fn emit_Xadd64(&mut self, operands: &carried::Xadd64<'_>) -> Result<()> {
        let carried::Xadd64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Adds a byte read as unsigned to a whole guest register.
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
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ArithmeticExtension::Add.field(),
            memory: scratch().field(),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(immediate),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Adds a doubleword read as unsigned to a whole guest register.
    ///
    /// The number is formed in a register before the addition rather than
    /// carried as the addition's own immediate, and that ordering is the
    /// row's sentence. An eight-byte addition against a four-byte immediate
    /// widens that immediate by its sign, and a doubleword read as unsigned
    /// may name a number whose high bit is set; a four-byte write into a
    /// register fills the upper half with zeroes instead, so the number
    /// reaches eight bytes as the one the guest wrote. The register then
    /// holds one addend and the slot holds the other, which is why the
    /// addition reads the slot rather than the other way round.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister.folded(Folded {
                register: scratch(),
            }),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(immediate.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Multiplies two guest registers and adds a third, at thirty-two bits.
    ///
    /// One register carries the whole of it. The product replaces the left
    /// operand where it stands, the addend is added to that, and neither
    /// step needs anywhere to put a value down — so the row spends no slot
    /// and no second register on an answer it is in the middle of forming.
    #[inline]
    fn emit_Xmadd32(&mut self, operands: &carried::Xmadd32<'_>) -> Result<()> {
        let carried::Xmadd32 {
            into,
            lhs,
            rhs,
            addend,
        } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::MultiplySigned.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: addend.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Multiplies two guest registers and adds a third, whole.
    #[inline]
    fn emit_Xmadd64(&mut self, operands: &carried::Xmadd64<'_>) -> Result<()> {
        let carried::Xmadd64 {
            into,
            lhs,
            rhs,
            addend,
        } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::MultiplySigned.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: addend.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Subtracts one guest register from another at thirty-two bits.
    #[inline]
    fn emit_Xsub32(&mut self, operands: &carried::Xsub32<'_>) -> Result<()> {
        let carried::Xsub32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::SubtractFromRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Subtracts a byte read as unsigned from a guest register at thirty-two
    /// bits.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ArithmeticExtension::Subtract.field(),
            memory: scratch().field(),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(immediate),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Subtracts a doubleword from a guest register at thirty-two bits.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ArithmeticExtension::Subtract.field(),
            memory: scratch().field(),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(immediate.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Subtracts one guest register from another, whole.
    #[inline]
    fn emit_Xsub64(&mut self, operands: &carried::Xsub64<'_>) -> Result<()> {
        let carried::Xsub64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::SubtractFromRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Subtracts a byte read as unsigned from a whole guest register.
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
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ArithmeticExtension::Subtract.field(),
            memory: scratch().field(),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(immediate),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Subtracts a doubleword read as unsigned from a whole guest register.
    ///
    /// The number is formed in a register, negated there, and added — three
    /// steps where the row beside this one takes two, and each of them is
    /// forced. A doubleword read as unsigned may set its high bit, so it
    /// reaches eight bytes by a four-byte write that fills the upper half
    /// with zeroes rather than as a sign-widened immediate. That leaves the
    /// number where the subtraction would want its *right* operand and the
    /// slot where the left one is, which is the wrong way round for an
    /// instruction that subtracts what it reads from what it holds — so the
    /// number is negated and added instead, and adding a negation is
    /// subtracting.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister.folded(Folded {
                register: scratch(),
            }),
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(immediate.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Unary.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: UnaryExtension::Negate.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Multiplies two guest registers at thirty-two bits.
    ///
    /// The signed spelling, and the row asks for neither sign. The low
    /// thirty-two bits of a product are the same bits whichever way the
    /// operands are read, this row keeps only those bits, and the signed
    /// spelling is the one this processor gives two named operands.
    #[inline]
    fn emit_XMul32(&mut self, operands: &carried::XMul32<'_>) -> Result<()> {
        let carried::XMul32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::MultiplySigned.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Multiplies a guest register by a byte read as signed, at thirty-two
    /// bits.
    ///
    /// One instruction reads the slot, multiplies and names where the answer
    /// goes, so nothing is loaded first: this processor's multiplication by
    /// an immediate takes its other operand from memory and writes a register
    /// that need not be either of them.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::MultiplySignedByImmediate.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(immediate),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Multiplies a guest register by a doubleword read as signed, at
    /// thirty-two bits.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::MultiplySignedByImmediate.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(immediate.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Multiplies two guest registers whole.
    #[inline]
    fn emit_XMul64(&mut self, operands: &carried::XMul64<'_>) -> Result<()> {
        let carried::XMul64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::MultiplySigned.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Multiplies a whole guest register by a byte read as signed.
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
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::MultiplySignedByImmediate.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from(immediate),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Multiplies a whole guest register by a doubleword read as signed.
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
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::MultiplySignedByImmediate.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.immediate_doubleword(ImmediateDoubleword {
            value: i32::from_ne_bytes(immediate.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Counts the zero bits below the lowest set bit of a guest register's
    /// low thirty-two bits.
    ///
    /// The counting spelling and not the scanning one, which is the whole of
    /// what this body has to get right. This processor's older instruction
    /// *searches* for the lowest set bit and says nothing about a word that
    /// has none; the row asks a question that a word of nothing answers —
    /// thirty-two, every bit of it a zero below no set bit at all — and the
    /// counting spelling is the one that answers it. [`counting`] is what
    /// tells the two apart.
    ///
    /// It reads the slot where it lies and writes the answer straight into a
    /// register, so the row is one instruction and the store that keeps it.
    #[inline]
    fn emit_Xctz32(&mut self, operands: &carried::Xctz32<'_>) -> Result<()> {
        let carried::Xctz32 { into, from } = *operands;
        self.assembler.byte(Byte { value: counting() })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::CountTrailingZeros.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Counts the zero bits below the lowest set bit of a whole guest
    /// register.
    #[inline]
    fn emit_Xctz64(&mut self, operands: &carried::Xctz64<'_>) -> Result<()> {
        let carried::Xctz64 { into, from } = *operands;
        self.assembler.byte(Byte { value: counting() })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::CountTrailingZeros.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Counts the zero bits above the highest set bit of a guest register's
    /// low thirty-two bits.
    #[inline]
    fn emit_Xclz32(&mut self, operands: &carried::Xclz32<'_>) -> Result<()> {
        let carried::Xclz32 { into, from } = *operands;
        self.assembler.byte(Byte { value: counting() })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::CountLeadingZeros.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Counts the zero bits above the highest set bit of a whole guest
    /// register.
    #[inline]
    fn emit_Xclz64(&mut self, operands: &carried::Xclz64<'_>) -> Result<()> {
        let carried::Xclz64 { into, from } = *operands;
        self.assembler.byte(Byte { value: counting() })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::CountLeadingZeros.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Counts the set bits of a guest register's low thirty-two bits.
    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        let carried::Xpopcnt32 { into, from } = *operands;
        self.assembler.byte(Byte { value: counting() })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::CountSetBits.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Counts the set bits of a whole guest register.
    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        let carried::Xpopcnt64 { into, from } = *operands;
        self.assembler.byte(Byte { value: counting() })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::CountSetBits.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Rotates a guest register's low thirty-two bits towards the high end.
    ///
    /// The count reaches [`shift_count`] before anything else happens,
    /// because the instruction that rotates by a register names no register
    /// at all — the count is read from where the encoding says it is, and a
    /// body that put it elsewhere would rotate by whatever that register held
    /// last. The count is loaded whole and the rotation reads its low bits,
    /// which is what this processor does with a rotation count of its own
    /// accord: it keeps as many low bits of the count as the width has, so a
    /// guest asking for a rotation by more than a width gets the rotation
    /// that asking wraps to.
    #[inline]
    fn emit_Xrotl32(&mut self, operands: &carried::Xrotl32<'_>) -> Result<()> {
        let carried::Xrotl32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: shift_count().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: shift_count().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByCounter.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::RotateLeft.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Rotates a whole guest register towards the high end.
    #[inline]
    fn emit_Xrotl64(&mut self, operands: &carried::Xrotl64<'_>) -> Result<()> {
        let carried::Xrotl64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: shift_count().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: shift_count().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByCounter.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::RotateLeft.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Rotates a guest register's low thirty-two bits towards the low end.
    #[inline]
    fn emit_Xrotr32(&mut self, operands: &carried::Xrotr32<'_>) -> Result<()> {
        let carried::Xrotr32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: shift_count().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: shift_count().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByCounter.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::RotateRight.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Rotates a whole guest register towards the low end.
    #[inline]
    fn emit_Xrotr64(&mut self, operands: &carried::Xrotr64<'_>) -> Result<()> {
        let carried::Xrotr64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: shift_count().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: shift_count().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByCounter.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::RotateRight.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Shifts a guest register's low thirty-two bits towards the high end.
    #[inline]
    fn emit_Xshl32(&mut self, operands: &carried::Xshl32<'_>) -> Result<()> {
        let carried::Xshl32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: shift_count().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: shift_count().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByCounter.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::ShiftLeft.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Shifts a guest register's low thirty-two bits towards the low end,
    /// filling with the sign.
    #[inline]
    fn emit_Xshr32S(&mut self, operands: &carried::Xshr32S<'_>) -> Result<()> {
        let carried::Xshr32S { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: shift_count().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: shift_count().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByCounter.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::ShiftRightArithmetic.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Shifts a guest register's low thirty-two bits towards the low end,
    /// filling with zero.
    #[inline]
    fn emit_Xshr32U(&mut self, operands: &carried::Xshr32U<'_>) -> Result<()> {
        let carried::Xshr32U { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: shift_count().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: shift_count().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByCounter.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::ShiftRightLogical.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Shifts a whole guest register towards the high end.
    #[inline]
    fn emit_Xshl64(&mut self, operands: &carried::Xshl64<'_>) -> Result<()> {
        let carried::Xshl64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: shift_count().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: shift_count().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByCounter.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::ShiftLeft.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Shifts a whole guest register towards the low end, filling with the
    /// sign.
    #[inline]
    fn emit_Xshr64S(&mut self, operands: &carried::Xshr64S<'_>) -> Result<()> {
        let carried::Xshr64S { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: shift_count().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: shift_count().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByCounter.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::ShiftRightArithmetic.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Shifts a whole guest register towards the low end, filling with zero.
    #[inline]
    fn emit_Xshr64U(&mut self, operands: &carried::Xshr64U<'_>) -> Result<()> {
        let carried::Xshr64U { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: shift_count().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: shift_count().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByCounter.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::ShiftRightLogical.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Shifts a guest register's low thirty-two bits towards the high end by
    /// a count the row carries.
    ///
    /// The count travels in the instruction rather than through
    /// [`shift_count`], which is what a constant count buys: no register is
    /// loaded, nothing is left holding a count afterwards, and the row is a
    /// load, a shift and a store.
    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &carried::Xshl32U6<'_>,
    ) -> Result<()> {
        let carried::Xshl32U6 { into, from, by } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByImmediate.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::ShiftLeft.field(),
            memory: scratch().field(),
        })?;
        self.assembler.immediate_byte(ImmediateByte {
            value: i8::from_ne_bytes(by.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Shifts a guest register's low thirty-two bits towards the low end by a
    /// count the row carries, filling with the sign.
    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        let carried::Xshr32SU6 { into, from, by } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByImmediate.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::ShiftRightArithmetic.field(),
            memory: scratch().field(),
        })?;
        self.assembler.immediate_byte(ImmediateByte {
            value: i8::from_ne_bytes(by.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Shifts a guest register's low thirty-two bits towards the low end by a
    /// count the row carries, filling with zero.
    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        let carried::Xshr32UU6 { into, from, by } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByImmediate.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::ShiftRightLogical.field(),
            memory: scratch().field(),
        })?;
        self.assembler.immediate_byte(ImmediateByte {
            value: i8::from_ne_bytes(by.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Shifts a whole guest register towards the high end by a count the row
    /// carries.
    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &carried::Xshl64U6<'_>,
    ) -> Result<()> {
        let carried::Xshl64U6 { into, from, by } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByImmediate.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::ShiftLeft.field(),
            memory: scratch().field(),
        })?;
        self.assembler.immediate_byte(ImmediateByte {
            value: i8::from_ne_bytes(by.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Shifts a whole guest register towards the low end by a count the row
    /// carries, filling with the sign.
    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        let carried::Xshr64SU6 { into, from, by } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByImmediate.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::ShiftRightArithmetic.field(),
            memory: scratch().field(),
        })?;
        self.assembler.immediate_byte(ImmediateByte {
            value: i8::from_ne_bytes(by.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Shifts a whole guest register towards the low end by a count the row
    /// carries, filling with zero.
    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        let carried::Xshr64UU6 { into, from, by } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ShiftByImmediate.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ShiftExtension::ShiftRightLogical.field(),
            memory: scratch().field(),
        })?;
        self.assembler.immediate_byte(ImmediateByte {
            value: i8::from_ne_bytes(by.to_ne_bytes()),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Conjoins two guest registers at thirty-two bits.
    #[inline]
    fn emit_XBand32(&mut self, operands: &carried::XBand32<'_>) -> Result<()> {
        let carried::XBand32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AndIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Conjoins two guest registers whole.
    #[inline]
    fn emit_XBand64(&mut self, operands: &carried::XBand64<'_>) -> Result<()> {
        let carried::XBand64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AndIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Disjoins two guest registers at thirty-two bits.
    #[inline]
    fn emit_XBor32(&mut self, operands: &carried::XBor32<'_>) -> Result<()> {
        let carried::XBor32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::OrIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Disjoins two guest registers whole.
    #[inline]
    fn emit_XBor64(&mut self, operands: &carried::XBor64<'_>) -> Result<()> {
        let carried::XBor64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::OrIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Exclusively disjoins two guest registers at thirty-two bits.
    #[inline]
    fn emit_XBxor32(&mut self, operands: &carried::XBxor32<'_>) -> Result<()> {
        let carried::XBxor32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ExclusiveOrIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Exclusively disjoins two guest registers whole.
    #[inline]
    fn emit_XBxor64(&mut self, operands: &carried::XBxor64<'_>) -> Result<()> {
        let carried::XBxor64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ExclusiveOrIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Complements one guest register at thirty-two bits.
    #[inline]
    fn emit_XBnot32(&mut self, operands: &carried::XBnot32<'_>) -> Result<()> {
        let carried::XBnot32 { into, from } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Unary.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: UnaryExtension::Not.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Complements one guest register whole.
    #[inline]
    fn emit_XBnot64(&mut self, operands: &carried::XBnot64<'_>) -> Result<()> {
        let carried::XBnot64 { into, from } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Unary.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: UnaryExtension::Not.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Negates one guest register at thirty-two bits.
    #[inline]
    fn emit_Xneg32(&mut self, operands: &carried::Xneg32<'_>) -> Result<()> {
        let carried::Xneg32 { into, from } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Unary.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: UnaryExtension::Negate.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Negates one guest register whole.
    #[inline]
    fn emit_Xneg64(&mut self, operands: &carried::Xneg64<'_>) -> Result<()> {
        let carried::Xneg64 { into, from } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Unary.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: UnaryExtension::Negate.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers whether two whole guest registers are equal.
    ///
    /// Four instructions and a shape the eleven rows after this one repeat.
    /// The comparison leaves its answer in the flags, the conditional set
    /// writes one byte of a register from those flags, and the widening
    /// fills the rest of that register with nothing — because a set writes
    /// *one* byte and leaves the seven above it holding whatever the register
    /// held, and a row that stored the register without widening would
    /// answer a number with rubbish in its high bytes. The widening is
    /// written at the narrow spelling, which clears the upper half of the
    /// register on its own, so the whole slot may then be stored.
    #[inline]
    fn emit_Xeq64(&mut self, operands: &carried::Xeq64<'_>) -> Result<()> {
        let carried::Xeq64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::Equal,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers whether two whole guest registers differ.
    #[inline]
    fn emit_Xneq64(&mut self, operands: &carried::Xneq64<'_>) -> Result<()> {
        let carried::Xneq64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::NotEqual,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers whether one whole guest register sits below another, both read
    /// as signed.
    #[inline]
    fn emit_Xslt64(&mut self, operands: &carried::Xslt64<'_>) -> Result<()> {
        let carried::Xslt64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::Less,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers whether one whole guest register does not rise above another,
    /// both read as signed.
    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &carried::Xslteq64<'_>,
    ) -> Result<()> {
        let carried::Xslteq64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::NotGreater,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers whether one whole guest register sits below another, both read
    /// as unsigned.
    #[inline]
    fn emit_Xult64(&mut self, operands: &carried::Xult64<'_>) -> Result<()> {
        let carried::Xult64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers whether one whole guest register does not rise above another,
    /// both read as unsigned.
    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &carried::Xulteq64<'_>,
    ) -> Result<()> {
        let carried::Xulteq64 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::NotAbove,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers whether two guest registers agree in their low thirty-two
    /// bits.
    ///
    /// The narrow reading is the comparison's own: written without the
    /// widening prefix it touches thirty-two bits of each operand and nothing
    /// above them, so nothing here masks anything.
    #[inline]
    fn emit_Xeq32(&mut self, operands: &carried::Xeq32<'_>) -> Result<()> {
        let carried::Xeq32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::Equal,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers whether two guest registers differ in their low thirty-two
    /// bits.
    #[inline]
    fn emit_Xneq32(&mut self, operands: &carried::Xneq32<'_>) -> Result<()> {
        let carried::Xneq32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::NotEqual,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers whether one guest register's low thirty-two bits sit below
    /// another's, both read as signed.
    #[inline]
    fn emit_Xslt32(&mut self, operands: &carried::Xslt32<'_>) -> Result<()> {
        let carried::Xslt32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::Less,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers whether one guest register's low thirty-two bits do not rise
    /// above another's, both read as signed.
    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &carried::Xslteq32<'_>,
    ) -> Result<()> {
        let carried::Xslteq32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::NotGreater,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers whether one guest register's low thirty-two bits sit below
    /// another's, both read as unsigned.
    #[inline]
    fn emit_Xult32(&mut self, operands: &carried::Xult32<'_>) -> Result<()> {
        let carried::Xult32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers whether one guest register's low thirty-two bits do not rise
    /// above another's, both read as unsigned.
    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &carried::Xulteq32<'_>,
    ) -> Result<()> {
        let carried::Xulteq32 { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::SetOnCondition.conditioned(Conditioned {
                condition: Condition::NotAbove,
            }),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: SetExtension::Unread.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Reads one byte of the guest's memory at a thirty-two-bit address and
    /// fills the rest of the register with nothing.
    ///
    /// The address is loaded narrow and used wide, and that is the whole of
    /// what separates this family from the sixty-four-bit one. A guest whose
    /// addresses are four bytes keeps its address in the low half of a slot,
    /// and this processor's narrow load fills the upper half of the register
    /// with zeroes — so the address reaches eight bytes as a number that
    /// cannot point below the memory base, without a widening instruction of
    /// its own. The host's memory base is then added to it, because the guest
    /// counts from nothing and this machine counts from where the memory was
    /// lent.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads one byte of the guest's memory at a thirty-two-bit address and
    /// fills the rest of the register with that byte's sign.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadSignExtendedByte.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads two bytes of the guest's memory, low byte first, at a
    /// thirty-two-bit address, and fills the rest of the register with
    /// nothing.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedWord.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads two bytes of the guest's memory, low byte first, at a
    /// thirty-two-bit address, and fills the rest of the register with that
    /// word's sign.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadSignExtendedWord.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads four bytes of the guest's memory, low byte first, at a
    /// thirty-two-bit address.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads eight bytes of the guest's memory, low byte first, at a
    /// thirty-two-bit address.
    ///
    /// The one row of this family where the load and the store are the same
    /// width, because the row names the whole register and the register is
    /// what it reads. The address is still loaded narrow, because how wide a
    /// guest's addresses are and how wide the value it moves is are two
    /// different facts about the row.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Writes one byte into the guest's memory at a thirty-two-bit address.
    ///
    /// A store holds two things at once — where it is writing and what it is
    /// writing — so it forms its address in [`address_scratch`] rather than
    /// in [`scratch`], which the value then has to itself. That register is
    /// one this platform obliges a body to leave as it found it, so it goes
    /// on the stack before the row writes it and comes back off after.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::StoreByte.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes two bytes into the guest's memory, low byte first, at a
    /// thirty-two-bit address.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.byte(Byte {
            value: operand_word(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes four bytes into the guest's memory, low byte first, at a
    /// thirty-two-bit address.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes eight bytes into the guest's memory, low byte first, at a
    /// thirty-two-bit address.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Opens a frame for the guest.
    ///
    /// The caller's frame pointer goes on the stack and the stack pointer
    /// becomes this frame's, which is the two facts a frame is: where the one
    /// before it began, and where this one does. Both registers are named by
    /// the roles they carry rather than by number, so a machine that kept its
    /// frame somewhere else moves in one place.
    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &carried::PushFrame<'_>,
    ) -> Result<()> {
        let carried::PushFrame {} = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: guest_frame().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: guest_frame(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: host_stack().extended(),
            index: Extended::Low,
            base: guest_frame().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: host_stack().field(),
            memory: guest_frame().field(),
        })
    }

    /// Closes the guest's frame.
    ///
    /// The stack pointer returns to where this frame began and the caller's
    /// frame pointer comes back off the stack — the two steps of
    /// [`Self::emit_PushFrame`] undone in the order that undoes them, so
    /// whatever the frame allocated is given back without the row having to
    /// know how much that was.
    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &carried::PopFrame<'_>,
    ) -> Result<()> {
        let carried::PopFrame {} = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: guest_frame().extended(),
            index: Extended::Low,
            base: host_stack().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: guest_frame().field(),
            memory: host_stack().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: guest_frame().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: guest_frame(),
            }),
        })
    }

    /// Takes room on the machine's stack.
    ///
    /// A stack that grows towards low addresses is taken from by subtracting,
    /// which is why this row subtracts and the row beside it adds.
    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &carried::StackAlloc32<'_>,
    ) -> Result<()> {
        let carried::StackAlloc32 { word } = *operands;
        let Ok(extent) = i32::try_from(word) else {
            bail!(
                Unsupported,
                "a record asks for {word} bytes of stack, which is further \
                 than the immediate the subtraction carries reaches"
            )
        };
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: host_stack().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ArithmeticExtension::Subtract.field(),
            memory: host_stack().field(),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: extent })
    }

    /// Gives back room on the machine's stack.
    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &carried::StackFree32<'_>,
    ) -> Result<()> {
        let carried::StackFree32 { word } = *operands;
        let Ok(extent) = i32::try_from(word) else {
            bail!(
                Unsupported,
                "a record gives back {word} bytes of stack, which is further \
                 than the immediate the addition carries reaches"
            )
        };
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: host_stack().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::ArithmeticByImmediateDoubleword.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: ArithmeticExtension::Add.field(),
            memory: host_stack().field(),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: extent })
    }

    /// Keeps the low byte of a guest register and fills the rest with
    /// nothing.
    ///
    /// The widening reads the slot where it lies, so the row is one
    /// instruction and the store that keeps it. It is written at the narrow
    /// spelling, which fills the upper half of the register with zero of its
    /// own accord, and the whole slot is then stored — the same reading the
    /// arithmetic rows above take.
    #[inline]
    fn emit_Zext8(&mut self, operands: &carried::Zext8<'_>) -> Result<()> {
        let carried::Zext8 { into, from } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Keeps the low two bytes of a guest register and fills the rest with
    /// nothing.
    #[inline]
    fn emit_Zext16(&mut self, operands: &carried::Zext16<'_>) -> Result<()> {
        let carried::Zext16 { into, from } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedWord.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Keeps the low four bytes of a guest register and fills the rest with
    /// nothing.
    ///
    /// No widening instruction at all: a plain narrow load is what fills the
    /// upper half of a register with zero on this processor, so the row that
    /// asks for exactly that asks for nothing beyond the load and the store.
    #[inline]
    fn emit_Zext32(&mut self, operands: &carried::Zext32<'_>) -> Result<()> {
        let carried::Zext32 { into, from } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Keeps the low byte of a guest register and fills the rest with that
    /// byte's sign.
    ///
    /// The widening is written wide and not narrow, which is what separates
    /// this row from [`Self::emit_Zext8`] beyond the direction of the fill: a
    /// sign has to reach every bit of the register the row names, and a
    /// narrow widening would carry it only as far as the halfway mark and
    /// leave zeroes above.
    #[inline]
    fn emit_Sext8(&mut self, operands: &carried::Sext8<'_>) -> Result<()> {
        let carried::Sext8 { into, from } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadSignExtendedByte.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Keeps the low two bytes of a guest register and fills the rest with
    /// that word's sign.
    #[inline]
    fn emit_Sext16(&mut self, operands: &carried::Sext16<'_>) -> Result<()> {
        let carried::Sext16 { into, from } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadSignExtendedWord.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Keeps the low four bytes of a guest register and fills the rest with
    /// that doubleword's sign.
    ///
    /// A one-byte opcode of its own and not the two-byte widening the two
    /// rows above use, because this processor spells the four-to-eight
    /// widening separately from the byte and word ones.
    #[inline]
    fn emit_Sext32(&mut self, operands: &carried::Sext32<'_>) -> Result<()> {
        let carried::Sext32 { into, from } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::SignExtendDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers the distance of a guest register's low thirty-two bits from
    /// nothing.
    ///
    /// Three instructions and no jump. The value is negated, and the
    /// conditional move takes the original back where the negation came out
    /// negative — which is exactly the case where the original was positive,
    /// so what remains is whichever of the two does not sit below nothing.
    /// A row spelled with a jump would put a branch the processor has to
    /// guess at into a row that has no question in it.
    ///
    /// The one value that has no distance from nothing at thirty-two bits is
    /// the lowest, whose negation is itself; both halves of the choice hold
    /// the same bits there, so the row answers it whichever way the flags
    /// fall.
    #[inline]
    fn emit_XAbs32(&mut self, operands: &carried::XAbs32<'_>) -> Result<()> {
        let carried::XAbs32 { into, from } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Unary.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: UnaryExtension::Negate.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::MoveOnCondition.conditioned(Conditioned {
                condition: Condition::Less,
            }),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Answers the distance of a whole guest register from nothing.
    #[inline]
    fn emit_XAbs64(&mut self, operands: &carried::XAbs64<'_>) -> Result<()> {
        let carried::XAbs64 { into, from } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Unary.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: UnaryExtension::Negate.field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::MoveOnCondition.conditioned(Conditioned {
                condition: Condition::Less,
            }),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: from.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Divides one guest register by another at thirty-two bits, both read as
    /// signed.
    ///
    /// The dividend is twice the width of the operands, which is why the
    /// widening in the middle is there and why it is not the same instruction
    /// as the widenings the rows above spell: this processor's division reads
    /// its dividend out of two registers at once, the low half from
    /// [`quotient`] and the high half from
    /// [`crate::arch::x86_64::remainder`], and the widening
    /// spreads the dividend's sign across the second of them. The quotient
    /// then lands where the dividend's low half was, which is the register
    /// this row stores from.
    ///
    /// [`crate::arch::x86_64::remainder`] is left holding what the division
    /// put there. That is
    /// this row's own working room and no guest register lives in it.
    #[inline]
    fn emit_XDiv32S(&mut self, operands: &carried::XDiv32S<'_>) -> Result<()> {
        let carried::XDiv32S { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: quotient().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: quotient().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: Extended::Low,
        })?;
        self.assembler.byte(Byte {
            value: Primary::SignExtendAccumulator.byte(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Unary.byte(),
        })?;
        self.assembler.address(Address {
            register: UnaryExtension::DivideSigned.field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: quotient().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: quotient().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Divides one whole guest register by another, both read as signed.
    #[inline]
    fn emit_XDiv64S(&mut self, operands: &carried::XDiv64S<'_>) -> Result<()> {
        let carried::XDiv64S { into, lhs, rhs } = *operands;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: quotient().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: quotient().field(),
            memory: slot(Slot {
                guest: lhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: Extended::Low,
        })?;
        self.assembler.byte(Byte {
            value: Primary::SignExtendAccumulator.byte(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: Extended::Low,
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Unary.byte(),
        })?;
        self.assembler.address(Address {
            register: UnaryExtension::DivideSigned.field(),
            memory: slot(Slot {
                guest: rhs.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: quotient().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: quotient().field(),
            memory: slot(Slot {
                guest: into.register,
            })?,
        })
    }

    /// Reads one byte of the guest's memory at a sixty-four-bit address and
    /// fills the rest of the register with nothing.
    ///
    /// Three facts and one instruction each. The address is the guest's own
    /// and the processor's is the host's, so the memory base is added to it;
    /// the widening is written at the narrow spelling, which fills the upper
    /// half of the register with zero on its own, so nothing here masks
    /// anything; and the whole slot is stored, because a narrow store would
    /// leave four bytes of it holding what the guest wrote before.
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
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads one byte of the guest's memory at a sixty-four-bit address and
    /// fills the rest of the register with that byte's sign.
    ///
    /// The row beside [`Self::emit_XLoad8U32O64`] and the same three
    /// instructions; what differs is the widening, which carries the byte's
    /// high bit upward instead of zero. It too is written at the narrow
    /// spelling, so the thirty-two-bit answer the row names is what reaches
    /// the slot and the four bytes above it are zero.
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
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadSignExtendedByte.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads two bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address, and fills the rest of the register with
    /// nothing.
    ///
    /// The row asks for the low end first and this processor reads a word
    /// that way round, so the two bytes arrive in the order the row named and
    /// nothing here reverses them.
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
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedWord.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads two bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address, and fills the rest of the register with the
    /// word's sign.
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
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadSignExtendedWord.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads four bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address.
    ///
    /// No widening instruction at all: a load written at the narrow spelling
    /// fills the upper half of the register it writes with zero, which is
    /// what a thirty-two-bit row means by the rest of its register, so the
    /// plain load says the whole of it.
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
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads eight bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address.
    ///
    /// The one row of this family where the load and the store are the same
    /// width, because the row names the whole register and the register is
    /// what it reads.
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
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Writes the low byte of a guest register into the guest's memory at a
    /// sixty-four-bit address.
    ///
    /// A store holds two things at once — where it is writing and what it is
    /// writing — so it forms the address in [`address_scratch`] and the value
    /// in [`scratch`]. This platform obliges a body to leave the first of
    /// those as it found it, so the row puts it on the stack before it writes
    /// there and takes it back after, and the pair brackets the whole body
    /// rather than the store alone.
    ///
    /// One byte and not four: no prefix narrows a store to a single byte, so
    /// the row spells the byte-wide opcode, and the accumulator's low byte is
    /// named without a prefix because it is the accumulator.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::StoreByte.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes the low two bytes of a guest register into the guest's memory,
    /// low byte first, at a sixty-four-bit address.
    ///
    /// The prefix that narrows the operands to a word is what makes this two
    /// bytes rather than four, and it is written as the narrowing it is
    /// rather than through the selector that is the same byte before an
    /// opcode of the two-byte space.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.byte(Byte {
            value: operand_word(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes the low four bytes of a guest register into the guest's memory,
    /// low byte first, at a sixty-four-bit address.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes a whole guest register into the guest's memory, low byte first,
    /// at a sixty-four-bit address.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Reads one byte of the guest's memory at a sixty-four-bit address held
    /// to a bound, and fills the rest of the register with nothing.
    ///
    /// The row names four registers and each is a different fact. The address
    /// is the guest's offset; the bound is the byte limit that offset is held
    /// to, so an address standing at or past it reaches outside the memory
    /// and the body refuses rather than touching it; the memory register is
    /// where that memory begins, which is why this family names no memory
    /// base of its own and reaches whichever memory the row was given; and
    /// the value is where the byte lands.
    ///
    /// The refusal is written where it is decided, between the comparison and
    /// the access, and the access is reached by a jump over it. That costs an
    /// access in bounds one taken jump and never the refusal, and the refusal
    /// answers what a stopped body answers, in the register a caller reads it
    /// out of.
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
        let displacement = i32::try_from(displacement).map_err(|_| {
            error!(
                Unsupported,
                "a guarded access sits {displacement} bytes from its base, \
                 which is further than an address reaches"
            )
        })?;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: bound.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: memory.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads one byte of the guest's memory at a sixty-four-bit address held
    /// to a bound, and fills the rest of the register with that byte's sign.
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
        let displacement = i32::try_from(displacement).map_err(|_| {
            error!(
                Unsupported,
                "a guarded access sits {displacement} bytes from its base, \
                 which is further than an address reaches"
            )
        })?;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: bound.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: memory.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadSignExtendedByte.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads two bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address held to a bound, and fills the rest of the
    /// register with nothing.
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
        let displacement = i32::try_from(displacement).map_err(|_| {
            error!(
                Unsupported,
                "a guarded access sits {displacement} bytes from its base, \
                 which is further than an address reaches"
            )
        })?;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: bound.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: memory.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedWord.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads two bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address held to a bound, and fills the rest of the
    /// register with the word's sign.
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
        let displacement = i32::try_from(displacement).map_err(|_| {
            error!(
                Unsupported,
                "a guarded access sits {displacement} bytes from its base, \
                 which is further than an address reaches"
            )
        })?;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: bound.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: memory.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadSignExtendedWord.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads four bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address held to a bound.
    ///
    /// The widening is the narrow load itself, which fills the upper half of
    /// the register it writes with zero, so the row's thirty-two bits reach
    /// the slot and the four bytes above them are nothing.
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
        let displacement = i32::try_from(displacement).map_err(|_| {
            error!(
                Unsupported,
                "a guarded access sits {displacement} bytes from its base, \
                 which is further than an address reaches"
            )
        })?;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: bound.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: memory.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads eight bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address held to a bound.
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
        let displacement = i32::try_from(displacement).map_err(|_| {
            error!(
                Unsupported,
                "a guarded access sits {displacement} bytes from its base, \
                 which is further than an address reaches"
            )
        })?;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: bound.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: memory.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Writes the low byte of a guest register into the guest's memory at a
    /// sixty-four-bit address held to a bound.
    ///
    /// The comparison and the refusal stand ahead of everything else, and
    /// that ordering is the row's and not a preference: the refusal leaves
    /// the body, [`address_scratch`] is what this platform obliges a body to
    /// leave as it was found, and a refusal written after the register was
    /// put on the stack would return with the stack one word deep and the
    /// register never given back.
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
        let displacement = i32::try_from(displacement).map_err(|_| {
            error!(
                Unsupported,
                "a guarded access sits {displacement} bytes from its base, \
                 which is further than an address reaches"
            )
        })?;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: bound.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: memory.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::StoreByte.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes the low two bytes of a guest register into the guest's memory,
    /// low byte first, at a sixty-four-bit address held to a bound.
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
        let displacement = i32::try_from(displacement).map_err(|_| {
            error!(
                Unsupported,
                "a guarded access sits {displacement} bytes from its base, \
                 which is further than an address reaches"
            )
        })?;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: bound.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: memory.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.byte(Byte {
            value: operand_word(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes the low four bytes of a guest register into the guest's memory,
    /// low byte first, at a sixty-four-bit address held to a bound.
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
        let displacement = i32::try_from(displacement).map_err(|_| {
            error!(
                Unsupported,
                "a guarded access sits {displacement} bytes from its base, \
                 which is further than an address reaches"
            )
        })?;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: bound.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: memory.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes a whole guest register into the guest's memory, low byte first,
    /// at a sixty-four-bit address held to a bound.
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
        let displacement = i32::try_from(displacement).map_err(|_| {
            error!(
                Unsupported,
                "a guarded access sits {displacement} bytes from its base, \
                 which is further than an address reaches"
            )
        })?;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: bound.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: memory.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Reads four bytes of the guest's memory, low byte first, at a
    /// thirty-two-bit address, and fills the whole register with the
    /// doubleword's sign.
    ///
    /// The address is read at the narrow width, which is what the row's
    /// thirty-two-bit family means, and the narrow read fills the upper half
    /// of the register with zero — so the offset the guest wrote is the whole
    /// of what is added to the memory base and nothing above it is reached.
    ///
    /// The value is the other way round. Every other widening this processor
    /// spells fills with zero; the one that carries a doubleword's sign
    /// upward is its own opcode, and it is what this row asks for.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::SignExtendDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads four bytes of the guest's memory at a thirty-two-bit address
    /// that may be nothing, and fills the whole register with the
    /// doubleword's sign.
    ///
    /// The row beside [`Self::emit_XLoad32LeS64O32`] and one instruction
    /// more. What the family names is the fault and not a missing register:
    /// the base is read, tested against itself, and a base holding nothing is
    /// refused before the memory base is ever added to it — because after the
    /// addition every base is some address, and the guest's own nothing would
    /// have become the first byte of its memory.
    ///
    /// The register is tested against itself rather than compared with a
    /// literal nothing, which says the same thing about the flags and spells
    /// no immediate at all.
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
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::TestRegisterAgainstMemory.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::NotEqual,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::SignExtendDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads four bytes of the guest's memory at a thirty-two-bit address
    /// held to a bound, and fills the whole register with the doubleword's
    /// sign.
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
        let displacement = i32::try_from(displacement).map_err(|_| {
            error!(
                Unsupported,
                "a guarded access sits {displacement} bytes from its base, \
                 which is further than an address reaches"
            )
        })?;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: bound.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: memory.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::SignExtendDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads four bytes of the guest's memory at a thirty-two-bit address
    /// held to a bound that is read from memory, and fills the whole register
    /// with the doubleword's sign.
    ///
    /// The row beside [`Self::emit_XLoad32LeS64G32`] and one register read
    /// differently. There the bound register *is* the byte limit; here it is
    /// the address the limit is read from, so the limit is loaded before the
    /// comparison, and a memory whose size moves is followed by every access
    /// without any of them being written again.
    ///
    /// The comparison runs the other way round for that reason — the limit is
    /// what sits in the register and the address is what it is measured
    /// against — so the jump that reaches the access is taken where the limit
    /// stands above the address.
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
        let displacement = i32::try_from(displacement).map_err(|_| {
            error!(
                Unsupported,
                "a guarded access sits {displacement} bytes from its base, \
                 which is further than an address reaches"
            )
        })?;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: bound.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement: i32::ZERO,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Above,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: memory.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::SignExtendDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads four bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address, and fills the whole register with the
    /// doubleword's sign.
    ///
    /// The row beside [`Self::emit_XLoad32LeS64O32`] with the address read
    /// whole, which is the only thing its family says differently.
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
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::SignExtendDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads four bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address held to a bound, and fills the whole register
    /// with the doubleword's sign.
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
        let displacement = i32::try_from(displacement).map_err(|_| {
            error!(
                Unsupported,
                "a guarded access sits {displacement} bytes from its base, \
                 which is further than an address reaches"
            )
        })?;
        let status =
            i32::try_from(self.options.status_trapped).map_err(|_| {
                error!(
                    Unsupported,
                    "a trapped body answers {}, which is wider than the \
                     immediate it is written as",
                    self.options.status_trapped
                )
            })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: address.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::CompareWithRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: bound.register,
            })?,
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::JumpOnCondition.conditioned(Conditioned {
                condition: Condition::Below,
            }),
        })?;
        let transfer = self.assembler.pending()?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: answer().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadImmediateIntoRegister
                .folded(Folded { register: answer() }),
        })?;
        self.assembler
            .immediate_doubleword(ImmediateDoubleword { value: status })?;
        self.assembler.byte(Byte {
            value: Primary::Return.byte(),
        })?;
        let landing = self.assembler.written;
        self.assembler.resolve(Resolved { transfer, landing })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: memory.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::SignExtendDoubleword.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads four bytes of the guest's memory, high byte first, at a
    /// thirty-two-bit address, and fills the whole register with the
    /// doubleword's sign.
    ///
    /// This processor reads a doubleword low byte first and the row asks for
    /// the other order, so the four bytes are read as they lie and then
    /// reversed in the register — one instruction, and the one this chip
    /// keeps for exactly that. The sign is taken after the reversal and not
    /// before: the high bit of a big-endian doubleword is in the byte read
    /// first, and widening the bytes in the order they arrived would carry
    /// the wrong bit upward.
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
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::ReverseBytes.folded(Folded {
                register: scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::SignExtendDoubleword.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: scratch().field(),
            memory: scratch().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads one byte of the guest's memory at a thirty-two-bit address, an
    /// index shifted by the row's scale, and a displacement, and fills the
    /// rest of the register with nothing.
    ///
    /// This is the addition the guest used to spell. Every other family makes
    /// a walk compute `base + index` into a register of its own before the
    /// access; this row hands both to the one instruction, because this
    /// processor's address already carries a base, an index and a shift, and
    /// the shift the row states is the shift the byte after the operand byte
    /// holds. A scale this processor cannot spell is refused by name where it
    /// arrives rather than folded into one it can.
    ///
    /// Two registers are held at once — where the memory begins and how far
    /// into it the index reaches — so the address stands in
    /// [`address_scratch`], which is put on the stack and taken back because
    /// this platform obliges a body to leave it as it was found.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads one byte of the guest's memory at a thirty-two-bit address, an
    /// index shifted by the row's scale, and a displacement, and fills the
    /// rest of the register with that byte's sign.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadSignExtendedByte.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads two bytes of the guest's memory, low byte first, at a
    /// thirty-two-bit address, an index shifted by the row's scale, and a
    /// displacement, and fills the rest of the register with nothing.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedWord.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads two bytes of the guest's memory, low byte first, at a
    /// thirty-two-bit address, an index shifted by the row's scale, and a
    /// displacement, and fills the rest of the register with the word's sign.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadSignExtendedWord.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads four bytes of the guest's memory, low byte first, at a
    /// thirty-two-bit address, an index shifted by the row's scale, and a
    /// displacement.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads eight bytes of the guest's memory, low byte first, at a
    /// thirty-two-bit address, an index shifted by the row's scale, and a
    /// displacement.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads four bytes of the guest's memory, low byte first, at a
    /// thirty-two-bit address, an index shifted by the row's scale, and a
    /// displacement, and fills the whole register with the doubleword's sign.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::SignExtendDoubleword.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Writes the low byte of a guest register into the guest's memory at a
    /// thirty-two-bit address, an index shifted by the row's scale, and a
    /// displacement.
    ///
    /// A store holds three things where a load holds two — where the memory
    /// begins, how far the index reaches, and what is being written — and
    /// this machine has two registers to hold them in. So the index is folded
    /// into the address before the value is read: the address-forming
    /// instruction takes the base, the index and the shift and answers the
    /// address itself, which frees [`scratch`] for the value and leaves the
    /// store one plain address.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadAddress.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: address_scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement: i32::ZERO,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::StoreByte.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes the low two bytes of a guest register into the guest's memory,
    /// low byte first, at a thirty-two-bit address, an index shifted by the
    /// row's scale, and a displacement.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadAddress.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: address_scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement: i32::ZERO,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.byte(Byte {
            value: operand_word(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes the low four bytes of a guest register into the guest's memory,
    /// low byte first, at a thirty-two-bit address, an index shifted by the
    /// row's scale, and a displacement.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadAddress.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: address_scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement: i32::ZERO,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes a whole guest register into the guest's memory, low byte first,
    /// at a thirty-two-bit address, an index shifted by the row's scale, and
    /// a displacement.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadAddress.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: address_scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement: i32::ZERO,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Reads one byte of the guest's memory at a sixty-four-bit address, an
    /// index shifted by the row's scale, and a displacement, and fills the
    /// rest of the register with nothing.
    ///
    /// The row beside [`Self::emit_XLoad8U32X32`] with both halves of the
    /// address read whole. That is the only thing the wider family says
    /// differently: the base and the index are the guest's own sixty-four-bit
    /// numbers, so nothing above their low halves is dropped on the way to
    /// the address.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedByte.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads one byte of the guest's memory at a sixty-four-bit address, an
    /// index shifted by the row's scale, and a displacement, and fills the
    /// rest of the register with that byte's sign.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadSignExtendedByte.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads two bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address, an index shifted by the row's scale, and a
    /// displacement, and fills the rest of the register with nothing.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadZeroExtendedWord.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads two bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address, an index shifted by the row's scale, and a
    /// displacement, and fills the rest of the register with the word's sign.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.escape()?;
        self.assembler.byte(Byte {
            value: Escaped::LoadSignExtendedWord.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads four bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address, an index shifted by the row's scale, and a
    /// displacement.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads eight bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address, an index shifted by the row's scale, and a
    /// displacement.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Reads four bytes of the guest's memory, low byte first, at a
    /// sixty-four-bit address, an index shifted by the row's scale, and a
    /// displacement, and fills the whole register with the doubleword's sign.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::SignExtendDoubleword.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })
    }

    /// Writes the low byte of a guest register into the guest's memory at a
    /// sixty-four-bit address, an index shifted by the row's scale, and a
    /// displacement.
    ///
    /// The row beside [`Self::emit_XStore8X32`] with both halves of the
    /// address read whole, and the index folded into the address for the same
    /// reason: three things are wanted at once and this machine holds two.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadAddress.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: address_scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement: i32::ZERO,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::StoreByte.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes the low two bytes of a guest register into the guest's memory,
    /// low byte first, at a sixty-four-bit address, an index shifted by the
    /// row's scale, and a displacement.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadAddress.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: address_scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement: i32::ZERO,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.byte(Byte {
            value: operand_word(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes the low four bytes of a guest register into the guest's memory,
    /// low byte first, at a sixty-four-bit address, an index shifted by the
    /// row's scale, and a displacement.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadAddress.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: address_scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement: i32::ZERO,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }

    /// Writes a whole guest register into the guest's memory, low byte first,
    /// at a sixty-four-bit address, an index shifted by the row's scale, and
    /// a displacement.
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
        let scale = Scale::try_from(scale).map_err(|_| {
            error!(
                Unsupported,
                "an indexed access shifts its index by {scale}, which is \
                 further than this processor's scaled index reaches"
            )
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PushRegister.folded(Folded {
                register: address_scratch(),
            }),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: address_scratch().field(),
            memory: slot(Slot {
                guest: base.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: Extended::Low,
            base: linear_memory().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::AddIntoRegister.byte(),
        })?;
        self.assembler.modrm(ModRm {
            mode: Mode::Direct,
            register: address_scratch().field(),
            memory: linear_memory().field(),
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: index.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: address_scratch().extended(),
            index: scratch().extended(),
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::LoadAddress.byte(),
        })?;
        self.assembler.indexed_address(IndexedAddress {
            register: address_scratch().field(),
            base: address_scratch(),
            index: scratch(),
            scale,
            displacement: i32::ZERO,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: register_file().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Load.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: slot(Slot {
                guest: value.register,
            })?,
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Quadword,
            register: scratch().extended(),
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::Store.byte(),
        })?;
        self.assembler.address(Address {
            register: scratch().field(),
            memory: Memory {
                base: address_scratch(),
                displacement,
            },
        })?;
        self.assembler.rex(Rex {
            size: OperandSize::Doubleword,
            register: Extended::Low,
            index: Extended::Low,
            base: address_scratch().extended(),
        })?;
        self.assembler.byte(Byte {
            value: Primary::PopRegister.folded(Folded {
                register: address_scratch(),
            }),
        })
    }
}
