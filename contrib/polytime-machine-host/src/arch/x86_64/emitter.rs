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
        Escaped, Extended, Folded, ImmediateByte, ImmediateDoubleword, ModRm,
        Mode, MoveExtension, OperandSize, Primary, Rex, SetExtension, Slot,
        UnaryExtension, answer, linear_memory, register_file, repeat, scratch,
        slot, string_count, string_destination, string_source,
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
}
